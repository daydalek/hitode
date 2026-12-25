//! Native AMD64 block execution engine combining `Amd64BlockBuilder`,
//! continuous AArch64 block emission, `Amd64BlockCache`, direct linking,
//! Software TLBs, exact `EXEC-AMD64-26` accounting and precise fallback.

use super::cache::{Amd64BlockCache, Amd64BlockKey};
use super::stats::Amd64Stats;
use crate::translate::front::amd64::block::{
    Amd64Block, Amd64BlockBuilder, Amd64BlockConfig, Amd64Terminator, FallbackReason,
};
use crate::translate::jit::amd64::{Amd64Exit, Amd64FaultKind, Amd64Runtime, compile_block};
use crate::translate::opt::back::amd64::compile_amd64_ssa;
use crate::translate::opt::front::amd64::lower_amd64_block;
use adv_cpu_core::GuestMode;
use adv_cpu_core::amd64::{Access, GuestAddressSpace, MemoryError, ScalarState, ScalarStepError};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::Instant;

const DEFAULT_TIER2_THRESHOLD: u32 = 16;

/// Result of executing one bounded native slice on `Amd64BlockEngine`.
#[derive(Debug)]
pub enum Amd64SliceOutcome {
    /// Budget exhausted cleanly (no instruction in flight).
    BudgetExhausted { retired: u64 },
    /// Remaining budget is smaller than the next block; caller may step singly.
    BudgetPartial { remaining: u64, retired: u64 },
    /// Guest reached a builtin import thunk slot.
    ThunkEntry { retired: u64 },
    /// Plain `RET` at `root_rsp` — caller executes the checked root return step.
    RootReturn { retired: u64 },
    /// `RSP` moved below `stack_committed_low`; caller applies `EXEC-AMD64-18`.
    StackGrowth { prev_rsp: u64, retired: u64 },
    /// Unsupported instruction or non-default MXCSR state — caller runs 1 interp step.
    Fallback {
        reason: FallbackReason,
        retired: u64,
    },
    /// Architectural fault or divide error — caller routes through SEH.
    Fault {
        error: ScalarStepError,
        retired: u64,
    },
}

pub struct Amd64BlockEngine {
    cache: Amd64BlockCache,
    runtime: Box<Amd64Runtime>,
    builder: Amd64BlockBuilder,
    pub stats: Amd64Stats,
    visits: HashMap<u64, u32>,
    config_flags: u32,
    entry_fn: extern "C" fn(*mut Amd64Runtime, *const u32, i64) -> i64,
    /// Decoded Tier-1 blocks kept for hot Tier-2 SSA promotion.
    decoded: HashMap<u32, Amd64Block>,
    tier2_enabled: bool,
    tier2_threshold: u32,
    declined_tier2: HashSet<u32>,
}

impl Amd64BlockEngine {
    pub fn new() -> Result<Self, String> {
        let cache = Amd64BlockCache::new()?;
        let mut runtime = Box::new(Amd64Runtime::new());
        runtime.exit_trampoline = cache.exit_addr();
        let entry_addr = cache.entry_addr();
        // SAFETY: `emit_entry_trampoline` implements this exact C ABI signature
        // and lives inside `cache` for the lifetime of `Amd64BlockEngine`.
        let entry_fn = unsafe {
            std::mem::transmute::<usize, extern "C" fn(*mut Amd64Runtime, *const u32, i64) -> i64>(
                entry_addr,
            )
        };
        Ok(Self {
            cache,
            runtime,
            builder: Amd64BlockBuilder::new(Amd64BlockConfig::default()),
            stats: Amd64Stats::default(),
            visits: HashMap::new(),
            config_flags: 0,
            entry_fn,
            decoded: HashMap::new(),
            tier2_enabled: true,
            tier2_threshold: DEFAULT_TIER2_THRESHOLD,
            declined_tier2: HashSet::new(),
        })
    }

    pub fn with_tier2(mut self, enabled: bool) -> Self {
        self.tier2_enabled = enabled;
        self
    }

    pub fn with_tier2_threshold(mut self, threshold: u32) -> Self {
        self.tier2_threshold = threshold;
        self
    }

    pub fn invalidate_all(&mut self, memory: &mut GuestAddressSpace) {
        self.cache.invalidate_all(&mut self.runtime);
        self.decoded.clear();
        self.declined_tier2.clear();
        self.visits.clear();
        memory.clear_code_watches();
        self.stats.code_invalidations += 1;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_slice(
        &mut self,
        state: &mut ScalarState,
        memory: &mut GuestAddressSpace,
        budget: u64,
        root_rsp: u64,
        stack_committed_low: u64,
        stack_end: u64,
        thunk_range: Option<Range<u64>>,
    ) -> Result<Amd64SliceOutcome, String> {
        if budget == 0 {
            return Ok(Amd64SliceOutcome::BudgetExhausted { retired: 0 });
        }

        // Sync SMC dirty pages and mapping generations before entering native code.
        let dirty = memory.take_dirty_code_pages();
        if !dirty.is_empty() {
            let count = self.cache.invalidate_pages(&dirty, &mut self.runtime);
            self.decoded.retain(|id, _| self.cache.get(*id).is_some());
            self.declined_tier2
                .retain(|id| self.cache.get(*id).is_some());
            self.stats.code_invalidations += count;
        }
        self.runtime.sync_memory_generations(memory);
        self.runtime.root_rsp = root_rsp;
        self.runtime.stack_committed_low = stack_committed_low;
        self.runtime.stack_end = stack_end;
        if let Some(ref tr) = thunk_range {
            self.runtime.thunk_start = tr.start;
            self.runtime.thunk_end = tr.end;
        } else {
            self.runtime.thunk_start = u64::MAX;
            self.runtime.thunk_end = u64::MAX;
        }

        let mut remaining = budget as i64;
        let mut total_retired = 0u64;
        let mut pending_link: Option<(u32, usize, u64)> = None;
        let mut record_indirect_rip: Option<u64> = None;

        while remaining > 0 {
            if thunk_range.as_ref().is_some_and(|r| r.contains(&state.rip)) {
                return Ok(Amd64SliceOutcome::ThunkEntry {
                    retired: total_retired,
                });
            }

            let (block_id, exec_addr, inst_count, prefix_counts) =
                match self.lookup_or_compile(state.rip, memory, &thunk_range) {
                    Ok(Some(info)) => info,
                    Ok(None) => {
                        // 0-instruction block (declined at entry RIP).
                        let reason = self
                            .builder
                            .build(memory, state.rip, |rip| {
                                thunk_range.as_ref().is_some_and(|r| r.contains(&rip))
                            })
                            .ok()
                            .and_then(|b| match b.terminator {
                                Amd64Terminator::Fallback { reason, .. } => Some(reason),
                                _ => None,
                            })
                            .unwrap_or(FallbackReason::UnsupportedInstruction);
                        self.stats.record_fallback(reason);
                        return Ok(Amd64SliceOutcome::Fallback {
                            reason,
                            retired: total_retired,
                        });
                    }
                    Err(err) => {
                        return Ok(Amd64SliceOutcome::Fault {
                            error: ScalarStepError::Fetch(err),
                            retired: total_retired,
                        });
                    }
                };

            if let Some((from_id, site_idx, target_rip)) = pending_link.take()
                && target_rip == state.rip
            {
                self.cache.link_site(from_id, site_idx, block_id);
            }
            if record_indirect_rip == Some(state.rip) {
                self.runtime.record_indirect(state.rip, exec_addr);
                record_indirect_rip = None;
            } else {
                // Keep indirect_table warmed for frequently targeted entry points.
                self.runtime.record_indirect(state.rip, exec_addr);
            }

            if remaining < i64::from(inst_count) {
                return Ok(Amd64SliceOutcome::BudgetPartial {
                    remaining: remaining as u64,
                    retired: total_retired,
                });
            }

            // Enter native ARM64 code.
            self.runtime.reset_counters();
            self.runtime.state = state as *mut ScalarState;
            self.runtime.memory = memory as *mut GuestAddressSpace;
            self.runtime.fault_kind = Amd64FaultKind::None as u32;
            self.runtime.fault_addr = 0;

            let exec_start = Instant::now();
            let new_remaining =
                (self.entry_fn)(&mut *self.runtime, exec_addr as *const u32, remaining);
            let exec_elapsed = exec_start.elapsed();
            self.stats.jit_execution_time += exec_elapsed;
            self.stats.dispatches += 1;

            let retired = (remaining - new_remaining).max(0) as u64;
            remaining = new_remaining;
            total_retired += retired;

            self.stats.guest_instructions += retired;
            self.stats.native_instructions += self.runtime.pure_native_insts;
            self.stats.checked_read_instructions += self.runtime.checked_reads;
            self.stats.checked_write_instructions += self.runtime.checked_writes;
            self.stats.executed_blocks += self.runtime.executed_blocks;
            self.stats.block_link_hits += self.runtime.block_link_hits;
            self.stats.memory_slow_paths += self.runtime.memory_slow_paths;

            let exit_reason = self.runtime.exit_reason;
            let exit_block_id = self.runtime.exit_block_id;
            let exit_rip = self.runtime.exit_rip;
            let _ = prefix_counts;

            match exit_reason {
                r if r == Amd64Exit::LinkMiss as u32 => {
                    self.stats.block_link_misses += 1;
                    // Identify which outgoing link site targets `exit_rip` so we patch it on next hit.
                    if let Some(block) = self.cache.get(exit_block_id)
                        && let Some(site_idx) =
                            block.links.iter().position(|s| s.target_rip == exit_rip)
                    {
                        pending_link = Some((exit_block_id, site_idx, exit_rip));
                    }
                    state.rip = exit_rip;
                    let _ = self
                        .visits
                        .entry(exit_rip)
                        .and_modify(|v| *v += 1)
                        .or_insert(1);
                }
                r if r == Amd64Exit::IndirectMiss as u32 => {
                    self.stats.block_link_misses += 1;
                    record_indirect_rip = Some(exit_rip);
                    state.rip = exit_rip;
                }
                r if r == Amd64Exit::SelfModifyingCode as u32 => {
                    let dirty = memory.take_dirty_code_pages();
                    let count = self.cache.invalidate_pages(&dirty, &mut self.runtime);
                    self.decoded.retain(|id, _| self.cache.get(*id).is_some());
                    self.declined_tier2
                        .retain(|id| self.cache.get(*id).is_some());
                    self.stats.code_invalidations += count;
                    self.stats
                        .record_fallback(FallbackReason::SelfModifyingCode);
                    state.rip = exit_rip;
                }
                r if r == Amd64Exit::RootReturn as u32 => {
                    self.stats.record_fallback(FallbackReason::RootReturn);
                    return Ok(Amd64SliceOutcome::RootReturn {
                        retired: total_retired,
                    });
                }
                r if r == Amd64Exit::StackGrowth as u32 => {
                    return Ok(Amd64SliceOutcome::StackGrowth {
                        prev_rsp: self.runtime.prev_rsp,
                        retired: total_retired,
                    });
                }
                r if r == Amd64Exit::ThunkEntry as u32 => {
                    return Ok(Amd64SliceOutcome::ThunkEntry {
                        retired: total_retired,
                    });
                }
                r if r == Amd64Exit::Fallback as u32 => {
                    self.stats
                        .record_fallback(FallbackReason::UnsupportedInstruction);
                    return Ok(Amd64SliceOutcome::Fallback {
                        reason: FallbackReason::UnsupportedInstruction,
                        retired: total_retired,
                    });
                }
                r if r == Amd64Exit::MxcsrFallback as u32 => {
                    self.stats.record_fallback(FallbackReason::MxcsrState);
                    return Ok(Amd64SliceOutcome::Fallback {
                        reason: FallbackReason::MxcsrState,
                        retired: total_retired,
                    });
                }
                r if r == Amd64Exit::DivideError as u32 => {
                    self.stats.record_fallback(FallbackReason::DivideError);
                    return Ok(Amd64SliceOutcome::Fault {
                        error: ScalarStepError::DivideError,
                        retired: total_retired,
                    });
                }
                r if r == Amd64Exit::Fault as u32 => {
                    let error = decode_fault(self.runtime.fault_kind, self.runtime.fault_addr);
                    self.stats.record_fallback(FallbackReason::Fault);
                    return Ok(Amd64SliceOutcome::Fault {
                        error,
                        retired: total_retired,
                    });
                }
                r if r == Amd64Exit::Budget as u32 => {
                    if remaining <= 0 {
                        return Ok(Amd64SliceOutcome::BudgetExhausted {
                            retired: total_retired,
                        });
                    }
                    return Ok(Amd64SliceOutcome::BudgetPartial {
                        remaining: remaining as u64,
                        retired: total_retired,
                    });
                }
                _ => {
                    state.rip = exit_rip;
                }
            }
        }

        Ok(Amd64SliceOutcome::BudgetExhausted {
            retired: total_retired,
        })
    }

    fn lookup_or_compile(
        &mut self,
        rip: u64,
        memory: &mut GuestAddressSpace,
        thunk_range: &Option<Range<u64>>,
    ) -> Result<
        Option<(
            u32,
            usize,
            u32,
            Vec<crate::translate::front::amd64::block::BlockPrefixCounts>,
        )>,
        MemoryError,
    > {
        if let Some(hit) = self.cache.lookup(rip, memory.id(), self.config_flags, |p| {
            memory.page_version(p)
        }) {
            let hit_id = hit.id;
            let hit_exec = hit.exec_addr;
            let hit_inst_count = hit.inst_count;
            let hit_prefix = hit.prefix_counts.clone();
            let hit_optimized = hit.optimized;
            self.stats.block_cache_hits += 1;

            if self.tier2_enabled && !hit_optimized && !self.declined_tier2.contains(&hit_id) {
                let visits = self
                    .visits
                    .entry(rip)
                    .and_modify(|v| *v = v.saturating_add(1))
                    .or_insert(1);
                if *visits >= self.tier2_threshold
                    && let Some(decoded_block) = self.decoded.get(&hit_id).cloned()
                {
                    let promote_start = Instant::now();
                    let next_id = self.cache.next_id();
                    if let Some(compiled) = lower_amd64_block(&decoded_block)
                        .and_then(|unit| compile_amd64_ssa(&unit, next_id))
                    {
                        let code_bytes = compiled.words.len() * 4;
                        let (new_id, evicted) = self
                            .cache
                            .promote_block(hit_id, compiled, &decoded_block, &mut self.runtime)
                            .expect("AMD64 block promotion");
                        if evicted {
                            self.stats.code_invalidations += 1;
                            self.decoded.clear();
                            self.declined_tier2.clear();
                        } else {
                            self.decoded.remove(&hit_id);
                        }
                        self.stats.optimized_blocks += 1;
                        self.stats.translated_code_bytes += code_bytes as u64;
                        self.stats.jit_compile_time += promote_start.elapsed();
                        let entry = self.cache.get(new_id).unwrap();
                        return Ok(Some((
                            new_id,
                            entry.exec_addr,
                            entry.inst_count,
                            entry.prefix_counts.clone(),
                        )));
                    } else {
                        self.declined_tier2.insert(hit_id);
                        self.decoded.remove(&hit_id);
                    }
                }
            }

            return Ok(Some((hit_id, hit_exec, hit_inst_count, hit_prefix)));
        }

        self.stats.block_cache_misses += 1;
        let compile_start = Instant::now();
        let block = self.builder.build(memory, rip, |addr| {
            thunk_range.as_ref().is_some_and(|r| r.contains(&addr))
        })?;
        if block.insts.is_empty() {
            self.stats.jit_compile_time += compile_start.elapsed();
            return Ok(None);
        }

        // Watch every code span for SMC invalidation and collect page versions.
        let mut page_versions = Vec::new();
        for &(span_addr, span_len) in &block.spans {
            for dep in memory.watch_code(span_addr, span_len) {
                if !page_versions.contains(&dep) {
                    page_versions.push(dep);
                }
            }
        }
        // Flush write_tlb so newly watched code pages cannot be overwritten via a stale TLB slot.
        self.runtime.write_tlb.fill(Default::default());
        self.runtime.sync_memory_generations(memory);

        let key = Amd64BlockKey {
            rip,
            guest_mode: GuestMode::Amd64,
            address_space_id: memory.id(),
            page_versions,
            config_flags: self.config_flags,
        };
        let next_id = self.cache.next_id();
        let try_ssa = self.tier2_enabled && (block.is_self_loop || self.tier2_threshold == 0);
        let mut ssa_declined = false;
        let compiled = if try_ssa {
            if let Some(opt) =
                lower_amd64_block(&block).and_then(|unit| compile_amd64_ssa(&unit, next_id))
            {
                opt
            } else {
                ssa_declined = true;
                compile_block(&block, next_id)
            }
        } else {
            compile_block(&block, next_id)
        };
        let is_optimized = compiled.optimized;
        let code_bytes = compiled.words.len() * 4;
        let (id, evicted) = self
            .cache
            .insert(key, compiled, &block, &mut self.runtime)
            .expect("AMD64 block insertion");
        if evicted {
            self.stats.code_invalidations += 1;
            self.decoded.clear();
            self.declined_tier2.clear();
        }
        if is_optimized {
            self.stats.optimized_blocks += 1;
        } else if ssa_declined {
            self.declined_tier2.insert(id);
        } else if self.tier2_enabled {
            self.decoded.insert(id, block);
        }
        self.stats.compiled_blocks += 1;
        self.stats.translated_code_bytes += code_bytes as u64;
        self.stats.jit_compile_time += compile_start.elapsed();
        let entry = self.cache.get(id).unwrap();
        Ok(Some((
            id,
            entry.exec_addr,
            entry.inst_count,
            entry.prefix_counts.clone(),
        )))
    }
}

fn decode_fault(kind: u32, addr: u64) -> ScalarStepError {
    match kind {
        k if k == Amd64FaultKind::ReadUnmapped as u32 => {
            ScalarStepError::Read(MemoryError::Unmapped(addr))
        }
        k if k == Amd64FaultKind::ReadPermission as u32 => {
            ScalarStepError::Read(MemoryError::PermissionDenied {
                address: addr,
                access: Access::Read,
            })
        }
        k if k == Amd64FaultKind::WriteUnmapped as u32 => {
            ScalarStepError::Write(MemoryError::Unmapped(addr))
        }
        k if k == Amd64FaultKind::WritePermission as u32 => {
            ScalarStepError::Write(MemoryError::PermissionDenied {
                address: addr,
                access: Access::Write,
            })
        }
        k if k == Amd64FaultKind::NonCanonical as u32 => {
            ScalarStepError::Read(MemoryError::NonCanonical(addr))
        }
        k if k == Amd64FaultKind::AddressOverflow as u32 => {
            ScalarStepError::Read(MemoryError::AddressOverflow)
        }
        k if k == Amd64FaultKind::MisalignedSimd as u32 => ScalarStepError::MisalignedSimd(addr),
        k if k == Amd64FaultKind::ZeroGsBase as u32 => ScalarStepError::GeneralProtection,
        _ => ScalarStepError::GeneralProtection,
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
mod tests {
    use super::*;
    use adv_cpu_core::amd64::{PAGE_SIZE, Permissions};

    #[test]
    fn promotes_self_loop_and_hot_straight_line_blocks_to_tier2() {
        const CODE: u64 = 0x1_4000_1000;
        const RW: Permissions = Permissions {
            read: true,
            write: true,
            execute: false,
        };
        const RX: Permissions = Permissions {
            read: true,
            write: false,
            execute: true,
        };
        // Loop: add eax, 1; dec ecx; jnz loop; fallthrough: add eax, 10; ret
        let prog = [
            0x83, 0xc0, 0x01, // add eax, 1
            0xff, 0xc9, // dec ecx
            0x75, 0xf9, // jnz CODE
            0x83, 0xc0, 0x0a, // add eax, 10
            0xc3, // ret
        ];
        let mut mem = GuestAddressSpace::new(4);
        mem.map_zeroed(CODE, PAGE_SIZE as u64, RW).unwrap();
        mem.write(CODE, &prog).unwrap();
        mem.protect(CODE, PAGE_SIZE as u64, RX).unwrap();
        let mut state = ScalarState::new(CODE);
        state.regs[1] = 20;
        let mut engine = Amd64BlockEngine::new().unwrap().with_tier2_threshold(2);
        let outcome = engine
            .run_slice(&mut state, &mut mem, 10_000, 0, 0, 0, None)
            .unwrap();
        assert!(matches!(outcome, Amd64SliceOutcome::RootReturn { .. }));
        assert_eq!(state.regs[0], 30);
        assert!(
            engine.stats.optimized_blocks >= 1,
            "expected Tier-2 SSA self-loop compilation"
        );

        // Straight-line block promoted after hitting tier2_threshold = 2.
        const LINE: u64 = 0x1_4000_2000;
        let straight = [
            0x83, 0xc0, 0x05, // add eax, 5
            0xeb, 0x00, // jmp $+0
        ];
        mem.map_zeroed(LINE, PAGE_SIZE as u64, RW).unwrap();
        mem.write(LINE, &straight).unwrap();
        mem.protect(LINE, PAGE_SIZE as u64, RX).unwrap();
        let before = engine.stats.optimized_blocks;
        for _ in 0..4 {
            let mut s = ScalarState::new(LINE);
            let _ = engine
                .run_slice(&mut s, &mut mem, 2, u64::MAX, 0, 0, None)
                .unwrap();
            assert_eq!(s.regs[0], 5);
        }
        assert!(
            engine.stats.optimized_blocks > before,
            "expected straight-line block promoted to Tier-2"
        );
    }
}
