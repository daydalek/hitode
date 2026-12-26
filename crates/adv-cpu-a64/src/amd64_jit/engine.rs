//! Native AMD64 block execution engine combining `Amd64BlockBuilder`,
//! continuous AArch64 block emission, `Amd64BlockCache`, direct linking,
//! Software TLBs, exact `EXEC-AMD64-26` accounting and precise fallback.

use super::cache::{Amd64BlockCache, Amd64BlockKey};
use super::stats::Amd64Stats;
use crate::translate::front::amd64::block::{
    Amd64Block, Amd64BlockBuilder, Amd64BlockConfig, Amd64Terminator, FallbackReason,
};
use crate::translate::jit::amd64::{
    Amd64Exit, Amd64FaultKind, Amd64Runtime, compile_block_with_options,
};
use crate::translate::opt::back::amd64::compile_amd64_ssa_with_options;
use crate::translate::opt::front::amd64::lower_amd64_block;
use adv_cpu_core::GuestMode;
use adv_cpu_core::amd64::{Access, GuestAddressSpace, MemoryError, ScalarState, ScalarStepError};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::Instant;

const DEFAULT_TIER2_THRESHOLD: u32 = 16;

/// Parameters controlling one bounded native execution slice on `Amd64BlockEngine`.
#[derive(Clone, Debug)]
pub struct Amd64SliceConfig {
    pub budget: u64,
    pub root_rsp: u64,
    pub stack_committed_low: u64,
    pub stack_end: u64,
    pub thunk_range: Option<Range<u64>>,
}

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

enum BlockLookup {
    Native {
        id: u32,
        exec_addr: usize,
        inst_count: u32,
    },
    Fallback(FallbackReason),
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
    detailed_counters: bool,
    declined_tier2: HashSet<u32>,
}

impl Amd64BlockEngine {
    pub fn new() -> Result<Self, String> {
        let cache = Amd64BlockCache::new()?;
        Self::from_cache(cache)
    }

    pub fn with_cache_limits(
        initial: usize,
        max_len: usize,
        fallback_len: usize,
    ) -> Result<Self, String> {
        let cache = Amd64BlockCache::with_limits(initial, max_len, fallback_len)?;
        Self::from_cache(cache)
    }

    fn from_cache(cache: Amd64BlockCache) -> Result<Self, String> {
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
            detailed_counters: true,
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

    /// Enable or disable per-block execution telemetry counters in emitted
    /// native code. Architectural retirement counts (`retired`) stay exact.
    pub fn with_detailed_counters(mut self, enabled: bool) -> Self {
        self.detailed_counters = enabled;
        if enabled {
            self.config_flags &= !0x2;
        } else {
            self.config_flags |= 0x2;
        }
        self
    }

    pub fn live_blocks(&self) -> usize {
        self.cache.live_blocks()
    }

    pub fn invalidate_range(&mut self, base: u64, len: u64) -> u64 {
        let count = self.cache.invalidate_range(base, len, &mut self.runtime);
        if count > 0 {
            self.decoded.retain(|id, _| self.cache.get(*id).is_some());
            self.declined_tier2
                .retain(|id| self.cache.get(*id).is_some());
            self.stats.code_invalidations += count;
        }
        count
    }

    pub fn invalidate_all(&mut self, memory: &mut GuestAddressSpace) {
        self.cache.invalidate_all(&mut self.runtime);
        self.decoded.clear();
        self.declined_tier2.clear();
        self.visits.clear();
        memory.clear_code_watches();
        self.stats.code_invalidations += 1;
    }

    /// Synchronize dirty code pages and memory mapping generations with the
    /// block cache and Software TLBs. Returns the number of invalidated blocks.
    pub fn sync_memory_changes(&mut self, memory: &mut GuestAddressSpace) -> u64 {
        let dirty = memory.take_dirty_code_pages();
        let mut invalidated = 0u64;
        if !dirty.is_empty() {
            invalidated = self.cache.invalidate_pages(&dirty, &mut self.runtime);
            self.decoded.retain(|id, _| self.cache.get(*id).is_some());
            self.declined_tier2
                .retain(|id| self.cache.get(*id).is_some());
            self.stats.code_invalidations += invalidated;
        }
        self.runtime.sync_memory_generations(memory);
        invalidated
    }

    /// Execute one bounded native slice using an explicit [`Amd64SliceConfig`].
    pub fn run_slice_with_config(
        &mut self,
        state: &mut ScalarState,
        memory: &mut GuestAddressSpace,
        config: Amd64SliceConfig,
    ) -> Result<Amd64SliceOutcome, String> {
        self.run_slice(
            state,
            memory,
            config.budget,
            config.root_rsp,
            config.stack_committed_low,
            config.stack_end,
            config.thunk_range,
        )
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
        let _ = self.sync_memory_changes(memory);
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

            let (block_id, exec_addr, inst_count) =
                match self.lookup_or_compile(state.rip, memory, &thunk_range) {
                    Ok(BlockLookup::Native {
                        id,
                        exec_addr,
                        inst_count,
                    }) => (id, exec_addr, inst_count),
                    Ok(BlockLookup::Fallback(reason)) => {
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
            if self.detailed_counters {
                self.runtime.reset_counters();
            }
            self.runtime.state = state as *mut ScalarState;
            self.runtime.memory = memory as *mut GuestAddressSpace;
            self.runtime.fault_kind = Amd64FaultKind::None as u32;
            self.runtime.fault_addr = 0;

            let exec_start = self.detailed_counters.then(Instant::now);
            let new_remaining =
                (self.entry_fn)(&mut *self.runtime, exec_addr as *const u32, remaining);
            if let Some(exec_start) = exec_start {
                self.stats.jit_execution_time += exec_start.elapsed();
            }
            self.stats.dispatches += 1;

            let retired = (remaining - new_remaining).max(0) as u64;
            remaining = new_remaining;
            total_retired += retired;

            self.stats.guest_instructions += retired;
            if self.detailed_counters {
                self.stats.native_instructions += self.runtime.pure_native_insts;
                self.stats.checked_read_instructions += self.runtime.checked_reads;
                self.stats.checked_write_instructions += self.runtime.checked_writes;
                self.stats.executed_blocks += self.runtime.executed_blocks;
                let indirect_hits = self.runtime.block_link_hits;
                let direct_hits = self
                    .runtime
                    .executed_blocks
                    .saturating_sub(1)
                    .saturating_sub(self.runtime.self_loop_iterations)
                    .saturating_sub(indirect_hits);
                self.stats.block_link_hits += indirect_hits + direct_hits;
                self.stats.memory_slow_paths += self.runtime.memory_slow_paths;
            }

            let exit_reason = self.runtime.exit_reason;
            let exit_block_id = self.runtime.exit_block_id;
            let exit_rip = self.runtime.exit_rip;

            match exit_reason {
                r if r == Amd64Exit::LinkMiss as u32 => {
                    self.stats.block_link_misses += 1;
                    // Identify an unlinked outgoing site targeting `exit_rip` so we patch it on next hit.
                    if let Some(site_idx) = self.cache.find_unlinked_site(exit_block_id, exit_rip) {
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
    ) -> Result<BlockLookup, MemoryError> {
        if let Some(hit) = self.cache.lookup(rip, memory.id(), self.config_flags, |p| {
            memory.page_version(p)
        }) {
            let hit_id = hit.id;
            let hit_exec = hit.exec_addr;
            let hit_inst_count = hit.inst_count;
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
                    if let Some(compiled) = lower_amd64_block(&decoded_block).and_then(|unit| {
                        compile_amd64_ssa_with_options(&unit, next_id, self.detailed_counters)
                    }) {
                        let code_bytes = compiled.words.len() * 4;
                        let (new_id, evicted) = self
                            .cache
                            .promote_block(hit_id, compiled, &mut self.runtime)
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
                        return Ok(BlockLookup::Native {
                            id: new_id,
                            exec_addr: entry.exec_addr,
                            inst_count: entry.inst_count,
                        });
                    } else {
                        self.declined_tier2.insert(hit_id);
                        self.decoded.remove(&hit_id);
                    }
                }
            }

            return Ok(BlockLookup::Native {
                id: hit_id,
                exec_addr: hit_exec,
                inst_count: hit_inst_count,
            });
        }

        self.stats.block_cache_misses += 1;
        let compile_start = Instant::now();
        let block = self.builder.build(memory, rip, |addr| {
            thunk_range.as_ref().is_some_and(|r| r.contains(&addr))
        })?;
        if block.insts.is_empty() {
            self.stats.jit_compile_time += compile_start.elapsed();
            let reason = match block.terminator {
                Amd64Terminator::Fallback { reason, .. } => reason,
                _ => FallbackReason::UnsupportedInstruction,
            };
            return Ok(BlockLookup::Fallback(reason));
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
            if let Some(opt) = lower_amd64_block(&block).and_then(|unit| {
                compile_amd64_ssa_with_options(&unit, next_id, self.detailed_counters)
            }) {
                opt
            } else {
                ssa_declined = true;
                compile_block_with_options(&block, next_id, self.detailed_counters)
            }
        } else {
            compile_block_with_options(&block, next_id, self.detailed_counters)
        };
        let is_optimized = compiled.optimized;
        let code_bytes = compiled.words.len() * 4;
        let (id, evicted) = self
            .cache
            .insert(key, compiled, &mut self.runtime)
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
        Ok(BlockLookup::Native {
            id,
            exec_addr: entry.exec_addr,
            inst_count: entry.inst_count,
        })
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
        k if k == Amd64FaultKind::WriteNonCanonical as u32 => {
            ScalarStepError::Write(MemoryError::NonCanonical(addr))
        }
        k if k == Amd64FaultKind::AddressOverflow as u32 => {
            ScalarStepError::Read(MemoryError::AddressOverflow)
        }
        k if k == Amd64FaultKind::WriteAddressOverflow as u32 => {
            ScalarStepError::Write(MemoryError::AddressOverflow)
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

    const RW: Permissions = Permissions {
        read: true,
        write: true,
        execute: false,
    };
    const RO: Permissions = Permissions {
        read: true,
        write: false,
        execute: false,
    };
    const RX: Permissions = Permissions {
        read: true,
        write: false,
        execute: true,
    };
    const RWX: Permissions = Permissions {
        read: true,
        write: true,
        execute: true,
    };

    fn map_rx(mem: &mut GuestAddressSpace, addr: u64, code: &[u8]) {
        mem.map_zeroed(addr, PAGE_SIZE as u64, RW).unwrap();
        mem.write(addr, code).unwrap();
        mem.protect(addr, PAGE_SIZE as u64, RX).unwrap();
    }

    #[test]
    fn high_sparse_addresses_hit_software_tlb() {
        const CODE: u64 = 0x1_4000_3000;
        let bases = [
            0x0000_0001_4000_8000u64,
            0x0000_7fff_0000_0000u64,
            0xffff_8000_0000_0000u64,
        ];
        // loop: mov rdx, [rsi]; add rax, rdx; mov [rdi], rax; dec ecx; jnz loop; ret
        let prog = [
            0x48, 0x8b, 0x16, // mov rdx, [rsi]
            0x48, 0x01, 0xd0, // add rax, rdx
            0x48, 0x89, 0x07, // mov [rdi], rax
            0xff, 0xc9, // dec ecx
            0x75, 0xf3, // jnz CODE
            0xc3, // ret
        ];
        for &data_base in &bases {
            let mut mem = GuestAddressSpace::new(8);
            map_rx(&mut mem, CODE, &prog);
            mem.map_zeroed(data_base, 2 * PAGE_SIZE as u64, RW).unwrap();
            mem.write(data_base, &7u64.to_le_bytes()).unwrap();
            let dst = data_base + PAGE_SIZE as u64;
            let mut state = ScalarState::new(CODE);
            state.regs[1] = 200; // ecx
            state.regs[6] = data_base; // rsi
            state.regs[7] = dst; // rdi
            let mut engine = Amd64BlockEngine::new().unwrap();
            let outcome = engine
                .run_slice(&mut state, &mut mem, 20_000, 0, 0, 0, None)
                .unwrap();
            assert!(matches!(outcome, Amd64SliceOutcome::RootReturn { .. }));
            assert_eq!(state.regs[0], 1400);
            let mut out = [0u8; 8];
            mem.read(dst, &mut out).unwrap();
            assert_eq!(u64::from_le_bytes(out), 1400);
            assert_eq!(
                engine.stats.memory_slow_paths, 2,
                "expected 1 read TLB miss + 1 write TLB miss for base {data_base:#x}, got {}",
                engine.stats.memory_slow_paths
            );
        }
    }

    #[test]
    fn cross_page_reads_writes_and_ro_second_page_preserve_bytes() {
        const CODE: u64 = 0x1_4000_4000;
        const DATA: u64 = 0x2_0000_0000;
        let edge = DATA + PAGE_SIZE as u64 - 4;
        // mov rax, [rsi]; ret
        let read_prog = [0x48, 0x8b, 0x06, 0xc3];
        // mov [rsi], rax; ret
        let write_prog = [0x48, 0x89, 0x06, 0xc3];
        // movups xmm0, [rsi]; movups [rdi], xmm0; ret
        let xmm_prog = [0x0f, 0x10, 0x06, 0x0f, 0x11, 0x07, 0xc3];

        let mut mem = GuestAddressSpace::new(8);
        map_rx(&mut mem, CODE, &read_prog);
        map_rx(&mut mem, CODE + PAGE_SIZE as u64, &write_prog);
        map_rx(&mut mem, CODE + 2 * PAGE_SIZE as u64, &xmm_prog);
        mem.map_zeroed(DATA, 2 * PAGE_SIZE as u64, RW).unwrap();
        let initial: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        mem.write(edge, &initial).unwrap();

        let mut engine = Amd64BlockEngine::new().unwrap();
        let mut s = ScalarState::new(CODE);
        s.regs[6] = edge;
        let out = engine
            .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
            .unwrap();
        assert!(matches!(out, Amd64SliceOutcome::RootReturn { .. }));
        assert_eq!(
            s.regs[0],
            u64::from_le_bytes(initial[..8].try_into().unwrap())
        );

        // Cross-page 16-byte XMM read/write.
        let mut s2 = ScalarState::new(CODE + 2 * PAGE_SIZE as u64);
        s2.regs[6] = edge;
        s2.regs[7] = edge - 0x40;
        let out = engine
            .run_slice(&mut s2, &mut mem, 100, 0, 0, 0, None)
            .unwrap();
        assert!(matches!(out, Amd64SliceOutcome::RootReturn { .. }));
        let mut got16 = [0u8; 16];
        mem.read(edge - 0x40, &mut got16).unwrap();
        assert_eq!(got16, initial);

        // Protect second page RO -> cross-page write MUST fail without mutating first page.
        mem.protect(DATA + PAGE_SIZE as u64, PAGE_SIZE as u64, RO)
            .unwrap();
        let mut s3 = ScalarState::new(CODE + PAGE_SIZE as u64);
        s3.regs[6] = edge;
        s3.regs[0] = 0xdead_beef_cafe_babe;
        let out = engine
            .run_slice(&mut s3, &mut mem, 100, 0, 0, 0, None)
            .unwrap();
        assert!(
            matches!(
                out,
                Amd64SliceOutcome::Fault {
                    error: ScalarStepError::Write(MemoryError::PermissionDenied {
                        address,
                        access: Access::Write,
                    }),
                    ..
                } if address == DATA + PAGE_SIZE as u64
            ),
            "unexpected outcome: {out:?}"
        );
        let mut check = [0u8; 8];
        mem.read(edge, &mut check).unwrap();
        assert_eq!(check, initial[..8]);

        // Unmap second page -> cross-page read MUST fail with Read(Unmapped).
        mem.unmap(DATA + PAGE_SIZE as u64, PAGE_SIZE as u64)
            .unwrap();
        let mut s4 = ScalarState::new(CODE);
        s4.regs[6] = edge;
        let out = engine
            .run_slice(&mut s4, &mut mem, 100, 0, 0, 0, None)
            .unwrap();
        assert!(
            matches!(
                out,
                Amd64SliceOutcome::Fault {
                    error: ScalarStepError::Read(MemoryError::Unmapped(addr)),
                    ..
                } if addr == DATA + PAGE_SIZE as u64
            ),
            "unexpected outcome: {out:?}"
        );
    }

    #[test]
    fn non_canonical_and_overflow_faults_match_interpreter_read_and_write() {
        const CODE: u64 = 0x1_4000_5000;
        let read_prog = [0x48, 0x8b, 0x06, 0xc3]; // mov rax, [rsi]; ret
        let write_prog = [0x48, 0x89, 0x06, 0xc3]; // mov [rsi], rax; ret
        let mut mem = GuestAddressSpace::new(4);
        map_rx(&mut mem, CODE, &read_prog);
        map_rx(&mut mem, CODE + PAGE_SIZE as u64, &write_prog);
        let mut engine = Amd64BlockEngine::new().unwrap();

        for (rip, addr) in [
            (CODE, 0x0000_8000_0000_0000u64),
            (CODE + PAGE_SIZE as u64, 0x0000_8000_0000_0000u64),
            (CODE, 0xffff_ffff_ffff_fffcu64),
            (CODE + PAGE_SIZE as u64, 0xffff_ffff_ffff_fffcu64),
        ] {
            let mut interp = ScalarState::new(rip);
            interp.regs[6] = addr;
            let expected = interp.step(&mut mem).unwrap_err();

            let mut jit = ScalarState::new(rip);
            jit.regs[6] = addr;
            let out = engine
                .run_slice(&mut jit, &mut mem, 100, 0, 0, 0, None)
                .unwrap();
            match out {
                Amd64SliceOutcome::Fault { error, .. } => assert_eq!(error, expected),
                other => panic!("expected fault {expected:?}, got {other:?}"),
            }
            assert_eq!(jit.rip, rip);
        }
    }

    #[test]
    fn protect_and_unmap_remap_flush_tlb_and_invalidate_watched_code() {
        const CODE: u64 = 0x1_4000_6000;
        const DATA: u64 = 0x2_0000_2000;
        // mov rax, [rsi]; ret  |  mov [rsi], rax; ret
        let mut mem = GuestAddressSpace::new(6);
        map_rx(&mut mem, CODE, &[0x48, 0x8b, 0x06, 0xc3]);
        map_rx(&mut mem, CODE + PAGE_SIZE as u64, &[0x48, 0x89, 0x06, 0xc3]);
        mem.map_zeroed(DATA, PAGE_SIZE as u64, RW).unwrap();
        mem.write(DATA, &42u64.to_le_bytes()).unwrap();

        let mut engine = Amd64BlockEngine::new().unwrap();
        // Warm read and write TLBs.
        let mut s = ScalarState::new(CODE);
        s.regs[6] = DATA;
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::RootReturn { .. }
        ));
        assert_eq!(s.regs[0], 42);
        let mut s = ScalarState::new(CODE + PAGE_SIZE as u64);
        s.regs[6] = DATA;
        s.regs[0] = 99;
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::RootReturn { .. }
        ));

        // Remove write permission -> write TLB must be flushed.
        mem.protect(DATA, PAGE_SIZE as u64, RO).unwrap();
        let mut s = ScalarState::new(CODE + PAGE_SIZE as u64);
        s.regs[6] = DATA;
        s.regs[0] = 123;
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::Fault {
                error: ScalarStepError::Write(MemoryError::PermissionDenied {
                    address: DATA,
                    access: Access::Write,
                }),
                ..
            }
        ));

        // Unmap and remap zeroed at same VA -> read TLB must return 0, not stale 99.
        mem.unmap(DATA, PAGE_SIZE as u64).unwrap();
        mem.map_zeroed(DATA, PAGE_SIZE as u64, RW).unwrap();
        let mut s = ScalarState::new(CODE);
        s.regs[6] = DATA;
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::RootReturn { .. }
        ));
        assert_eq!(s.regs[0], 0);
    }

    #[test]
    fn smc_via_gpr_simd_and_push_invalidates_cached_code() {
        const CODE: u64 = 0x1_4000_7000;
        const TARGET: u64 = CODE + 0x40;
        let mut mem = GuestAddressSpace::new(4);
        mem.map_zeroed(CODE, PAGE_SIZE as u64, RWX).unwrap();
        // TARGET initially: mov eax, 1; ret
        let v1 = [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
        mem.write(TARGET, &v1).unwrap();

        // Patcher A (GPR store): mov dword ptr [rsi], 2; jmp TARGET
        // At CODE+0x00
        let gpr_patch = [
            0xc7, 0x06, 0x02, 0x00, 0x00, 0x00, // mov dword ptr [rsi], 2
            0xeb, 0x38, // jmp +0x38 -> CODE+0x40 (TARGET)
        ];
        // Patcher B (SIMD store): movups [rsi], xmm0; jmp TARGET
        // At CODE+0x10
        let simd_patch = [
            0x0f, 0x11, 0x06, // movups [rsi], xmm0
            0xeb, 0x2b, // jmp +0x2b -> CODE+0x40 (TARGET)
        ];
        // Patcher C (PUSH onto watched code): push rax; jmp TARGET
        // At CODE+0x20
        let push_patch = [
            0x50, // push rax
            0xeb, 0x1d, // jmp +0x1d -> CODE+0x40 (TARGET)
        ];
        mem.write(CODE, &gpr_patch).unwrap();
        mem.write(CODE + 0x10, &simd_patch).unwrap();
        mem.write(CODE + 0x20, &push_patch).unwrap();

        let mut engine = Amd64BlockEngine::new().unwrap();
        // Warm TARGET cache -> returns 1.
        let mut s = ScalarState::new(TARGET);
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::RootReturn { .. }
        ));
        assert_eq!(s.regs[0], 1);

        // 1. GPR store patches imm32 at TARGET+1 to 2.
        let mut s = ScalarState::new(CODE);
        s.regs[6] = TARGET + 1;
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::RootReturn { .. }
        ));
        assert_eq!(s.regs[0], 2);

        // 2. SIMD store writes `mov eax, 3; ret` directly over TARGET.
        let mut s = ScalarState::new(CODE + 0x10);
        s.regs[6] = TARGET;
        let mut v3 = [0u8; 16];
        v3[..6].copy_from_slice(&[0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3]);
        s.xmm[0] = v3;
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::RootReturn { .. }
        ));
        assert_eq!(s.regs[0], 3);

        // 3. PUSH writes `mov eax, 4; ret` directly over TARGET (rsp = TARGET + 8 -> TARGET).
        let mut s = ScalarState::new(CODE + 0x20);
        s.regs[4] = TARGET + 8;
        s.regs[0] = u64::from_le_bytes([0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90]);
        let inv_before = engine.stats.code_invalidations;
        let out = engine
            .run_slice(&mut s, &mut mem, 100, TARGET, 0, 0, None)
            .unwrap();
        assert!(
            matches!(out, Amd64SliceOutcome::RootReturn { .. }),
            "unexpected outcome: {out:?}"
        );
        assert_eq!(s.regs[0], 4);
        assert_eq!(s.regs[4], TARGET);
        assert!(
            engine.stats.code_invalidations > inv_before,
            "expected SMC invalidation on push over watched code"
        );
    }

    #[test]
    fn direct_branch_call_ret_and_indirect_blocks_link_and_reduce_dispatches() {
        const ENTRY: u64 = 0x1_4000_8000;
        const HELPER: u64 = 0x1_4000_9000;
        const LOOP: u64 = 0x1_4000_a000;
        const STACK: u64 = 0x2_0000_4000;
        let mut mem = GuestAddressSpace::new(8);
        // ENTRY: mov ecx, 50; jmp LOOP
        map_rx(
            &mut mem,
            ENTRY,
            &[0xb9, 50, 0, 0, 0, 0xe9, 0xf6, 0x1f, 0, 0],
        );
        // LOOP: call HELPER; dec ecx; jnz LOOP; ret  (separate blocks across call/ret!)
        // call disp = HELPER - (LOOP + 5) = -0x1005 = 0xffffeffb
        map_rx(
            &mut mem,
            LOOP,
            &[
                0xe8, 0xfb, 0xef, 0xff, 0xff, // call HELPER
                0xff, 0xc9, // dec ecx
                0x75, 0xf7, // jnz LOOP
                0xc3, // ret
            ],
        );
        // HELPER: add eax, 3; ret
        map_rx(&mut mem, HELPER, &[0x83, 0xc0, 0x03, 0xc3]);
        mem.map_zeroed(STACK, PAGE_SIZE as u64, RW).unwrap();

        let root_rsp = STACK + 0x800;
        let mut s = ScalarState::new(ENTRY);
        s.regs[4] = root_rsp;
        let mut engine = Amd64BlockEngine::new().unwrap();
        let out = engine
            .run_slice(
                &mut s,
                &mut mem,
                100_000,
                root_rsp,
                STACK,
                STACK + PAGE_SIZE as u64,
                None,
            )
            .unwrap();
        assert!(matches!(out, Amd64SliceOutcome::RootReturn { .. }));
        assert_eq!(s.regs[0], 150);
        assert!(
            engine.stats.block_link_hits > 0,
            "expected direct/indirect block link hits, got {}",
            engine.stats.block_link_hits
        );
        assert!(
            engine.stats.dispatches < engine.stats.executed_blocks,
            "expected dispatches ({}) < executed_blocks ({})",
            engine.stats.dispatches,
            engine.stats.executed_blocks
        );
    }

    #[test]
    fn promote_block_relinks_incoming_edge_and_retires_old_tier1_block() {
        const ENTRY: u64 = 0x1_4000_b000;
        const HOT: u64 = 0x1_4000_c000;
        let mut mem = GuestAddressSpace::new(4);
        // ENTRY: jmp HOT
        map_rx(&mut mem, ENTRY, &[0xe9, 0xfb, 0x0f, 0x00, 0x00]);
        // HOT: add eax, 7; ret
        map_rx(&mut mem, HOT, &[0x83, 0xc0, 0x07, 0xc3]);

        let mut engine = Amd64BlockEngine::new().unwrap().with_tier2_threshold(2);
        let mut s = ScalarState::new(ENTRY);
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::RootReturn { .. }
        ));
        assert_eq!(s.regs[0], 7);
        let live_after_warmup = engine.live_blocks();

        // Trigger Tier-2 promotion of HOT (and ENTRY) without leaking old Tier-1 blocks.
        for _ in 0..5 {
            let mut s = ScalarState::new(ENTRY);
            assert!(matches!(
                engine
                    .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                    .unwrap(),
                Amd64SliceOutcome::RootReturn { .. }
            ));
            assert_eq!(s.regs[0], 7);
        }
        assert!(engine.stats.optimized_blocks >= 1);
        assert_eq!(
            engine.live_blocks(),
            live_after_warmup,
            "promoted Tier-1 block should be retired"
        );
    }

    #[test]
    fn invalidate_range_unpatches_incoming_direct_links() {
        const ENTRY: u64 = 0x1_4000_d000;
        const TARGET: u64 = 0x1_4000_e000;
        let mut mem = GuestAddressSpace::new(4);
        // ENTRY: jmp TARGET
        map_rx(&mut mem, ENTRY, &[0xe9, 0xfb, 0x0f, 0x00, 0x00]);
        // TARGET: mov eax, 11; ret
        map_rx(&mut mem, TARGET, &[0xb8, 11, 0, 0, 0, 0xc3]);

        let mut engine = Amd64BlockEngine::new().unwrap().with_tier2(false);
        for _ in 0..2 {
            let mut s = ScalarState::new(ENTRY);
            assert!(matches!(
                engine
                    .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                    .unwrap(),
                Amd64SliceOutcome::RootReturn { .. }
            ));
            assert_eq!(s.regs[0], 11);
        }
        assert!(engine.stats.block_link_hits > 0);
        assert_eq!(engine.live_blocks(), 2);

        // Unmap/patch TARGET page via invalidate_range -> ENTRY link must be unpatched!
        let dropped = engine.invalidate_range(TARGET, PAGE_SIZE as u64);
        assert_eq!(dropped, 1);
        assert_eq!(engine.live_blocks(), 1);
        mem.protect(TARGET, PAGE_SIZE as u64, RW).unwrap();
        mem.write(TARGET, &[0xb8, 22, 0, 0, 0, 0xc3]).unwrap();
        mem.protect(TARGET, PAGE_SIZE as u64, RX).unwrap();
        let mut s = ScalarState::new(ENTRY);
        assert!(matches!(
            engine
                .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                .unwrap(),
            Amd64SliceOutcome::RootReturn { .. }
        ));
        assert_eq!(s.regs[0], 22);
    }

    #[test]
    fn small_code_cache_eviction_recovers_cleanly() {
        const PAGE_BASE: u64 = 0x1_4001_0000;
        const BLOCKS: u64 = 200;
        let mut mem = GuestAddressSpace::new(BLOCKS as usize);
        for i in 0..BLOCKS {
            map_rx(
                &mut mem,
                PAGE_BASE + i * PAGE_SIZE as u64,
                &[0xb8, i as u8 + 1, 0, 0, 0, 0xc3],
            );
        }
        // A one-page cache forces repeated eviction while trampolines remain intact.
        let small = adv_cpu_core::virtual_memory::host_page_size().unwrap();
        let mut engine = Amd64BlockEngine::with_cache_limits(small, small, small).unwrap();
        for round in 0..2 {
            for i in 0..BLOCKS {
                let mut s = ScalarState::new(PAGE_BASE + i * PAGE_SIZE as u64);
                let out = engine
                    .run_slice(&mut s, &mut mem, 100, 0, 0, 0, None)
                    .unwrap();
                assert!(
                    matches!(out, Amd64SliceOutcome::RootReturn { .. }),
                    "round {round} page {i}: {out:?}"
                );
                assert_eq!(s.regs[0], i + 1);
            }
        }
        assert!(
            engine.stats.code_invalidations > 0,
            "expected cache evictions on the one-page pool"
        );
    }

    #[test]
    fn mid_loop_budget_interrupts_tier1_tier2_and_linked_two_block_loops() {
        const SELF_LOOP: u64 = 0x1_4002_0000;
        const BLK_A: u64 = 0x1_4002_1000;
        const BLK_B: u64 = 0x1_4002_2000;
        let mut mem = GuestAddressSpace::new(6);
        // SELF_LOOP: add eax, 1; dec ecx; jnz SELF_LOOP; ret
        map_rx(
            &mut mem,
            SELF_LOOP,
            &[0x83, 0xc0, 0x01, 0xff, 0xc9, 0x75, 0xf9, 0xc3],
        );
        // BLK_A: add eax, 1; jmp BLK_B
        map_rx(&mut mem, BLK_A, &[0x83, 0xc0, 0x01, 0xe9, 0xf8, 0x0f, 0, 0]);
        // BLK_B: dec ecx; jnz BLK_A; ret  (disp = BLK_A - (BLK_B + 8) = -0x1008 = 0xffffeff8)
        map_rx(
            &mut mem,
            BLK_B,
            &[0xff, 0xc9, 0x0f, 0x85, 0xf8, 0xef, 0xff, 0xff, 0xc3],
        );

        for tier2 in [false, true] {
            let mut engine = Amd64BlockEngine::new()
                .unwrap()
                .with_tier2(tier2)
                .with_tier2_threshold(0);
            // 1. Self-loop interrupted at budget 13 (4 full iters = 12 insts).
            let mut s = ScalarState::new(SELF_LOOP);
            s.regs[1] = 1000;
            let out = engine
                .run_slice(&mut s, &mut mem, 13, 0, 0, 0, None)
                .unwrap();
            assert!(
                matches!(
                    out,
                    Amd64SliceOutcome::BudgetPartial {
                        remaining: 1,
                        retired: 12
                    }
                ),
                "tier2={tier2}: {out:?}"
            );
            assert_eq!(s.regs[0], 4);
            assert_eq!(s.regs[1], 996);

            // 2. Two-block linked loop interrupted at budget 11 (2*2+2*2 + 2 = 10 insts).
            let mut s2 = ScalarState::new(BLK_A);
            s2.regs[1] = 1000;
            let out2 = engine
                .run_slice(&mut s2, &mut mem, 11, 0, 0, 0, None)
                .unwrap();
            assert!(
                matches!(
                    out2,
                    Amd64SliceOutcome::BudgetPartial {
                        remaining: 1,
                        retired: 10
                    }
                ),
                "tier2={tier2}: {out2:?}"
            );
            let mut interp = ScalarState::new(BLK_A);
            interp.regs[1] = 1000;
            for _ in 0..10 {
                interp.step(&mut mem).unwrap();
            }
            assert_eq!(s2.regs, interp.regs);
            assert_eq!(s2.rip, interp.rip);
            assert_eq!(s2.rflags & 0x8d5, interp.rflags & 0x8d5);
        }
    }
}
