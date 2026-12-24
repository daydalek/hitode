//! Native AMD64 block execution engine combining `Amd64BlockBuilder`,
//! continuous AArch64 block emission, `Amd64BlockCache`, direct linking,
//! Software TLBs, exact `EXEC-AMD64-26` accounting and precise fallback.

use super::cache::{Amd64BlockCache, Amd64BlockKey};
use super::stats::Amd64Stats;
use crate::translate::front::amd64::block::{
    Amd64Block, Amd64BlockBuilder, Amd64BlockConfig, Amd64Terminator, FallbackReason,
};
use crate::translate::jit::amd64::{Amd64Exit, Amd64FaultKind, Amd64Runtime, compile_block};
use adv_cpu_core::GuestMode;
use adv_cpu_core::amd64::{Access, GuestAddressSpace, MemoryError, ScalarState, ScalarStepError};
use std::collections::HashMap;
use std::ops::Range;
use std::time::Instant;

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
    /// Optional cached copy of decoded blocks kept for Stage 5 Tier-2 promotion.
    #[allow(dead_code)]
    decoded: HashMap<u32, Amd64Block>,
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
        })
    }

    pub fn invalidate_all(&mut self, memory: &mut GuestAddressSpace) {
        self.cache.invalidate_all(&mut self.runtime);
        self.decoded.clear();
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
            self.stats.block_cache_hits += 1;
            return Ok(Some((
                hit.id,
                hit.exec_addr,
                hit.inst_count,
                hit.prefix_counts.clone(),
            )));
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
        let compiled = compile_block(&block, self.cache.next_id());
        let code_bytes = compiled.words.len() * 4;
        let (id, evicted) = self
            .cache
            .insert(key, compiled, &block, &mut self.runtime)
            .expect("AMD64 block insertion");
        if evicted {
            self.stats.code_invalidations += 1;
            self.decoded.clear();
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
