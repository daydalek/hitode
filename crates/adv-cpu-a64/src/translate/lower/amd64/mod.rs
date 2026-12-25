//! Shared AArch64 ABI, Software TLB emitters and block output metadata for
//! AMD64 native code produced by both Tier-1 (`translate::jit::amd64`) and
//! Tier-2 SSA (`translate::opt::back::amd64`).

pub mod abi;
pub mod mem;

pub use abi::{
    Amd64Exit, Amd64FaultKind, Amd64Runtime, emit_entry_trampoline, emit_exit_trampoline,
};

/// Direct branch/jump/call site recorded in emitted block code for patching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Amd64LinkSite {
    /// Byte offset of the patchable `b` instruction from block entry.
    pub offset: usize,
    /// Guest target RIP this site transfers to.
    pub target_rip: u64,
    /// Whether this site is a taken conditional edge, fallthrough, jump or call.
    pub kind: Amd64LinkKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Amd64LinkKind {
    Jump,
    BranchTaken,
    BranchFallthrough,
    Call,
    Fallthrough,
}

#[derive(Clone, Debug)]
pub struct CompiledAmd64Block {
    pub words: Vec<u32>,
    pub links: Vec<Amd64LinkSite>,
    pub entry_rip: u64,
    pub end_rip: u64,
    pub inst_count: u32,
    pub is_self_loop: bool,
    pub optimized: bool,
}
