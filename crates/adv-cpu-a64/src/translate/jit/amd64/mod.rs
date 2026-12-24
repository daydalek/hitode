//! Continuous AArch64 block lowering for AMD64 guest code.
//!
//! Shared by the native `Amd64BlockEngine` and host Unicorn ARM64 tests.

pub mod abi;
pub mod alu;
pub mod mem;
pub mod simd;

pub use abi::{
    Amd64Exit, Amd64FaultKind, Amd64Runtime, emit_entry_trampoline, emit_exit_trampoline,
};
pub use alu::{Amd64LinkKind, Amd64LinkSite, CompiledAmd64Block, compile_block};

#[cfg(all(test, emulator))]
mod tests;
