//! Shared AArch64 ABI, Software TLB emitters and block output metadata for
//! AMD64 native code produced by both Tier-1 (`translate::jit::amd64`) and
//! Tier-2 SSA (`translate::opt::back::amd64`).

use crate::asm::Asm;
use crate::encode::{self, Arr, Permute, Reg, VReg};

pub mod abi;
pub mod mem;

pub use abi::{
    Amd64Exit, Amd64FaultKind, Amd64Runtime, emit_entry_trampoline, emit_exit_trampoline,
    emit_mem_read_trampoline, emit_mem_write_trampoline,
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
    pub inst_count: u32,
    pub is_self_loop: bool,
    pub optimized: bool,
    /// Code size before out-of-line stubs, including any profiling probe.
    pub body_bytes: usize,
    pub spill_cells: usize,
    pub memory_ops: usize,
}

/// Pack the sixteen byte sign bits into a zero-extended AMD64 register.
pub fn emit_byte_mask(a: &mut Asm, dst: Reg, src: VReg) {
    // Both backends reserve V17. Each wider lane combines the live low
    // bits from two adjacent lanes. The residues above them are discarded.
    let tmp = VReg::new(17);
    a.emit(encode::vshift(
        encode::ShiftImm::Ushr,
        Arr::B16,
        tmp,
        src,
        7,
    ));
    a.emit(encode::vusra(Arr::H8, tmp, tmp, 7));
    a.emit(encode::vusra(Arr::S4, tmp, tmp, 14));
    a.emit(encode::vusra(Arr::D2, tmp, tmp, 28));
    a.emit(encode::vins(0, tmp, 1, tmp, 8));
    a.emit(encode::vumov(1, dst, tmp, 0));
}

/// Narrow both sources without destroying a still-live upper half.
/// Repeated inputs need only one saturating narrow and a lane broadcast.
pub fn emit_pack(a: &mut Asm, op: encode::Narrowing, size: u8, dst: VReg, left: VReg, right: VReg) {
    let out = if dst == right && left != right {
        VReg::new(18)
    } else {
        dst
    };
    a.emit(encode::vnarrow(op, Arr::new(size.into(), false), out, left));
    if left == right {
        a.emit(encode::vdup_lane(Arr::D2, dst, out, 0));
    } else {
        a.emit(encode::vnarrow(op, Arr::new(size.into(), true), out, right));
        if out != dst {
            a.emit(encode::vmov(true, dst, out));
        }
    }
}

/// SHUFPS selects the low two lanes from left and the high two from right.
/// PSHUFD uses the same selection with both inputs bound to the source.
pub fn emit_shuffle32(a: &mut Asm, dst: VReg, left: VReg, right: VReg, imm: u8) {
    match imm {
        0x4e => a.emit(encode::vext(dst, left, right, 8)),
        0x39 | 0x93 if left == right => {
            a.emit(encode::vext(dst, left, right, u32::from(imm & 3) * 4))
        }
        0x50 | 0xfa if left == right => {
            let op = if imm == 0x50 {
                Permute::Zip1
            } else {
                Permute::Zip2
            };
            a.emit(encode::vpermute(op, Arr::S4, dst, left, right));
        }
        0x88 => a.emit(encode::vpermute(Permute::Uzp1, Arr::S4, dst, left, right)),
        0xdd => a.emit(encode::vpermute(Permute::Uzp2, Arr::S4, dst, left, right)),
        0x44 => a.emit(encode::vpermute(Permute::Zip1, Arr::D2, dst, left, right)),
        0xee => a.emit(encode::vpermute(Permute::Zip2, Arr::D2, dst, left, right)),
        0x00 | 0x55 | 0xaa | 0xff if left == right => {
            a.emit(encode::vdup_lane(Arr::S4, dst, left, u32::from(imm & 3)))
        }
        0xe4 if left == right => {
            if dst != left {
                a.emit(encode::vmov(true, dst, left));
            }
        }
        _ => {
            // v18 is outside both register pools and the v16/v17 spill pair.
            let tmp = VReg::new(18);
            // Start with a fully defined vector to avoid a dependency on
            // the previous use of the scratch register.
            a.emit(encode::vdup_lane(Arr::S4, tmp, left, u32::from(imm & 3)));
            for lane in 1..4 {
                let src = if lane < 2 { left } else { right };
                let from = u32::from(imm >> (2 * lane)) & 3;
                if src != left || from != u32::from(imm & 3) {
                    a.emit(encode::vins(2, tmp, lane, src, from));
                }
            }
            a.emit(encode::vmov(true, dst, tmp));
        }
    }
}
