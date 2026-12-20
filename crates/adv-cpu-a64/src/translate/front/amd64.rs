//! Decode the bounded, register-only AMD64 arithmetic slice.
use iced_x86::{Code, Decoder, DecoderOptions, Register};

pub(crate) struct ScaledAddress {
    pub dst: usize,
    pub base: usize,
    pub index: usize,
    pub shift: usize,
    pub next_rip: u64,
}

pub(crate) fn scaled_address(rip: u64, bytes: &[u8]) -> Option<ScaledAddress> {
    let insn = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE).decode();
    if insn.code() != Code::Lea_r64_m
        || insn.memory_displ_size() != 0
        || insn.segment_prefix() != Register::None
        || insn.has_lock_prefix()
        || insn.has_rep_prefix()
        || insn.has_repne_prefix()
    {
        return None;
    }
    Some(ScaledAddress {
        dst: gpr_index(insn.op0_register())?,
        base: gpr_index(insn.memory_base())?,
        index: gpr_index(insn.memory_index())?,
        shift: insn.memory_index_scale().trailing_zeros() as usize,
        next_rip: insn.next_ip(),
    })
}

fn gpr_index(register: Register) -> Option<usize> {
    (register.is_gpr64() && register != Register::RSP).then(|| register.number())
}
