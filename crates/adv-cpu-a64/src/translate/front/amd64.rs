//! Decode the bounded, register-only AMD64 arithmetic slice.
use iced_x86::{Code, Decoder, DecoderOptions, Register};

#[derive(Clone, Copy)]
pub(crate) enum RegisterArithmetic {
    Add,
    Sub,
    Cmp,
}

pub(crate) enum RegisterOperand {
    ScaledAddress {
        base: usize,
        index: usize,
        shift: usize,
    },
    Immediate(u64),
    Arithmetic(RegisterArithmetic, usize),
}

pub(crate) struct RegisterStep {
    pub dst: usize,
    pub operand: RegisterOperand,
    pub next_rip: u64,
}

pub(crate) fn register_step(rip: u64, bytes: &[u8]) -> Option<RegisterStep> {
    let insn = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE).decode();
    if insn.segment_prefix() != Register::None
        || insn.has_lock_prefix()
        || insn.has_rep_prefix()
        || insn.has_repne_prefix()
    {
        return None;
    }
    let operand = match insn.code() {
        Code::Lea_r64_m if insn.memory_displ_size() == 0 => RegisterOperand::ScaledAddress {
            base: gpr_index(insn.memory_base())?,
            index: gpr_index(insn.memory_index())?,
            shift: insn.memory_index_scale().trailing_zeros() as usize,
        },
        Code::Mov_r64_imm64 => RegisterOperand::Immediate(insn.immediate64()),
        // One REX.W, opcode and register ModRM; no redundant legacy prefixes.
        Code::Add_rm64_r64 if insn.len() == 3 => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Add, gpr_index(insn.op1_register())?)
        }
        Code::Sub_rm64_r64 if insn.len() == 3 => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Sub, gpr_index(insn.op1_register())?)
        }
        Code::Cmp_rm64_r64 if insn.len() == 3 => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Cmp, gpr_index(insn.op1_register())?)
        }
        _ => return None,
    };
    Some(RegisterStep {
        dst: gpr_index(insn.op0_register())?,
        operand,
        next_rip: insn.next_ip(),
    })
}

fn gpr_index(register: Register) -> Option<usize> {
    (register.is_gpr64() && register != Register::RSP).then(|| register.number())
}
