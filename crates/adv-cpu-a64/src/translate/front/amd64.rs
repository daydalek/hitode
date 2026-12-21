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
    SetZero {
        invert: bool,
    },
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
        Code::Sete_rm8 | Code::Setne_rm8 if canonical_setcc(bytes.get(..insn.len())?) => {
            RegisterOperand::SetZero {
                invert: insn.code() == Code::Setne_rm8,
            }
        }
        _ => return None,
    };
    let dst = match &operand {
        RegisterOperand::SetZero { .. } => low_gpr_index(insn.op0_register())?,
        _ => gpr_index(insn.op0_register())?,
    };
    Some(RegisterStep {
        dst,
        operand,
        next_rip: insn.next_ip(),
    })
}

fn canonical_setcc(bytes: &[u8]) -> bool {
    // Register ModRM /0, with only the REX bit(s) required by the byte register.
    matches!(
        bytes,
        [0x0f, _, 0xc0..=0xc7] | [0x40, 0x0f, _, 0xc4..=0xc7] | [0x41, 0x0f, _, 0xc0..=0xc7]
    )
}

fn low_gpr_index(register: Register) -> Option<usize> {
    if !register.is_gpr8()
        || matches!(
            register,
            Register::AH | Register::CH | Register::DH | Register::BH
        )
    {
        return None;
    }
    gpr_index(register.full_register())
}

fn gpr_index(register: Register) -> Option<usize> {
    (register.is_gpr64() && register != Register::RSP).then(|| register.number())
}
