//! Decode the bounded AMD64 native console slice.
use iced_x86::{Code, Decoder, DecoderOptions, OpKind, Register};

#[derive(Clone, Copy)]
pub(crate) enum RegisterArithmetic {
    Add,
    Add32,
    Sub,
    Sub32,
    Cmp,
    Cmp32,
}

impl RegisterArithmetic {
    pub(crate) const fn is_dword(self) -> bool {
        matches!(self, Self::Add32 | Self::Sub32 | Self::Cmp32)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum RegisterLogic {
    Test,
    Xor,
    Test32,
    Xor32,
    Or,
    And,
    And32,
    Or32,
}

impl RegisterLogic {
    pub(crate) const LEAF_COUNT: usize = 6;

    pub(crate) const fn is_dword(self) -> bool {
        matches!(self, Self::Test32 | Self::Xor32 | Self::And32 | Self::Or32)
    }

    /// Cache slot for the generated leaf. AND shares the TEST leaf at each width.
    pub(crate) const fn leaf_slot(self) -> usize {
        match self {
            Self::Test | Self::And => 0,
            Self::Xor => 1,
            Self::Test32 | Self::And32 => 2,
            Self::Xor32 => 3,
            Self::Or => 4,
            Self::Or32 => 5,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PackedLogic {
    Xor,
    And,
    Or,
    AndNot,
}

pub(crate) enum RegisterOperand {
    ScaledAddress {
        base: usize,
        index: usize,
        shift: usize,
    },
    Immediate(u64),
    Immediate32(u64),
    Copy32(usize),
    Copy64(usize),
    ZeroExtend8(usize),
    Arithmetic(RegisterArithmetic, usize),
    Logic(RegisterLogic, usize),
    SetCondition {
        flag: ConditionFlag,
        invert: bool,
    },
    MoveZero {
        source: usize,
        invert: bool,
    },
}

pub(crate) struct RegisterStep {
    pub dst: usize,
    pub operand: RegisterOperand,
    pub next_rip: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum ConditionFlag {
    Zero,
    Carry,
    Sign,
    Overflow,
}

pub(crate) enum QwordTransfer {
    Read(usize),
    Write(usize),
}

#[derive(Clone, Copy)]
pub(crate) enum JumpPredicate {
    Flag {
        flag: ConditionFlag,
        invert: bool,
    },
    /// JA when `invert` is false, and JBE when it is true.
    Above {
        invert: bool,
    },
    /// JL when `invert` is false, and JGE when it is true.
    Less {
        invert: bool,
    },
    /// JG when `invert` is false, and JLE when it is true.
    Greater {
        invert: bool,
    },
}

pub(crate) enum DecodedStep {
    Register(RegisterStep),
    MoveSingle {
        dst: usize,
        source: usize,
        next_rip: u64,
    },
    PackedBitwise {
        operation: PackedLogic,
        dst: usize,
        source: usize,
        next_rip: u64,
    },
    TransferQword {
        transfer: QwordTransfer,
        base: usize,
        displacement: i8,
        next_rip: u64,
    },
    StackQword {
        transfer: QwordTransfer,
        next_rip: u64,
    },
    CallRelative {
        displacement: i64,
        next_rip: u64,
    },
    Return,
    JumpRelative {
        displacement: i64,
        next_rip: u64,
    },
    JumpCondition {
        predicate: JumpPredicate,
        target: u64,
        next_rip: u64,
    },
    Cpuid,
    Rdtsc,
}

pub(crate) fn decode_step(rip: u64, bytes: &[u8]) -> Option<DecodedStep> {
    let insn = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE).decode();
    // F3 is the mandatory MOVSS prefix, not a repeat mode for this exact form.
    if insn.code() == Code::Movss_xmm_xmmm32
        && matches!(
            bytes.get(..insn.len())?,
            [0xf3, 0x0f, 0x10, 0xc0..=0xff] | [0xf3, 0x41 | 0x44 | 0x45, 0x0f, 0x10, 0xc0..=0xff]
        )
    {
        return Some(DecodedStep::MoveSingle {
            dst: xmm_index(insn.op0_register())?,
            source: xmm_index(insn.op1_register())?,
            next_rip: insn.next_ip(),
        });
    }
    let packed = match (insn.code(), bytes.get(..insn.len())?) {
        (
            Code::Pxor_xmm_xmmm128,
            [0x66, 0x0f, 0xef, 0xc0..=0xff] | [0x66, 0x41 | 0x44 | 0x45, 0x0f, 0xef, 0xc0..=0xff],
        )
        | (
            Code::Xorps_xmm_xmmm128,
            [0x0f, 0x57, 0xc0..=0xff] | [0x41 | 0x44 | 0x45, 0x0f, 0x57, 0xc0..=0xff],
        )
        | (
            Code::Xorpd_xmm_xmmm128,
            [0x66, 0x0f, 0x57, 0xc0..=0xff] | [0x66, 0x41 | 0x44 | 0x45, 0x0f, 0x57, 0xc0..=0xff],
        ) => Some(PackedLogic::Xor),
        (
            Code::Pand_xmm_xmmm128,
            [0x66, 0x0f, 0xdb, 0xc0..=0xff] | [0x66, 0x41 | 0x44 | 0x45, 0x0f, 0xdb, 0xc0..=0xff],
        )
        | (
            Code::Andps_xmm_xmmm128,
            [0x0f, 0x54, 0xc0..=0xff] | [0x41 | 0x44 | 0x45, 0x0f, 0x54, 0xc0..=0xff],
        )
        | (
            Code::Andpd_xmm_xmmm128,
            [0x66, 0x0f, 0x54, 0xc0..=0xff] | [0x66, 0x41 | 0x44 | 0x45, 0x0f, 0x54, 0xc0..=0xff],
        ) => Some(PackedLogic::And),
        (
            Code::Por_xmm_xmmm128,
            [0x66, 0x0f, 0xeb, 0xc0..=0xff] | [0x66, 0x41 | 0x44 | 0x45, 0x0f, 0xeb, 0xc0..=0xff],
        )
        | (
            Code::Orps_xmm_xmmm128,
            [0x0f, 0x56, 0xc0..=0xff] | [0x41 | 0x44 | 0x45, 0x0f, 0x56, 0xc0..=0xff],
        )
        | (
            Code::Orpd_xmm_xmmm128,
            [0x66, 0x0f, 0x56, 0xc0..=0xff] | [0x66, 0x41 | 0x44 | 0x45, 0x0f, 0x56, 0xc0..=0xff],
        ) => Some(PackedLogic::Or),
        (
            Code::Pandn_xmm_xmmm128,
            [0x66, 0x0f, 0xdf, 0xc0..=0xff] | [0x66, 0x41 | 0x44 | 0x45, 0x0f, 0xdf, 0xc0..=0xff],
        )
        | (
            Code::Andnps_xmm_xmmm128,
            [0x0f, 0x55, 0xc0..=0xff] | [0x41 | 0x44 | 0x45, 0x0f, 0x55, 0xc0..=0xff],
        )
        | (
            Code::Andnpd_xmm_xmmm128,
            [0x66, 0x0f, 0x55, 0xc0..=0xff] | [0x66, 0x41 | 0x44 | 0x45, 0x0f, 0x55, 0xc0..=0xff],
        ) => Some(PackedLogic::AndNot),
        _ => None,
    };
    if let Some(operation) = packed {
        return Some(DecodedStep::PackedBitwise {
            operation,
            dst: xmm_index(insn.op0_register())?,
            source: xmm_index(insn.op1_register())?,
            next_rip: insn.next_ip(),
        });
    }
    if insn.segment_prefix() != Register::None
        || insn.has_lock_prefix()
        || insn.has_rep_prefix()
        || insn.has_repne_prefix()
    {
        return None;
    }
    if insn.len() == 2 {
        match bytes.get(..2) {
            Some([0x0f, 0xa2]) if insn.code() == Code::Cpuid => return Some(DecodedStep::Cpuid),
            Some([0x0f, 0x31]) if insn.code() == Code::Rdtsc => return Some(DecodedStep::Rdtsc),
            _ => {}
        }
    }
    let operand = match insn.code() {
        Code::Lea_r64_m if insn.memory_displ_size() == 0 => RegisterOperand::ScaledAddress {
            base: gpr_index(insn.memory_base())?,
            index: gpr_index(insn.memory_index())?,
            shift: insn.memory_index_scale().trailing_zeros() as usize,
        },
        Code::Mov_r64_imm64 => RegisterOperand::Immediate(insn.immediate64()),
        Code::Mov_r32_imm32
            if matches!(
                bytes.get(..insn.len())?,
                [0xb8..=0xbf, _, _, _, _] | [0x41, 0xb8..=0xbf, _, _, _, _]
            ) =>
        {
            RegisterOperand::Immediate32(u64::from(insn.immediate32()))
        }
        Code::Mov_rm32_r32
            if matches!(
                bytes.get(..insn.len())?,
                [0x89, 0xc0..=0xff] | [0x41 | 0x44 | 0x45, 0x89, 0xc0..=0xff]
            ) =>
        {
            RegisterOperand::Copy32(dword_gpr_index(insn.op1_register())?)
        }
        Code::Movzx_r32_rm8 if canonical_movzx8(bytes.get(..insn.len())?) => {
            RegisterOperand::ZeroExtend8(low_gpr_index(insn.op1_register())?)
        }
        Code::Mov_rm64_r64
            if matches!(
                bytes.get(..insn.len())?,
                [0x48 | 0x49 | 0x4c | 0x4d, 0x89, 0xc0..=0xff]
            ) =>
        {
            RegisterOperand::Copy64(gpr_index(insn.op1_register())?)
        }
        Code::Mov_r64_rm64 | Code::Mov_rm64_r64 if insn.len() == 4 => {
            // A single REX.W (optional R/B), ModRM base + disp8, no SIB.
            let [0x48 | 0x49 | 0x4c | 0x4d, opcode, modrm, displacement] =
                bytes.get(..insn.len())?
            else {
                return None;
            };
            if modrm & 0xc0 != 0x40 || modrm & 7 == 4 {
                return None;
            }
            let transfer = match opcode {
                0x8b if insn.op1_kind() == OpKind::Memory => {
                    QwordTransfer::Read(gpr_index(insn.op0_register())?)
                }
                0x89 if insn.op0_kind() == OpKind::Memory => {
                    QwordTransfer::Write(gpr_index(insn.op1_register())?)
                }
                _ => return None,
            };
            return Some(DecodedStep::TransferQword {
                transfer,
                base: gpr_index(insn.memory_base())?,
                displacement: *displacement as i8,
                next_rip: insn.next_ip(),
            });
        }
        Code::Add_rm32_r32 | Code::Sub_rm32_r32 | Code::Cmp_rm32_r32
            if matches!(
                bytes.get(..insn.len())?,
                [0x01 | 0x29 | 0x39, 0xc0..=0xff]
                    | [0x41 | 0x44 | 0x45, 0x01 | 0x29 | 0x39, 0xc0..=0xff]
            ) =>
        {
            let operation = match insn.code() {
                Code::Add_rm32_r32 => RegisterArithmetic::Add32,
                Code::Sub_rm32_r32 => RegisterArithmetic::Sub32,
                _ => RegisterArithmetic::Cmp32,
            };
            RegisterOperand::Arithmetic(operation, dword_gpr_index(insn.op1_register())?)
        }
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
        Code::Test_rm32_r32 | Code::Xor_rm32_r32 | Code::And_rm32_r32 | Code::Or_rm32_r32
            if matches!(
                bytes.get(..insn.len())?,
                [0x85 | 0x31 | 0x21 | 0x09, 0xc0..=0xff]
                    | [0x41 | 0x44 | 0x45, 0x85 | 0x31 | 0x21 | 0x09, 0xc0..=0xff]
            ) =>
        {
            let operation = match insn.code() {
                Code::Test_rm32_r32 => RegisterLogic::Test32,
                Code::Xor_rm32_r32 => RegisterLogic::Xor32,
                Code::And_rm32_r32 => RegisterLogic::And32,
                _ => RegisterLogic::Or32,
            };
            RegisterOperand::Logic(operation, dword_gpr_index(insn.op1_register())?)
        }
        Code::Test_rm64_r64 | Code::Xor_rm64_r64 | Code::And_rm64_r64 | Code::Or_rm64_r64
            if insn.len() == 3
                && matches!(bytes.first().copied(), Some(0x48 | 0x49 | 0x4c | 0x4d)) =>
        {
            let operation = match insn.code() {
                Code::Test_rm64_r64 => RegisterLogic::Test,
                Code::Xor_rm64_r64 => RegisterLogic::Xor,
                Code::And_rm64_r64 => RegisterLogic::And,
                _ => RegisterLogic::Or,
            };
            RegisterOperand::Logic(operation, gpr_index(insn.op1_register())?)
        }
        Code::Cmove_r64_rm64 | Code::Cmovne_r64_rm64
            if insn.len() == 4
                && matches!(bytes.first().copied(), Some(0x48 | 0x49 | 0x4c | 0x4d)) =>
        {
            RegisterOperand::MoveZero {
                source: gpr_index(insn.op1_register())?,
                invert: insn.code() == Code::Cmovne_r64_rm64,
            }
        }
        Code::Push_r64 | Code::Pop_r64 => {
            let register = gpr_index(insn.op0_register())?;
            let transfer = match bytes.get(..insn.len())? {
                [0x50..=0x57] | [0x41, 0x50..=0x57] => QwordTransfer::Write(register),
                [0x58..=0x5f] | [0x41, 0x58..=0x5f] => QwordTransfer::Read(register),
                _ => return None,
            };
            return Some(DecodedStep::StackQword {
                transfer,
                next_rip: insn.next_ip(),
            });
        }
        Code::Call_rel32_64 => {
            let [0xe8, a, b, c, d] = bytes.get(..insn.len())? else {
                return None;
            };
            return Some(DecodedStep::CallRelative {
                displacement: i64::from(i32::from_le_bytes([*a, *b, *c, *d])),
                next_rip: insn.next_ip(),
            });
        }
        Code::Retnq if matches!(bytes.get(..insn.len())?, [0xc3]) => {
            return Some(DecodedStep::Return);
        }
        Code::Jmp_rel8_64 | Code::Jmp_rel32_64 => {
            let displacement = match bytes.get(..insn.len())? {
                [0xeb, disp] => i64::from(*disp as i8),
                [0xe9, a, b, c, d] => i64::from(i32::from_le_bytes([*a, *b, *c, *d])),
                _ => return None,
            };
            return Some(DecodedStep::JumpRelative {
                displacement,
                next_rip: insn.next_ip(),
            });
        }
        Code::Je_rel8_64
        | Code::Jne_rel8_64
        | Code::Je_rel32_64
        | Code::Jne_rel32_64
        | Code::Jb_rel8_64
        | Code::Jae_rel8_64
        | Code::Jb_rel32_64
        | Code::Jae_rel32_64
        | Code::Ja_rel8_64
        | Code::Jbe_rel8_64
        | Code::Ja_rel32_64
        | Code::Jbe_rel32_64
        | Code::Jl_rel8_64
        | Code::Jge_rel8_64
        | Code::Jl_rel32_64
        | Code::Jge_rel32_64
        | Code::Jg_rel8_64
        | Code::Jle_rel8_64
        | Code::Jg_rel32_64
        | Code::Jle_rel32_64 => {
            let predicate = match bytes.get(..insn.len())? {
                [0x74, _] | [0x0f, 0x84, _, _, _, _] => JumpPredicate::Flag {
                    flag: ConditionFlag::Zero,
                    invert: false,
                },
                [0x75, _] | [0x0f, 0x85, _, _, _, _] => JumpPredicate::Flag {
                    flag: ConditionFlag::Zero,
                    invert: true,
                },
                [0x72, _] | [0x0f, 0x82, _, _, _, _] => JumpPredicate::Flag {
                    flag: ConditionFlag::Carry,
                    invert: false,
                },
                [0x73, _] | [0x0f, 0x83, _, _, _, _] => JumpPredicate::Flag {
                    flag: ConditionFlag::Carry,
                    invert: true,
                },
                [0x77, _] | [0x0f, 0x87, _, _, _, _] => JumpPredicate::Above { invert: false },
                [0x76, _] | [0x0f, 0x86, _, _, _, _] => JumpPredicate::Above { invert: true },
                [0x7c, _] | [0x0f, 0x8c, _, _, _, _] => JumpPredicate::Less { invert: false },
                [0x7d, _] | [0x0f, 0x8d, _, _, _, _] => JumpPredicate::Less { invert: true },
                [0x7f, _] | [0x0f, 0x8f, _, _, _, _] => JumpPredicate::Greater { invert: false },
                [0x7e, _] | [0x0f, 0x8e, _, _, _, _] => JumpPredicate::Greater { invert: true },
                _ => return None,
            };
            return Some(DecodedStep::JumpCondition {
                predicate,
                target: insn.near_branch_target(),
                next_rip: insn.next_ip(),
            });
        }
        Code::Sete_rm8 | Code::Setne_rm8 if canonical_setcc(bytes.get(..insn.len())?) => {
            RegisterOperand::SetCondition {
                flag: ConditionFlag::Zero,
                invert: insn.code() == Code::Setne_rm8,
            }
        }
        Code::Setb_rm8 | Code::Setae_rm8 if canonical_setcc(bytes.get(..insn.len())?) => {
            RegisterOperand::SetCondition {
                flag: ConditionFlag::Carry,
                invert: insn.code() == Code::Setae_rm8,
            }
        }
        _ => return None,
    };
    let dst = match &operand {
        RegisterOperand::SetCondition { .. } => low_gpr_index(insn.op0_register())?,
        RegisterOperand::Copy32(_)
        | RegisterOperand::ZeroExtend8(_)
        | RegisterOperand::Immediate32(_) => dword_gpr_index(insn.op0_register())?,
        RegisterOperand::Arithmetic(operation, _) if operation.is_dword() => {
            dword_gpr_index(insn.op0_register())?
        }
        RegisterOperand::Logic(operation, _) if operation.is_dword() => {
            dword_gpr_index(insn.op0_register())?
        }
        _ => gpr_index(insn.op0_register())?,
    };
    Some(DecodedStep::Register(RegisterStep {
        dst,
        operand,
        next_rip: insn.next_ip(),
    }))
}

fn canonical_movzx8(bytes: &[u8]) -> bool {
    match bytes {
        [0x0f, 0xb6, 0xc0..=0xff] | [0x41 | 0x44 | 0x45, 0x0f, 0xb6, 0xc0..=0xff] => true,
        [0x40, 0x0f, 0xb6, modrm @ 0xc0..=0xff] => modrm & 7 >= 5, // BPL/SIL/DIL
        _ => false,
    }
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

fn xmm_index(register: Register) -> Option<usize> {
    (Register::XMM0..=Register::XMM15)
        .contains(&register)
        .then(|| register.number())
}

fn dword_gpr_index(register: Register) -> Option<usize> {
    if !register.is_gpr32() {
        return None;
    }
    gpr_index(register.full_register())
}

fn gpr_index(register: Register) -> Option<usize> {
    (register.is_gpr64() && register != Register::RSP).then(|| register.number())
}
