//! Decode the bounded AMD64 native console slice.
use iced_x86::{Code, Decoder, DecoderOptions, OpKind, Register};

#[derive(Clone, Copy)]
pub(crate) enum RegisterArithmetic {
    Add,
    Add32,
    Adc,
    Adc32,
    Sub,
    Sub32,
    Sbb,
    Sbb32,
    Cmp,
    Cmp32,
}

impl RegisterArithmetic {
    pub(crate) const fn is_dword(self) -> bool {
        matches!(
            self,
            Self::Add32 | Self::Adc32 | Self::Sub32 | Self::Sbb32 | Self::Cmp32
        )
    }

    pub(crate) const fn carry_in(self) -> bool {
        matches!(self, Self::Adc | Self::Adc32 | Self::Sbb | Self::Sbb32)
    }

    pub(crate) const fn writes_destination(self) -> bool {
        !matches!(self, Self::Cmp | Self::Cmp32)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AluSource {
    Register(usize),
    Immediate(u64),
}

#[derive(Clone, Copy)]
pub(crate) enum UnaryOp {
    Inc,
    Dec,
    Not,
    Neg,
}

#[derive(Clone, Copy)]
pub(crate) enum ShiftOp {
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
}

#[derive(Clone, Copy)]
pub(crate) enum ShiftCount {
    One,
    Immediate(u8),
    Cl,
}

#[derive(Clone, Copy)]
pub(crate) enum ExtendOp {
    Zero8,
    Zero16,
    Sign8,
    Sign16,
    Sign32,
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
    Extend {
        op: ExtendOp,
        source: usize,
        dword: bool,
    },
    Arithmetic(RegisterArithmetic, AluSource),
    Logic(RegisterLogic, AluSource),
    Unary(UnaryOp, bool),
    Shift {
        op: ShiftOp,
        count: ShiftCount,
        dword: bool,
    },
    Multiply {
        source: usize,
        immediate: Option<u64>,
        dword: bool,
    },
    Exchange {
        source: usize,
        dword: bool,
    },
    ByteSwap {
        dword: bool,
    },
    Convert(ConvertOp),
    SetCondition {
        condition: Condition,
    },
    MoveCondition {
        source: usize,
        condition: Condition,
        dword: bool,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum ConvertOp {
    Cwde,
    Cdqe,
    Cdq,
    Cqo,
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
    Parity,
}

pub(crate) enum QwordTransfer {
    Read(usize),
    Write(usize),
}

#[derive(Clone, Copy)]
pub(crate) enum Condition {
    Flag {
        flag: ConditionFlag,
        invert: bool,
    },
    /// Above when `invert` is false, and below-or-equal when it is true.
    Above {
        invert: bool,
    },
    /// Less when `invert` is false, and greater-or-equal when it is true.
    Less {
        invert: bool,
    },
    /// Greater when `invert` is false, and less-or-equal when it is true.
    Greater {
        invert: bool,
    },
}

pub(crate) fn condition_from_nibble(nibble: u8) -> Option<Condition> {
    Some(match nibble {
        0x0 => Condition::Flag {
            flag: ConditionFlag::Overflow,
            invert: false,
        },
        0x1 => Condition::Flag {
            flag: ConditionFlag::Overflow,
            invert: true,
        },
        0x2 => Condition::Flag {
            flag: ConditionFlag::Carry,
            invert: false,
        },
        0x3 => Condition::Flag {
            flag: ConditionFlag::Carry,
            invert: true,
        },
        0x4 => Condition::Flag {
            flag: ConditionFlag::Zero,
            invert: false,
        },
        0x5 => Condition::Flag {
            flag: ConditionFlag::Zero,
            invert: true,
        },
        0x6 => Condition::Above { invert: true },
        0x7 => Condition::Above { invert: false },
        0x8 => Condition::Flag {
            flag: ConditionFlag::Sign,
            invert: false,
        },
        0x9 => Condition::Flag {
            flag: ConditionFlag::Sign,
            invert: true,
        },
        0xa => Condition::Flag {
            flag: ConditionFlag::Parity,
            invert: false,
        },
        0xb => Condition::Flag {
            flag: ConditionFlag::Parity,
            invert: true,
        },
        0xc => Condition::Less { invert: false },
        0xd => Condition::Less { invert: true },
        0xe => Condition::Greater { invert: true },
        0xf => Condition::Greater { invert: false },
        _ => return None,
    })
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
        condition: Condition,
        target: u64,
        next_rip: u64,
    },
    Cpuid,
    Rdtsc,
    Nop {
        next_rip: u64,
    },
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
    if matches!(
        insn.code(),
        Code::Nopw
            | Code::Nopd
            | Code::Nopq
            | Code::Nop_rm16
            | Code::Nop_rm32
            | Code::Nop_rm64
            | Code::Pause
            | Code::Mfence
            | Code::Lfence
            | Code::Sfence
    ) {
        return Some(DecodedStep::Nop {
            next_rip: insn.next_ip(),
        });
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
            RegisterOperand::Arithmetic(
                operation,
                AluSource::Register(dword_gpr_index(insn.op1_register())?),
            )
        }
        // One REX.W, opcode and register ModRM; no redundant legacy prefixes.
        Code::Add_rm64_r64 if insn.len() == 3 => RegisterOperand::Arithmetic(
            RegisterArithmetic::Add,
            AluSource::Register(gpr_index(insn.op1_register())?),
        ),
        Code::Sub_rm64_r64 if insn.len() == 3 => RegisterOperand::Arithmetic(
            RegisterArithmetic::Sub,
            AluSource::Register(gpr_index(insn.op1_register())?),
        ),
        Code::Cmp_rm64_r64 if insn.len() == 3 => RegisterOperand::Arithmetic(
            RegisterArithmetic::Cmp,
            AluSource::Register(gpr_index(insn.op1_register())?),
        ),
        Code::Adc_rm32_r32 | Code::Sbb_rm32_r32
            if matches!(
                bytes.get(..insn.len())?,
                [0x11 | 0x19, 0xc0..=0xff] | [0x41 | 0x44 | 0x45, 0x11 | 0x19, 0xc0..=0xff]
            ) =>
        {
            let operation = if insn.code() == Code::Adc_rm32_r32 {
                RegisterArithmetic::Adc32
            } else {
                RegisterArithmetic::Sbb32
            };
            RegisterOperand::Arithmetic(
                operation,
                AluSource::Register(dword_gpr_index(insn.op1_register())?),
            )
        }
        Code::Adc_rm64_r64 if insn.len() == 3 => RegisterOperand::Arithmetic(
            RegisterArithmetic::Adc,
            AluSource::Register(gpr_index(insn.op1_register())?),
        ),
        Code::Sbb_rm64_r64 if insn.len() == 3 => RegisterOperand::Arithmetic(
            RegisterArithmetic::Sbb,
            AluSource::Register(gpr_index(insn.op1_register())?),
        ),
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
            RegisterOperand::Logic(
                operation,
                AluSource::Register(dword_gpr_index(insn.op1_register())?),
            )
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
            RegisterOperand::Logic(
                operation,
                AluSource::Register(gpr_index(insn.op1_register())?),
            )
        }
        Code::Cmovo_r64_rm64
        | Code::Cmovno_r64_rm64
        | Code::Cmovb_r64_rm64
        | Code::Cmovae_r64_rm64
        | Code::Cmove_r64_rm64
        | Code::Cmovne_r64_rm64
        | Code::Cmovbe_r64_rm64
        | Code::Cmova_r64_rm64
        | Code::Cmovs_r64_rm64
        | Code::Cmovns_r64_rm64
        | Code::Cmovp_r64_rm64
        | Code::Cmovnp_r64_rm64
        | Code::Cmovl_r64_rm64
        | Code::Cmovge_r64_rm64
        | Code::Cmovle_r64_rm64
        | Code::Cmovg_r64_rm64
            if insn.len() == 4
                && matches!(bytes.first().copied(), Some(0x48 | 0x49 | 0x4c | 0x4d)) =>
        {
            let [_, 0x0f, opcode @ 0x40..=0x4f, _] = bytes.get(..insn.len())? else {
                return None;
            };
            RegisterOperand::MoveCondition {
                source: gpr_index(insn.op1_register())?,
                condition: condition_from_nibble(opcode & 0x0f)?,
                dword: false,
            }
        }
        Code::Cmovo_r32_rm32
        | Code::Cmovno_r32_rm32
        | Code::Cmovb_r32_rm32
        | Code::Cmovae_r32_rm32
        | Code::Cmove_r32_rm32
        | Code::Cmovne_r32_rm32
        | Code::Cmovbe_r32_rm32
        | Code::Cmova_r32_rm32
        | Code::Cmovs_r32_rm32
        | Code::Cmovns_r32_rm32
        | Code::Cmovp_r32_rm32
        | Code::Cmovnp_r32_rm32
        | Code::Cmovl_r32_rm32
        | Code::Cmovge_r32_rm32
        | Code::Cmovle_r32_rm32
        | Code::Cmovg_r32_rm32
            if matches!(
                bytes.get(..insn.len())?,
                [0x0f, 0x40..=0x4f, 0xc0..=0xff]
                    | [0x41 | 0x44 | 0x45, 0x0f, 0x40..=0x4f, 0xc0..=0xff]
            ) =>
        {
            let opcode = bytes[insn.len() - 2];
            RegisterOperand::MoveCondition {
                source: dword_gpr_index(insn.op1_register())?,
                condition: condition_from_nibble(opcode & 0x0f)?,
                dword: true,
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
        Code::Jo_rel8_64
        | Code::Jno_rel8_64
        | Code::Jb_rel8_64
        | Code::Jae_rel8_64
        | Code::Je_rel8_64
        | Code::Jne_rel8_64
        | Code::Jbe_rel8_64
        | Code::Ja_rel8_64
        | Code::Js_rel8_64
        | Code::Jns_rel8_64
        | Code::Jp_rel8_64
        | Code::Jnp_rel8_64
        | Code::Jl_rel8_64
        | Code::Jge_rel8_64
        | Code::Jle_rel8_64
        | Code::Jg_rel8_64
        | Code::Jo_rel32_64
        | Code::Jno_rel32_64
        | Code::Jb_rel32_64
        | Code::Jae_rel32_64
        | Code::Je_rel32_64
        | Code::Jne_rel32_64
        | Code::Jbe_rel32_64
        | Code::Ja_rel32_64
        | Code::Js_rel32_64
        | Code::Jns_rel32_64
        | Code::Jp_rel32_64
        | Code::Jnp_rel32_64
        | Code::Jl_rel32_64
        | Code::Jge_rel32_64
        | Code::Jle_rel32_64
        | Code::Jg_rel32_64 => {
            let nibble = match bytes.get(..insn.len())? {
                [opcode @ 0x70..=0x7f, _] => opcode & 0x0f,
                [0x0f, opcode @ 0x80..=0x8f, _, _, _, _] => opcode & 0x0f,
                _ => return None,
            };
            return Some(DecodedStep::JumpCondition {
                condition: condition_from_nibble(nibble)?,
                target: insn.near_branch_target(),
                next_rip: insn.next_ip(),
            });
        }
        Code::Seto_rm8
        | Code::Setno_rm8
        | Code::Setb_rm8
        | Code::Setae_rm8
        | Code::Sete_rm8
        | Code::Setne_rm8
        | Code::Setbe_rm8
        | Code::Seta_rm8
        | Code::Sets_rm8
        | Code::Setns_rm8
        | Code::Setp_rm8
        | Code::Setnp_rm8
        | Code::Setl_rm8
        | Code::Setge_rm8
        | Code::Setle_rm8
        | Code::Setg_rm8 => {
            let Some(condition) = canonical_setcc(bytes.get(..insn.len())?) else {
                return None;
            };
            RegisterOperand::SetCondition { condition }
        }
        _ if let Some(decoded) = decode_register_integer(&insn, bytes.get(..insn.len())?) => {
            decoded
        }
        _ => return None,
    };
    let dst = match &operand {
        RegisterOperand::SetCondition { .. } => low_gpr_index(insn.op0_register())?,
        RegisterOperand::Convert(
            ConvertOp::Cwde | ConvertOp::Cdqe | ConvertOp::Cdq | ConvertOp::Cqo,
        ) => 0,
        RegisterOperand::Copy32(_)
        | RegisterOperand::ZeroExtend8(_)
        | RegisterOperand::Immediate32(_)
        | RegisterOperand::Extend { dword: true, .. }
        | RegisterOperand::Shift { dword: true, .. }
        | RegisterOperand::Multiply { dword: true, .. }
        | RegisterOperand::ByteSwap { dword: true }
        | RegisterOperand::Unary(_, true)
        | RegisterOperand::Exchange { dword: true, .. }
        | RegisterOperand::MoveCondition { dword: true, .. } => {
            dword_gpr_index(insn.op0_register())?
        }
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

fn decode_register_integer(insn: &iced_x86::Instruction, bytes: &[u8]) -> Option<RegisterOperand> {
    if let Some(operand) = decode_immediate_alu(insn, bytes) {
        return Some(operand);
    }
    if let Some(operand) = decode_unary(insn, bytes) {
        return Some(operand);
    }
    if let Some(operand) = decode_shift(insn, bytes) {
        return Some(operand);
    }
    if let Some(operand) = decode_extend(insn, bytes) {
        return Some(operand);
    }
    if let Some(operand) = decode_multiply(insn, bytes) {
        return Some(operand);
    }
    if let Some(operand) = decode_exchange_or_swap(insn, bytes) {
        return Some(operand);
    }
    match (insn.code(), bytes) {
        (Code::Cwde, [0x98]) => Some(RegisterOperand::Convert(ConvertOp::Cwde)),
        (Code::Cdqe, [0x48, 0x98]) => Some(RegisterOperand::Convert(ConvertOp::Cdqe)),
        (Code::Cdq, [0x99]) => Some(RegisterOperand::Convert(ConvertOp::Cdq)),
        (Code::Cqo, [0x48, 0x99]) => Some(RegisterOperand::Convert(ConvertOp::Cqo)),
        _ => None,
    }
}

fn decode_immediate_alu(insn: &iced_x86::Instruction, bytes: &[u8]) -> Option<RegisterOperand> {
    let body = strip_operand_rex(bytes, false).or_else(|| strip_operand_rex(bytes, true))?;
    let wide =
        bytes.len() != body.len() && matches!(bytes.first(), Some(0x48 | 0x49 | 0x4c | 0x4d));
    let (group, imm, imm_len) = match body {
        [0x83, modrm @ 0xc0..=0xff, imm] => (*modrm, i64::from(*imm as i8) as u64, 1),
        [0x81, modrm @ 0xc0..=0xff, a, b, c, d] => {
            (*modrm, u64::from(u32::from_le_bytes([*a, *b, *c, *d])), 4)
        }
        [
            opcode @ (0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0xa9),
            rest @ ..,
        ] if rest.len() == 4 => {
            let imm = u64::from(u32::from_le_bytes(rest.try_into().ok()?));
            let group = match opcode {
                0x05 => 0,
                0x0d => 1,
                0x15 => 2,
                0x1d => 3,
                0x25 => 4,
                0x2d => 5,
                0x35 => 6,
                0x3d => 7,
                _ => 8,
            };
            let imm = if wide {
                i64::from(imm as u32 as i32) as u64
            } else {
                imm
            };
            let rm = if wide {
                gpr_index(insn.op0_register())?
            } else {
                dword_gpr_index(insn.op0_register())?
            };
            return immediate_group(group, rm as u8, imm, wide, insn);
        }
        [0xf7, modrm @ 0xc0..=0xff, a, b, c, d] if modrm & 0x38 == 0 => {
            let imm = u64::from(u32::from_le_bytes([*a, *b, *c, *d]));
            let imm = if wide {
                i64::from(imm as u32 as i32) as u64
            } else {
                imm
            };
            return immediate_group(8, modrm & 7, imm, wide, insn);
        }
        _ => return None,
    };
    if body.len() != 2 + imm_len {
        return None;
    }
    let imm = if wide && imm_len == 4 {
        i64::from(imm as u32 as i32) as u64
    } else if !wide && imm_len == 1 {
        u64::from(imm as u8 as i8 as i32 as u32)
    } else if wide && imm_len == 1 {
        imm
    } else {
        imm
    };
    immediate_group((group >> 3) & 7, group & 7, imm, wide, insn)
}

fn immediate_group(
    group: u8,
    rm: u8,
    imm: u64,
    wide: bool,
    insn: &iced_x86::Instruction,
) -> Option<RegisterOperand> {
    let dst = if wide {
        gpr_index(insn.op0_register())?
    } else {
        dword_gpr_index(insn.op0_register())?
    };
    if dst != usize::from(rm) {
        return None;
    }
    Some(match (group, wide) {
        (0, false) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Add32, AluSource::Immediate(imm))
        }
        (0, true) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Add, AluSource::Immediate(imm))
        }
        (1, false) => RegisterOperand::Logic(RegisterLogic::Or32, AluSource::Immediate(imm)),
        (1, true) => RegisterOperand::Logic(RegisterLogic::Or, AluSource::Immediate(imm)),
        (2, false) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Adc32, AluSource::Immediate(imm))
        }
        (2, true) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Adc, AluSource::Immediate(imm))
        }
        (3, false) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Sbb32, AluSource::Immediate(imm))
        }
        (3, true) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Sbb, AluSource::Immediate(imm))
        }
        (4, false) => RegisterOperand::Logic(RegisterLogic::And32, AluSource::Immediate(imm)),
        (4, true) => RegisterOperand::Logic(RegisterLogic::And, AluSource::Immediate(imm)),
        (5, false) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Sub32, AluSource::Immediate(imm))
        }
        (5, true) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Sub, AluSource::Immediate(imm))
        }
        (6, false) => RegisterOperand::Logic(RegisterLogic::Xor32, AluSource::Immediate(imm)),
        (6, true) => RegisterOperand::Logic(RegisterLogic::Xor, AluSource::Immediate(imm)),
        (7, false) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Cmp32, AluSource::Immediate(imm))
        }
        (7, true) => {
            RegisterOperand::Arithmetic(RegisterArithmetic::Cmp, AluSource::Immediate(imm))
        }
        (8, false) => RegisterOperand::Logic(RegisterLogic::Test32, AluSource::Immediate(imm)),
        (8, true) => RegisterOperand::Logic(RegisterLogic::Test, AluSource::Immediate(imm)),
        _ => return None,
    })
}

fn decode_unary(_insn: &iced_x86::Instruction, bytes: &[u8]) -> Option<RegisterOperand> {
    let (wide, body) = operand_body(bytes)?;
    let op = match body {
        [0xff, modrm] if modrm & 0xf8 == 0xc0 => UnaryOp::Inc,
        [0xff, modrm] if modrm & 0xf8 == 0xc8 => UnaryOp::Dec,
        [0xf7, modrm] if modrm & 0xf8 == 0xd0 => UnaryOp::Not,
        [0xf7, modrm] if modrm & 0xf8 == 0xd8 => UnaryOp::Neg,
        _ => return None,
    };
    Some(RegisterOperand::Unary(op, !wide))
}

fn decode_shift(_insn: &iced_x86::Instruction, bytes: &[u8]) -> Option<RegisterOperand> {
    let (wide, body) = operand_body(bytes)?;
    let (modrm, count) = match body {
        [0xd1, modrm @ 0xc0..=0xff] => (*modrm, ShiftCount::One),
        [0xc1, modrm @ 0xc0..=0xff, imm] => (*modrm, ShiftCount::Immediate(*imm)),
        [0xd3, modrm @ 0xc0..=0xff] => (*modrm, ShiftCount::Cl),
        _ => return None,
    };
    let op = match (modrm >> 3) & 7 {
        0 => ShiftOp::Rol,
        1 => ShiftOp::Ror,
        4 | 6 => ShiftOp::Shl,
        5 => ShiftOp::Shr,
        7 => ShiftOp::Sar,
        _ => return None,
    };
    Some(RegisterOperand::Shift {
        op,
        count,
        dword: !wide,
    })
}

fn decode_extend(insn: &iced_x86::Instruction, bytes: &[u8]) -> Option<RegisterOperand> {
    let (wide, body) = match bytes {
        [0x48 | 0x49 | 0x4c | 0x4d, rest @ ..] => (true, rest),
        [0x0f, ..] => (false, bytes),
        [0x40 | 0x41 | 0x44 | 0x45, 0x0f, ..] => (false, &bytes[1..]),
        _ => return None,
    };
    if let [0x63, modrm] = body
        && wide
        && *modrm >= 0xc0
        && insn.code() == Code::Movsxd_r64_rm32
    {
        let source = dword_gpr_index(insn.op1_register())?;
        return Some(RegisterOperand::Extend {
            op: ExtendOp::Sign32,
            source,
            dword: false,
        });
    }
    let [0x0f, opcode, modrm] = body else {
        return None;
    };
    if *modrm < 0xc0 {
        return None;
    }
    let op = match *opcode {
        0xb6 => ExtendOp::Zero8,
        0xb7 => ExtendOp::Zero16,
        0xbe => ExtendOp::Sign8,
        0xbf => ExtendOp::Sign16,
        _ => return None,
    };
    // The original MOVZX r32,r8 path keeps its own leaf.
    if !wide && matches!(op, ExtendOp::Zero8) {
        return None;
    }
    if matches!(op, ExtendOp::Zero8 | ExtendOp::Sign8) {
        canonical_byte_source(bytes)?;
    }
    let source = if matches!(op, ExtendOp::Zero16 | ExtendOp::Sign16) {
        word_gpr_index(insn.op1_register())?
    } else {
        low_gpr_index(insn.op1_register())?
    };
    Some(RegisterOperand::Extend {
        op,
        source,
        dword: !wide,
    })
}

fn decode_multiply(insn: &iced_x86::Instruction, bytes: &[u8]) -> Option<RegisterOperand> {
    let (wide, body) = operand_body(bytes)?;
    match body {
        [0x0f, 0xaf, modrm] if *modrm >= 0xc0 => Some(RegisterOperand::Multiply {
            source: if wide {
                gpr_index(insn.op1_register())?
            } else {
                dword_gpr_index(insn.op1_register())?
            },
            immediate: None,
            dword: !wide,
        }),
        [0x6b, modrm, imm] if *modrm >= 0xc0 => Some(RegisterOperand::Multiply {
            source: if wide {
                gpr_index(insn.op1_register())?
            } else {
                dword_gpr_index(insn.op1_register())?
            },
            immediate: Some(i64::from(*imm as i8) as u64),
            dword: !wide,
        }),
        [0x69, modrm, a, b, c, d] if *modrm >= 0xc0 => {
            let imm = u32::from_le_bytes([*a, *b, *c, *d]);
            Some(RegisterOperand::Multiply {
                source: if wide {
                    gpr_index(insn.op1_register())?
                } else {
                    dword_gpr_index(insn.op1_register())?
                },
                immediate: Some(if wide {
                    i64::from(imm as i32) as u64
                } else {
                    u64::from(imm)
                }),
                dword: !wide,
            })
        }
        _ => None,
    }
}

fn decode_exchange_or_swap(insn: &iced_x86::Instruction, bytes: &[u8]) -> Option<RegisterOperand> {
    if matches!(
        bytes,
        [0x0f, 0xc8..=0xcf] | [0x41, 0x0f, 0xc8..=0xcf] | [0x48 | 0x49, 0x0f, 0xc8..=0xcf]
    ) {
        let wide = matches!(bytes.first(), Some(0x48 | 0x49));
        return Some(RegisterOperand::ByteSwap { dword: !wide });
    }
    let (wide, body) = operand_body(bytes)?;
    match body {
        [0x87, modrm] if *modrm >= 0xc0 => {
            let source = if wide {
                gpr_index(insn.op1_register())?
            } else {
                dword_gpr_index(insn.op1_register())?
            };
            Some(RegisterOperand::Exchange {
                source,
                dword: !wide,
            })
        }
        [0x90..=0x97] if insn.code() != Code::Nopw && insn.code() != Code::Nopd => {
            let source = if wide {
                gpr_index(insn.op1_register())?
            } else {
                dword_gpr_index(insn.op1_register())?
            };
            Some(RegisterOperand::Exchange {
                source,
                dword: !wide,
            })
        }
        _ => None,
    }
}

fn operand_body(bytes: &[u8]) -> Option<(bool, &[u8])> {
    match bytes {
        [0x48 | 0x49 | 0x4c | 0x4d, rest @ ..] => Some((true, rest)),
        [0x41 | 0x44 | 0x45, rest @ ..] => Some((false, rest)),
        [first, ..] if *first != 0x40 && (*first < 0x40 || *first > 0x4f) => Some((false, bytes)),
        _ => None,
    }
}

fn strip_operand_rex(bytes: &[u8], wide: bool) -> Option<&[u8]> {
    if wide {
        match bytes {
            [0x48 | 0x49 | 0x4c | 0x4d, rest @ ..] => Some(rest),
            _ => None,
        }
    } else {
        match bytes {
            [0x41 | 0x44 | 0x45, rest @ ..] => Some(rest),
            [first, ..] if *first != 0x40 && (*first < 0x40 || *first > 0x4f) => Some(bytes),
            _ => None,
        }
    }
}

fn canonical_byte_source(bytes: &[u8]) -> Option<()> {
    let modrm = *bytes.last()?;
    let rex = bytes
        .iter()
        .copied()
        .find(|byte| (0x40..=0x4f).contains(byte));
    if rex.is_some_and(|byte| byte & 0x2 != 0) {
        return None;
    }
    match (rex, modrm & 7) {
        (None, 4..=7) => None,                        // AH/CH/DH/BH
        (Some(0x40 | 0x44), 0..=3) => None,           // redundant REX on AL/CL/DL/BL
        (Some(rex), 4..=7) if rex & 0x1 != 0 => None, // SPL or high source with REX.B
        _ => Some(()),
    }
}

fn word_gpr_index(register: Register) -> Option<usize> {
    if !register.is_gpr16() || register == Register::SP {
        return None;
    }
    gpr_index(register.full_register())
}

fn canonical_movzx8(bytes: &[u8]) -> bool {
    match bytes {
        [0x0f, 0xb6, 0xc0..=0xff] | [0x41 | 0x44 | 0x45, 0x0f, 0xb6, 0xc0..=0xff] => true,
        [0x40, 0x0f, 0xb6, modrm @ 0xc0..=0xff] => modrm & 7 >= 5, // BPL/SIL/DIL
        _ => false,
    }
}

fn canonical_setcc(bytes: &[u8]) -> Option<Condition> {
    // Register ModRM /0, with only the REX bit(s) required by the byte register.
    let opcode = match bytes {
        [0x0f, opcode @ 0x90..=0x9f, 0xc0..=0xc7]
        | [0x40, 0x0f, opcode @ 0x90..=0x9f, 0xc4..=0xc7]
        | [0x41, 0x0f, opcode @ 0x90..=0x9f, 0xc0..=0xc7] => *opcode,
        _ => return None,
    };
    condition_from_nibble(opcode & 0x0f)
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
