//! Legacy SSE forms needed by the scalar-double Windows x64 ABI.
use super::{Gpr, GuestAddressSpace, ScalarState, ScalarStepError};
use crate::floating::{SseArithmetic, arithmetic_lane};
use iced_x86::{Code, Instruction, OpKind, Register};

pub(super) enum Op {
    MoveQword,
    MoveAligned,
    Arithmetic(SseArithmetic),
}

impl Op {
    pub(super) fn decode(code: Code) -> Option<Self> {
        Some(match code {
            Code::Movq_xmm_rm64
            | Code::Movq_rm64_xmm
            | Code::Movq_xmm_xmmm64
            | Code::Movq_xmmm64_xmm => Self::MoveQword,
            Code::Movaps_xmm_xmmm128 | Code::Movaps_xmmm128_xmm => Self::MoveAligned,
            Code::Addsd_xmm_xmmm64 => Self::Arithmetic(SseArithmetic::Add),
            Code::Subsd_xmm_xmmm64 => Self::Arithmetic(SseArithmetic::Sub),
            Code::Mulsd_xmm_xmmm64 => Self::Arithmetic(SseArithmetic::Mul),
            Code::Divsd_xmm_xmmm64 => Self::Arithmetic(SseArithmetic::Div),
            _ => return None,
        })
    }

    pub(super) fn execute(
        self,
        state: &mut ScalarState,
        insn: &Instruction,
        space: Option<&mut GuestAddressSpace>,
    ) -> Result<(), ScalarStepError> {
        let width = if matches!(self, Self::MoveAligned) {
            16
        } else {
            8
        };
        let input = read(state, insn, width, space.as_deref())?;
        match self {
            Self::MoveQword | Self::MoveAligned => write(state, insn, width, &input, space),
            Self::Arithmetic(op) => {
                let index =
                    xmm(insn.op0_register()).ok_or(ScalarStepError::Unsupported(insn.code()))?;
                let left = low_qword(&state.xmm[index]);
                let right = low_qword(&input);
                let lane = arithmetic_lane(op, left, right, width, state.mxcsr);
                let masks = (state.mxcsr >> 7) as u16 & 0x3f;
                let flags = if lane.pre & !masks != 0 {
                    lane.pre
                } else {
                    lane.pre | lane.post
                };
                state.mxcsr |= u32::from(flags);
                if flags & !masks != 0 {
                    return Err(ScalarStepError::SimdException);
                }
                state.xmm[index][..8].copy_from_slice(&lane.result.to_le_bytes());
                Ok(())
            }
        }
    }
}

fn xmm(reg: Register) -> Option<usize> {
    (reg.is_xmm() && reg.number() < 16).then(|| reg.number())
}

fn low_qword(bytes: &[u8; 16]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

fn address(
    state: &ScalarState,
    insn: &Instruction,
    operand: u32,
    width: usize,
) -> Result<u64, ScalarStepError> {
    let at = state.address(insn, operand, true)?;
    if width == 16 && at & 15 != 0 {
        return Err(ScalarStepError::MisalignedSimd(at));
    }
    Ok(at)
}

fn read(
    state: &ScalarState,
    insn: &Instruction,
    width: usize,
    space: Option<&GuestAddressSpace>,
) -> Result<[u8; 16], ScalarStepError> {
    let mut bytes = [0; 16];
    let unsupported = ScalarStepError::Unsupported(insn.code());
    match insn.op1_kind() {
        OpKind::Memory => space
            .ok_or(unsupported)?
            .read(address(state, insn, 1, width)?, &mut bytes[..width])
            .map_err(ScalarStepError::Read)?,
        OpKind::Register => {
            let reg = insn.op1_register();
            if let Some(index) = xmm(reg) {
                bytes[..width].copy_from_slice(&state.xmm[index][..width]);
            } else if let Some(gpr) = Gpr::decode(reg).filter(|reg| width == 8 && reg.width == 8) {
                bytes[..8].copy_from_slice(&gpr.read(&state.regs).to_le_bytes());
            } else {
                return Err(unsupported);
            }
        }
        _ => return Err(unsupported),
    }
    Ok(bytes)
}

fn write(
    state: &mut ScalarState,
    insn: &Instruction,
    width: usize,
    bytes: &[u8; 16],
    space: Option<&mut GuestAddressSpace>,
) -> Result<(), ScalarStepError> {
    let unsupported = ScalarStepError::Unsupported(insn.code());
    match insn.op0_kind() {
        OpKind::Memory => space
            .ok_or(unsupported)?
            .write(address(state, insn, 0, width)?, &bytes[..width])
            .map_err(ScalarStepError::Write),
        OpKind::Register => {
            let reg = insn.op0_register();
            if let Some(index) = xmm(reg) {
                // A qword move to XMM clears the other qword; an aligned
                // move writes the entire register.
                state.xmm[index] = *bytes;
            } else if let Some(gpr) = Gpr::decode(reg).filter(|reg| width == 8 && reg.width == 8) {
                gpr.write(&mut state.regs, low_qword(bytes));
            } else {
                return Err(unsupported);
            }
            Ok(())
        }
        _ => Err(unsupported),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amd64::{PAGE_SIZE, Permissions, ScalarStep};

    // spec: EXEC-AMD64-10
    #[test]
    fn legacy_vector_moves_use_high_xmm_registers_and_require_alignment() {
        let code = 0x1_7000_0000_u64;
        let stack = 0x2_7000_0000_u64;
        let page = PAGE_SIZE as u64;
        let rw = Permissions {
            read: true,
            write: true,
            execute: false,
        };
        let mut space = GuestAddressSpace::new(2);
        space.map_zeroed(code, page, rw).unwrap();
        space.map_zeroed(stack, page, rw).unwrap();
        space
            .write(
                code,
                &[
                    0x44, 0x0f, 0x29, 0x34, 0x24, // movaps [rsp], xmm14
                    0x44, 0x0f, 0x28, 0x3c, 0x24, // movaps xmm15, [rsp]
                    0xf3, 0x44, 0x0f, 0x7e, 0x3c, 0x24, // movq xmm15, [rsp]
                    0x66, 0x4c, 0x0f, 0x7e, 0xf8, // movq rax, xmm15
                ],
            )
            .unwrap();
        space
            .protect(
                code,
                page,
                Permissions {
                    write: false,
                    execute: true,
                    ..rw
                },
            )
            .unwrap();

        let mut state = ScalarState::new(code);
        state.regs[4] = stack + 1;
        state.xmm[14] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let before = state.clone();
        assert_eq!(
            state.step(&mut space),
            Err(ScalarStepError::MisalignedSimd(stack + 1))
        );
        assert_eq!(state, before);
        let mut bytes = [255; 16];
        space.read(stack, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 16]);

        state.regs[4] = stack;
        assert_eq!(state.step(&mut space), Ok(ScalarStep::Advanced));
        assert_eq!(state.step(&mut space), Ok(ScalarStep::Advanced));
        assert_eq!(state.xmm[15], state.xmm[14]);
        assert_eq!(state.step(&mut space), Ok(ScalarStep::Advanced));
        assert_eq!(state.xmm[15][..8], state.xmm[14][..8]);
        assert_eq!(state.xmm[15][8..], [0; 8]);
        assert_eq!(state.step(&mut space), Ok(ScalarStep::Advanced));
        assert_eq!(state.regs[0], 0x0807_0605_0403_0201);
    }

    // spec: EXEC-AMD64-11 EXEC-CORE-9
    #[test]
    fn scalar_double_rounding_and_unmasked_exception_use_mxcsr() {
        let mut state = ScalarState::new(0x1_7000_0000);
        let add = [0xf2, 0x0f, 0x58, 0xc6]; // addsd xmm0, xmm6
        state.xmm[0] = [0xba; 16];
        state.xmm[0][..8].copy_from_slice(&1f64.to_le_bytes());
        // Positive 2^-53 is exactly half an ulp at 1.0.
        state.xmm[6][..8].copy_from_slice(&0x3ca0_0000_0000_0000_u64.to_le_bytes());
        state.step_scalar(&add).unwrap();
        assert_eq!(low_qword(&state.xmm[0]), 1f64.to_bits());
        assert_eq!(state.xmm[0][8..], [0xba; 8]);
        assert_eq!(state.mxcsr, 0x1fa0);

        state.mxcsr = 0x5f80; // round toward +infinity
        state.step_scalar(&add).unwrap();
        assert_eq!(low_qword(&state.xmm[0]), 1f64.to_bits() + 1);
        assert_eq!(state.xmm[0][8..], [0xba; 8]);
        assert_eq!(state.mxcsr, 0x5fa0);

        state.mxcsr = 0x1d80; // unmask divide by zero
        let mut expected = state.clone();
        expected.mxcsr |= 4;
        assert_eq!(
            state.step_scalar(&[0xf2, 0x0f, 0x5e, 0xc1]), // divsd xmm0, xmm1 (+0)
            Err(ScalarStepError::SimdException)
        );
        assert_eq!(state, expected);
    }
}
