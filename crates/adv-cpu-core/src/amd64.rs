//! Bounded AMD64 scalar execution, separate from the i386 interpreter.
//!
//! The caller supplies bytes at RIP. This slice performs no guest memory accesses:
//! LEA computes an effective offset, and MOV accepts only general registers and
//! immediates. Instruction fetch permissions and event delivery belong to the
//! eventual execution owner, not this instruction step.
use iced_x86::{Code, Decoder, DecoderError, DecoderOptions, Mnemonic, OpKind, Register};

/// AMD64 integer state for the scalar step, not an NT thread context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScalarState {
    /// Encoding order: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8 through R15.
    pub regs: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalarStepError {
    Incomplete,
    InvalidEncoding,
    Unsupported(Code),
}

impl ScalarState {
    pub const fn new(rip: u64) -> Self {
        Self {
            regs: [0; 16],
            rip,
            rflags: 2,
        }
    }

    /// Decode and commit one supported instruction, or leave all state intact.
    pub fn step_scalar(&mut self, bytes: &[u8]) -> Result<(), ScalarStepError> {
        let mut decoder = Decoder::with_ip(64, bytes, self.rip, DecoderOptions::NONE);
        let insn = decoder.decode();
        if insn.is_invalid() {
            return Err(if decoder.last_error() == DecoderError::NoMoreBytes {
                ScalarStepError::Incomplete
            } else {
                ScalarStepError::InvalidEncoding
            });
        }
        let unsupported = ScalarStepError::Unsupported(insn.code());
        if insn.op_count() != 2 || insn.op0_kind() != OpKind::Register {
            return Err(unsupported);
        }
        let dst = Gpr::decode(insn.op0_register()).ok_or(unsupported)?;
        let value = match (insn.mnemonic(), insn.op1_kind()) {
            (Mnemonic::Mov, OpKind::Register) => Gpr::decode(insn.op1_register())
                .ok_or(unsupported)?
                .read(&self.regs),
            (
                Mnemonic::Mov,
                OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate32to64,
            ) => insn.immediate(1),
            // LEA does not add the segment base. Iced resolves the displacement
            // relative to the next RIP and applies any address-size override.
            (Mnemonic::Lea, OpKind::Memory) => insn
                .virtual_address(1, 0, |reg, _, _| {
                    if reg.is_segment_register() {
                        Some(0)
                    } else {
                        Gpr::decode(reg).map(|gpr| gpr.read(&self.regs))
                    }
                })
                .ok_or(unsupported)?,
            _ => return Err(unsupported),
        };
        dst.write(&mut self.regs, value);
        self.rip = insn.next_ip();
        Ok(())
    }
}

struct Gpr {
    index: usize,
    width: usize,
    shift: usize,
}

impl Gpr {
    fn decode(reg: Register) -> Option<Self> {
        if !reg.is_gpr() {
            return None;
        }
        // Resolve AH–BH before indexing: those names select bits 8–15 of
        // RAX–RBX, not low bytes of registers 4–7.
        Some(Self {
            index: reg.full_register().number(),
            width: reg.size(),
            shift: if matches!(
                reg,
                Register::AH | Register::CH | Register::DH | Register::BH
            ) {
                8
            } else {
                0
            },
        })
    }

    fn mask(&self) -> u64 {
        u64::MAX >> (64 - 8 * self.width)
    }

    fn read(&self, regs: &[u64; 16]) -> u64 {
        (regs[self.index] >> self.shift) & self.mask()
    }

    fn write(&self, regs: &mut [u64; 16], value: u64) {
        let mask = self.mask();
        let slot = &mut regs[self.index];
        if self.width >= 4 {
            *slot = value & mask;
        } else {
            *slot = (*slot & !(mask << self.shift)) | ((value & mask) << self.shift);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: EXEC-AMD64-1
    #[test]
    fn scalar_moves_use_full_registers_and_correct_aliases() {
        let mut s = ScalarState::new(0x1_1234_0000);
        s.rflags = 0x8d7;
        // mov r8, 0x8877665544332211
        s.step_scalar(&[0x49, 0xb8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
            .unwrap();
        assert_eq!(s.regs[8], 0x8877_6655_4433_2211);
        s.regs[9] = 0xfedc_ba98_7654_3210;
        s.step_scalar(&[0x66, 0x45, 0x89, 0xc1]).unwrap(); // mov r9w, r8w
        assert_eq!(s.regs[9], 0xfedc_ba98_7654_2211);
        s.step_scalar(&[0x45, 0x89, 0xc1]).unwrap(); // mov r9d, r8d
        assert_eq!(s.regs[9], 0x4433_2211);
        s.step_scalar(&[0x49, 0xc7, 0xc1, 0xf0, 0xff, 0xff, 0xff])
            .unwrap(); // mov r9, -16 (sign-extended imm32)
        assert_eq!(s.regs[9], u64::MAX - 15);

        s.regs[0] = 0x0102_0304_0506_ab12;
        s.regs[4] = 0x34;
        s.step_scalar(&[0x88, 0xe0]).unwrap(); // mov al, ah
        assert_eq!(s.regs[0], 0x0102_0304_0506_abab);
        s.step_scalar(&[0x40, 0x88, 0xe0]).unwrap(); // mov al, spl
        assert_eq!(s.regs[0], 0x0102_0304_0506_ab34);
        s.step_scalar(&[0x88, 0xc4]).unwrap(); // mov ah, al
        assert_eq!(s.regs[0], 0x0102_0304_0506_3434);
        s.step_scalar(&[0x45, 0x88, 0xc7]).unwrap(); // mov r15b, r8b
        assert_eq!(s.regs[15], 0x11);
        assert_eq!(s.rip, 0x1_1234_0022);
        assert_eq!(s.rflags, 0x8d7);
    }

    // spec: EXEC-AMD64-1
    #[test]
    fn lea_uses_full_rip_and_64_or_32_bit_address_arithmetic() {
        let mut s = ScalarState::new(0x1_1234_0000);
        s.step_scalar(&[0x4c, 0x8d, 0x15, 0xfa, 0xff, 0xff, 0xff])
            .unwrap(); // lea r10, [rip - 6]
        assert_eq!(s.regs[10], 0x1_1234_0001);
        assert_eq!(s.rip, 0x1_1234_0007);
        s.step_scalar(&[0x67, 0x4c, 0x8d, 0x15, 0xfa, 0xff, 0xff, 0xff])
            .unwrap(); // lea r10, [eip - 6]
        assert_eq!(s.regs[10], 0x1234_0009);

        s.regs[8] = 0x1_ffff_fff0;
        s.regs[9] = 0x34;
        s.step_scalar(&[0x4f, 0x8d, 0x64, 0x08, 0xf0]).unwrap(); // lea r12, [r8 + r9 - 16]
        assert_eq!(s.regs[12], 0x2_0000_0014);
        s.step_scalar(&[0x67, 0x4f, 0x8d, 0x64, 0x08, 0xf0])
            .unwrap();
        assert_eq!(s.regs[12], 0x14);
    }

    // spec: EXEC-AMD64-2
    #[test]
    fn incomplete_invalid_and_unsupported_steps_do_not_commit() {
        let mut s = ScalarState::new(0x1_1234_0000);
        s.regs[0] = 0x2_0000_0000;
        let before = s.clone();
        assert_eq!(
            s.step_scalar(&[0x49, 0xb8, 0x01]),
            Err(ScalarStepError::Incomplete)
        );
        assert_eq!(s, before);
        assert_eq!(
            s.step_scalar(&[0x48, 0x8d, 0xc0]),
            Err(ScalarStepError::InvalidEncoding)
        );
        assert_eq!(s, before);
        assert_eq!(
            s.step_scalar(&[0x48, 0x8b, 0x00]),
            Err(ScalarStepError::Unsupported(Code::Mov_r64_rm64))
        );
        assert_eq!(s, before);
        assert_eq!(
            s.step_scalar(&[0x90]),
            Err(ScalarStepError::Unsupported(Code::Nopd))
        );
        assert_eq!(s, before);
    }
}
