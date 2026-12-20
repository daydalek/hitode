//! Bounded native arithmetic for the separate AMD64 scalar state.
use adv_cpu_core::{amd64::ScalarState, virtual_memory::host_page_size};

use crate::{
    asm::Asm,
    cache::CodeCache,
    encode::{self, Reg, Shift, Size},
    translate::front::amd64::{RegisterOperand, register_step},
};

/// An explicit native step for a few AMD64 register operations. It does not
/// participate in the existing interpreter or i386 dispatch paths.
pub struct RegisterJit {
    cache: CodeCache,
    lea_entries: [Option<usize>; 4],
}

impl RegisterJit {
    pub fn new() -> Result<Self, String> {
        let page = host_page_size()?;
        Ok(Self {
            cache: CodeCache::with_limit(page, page, page)?,
            lea_entries: [None; 4],
        })
    }

    /// Try the first instruction in `bytes` without fetching guest memory.
    /// Returns `false` for every form outside this slice, leaving state unchanged.
    pub fn step(&mut self, state: &mut ScalarState, bytes: &[u8]) -> Result<bool, String> {
        let Some(op) = register_step(state.rip, bytes) else {
            return Ok(false);
        };
        let value = match op.operand {
            RegisterOperand::ScaledAddress { base, index, shift } => {
                let address = self.lea_entry(shift)?;
                self.call_leaf(address, state.regs[base], state.regs[index])
            }
            RegisterOperand::Immediate(value) => self.immediate(value)?,
        };
        state.regs[op.dst] = value;
        state.rip = op.next_rip;
        Ok(true)
    }

    fn lea_entry(&mut self, shift: usize) -> Result<usize, String> {
        if let Some(address) = self.lea_entries[shift] {
            return Ok(address);
        }
        let x0 = Reg::new(0);
        let x1 = Reg::new(1);
        let mut asm = Asm::new();
        asm.emit(encode::add(Size::X, x0, x0, x1, Shift::Lsl, shift as u32));
        let address = self.publish_leaf(asm)?;
        self.lea_entries[shift] = Some(address);
        Ok(address)
    }

    fn immediate(&mut self, value: u64) -> Result<u64, String> {
        let keep = self.cache.used();
        let x0 = Reg::new(0);
        let mut asm = Asm::new();
        asm.emit(encode::movz(Size::X, x0, value as u16, 0));
        for shift in [16, 32, 48] {
            let part = (value >> shift) as u16;
            if part != 0 {
                asm.emit(encode::movk(Size::X, x0, part, shift));
            }
        }
        let address = self.publish_leaf(asm)?;
        let result = self.call_leaf(address, 0, 0);
        // The temporary entry is no longer callable once this range is reused.
        self.cache.truncate(keep);
        Ok(result)
    }

    fn publish_leaf(&mut self, mut asm: Asm) -> Result<usize, String> {
        asm.emit(encode::ret(Reg::LR));
        let address = self
            .cache
            .append(&asm.finish())
            .ok_or("AMD64 register JIT cache is full")?;
        self.cache.sync();
        Ok(address)
    }

    fn call_leaf(&self, address: usize, lhs: u64, rhs: u64) -> u64 {
        // SAFETY: callers use only synchronized, complete leaves in this
        // live cache. Each follows the C register ABI and touches no memory.
        let leaf: extern "C" fn(u64, u64) -> u64 = unsafe { std::mem::transmute(address) };
        leaf(lhs, rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: A64-ISA-7
    #[test]
    fn native_scaled_lea_matches_the_scalar_step_with_overlaps_and_wrapping() {
        let mut jit = RegisterJit::new().unwrap();
        for shift in 0..4 {
            for dst in [0, 1, 2] {
                // r8 (base), r9, r10 (index)
                let bytes = [0x4f, 0x8d, 0x04 | dst << 3, 0x10 | shift << 6];
                let mut state = ScalarState::new(0x1_1234_0000);
                state.regs[8] = u64::MAX - 31;
                state.regs[9] = 0x1234_5678_0123_4567;
                state.regs[10] = 0x0102_0304_0506_0708;
                state.rflags = 0xed7;
                state.xmm[0] = [0x5a; 16];
                let mut reference = state.clone();
                reference.step_scalar(&bytes).unwrap();
                assert!(jit.step(&mut state, &bytes).unwrap());
                assert_eq!(state, reference);
            }
            let entry = jit.lea_entries[usize::from(shift)].unwrap();
            assert_eq!(jit.cache.word(entry + 4), encode::ret(Reg::LR));
        }
        assert_eq!(jit.cache.used(), 4 * 2 * 4);
    }

    // spec: A64-ISA-8
    #[test]
    fn native_mov_imm64_reuses_scratch_without_changing_existing_lea() {
        let mut jit = RegisterJit::new().unwrap();
        let mut state = ScalarState::new(0x1_2345_0000);
        state.regs[8] = 0x1_2000_0000;
        state.regs[10] = 7;
        state.rflags = 0xed7;
        state.xmm[0] = [0x5a; 16];
        let lea = [0x4f, 0x8d, 0x0c, 0x90]; // lea r9, [r8 + r10*4]
        assert!(jit.step(&mut state, &lea).unwrap());
        let entry = jit.lea_entries[2].unwrap();
        let scratch = jit.cache.next();
        let instructions = [0x1234_0000_9888_4321u64, u64::MAX, 0, 0x1_abc0_1234];
        for value in instructions {
            let mut bytes = [0x49, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0]; // mov r9, imm64
            bytes[2..].copy_from_slice(&value.to_le_bytes());
            let mut reference = state.clone();
            reference.step_scalar(&bytes).unwrap();
            assert!(jit.step(&mut state, &bytes).unwrap());
            assert_eq!(state, reference);
            assert_eq!(state.regs[9], value);
            assert_eq!(jit.cache.next(), scratch);
        }
        let mut reference = state.clone();
        reference.step_scalar(&lea).unwrap();
        assert!(jit.step(&mut state, &lea).unwrap());
        assert_eq!(state, reference);
        assert_eq!(jit.lea_entries[2], Some(entry));
    }

    // spec: A64-ISA-7 A64-ISA-8
    #[test]
    fn other_valid_scalar_forms_leave_the_native_slice_untouched() {
        let mut jit = RegisterJit::new().unwrap();
        let mut state = ScalarState::new(0x1_2345_0000);
        state.regs[0] = 41;
        state.regs[1] = 59;
        let before = state.clone();
        for bytes in [
            &[0x48, 0x89, 0xc8][..],               // mov rax, rcx
            &[0xb8, 9, 0, 0, 0],                   // mov eax, 9
            &[0x48, 0xbc, 0, 0, 0, 0, 1, 0, 0, 0], // mov rsp, imm64
            &[0x48, 0x8d, 0x44, 0x48, 1],          // lea rax, [rax + rcx*2 + 1]
            &[0x48, 0x8d, 0x04, 0x4c],             // lea rax, [rsp + rcx*2]
            &[0x67, 0x48, 0x8d, 0x04, 0x48],       // lea rax, [eax + ecx*2]
        ] {
            let mut reference = before.clone();
            reference.step_scalar(bytes).unwrap();
            assert!(!jit.step(&mut state, bytes).unwrap());
            assert_eq!(state, before);
        }
        assert_eq!(jit.cache.used(), 0);
    }
}
