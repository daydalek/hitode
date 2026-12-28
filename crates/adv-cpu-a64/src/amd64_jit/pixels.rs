//! Independent packed-byte interpolation in validated AMD64 self-loops.
use crate::encode::{Narrowing, Permute, Same, ShiftImm};
use crate::translate::front::amd64::block::{
    Amd64Alu, Amd64Block, Amd64Cond, Amd64Op, Amd64Reg, Amd64SseIntKind as Lane, Amd64SseMoveKind,
    Amd64SseOperand,
};
use adv_cpu_core::{
    OperandWidth,
    amd64::{GuestAddressSpace, ScalarState},
};

#[derive(Clone, Copy, Debug)]
pub(super) struct Blend {
    src: u8,
    dst: u8,
    count: u8,
    zero: u8,
    weight: u8,
    shift: u8,
}

fn stream(op: Amd64Op, store: bool) -> Option<(u8, u8)> {
    let Amd64Op::SseMove {
        kind: Amd64SseMoveKind::Movsd,
        dst_xmm,
        src_xmm,
        addr: Some(a),
        aligned: false,
    } = op
    else {
        return None;
    };
    if a.index.is_some() || a.disp != 0 || a.rip_relative || a.gs_relative || a.addr32 {
        return None;
    }
    Some((a.base?, if store { src_xmm? } else { dst_xmm? }))
}

fn lane(op: Amd64Op, expected: Lane, dst: u8) -> Option<u8> {
    match op {
        Amd64Op::SseIntArith {
            kind,
            dst: d,
            src: Amd64SseOperand::Xmm(src),
            ..
        } if kind == expected && d == dst => Some(src),
        _ => None,
    }
}

impl Blend {
    // Match dataflow, not register numbers or guest addresses. Every temporary
    // must be defined before use and neither invariant may be overwritten.
    pub fn detect(block: &Amd64Block) -> Option<Self> {
        if !block.is_self_loop {
            return None;
        }
        if block.insts.len() == 15 {
            return Self::fixed_point(block);
        }
        if block.insts.len() != 14 {
            return None;
        }
        let op = |i: usize| block.insts[i].op;
        let (src, a) = stream(op(0), false)?;
        let (dst, b) = stream(op(2), false)?;
        let unpack = Lane::Unpack(Permute::Zip1, 0);
        let zero = lane(op(3), unpack, b)?;
        let weight = lane(op(6), Lane::Same(Same::Mul, 1), b)?;
        let inc = |reg| Amd64Op::AluRImm {
            op: Amd64Alu::Add,
            dst: Amd64Reg::gpr64(reg),
            imm: 8,
        };
        let Amd64Op::AluRImm {
            op: Amd64Alu::Add,
            dst: count,
            imm,
        } = op(12)
        else {
            return None;
        };
        if src == dst
            || [src, dst, count.index].contains(&4)
            || [src, dst].contains(&count.index)
            || count.width != OperandWidth::Bits32
            || imm as u32 != u32::MAX
            || a == b
            || [a, b].contains(&zero)
            || [a, b].contains(&weight)
            || op(1) != inc(src)
            || lane(op(4), unpack, a)? != zero
            || lane(op(5), Lane::Same(Same::Sub, 1), b)? != a
            || lane(op(7), Lane::Shift(ShiftImm::Sshr, 1, 7), b)? != b
            || lane(op(8), Lane::Same(Same::Add, 1), b)? != a
            || lane(op(9), Lane::Pack(Narrowing::Sqxtun, 0), b)? != zero
            || stream(op(10), true)? != (dst, b)
            || op(11) != inc(dst)
            || op(13)
                != (Amd64Op::Jcc {
                    cc: Amd64Cond::NE,
                    target: block.entry_rip,
                })
        {
            return None;
        }
        Some(Self {
            src,
            dst,
            count: count.index,
            zero,
            weight,
            shift: 7,
        })
    }

    // (src - dst) * weight + (dst << 8), retaining the high byte.
    fn fixed_point(block: &Amd64Block) -> Option<Self> {
        let op = |i: usize| block.insts[i].op;
        let (src, a) = stream(op(0), false)?;
        let (dst, b) = stream(op(1), false)?;
        let unpack = Lane::Unpack(Permute::Zip1, 0);
        let zero = lane(op(2), unpack, a)?;
        let weight = lane(op(5), Lane::Same(Same::Mul, 1), a)?;
        let inc = |reg| Amd64Op::AluRImm {
            op: Amd64Alu::Add,
            dst: Amd64Reg::gpr64(reg),
            imm: 8,
        };
        let Amd64Op::DecR(count) = op(13) else {
            return None;
        };
        if src == dst
            || [src, dst, count.index].contains(&4)
            || [src, dst].contains(&count.index)
            || count.width != OperandWidth::Bits32
            || a == b
            || [a, b].contains(&zero)
            || [a, b].contains(&weight)
            || lane(op(3), unpack, b)? != zero
            || lane(op(4), Lane::Same(Same::Sub, 1), a)? != b
            || lane(op(6), Lane::Shift(ShiftImm::Shl, 1, 8), b)? != b
            || lane(op(7), Lane::Same(Same::Add, 1), a)? != b
            || lane(op(8), Lane::Shift(ShiftImm::Ushr, 1, 8), a)? != a
            || lane(op(9), Lane::Pack(Narrowing::Sqxtun, 0), a)? != zero
            || stream(op(10), true)? != (dst, a)
            || op(11) != inc(src)
            || op(12) != inc(dst)
            || op(14)
                != (Amd64Op::Jcc {
                    cc: Amd64Cond::NE,
                    target: block.entry_rip,
                })
        {
            return None;
        }
        Some(Self {
            src,
            dst,
            count: count.index,
            zero,
            weight,
            shift: 8,
        })
    }

    pub fn run(
        self,
        state: &mut ScalarState,
        memory: &mut GuestAddressSpace,
        budget: u64,
        cost: u32,
    ) -> u64 {
        let count = state.regs[self.count as usize] as u32 as u64;
        // The ordinary final iteration reconstructs both XMM temporaries,
        // flags and the branch outcome, including a partial-budget exit.
        let n = count.min(budget / u64::from(cost)).saturating_sub(1);
        if n < 64 || state.xmm[self.zero as usize][..8] != [0; 8] {
            return 0;
        }
        let bytes = n as usize * 8;
        let Some((src, dst)) = memory.window_streams(
            state.regs[self.src as usize],
            state.regs[self.dst as usize],
            bytes,
        ) else {
            return 0;
        };
        blend(src, dst, state.xmm[self.weight as usize], self.shift);
        state.regs[self.src as usize] += bytes as u64;
        state.regs[self.dst as usize] += bytes as u64;
        state.regs[self.count as usize] = count - n;
        n
    }
}

pub(super) const PARALLEL_BYTES: usize = 1024 * 1024;
fn blend(src: &[u8], dst: &mut [u8], weight: [u8; 16], shift: u8) {
    assert_eq!(src.len(), dst.len());
    #[cfg(target_vendor = "apple")]
    if dst.len() >= PARALLEL_BYTES {
        const CHUNK: usize = 32 * 1024;
        use std::ffi::c_void;
        struct Work {
            src: *const u8,
            dst: *mut u8,
            len: usize,
            weight: [u8; 16],
            shift: u8,
        }
        unsafe extern "C-unwind" fn apply(ctx: *mut c_void, i: usize) {
            // SAFETY: dispatch_apply_f visits each index exactly once. The
            // caller pins two disjoint spans for this synchronous operation.
            unsafe {
                let w = &*ctx.cast::<Work>();
                let offset = i * CHUNK;
                let len = (w.len - offset).min(CHUNK);
                lanes(
                    std::slice::from_raw_parts(w.src.add(offset), len),
                    std::slice::from_raw_parts_mut(w.dst.add(offset), len),
                    w.weight,
                    w.shift,
                );
            }
        }
        let mut work = Work {
            src: src.as_ptr(),
            dst: dst.as_mut_ptr(),
            len: dst.len(),
            weight,
            shift,
        };
        // SAFETY: the stack context outlives all callbacks, which write
        // disjoint chunks and finish before the guest thread resumes.
        unsafe {
            dispatch2::DispatchQueue::apply_f(
                work.len.div_ceil(CHUNK),
                None,
                (&raw mut work).cast(),
                apply,
            );
        }
        return;
    }
    lanes(src, dst, weight, shift);
}

fn lanes(src: &[u8], dst: &mut [u8], weight: [u8; 16], shift: u8) {
    use std::arch::aarch64::*;
    debug_assert_eq!(src.len(), dst.len());
    // SAFETY: AArch64 NEON, unaligned loads within complete 8-byte chunks.
    // SSE2 low-word multiply and add wrap before unsigned saturation.
    unsafe {
        let w = vreinterpretq_s16_u8(vld1q_u8(weight.as_ptr()));
        for (s, d) in src
            .as_chunks::<8>()
            .0
            .iter()
            .zip(dst.as_chunks_mut::<8>().0)
        {
            let a = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(s.as_ptr())));
            let b = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(d.as_ptr())));
            let result = if shift == 7 {
                let product = vmulq_s16(vsubq_s16(b, a), w);
                vqmovun_s16(vsraq_n_s16::<7>(a, product))
            } else {
                let sum = vmlaq_s16(vshlq_n_s16::<8>(b), vsubq_s16(a, b), w);
                vshrn_n_u16::<8>(vreinterpretq_u16_s16(sum))
            };
            vst1_u8(d.as_mut_ptr(), result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: EXEC-AMD64-72
    #[test]
    fn parallel_strips_match_wrapping_word_arithmetic_including_tail() {
        let size = PARALLEL_BYTES + 24;
        let src: Vec<_> = (0..size).map(|i| (i * 37) as u8).collect();
        let weights = [0u16, 1, 77, 128, 255, 32000, 32768, 65535];
        let mut w = [0; 16];
        for (bytes, value) in w.as_chunks_mut::<2>().0.iter_mut().zip(weights) {
            bytes.copy_from_slice(&value.to_le_bytes());
        }
        for shift in [7, 8] {
            let mut dst: Vec<_> = (0..size).map(|i| (i * 19 + 51) as u8).collect();
            let mut expected = dst.clone();
            for (i, byte) in expected.iter_mut().enumerate() {
                let a = i16::from(src[i]);
                let b = i16::from(*byte);
                let weight = weights[i % 8] as i16;
                *byte = if shift == 7 {
                    (a + ((b - a).wrapping_mul(weight) >> 7)).clamp(0, 255) as u8
                } else {
                    ((a - b).wrapping_mul(weight).wrapping_add(b << 8) as u16 >> 8) as u8
                };
            }
            blend(&src, &mut dst, w, shift);
            assert!(dst == expected);
        }
    }
}
