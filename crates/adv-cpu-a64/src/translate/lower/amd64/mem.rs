//! Effective address calculation and inline Software TLB checked memory
//! fast paths for AMD64 native code (both Tier-1 and Tier-2 SSA).

use super::abi::{
    ADDR_REG, RT_OFF_MASKMOV_HELPER, RT_OFF_MEM_READ_SLOW, RT_OFF_MEM_WRITE_SLOW, RT_OFF_READ_TLB,
    RT_OFF_WRITE_TLB, RT_REG, SCRATCH, SP, STATE_OFF_GS_BASE, STATE_REG, TLB_ENTRIES, emit_add_u32,
    emit_mov_imm64, emit_save_and_call_helper,
};
use crate::asm::{Asm, Label};
use crate::encode::{self, Arr, Cond, Index, Logic, Reg, Shift, ShiftImm, Size, VReg, VSize};
use crate::translate::front::amd64::block::Amd64Addr;

/// Emit effective address computation into `ADDR_REG` (`x16`).
/// Jumps to `gs_fault` if `addr.gs_relative && state.gs_base == 0` (unless `ignore_gs`).
pub fn emit_addr(a: &mut Asm, addr: Amd64Addr, ignore_gs: bool, gs_fault: Option<Label>) {
    if addr.rip_relative {
        emit_mov_imm64(a, ADDR_REG, addr.disp as u64);
    } else {
        let mut has_value = false;
        if let Some(base) = addr.base {
            a.emit(encode::mov(Size::X, ADDR_REG, super::abi::gpr_reg(base)));
            has_value = true;
        }
        if let Some(index) = addr.index {
            let shift = match addr.scale {
                1 => 0,
                2 => 1,
                4 => 2,
                8 => 3,
                _ => 0,
            };
            let idx_reg = super::abi::gpr_reg(index);
            if has_value {
                a.emit(encode::add(
                    Size::X,
                    ADDR_REG,
                    ADDR_REG,
                    idx_reg,
                    Shift::Lsl,
                    shift,
                ));
            } else if shift == 0 {
                a.emit(encode::mov(Size::X, ADDR_REG, idx_reg));
                has_value = true;
            } else {
                a.emit(encode::lsl_imm(Size::X, ADDR_REG, idx_reg, shift));
                has_value = true;
            }
        }
        if addr.disp != 0 || !has_value {
            if !has_value {
                emit_mov_imm64(a, ADDR_REG, addr.disp as u64);
            } else if addr.disp > 0 && addr.disp < (1 << 12) {
                a.emit(encode::add_imm(
                    Size::X,
                    ADDR_REG,
                    ADDR_REG,
                    addr.disp as u32,
                    false,
                ));
            } else if addr.disp < 0 && addr.disp > -(1 << 12) {
                a.emit(encode::sub_imm(
                    Size::X,
                    ADDR_REG,
                    ADDR_REG,
                    (-addr.disp) as u32,
                    false,
                ));
            } else {
                emit_mov_imm64(a, SCRATCH, addr.disp as u64);
                a.emit(encode::add(
                    Size::X,
                    ADDR_REG,
                    ADDR_REG,
                    SCRATCH,
                    Shift::Lsl,
                    0,
                ));
            }
        }
    }
    if addr.gs_relative && !ignore_gs {
        a.emit(encode::ldr(Size::X, SCRATCH, STATE_REG, STATE_OFF_GS_BASE));
        if let Some(fault) = gs_fault {
            a.cbz(Size::X, false, SCRATCH, fault);
        }
        a.emit(encode::add(
            Size::X,
            ADDR_REG,
            ADDR_REG,
            SCRATCH,
            Shift::Lsl,
            0,
        ));
    }
}

/// Emit `ADDR_REG` alignment check for 16-byte SIMD ops when required.
pub fn emit_align_check(a: &mut Asm, align: u64, on_misalign: Label) {
    debug_assert!(align.is_power_of_two() && align >= 2);
    a.emit(encode::tst_imm(Size::X, ADDR_REG, align - 1));
    a.b_cond(Cond::Ne, on_misalign);
}

/// Probe direct-mapped 1024-entry TLB for `ADDR_REG` and access `width` bytes.
/// On hit, `x0` holds `host_page + offset` (`x1`..`x3` clobbered).
/// On miss or page crossing, calls C slow path helper; if helper returns nonzero,
/// branches directly to `fault_exit`.
///
/// NOTE: Does NOT clobber `R8..=R15` (`x6..=x13`) or `RFLAGS` (`x14`) on hit OR miss!
pub fn emit_tlb_read(
    a: &mut Asm,
    width: usize,
    dst_gpr: Option<Reg>,
    dst_xmm: Option<VReg>,
    save_xmm: bool,
    fault_exit: Label,
) {
    debug_assert!(matches!(width, 1 | 2 | 4 | 8 | 16));
    let slow = a.label();
    let done = a.label();

    if width > 1 {
        // Page-crossing guard: (addr & 0xfff) > 4096 - width.
        a.emit(encode::and_imm(Size::X, Reg::new(0), ADDR_REG, 0xfff));
        a.emit(encode::cmp_imm(
            Size::X,
            Reg::new(0),
            (4096 - width) as u32,
            false,
        ));
        a.b_cond(Cond::Hi, slow);
    }
    // Index = (addr >> 12) & (TLB_ENTRIES - 1); entry size = 16 bytes -> << 4.
    const _: () = assert!(TLB_ENTRIES == 1024);
    a.emit(encode::ubfx(Size::X, Reg::new(1), ADDR_REG, 12, 10));
    emit_add_u32(a, Reg::new(2), RT_REG, RT_OFF_READ_TLB);
    a.emit(encode::add(
        Size::X,
        Reg::new(2),
        Reg::new(2),
        Reg::new(1),
        Shift::Lsl,
        4,
    ));
    a.emit(encode::ldp(
        Size::X,
        Index::Offset,
        Reg::new(3),
        Reg::new(4),
        Reg::new(2),
        0,
    ));
    // Tag compare: (addr & !0xfff) == entry.guest_page.
    a.emit(encode::and_imm(Size::X, Reg::new(1), ADDR_REG, !0xfffu64));
    a.emit(encode::cmp(
        Size::X,
        Reg::new(3),
        Reg::new(1),
        Shift::Lsl,
        0,
    ));
    a.b_cond(Cond::Ne, slow);

    // Hit! Compute host pointer in x0 = host_page + (addr & 0xfff).
    a.emit(encode::and_imm(Size::X, Reg::new(0), ADDR_REG, 0xfff));
    a.emit(encode::add(
        Size::X,
        Reg::new(0),
        Reg::new(4),
        Reg::new(0),
        Shift::Lsl,
        0,
    ));
    if let Some(rd) = dst_gpr {
        match width {
            1 => a.emit(encode::ldrb(rd, Reg::new(0), 0)),
            2 => a.emit(encode::ldrh(rd, Reg::new(0), 0)),
            4 => a.emit(encode::ldr(Size::W, rd, Reg::new(0), 0)),
            8 => a.emit(encode::ldr(Size::X, rd, Reg::new(0), 0)),
            _ => unreachable!(),
        }
    } else if let Some(vd) = dst_xmm {
        match width {
            4 => a.emit(encode::ldr_v(VSize::S, vd, Reg::new(0), 0)),
            8 => a.emit(encode::ldr_v(VSize::D, vd, Reg::new(0), 0)),
            16 => a.emit(encode::ldr_v(VSize::Q, vd, Reg::new(0), 0)),
            _ => unreachable!(),
        }
    }
    a.b(done);

    // Slow path: default_mem_read_slow(rt, addr, width, &stack_buf).
    a.bind(slow);
    a.emit(encode::sub_imm(Size::X, SP, SP, 16, false));
    a.emit(encode::mov(Size::X, Reg::new(0), RT_REG));
    a.emit(encode::mov(Size::X, Reg::new(1), ADDR_REG));
    emit_mov_imm64(a, Reg::new(2), width as u64);
    a.emit(encode::mov_sp(Reg::new(3), SP));
    emit_save_and_call_helper(a, RT_OFF_MEM_READ_SLOW, save_xmm);
    let ok = a.label();
    a.cbz(Size::X, false, Reg::new(0), ok);
    a.emit(encode::add_imm(Size::X, SP, SP, 16, false));
    a.b(fault_exit);
    a.bind(ok);
    if let Some(rd) = dst_gpr {
        match width {
            1 => a.emit(encode::ldrb(rd, SP, 0)),
            2 => a.emit(encode::ldrh(rd, SP, 0)),
            4 => a.emit(encode::ldr(Size::W, rd, SP, 0)),
            8 => a.emit(encode::ldr(Size::X, rd, SP, 0)),
            _ => unreachable!(),
        }
    } else if let Some(vd) = dst_xmm {
        match width {
            4 => a.emit(encode::ldr_v(VSize::S, vd, SP, 0)),
            8 => a.emit(encode::ldr_v(VSize::D, vd, SP, 0)),
            16 => a.emit(encode::ldr_v(VSize::Q, vd, SP, 0)),
            _ => unreachable!(),
        }
    }
    a.emit(encode::add_imm(Size::X, SP, SP, 16, false));
    a.bind(done);
}

/// Probe direct-mapped 1024-entry write TLB for `ADDR_REG` and write `width` bytes.
/// Watched-code pages are NEVER placed in `write_tlb`, so SMC writes always take slow path.
pub fn emit_tlb_write_smc(
    a: &mut Asm,
    width: usize,
    src_gpr: Option<Reg>,
    src_xmm: Option<VReg>,
    save_xmm: bool,
    fault_exit: Label,
    smc_exit: Option<Label>,
) {
    debug_assert!(matches!(width, 1 | 2 | 4 | 8 | 16));
    let slow = a.label();
    let done = a.label();

    if width > 1 {
        a.emit(encode::and_imm(Size::X, Reg::new(0), ADDR_REG, 0xfff));
        a.emit(encode::cmp_imm(
            Size::X,
            Reg::new(0),
            (4096 - width) as u32,
            false,
        ));
        a.b_cond(Cond::Hi, slow);
    }
    a.emit(encode::ubfx(Size::X, Reg::new(1), ADDR_REG, 12, 10));
    emit_add_u32(a, Reg::new(2), RT_REG, RT_OFF_WRITE_TLB);
    a.emit(encode::add(
        Size::X,
        Reg::new(2),
        Reg::new(2),
        Reg::new(1),
        Shift::Lsl,
        4,
    ));
    a.emit(encode::ldp(
        Size::X,
        Index::Offset,
        Reg::new(3),
        Reg::new(4),
        Reg::new(2),
        0,
    ));
    a.emit(encode::and_imm(Size::X, Reg::new(1), ADDR_REG, !0xfffu64));
    a.emit(encode::cmp(
        Size::X,
        Reg::new(3),
        Reg::new(1),
        Shift::Lsl,
        0,
    ));
    a.b_cond(Cond::Ne, slow);

    // Hit! Compute host pointer in x0 = host_page + (addr & 0xfff).
    a.emit(encode::and_imm(Size::X, Reg::new(0), ADDR_REG, 0xfff));
    a.emit(encode::add(
        Size::X,
        Reg::new(0),
        Reg::new(4),
        Reg::new(0),
        Shift::Lsl,
        0,
    ));
    if let Some(rs) = src_gpr {
        match width {
            1 => a.emit(encode::strb(rs, Reg::new(0), 0)),
            2 => a.emit(encode::strh(rs, Reg::new(0), 0)),
            4 => a.emit(encode::str(Size::W, rs, Reg::new(0), 0)),
            8 => a.emit(encode::str(Size::X, rs, Reg::new(0), 0)),
            _ => unreachable!(),
        }
    } else if let Some(vs) = src_xmm {
        match width {
            4 => a.emit(encode::str_v(VSize::S, vs, Reg::new(0), 0)),
            8 => a.emit(encode::str_v(VSize::D, vs, Reg::new(0), 0)),
            16 => a.emit(encode::str_v(VSize::Q, vs, Reg::new(0), 0)),
            _ => unreachable!(),
        }
    }
    a.b(done);

    // Slow path: stage value on stack so R8..=R15/XMM never alias arg regs.
    a.bind(slow);
    a.emit(encode::sub_imm(Size::X, SP, SP, 16, false));
    if let Some(rs) = src_gpr {
        a.emit(encode::str(Size::X, rs, SP, 0));
    } else if let Some(vs) = src_xmm {
        a.emit(encode::str_v(VSize::Q, vs, SP, 0));
    }
    a.emit(encode::mov(Size::X, Reg::new(0), RT_REG));
    a.emit(encode::mov(Size::X, Reg::new(1), ADDR_REG));
    emit_mov_imm64(a, Reg::new(2), width as u64);
    a.emit(encode::mov_sp(Reg::new(3), SP));
    emit_save_and_call_helper(a, RT_OFF_MEM_WRITE_SLOW, save_xmm);
    a.emit(encode::add_imm(Size::X, SP, SP, 16, false));
    a.emit(encode::cmp_imm(Size::X, Reg::new(0), 1, false));
    a.b_cond(Cond::Eq, fault_exit);
    if let Some(smc) = smc_exit {
        a.emit(encode::cmp_imm(Size::X, Reg::new(0), 2, false));
        a.b_cond(Cond::Eq, smc);
    }
    a.bind(done);
}

/// Probe `write_tlb` for 16-byte `MASKMOVDQU [ADDR_REG], data_xmm, mask_xmm`.
/// On an in-page writable non-SMC hit, blends bytes selected by bit 7 of `mask_xmm`
/// in NEON; otherwise delegates to `default_maskmov_helper` for exact per-byte checks.
pub fn emit_tlb_maskmovdqu(
    a: &mut Asm,
    data_xmm: VReg,
    mask_xmm: VReg,
    fault_exit: Label,
    smc_exit: Option<Label>,
) {
    let slow = a.label();
    let done = a.label();
    const VTMP0: VReg = VReg::new(16);
    const VTMP1: VReg = VReg::new(17);

    a.emit(encode::and_imm(Size::X, Reg::new(0), ADDR_REG, 0xfff));
    a.emit(encode::cmp_imm(Size::X, Reg::new(0), 4096 - 16, false));
    a.b_cond(Cond::Hi, slow);

    a.emit(encode::ubfx(Size::X, Reg::new(1), ADDR_REG, 12, 10));
    emit_add_u32(a, Reg::new(2), RT_REG, RT_OFF_WRITE_TLB);
    a.emit(encode::add(
        Size::X,
        Reg::new(2),
        Reg::new(2),
        Reg::new(1),
        Shift::Lsl,
        4,
    ));
    a.emit(encode::ldp(
        Size::X,
        Index::Offset,
        Reg::new(3),
        Reg::new(4),
        Reg::new(2),
        0,
    ));
    a.emit(encode::and_imm(Size::X, Reg::new(1), ADDR_REG, !0xfffu64));
    a.emit(encode::cmp(
        Size::X,
        Reg::new(3),
        Reg::new(1),
        Shift::Lsl,
        0,
    ));
    a.b_cond(Cond::Ne, slow);

    // Hit! Host pointer x0 = host_page + (addr & 0xfff).
    a.emit(encode::add(
        Size::X,
        Reg::new(0),
        Reg::new(4),
        Reg::new(0),
        Shift::Lsl,
        0,
    ));
    a.emit(encode::ldr_v(VSize::Q, VTMP0, Reg::new(0), 0));
    a.emit(encode::vshift(ShiftImm::Sshr, Arr::B16, VTMP1, mask_xmm, 7));
    a.emit(encode::vlogic(Logic::Bsl, true, VTMP1, data_xmm, VTMP0));
    a.emit(encode::str_v(VSize::Q, VTMP1, Reg::new(0), 0));
    a.b(done);

    // Slow path: default_maskmov_helper(rt, addr, &data, &mask).
    a.bind(slow);
    a.emit(encode::sub_imm(Size::X, SP, SP, 32, false));
    a.emit(encode::str_v(VSize::Q, data_xmm, SP, 0));
    a.emit(encode::str_v(VSize::Q, mask_xmm, SP, 16));
    a.emit(encode::mov(Size::X, Reg::new(0), RT_REG));
    a.emit(encode::mov(Size::X, Reg::new(1), ADDR_REG));
    a.emit(encode::mov_sp(Reg::new(2), SP));
    a.emit(encode::add_imm(Size::X, Reg::new(3), SP, 16, false));
    emit_save_and_call_helper(a, RT_OFF_MASKMOV_HELPER, true);
    a.emit(encode::add_imm(Size::X, SP, SP, 32, false));
    a.emit(encode::cmp_imm(Size::X, Reg::new(0), 1, false));
    a.b_cond(Cond::Eq, fault_exit);
    if let Some(smc) = smc_exit {
        a.emit(encode::cmp_imm(Size::X, Reg::new(0), 2, false));
        a.b_cond(Cond::Eq, smc);
    }
    a.bind(done);
}
