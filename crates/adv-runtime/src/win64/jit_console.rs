//! Native AMD64 steps for the shared console executor. The loader still
//! refuses import-bearing images and TLS callbacks, because this path does
//! not run those callbacks and must not report `guest_exit`.

use super::{invalid_pe, unsupported, validate_loader_directories};
use adv_cpu::{
    amd64::{GuestAddressSpace, ScalarState, ScalarStep, ScalarStepError},
    amd64_jit::{ReadFollow, RegisterJit, StepOutcome},
};
use adv_pe::{Pe64Image, dir};
use std::io;

/// Counts kept by the native console report, separate from retired instructions.
#[derive(Default)]
pub(super) struct NativeCounts {
    pub native_instructions: u64,
    pub checked_read_instructions: u64,
    pub checked_write_instructions: u64,
}

pub(super) fn require_freestanding(image: &Pe64Image<'_>) -> io::Result<()> {
    let headers = image.headers();
    validate_loader_directories(headers)?;
    let iat = headers.dirs[dir::IAT];
    let imports = headers.dirs[dir::IMPORT];
    if iat.rva != 0 || iat.size != 0 || imports.rva != 0 || imports.size != 0 {
        return Err(unsupported(
            "AMD64 JIT requires an import-free freestanding console image",
        ));
    }
    // spec: EXEC-AMD64-26
    if let Some(tls) = image.tls().map_err(invalid_pe)? {
        let callbacks = image.tls_callbacks(&tls).map_err(invalid_pe)?;
        if !callbacks.is_empty() {
            return Err(unsupported("AMD64 JIT does not run TLS callbacks"));
        }
    }
    Ok(())
}

pub(super) fn new_jit() -> io::Result<RegisterJit> {
    RegisterJit::new().map_err(io::Error::other)
}

/// Execute one admitted native step, or the checked plain root return after
/// native execution. Unsupported forms decline instead of falling back.
pub(super) fn step(
    memory: &mut GuestAddressSpace,
    state: &mut ScalarState,
    jit: &mut RegisterJit,
    counts: &mut NativeCounts,
    root_rsp: u64,
) -> Result<ScalarStep, io::Error> {
    let prepared = memory
        .with_executable_bytes(state.rip, |bytes| {
            // spec: EXEC-AMD64-26
            if state.regs[4] == root_rsp && bytes.first() == Some(&0xc3) {
                return Ok(if counts.native_instructions == 0 {
                    Prepared::Declined
                } else {
                    Prepared::RootReturn
                });
            }
            jit.step_or_prepare_memory(state, bytes)
                .map(Prepared::Native)
                .map_err(io::Error::other)
        })
        .map_err(ScalarStepError::Fetch)
        .map_err(super::guest_error)??;

    match prepared {
        Prepared::Declined => Err(unsupported("AMD64 unsupported instruction")),
        Prepared::RootReturn => state.step(memory).map_err(super::guest_error),
        Prepared::Native(StepOutcome::Declined) => {
            Err(unsupported("AMD64 unsupported instruction"))
        }
        Prepared::Native(StepOutcome::Native) => {
            counts.native_instructions += 1;
            Ok(ScalarStep::Advanced)
        }
        Prepared::Native(StepOutcome::CheckedRead(read)) => {
            let returned = finish_read(memory, state, read, counts)?;
            Ok(if returned {
                ScalarStep::Returned
            } else {
                ScalarStep::Advanced
            })
        }
        Prepared::Native(StepOutcome::CheckedWrite(write)) => {
            write_guest(memory, write.address(), write.value(), write.width())?;
            write.commit(state);
            counts.checked_write_instructions += 1;
            Ok(ScalarStep::Advanced)
        }
        Prepared::Native(StepOutcome::CheckedModify(modify)) => {
            let value = read_guest(memory, modify.address(), modify.width())?;
            match jit
                .finish_modify(state, modify, value)
                .map_err(io::Error::other)?
            {
                Some(write) => {
                    write_guest(memory, write.address(), write.value(), write.width())?;
                    write.commit(state);
                    counts.checked_read_instructions += 1;
                    counts.checked_write_instructions += 1;
                }
                None => counts.checked_read_instructions += 1,
            }
            Ok(ScalarStep::Advanced)
        }
    }
}

enum Prepared {
    Declined,
    RootReturn,
    Native(StepOutcome),
}

fn finish_read(
    memory: &mut GuestAddressSpace,
    state: &mut ScalarState,
    mut read: adv_cpu::amd64_jit::PendingRead,
    counts: &mut NativeCounts,
) -> io::Result<bool> {
    loop {
        let value = read_guest(memory, read.address(), read.width())?;
        counts.checked_read_instructions += 1;
        match read.finish(state, value).map_err(super::guest_error)? {
            ReadFollow::Done => return Ok(false),
            ReadFollow::Read(next) => read = next,
            ReadFollow::Write(write) => {
                write_guest(memory, write.address(), write.value(), write.width())?;
                write.commit(state);
                counts.checked_write_instructions += 1;
                return Ok(false);
            }
        }
    }
}

fn read_guest(memory: &GuestAddressSpace, address: u64, width: usize) -> io::Result<u64> {
    let mut value = [0; 8];
    memory
        .read(address, &mut value[..width])
        .map_err(ScalarStepError::Read)
        .map_err(super::guest_error)?;
    Ok(u64::from_le_bytes(value))
}

fn write_guest(
    memory: &mut GuestAddressSpace,
    address: u64,
    value: u64,
    width: usize,
) -> io::Result<()> {
    memory
        .write(address, &value.to_le_bytes()[..width])
        .map_err(ScalarStepError::Write)
        .map_err(super::guest_error)
}
