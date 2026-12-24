//! Explicit, import-free AMD64 console path. It never starts a Windows loader
//! and refuses images whose TLS callbacks it does not run.

use super::{
    ConsoleResult, ConsoleStop, Executable, JitConsoleResult, PAGE, RETIRE_LIMIT, ROOT_RETURN,
    guest_error, invalid_pe, map_error, map_image_writable, memory_fault, protect_image,
    unsupported, validate_loader_directories,
};
use adv_cpu::{
    amd64::{GuestAddressSpace, Permissions, ScalarState, ScalarStep, ScalarStepError},
    amd64_jit::{ReadFollow, RegisterJit, StepOutcome},
};
use adv_pe::{Pe64Image, dir};
use std::{
    io,
    time::{Duration, Instant},
};

pub(super) fn run(executable: &Executable, limit: Duration) -> io::Result<JitConsoleResult> {
    let started = Instant::now();
    let layout = executable.console_layout()?;
    require_freestanding(&layout.image)?;
    let image_base = layout.image.headers().image_base;
    let stack_size = layout.stack.end - layout.stack.start;
    let stack_reserve = layout.stack.end - layout.stack_reserve_low;
    let max_pages = (u64::from(layout.image.mapped_size()) + stack_reserve) / PAGE;
    let mut memory = GuestAddressSpace::new(max_pages as usize);
    let mut committed_low = layout.stack.start;
    let writable = Permissions {
        read: true,
        write: true,
        execute: false,
    };
    map_image_writable(&mut memory, &layout.image, image_base, writable)?;
    protect_image(&mut memory, &layout.image, image_base)?;
    memory
        .map_zeroed(layout.stack.start, stack_size, writable)
        .map_err(map_error)?;
    memory
        .write(layout.rsp, &ROOT_RETURN.to_le_bytes())
        .map_err(map_error)?;

    let mut state = ScalarState::new(layout.entry);
    state.regs[4] = layout.rsp;
    let mut jit = None;
    let mut native_instructions = 0;
    let mut checked_read_instructions = 0;
    let mut checked_write_instructions = 0;
    let finish = |stop,
                  instructions,
                  native_instructions,
                  checked_read_instructions,
                  checked_write_instructions| JitConsoleResult {
        outcome: ConsoleResult {
            stop,
            instructions,
            entry: layout.entry,
        },
        native_instructions,
        checked_read_instructions,
        checked_write_instructions,
    };

    // spec: EXEC-AMD64-26
    for retired in 0..RETIRE_LIMIT {
        if started.elapsed() >= limit {
            return Ok(finish(
                ConsoleStop::TimeLimit,
                retired,
                native_instructions,
                checked_read_instructions,
                checked_write_instructions,
            ));
        }

        let previous_rsp = state.regs[4];
        let step = memory
            .with_executable_bytes(state.rip, |bytes| {
                // This is the only interpreter step; it cannot run before a native leaf.
                if state.regs[4] == layout.rsp && bytes.first() == Some(&0xc3) {
                    return Ok((native_instructions == 0).then_some(StepOutcome::Declined));
                }
                let native = match &mut jit {
                    Some(native) => native,
                    None => jit.insert(RegisterJit::new().map_err(io::Error::other)?),
                };
                native
                    .step_or_prepare_memory(&mut state, bytes)
                    .map(Some)
                    .map_err(io::Error::other)
            })
            .map_err(|error| memory_fault(ScalarStepError::Fetch(error)))??;

        match step {
            Some(StepOutcome::Declined) => {
                return Err(unsupported("AMD64 unsupported instruction"));
            }
            Some(StepOutcome::Native) => native_instructions += 1,
            Some(StepOutcome::CheckedRead(read)) => {
                let (reads, writes) = finish_read(&mut memory, &mut state, read)?;
                checked_read_instructions += reads;
                checked_write_instructions += writes;
            }
            Some(StepOutcome::CheckedWrite(write)) => {
                write_guest(&mut memory, write.address(), write.value(), write.width())?;
                write.commit(&mut state);
                checked_write_instructions += 1;
            }
            Some(StepOutcome::CheckedModify(modify)) => {
                let value = read_guest(&memory, modify.address(), modify.width())?;
                let native = jit.as_mut().ok_or_else(|| {
                    unsupported("AMD64 JIT memory step ran before the translator started")
                })?;
                match native
                    .finish_modify(&mut state, modify, value)
                    .map_err(io::Error::other)?
                {
                    Some(write) => {
                        write_guest(&mut memory, write.address(), write.value(), write.width())?;
                        write.commit(&mut state);
                        checked_read_instructions += 1;
                        checked_write_instructions += 1;
                    }
                    None => checked_read_instructions += 1,
                }
            }
            None => {
                let step = state.step(&mut memory).map_err(guest_error)?;
                if step != ScalarStep::Returned
                    || state.rip != ROOT_RETURN
                    || state.regs[4] != layout.rsp + 8
                {
                    return Err(unsupported(
                        "AMD64 JIT did not return from the console entry",
                    ));
                }
                return Ok(finish(
                    ConsoleStop::GuestExit(state.regs[0] as u32),
                    retired + 1,
                    native_instructions,
                    checked_read_instructions,
                    checked_write_instructions,
                ));
            }
        }
        commit_adjacent_stack_page(
            &mut memory,
            previous_rsp,
            state.regs[4],
            &mut committed_low,
            layout.stack.end,
            layout.stack_reserve_low,
            writable,
        )?;
    }
    Ok(finish(
        ConsoleStop::InstructionLimit,
        RETIRE_LIMIT,
        native_instructions,
        checked_read_instructions,
        checked_write_instructions,
    ))
}

fn finish_read(
    memory: &mut GuestAddressSpace,
    state: &mut ScalarState,
    mut read: adv_cpu::amd64_jit::PendingRead,
) -> io::Result<(u64, u64)> {
    let mut reads = 0;
    let mut writes = 0;
    loop {
        let value = read_guest(memory, read.address(), read.width())?;
        reads += 1;
        match read.finish(state, value).map_err(guest_error)? {
            ReadFollow::Done => return Ok((reads, writes)),
            ReadFollow::Read(next) => read = next,
            ReadFollow::Write(write) => {
                write_guest(memory, write.address(), write.value(), write.width())?;
                write.commit(state);
                writes += 1;
                return Ok((reads, writes));
            }
        }
    }
}

fn read_guest(memory: &GuestAddressSpace, address: u64, width: usize) -> io::Result<u64> {
    let mut value = [0; 8];
    memory
        .read(address, &mut value[..width])
        .map_err(ScalarStepError::Read)
        .map_err(guest_error)?;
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
        .map_err(guest_error)
}

fn commit_adjacent_stack_page(
    memory: &mut GuestAddressSpace,
    previous_rsp: u64,
    rsp: u64,
    committed_low: &mut u64,
    stack_end: u64,
    stack_reserve_low: u64,
    writable: Permissions,
) -> io::Result<()> {
    // spec: EXEC-AMD64-18
    if rsp < *committed_low
        && (*committed_low..stack_end).contains(&previous_rsp)
        && let Some(adjacent) = committed_low.checked_sub(PAGE)
        && rsp >= adjacent
        && adjacent >= stack_reserve_low
    {
        memory
            .map_zeroed(adjacent, PAGE, writable)
            .map_err(runtime_error)?;
        *committed_low = adjacent;
    }
    Ok(())
}

fn require_freestanding(image: &Pe64Image<'_>) -> io::Result<()> {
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
