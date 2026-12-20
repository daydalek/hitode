//! The CLI boundary for a freestanding AMD64 console image, before Wine setup.
use super::Options;
use adv_runtime::win64::{Amd64Source, ConsoleResult, ConsoleStop};
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, Seek, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

const RUNNING: &str = concat!(
    "{\"backend\":\"interpreter\",\"guest_arch\":\"amd64\",",
    "\"stop_reason\":\"running\",\"guest_exit_code\":null}\n"
);
const FAILED: &str = concat!(
    "{\"backend\":\"interpreter\",\"guest_arch\":\"amd64\",",
    "\"stop_reason\":\"failed\",\"guest_exit_code\":null}\n"
);

pub(super) fn run(options: &Options) -> Result<Option<u8>, String> {
    let Some(path) = options.exe.as_ref().filter(|_| options.program.is_none()) else {
        return Ok(None);
    };
    // Classification is not a Wine launch or a reason to block on a FIFO.
    // Runtime fstat and snapshots this same descriptor, without reopening it.
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    else {
        return Ok(None);
    };
    let Some(source) = Amd64Source::probe(file).map_err(|e| e.to_string())? else {
        return Ok(None);
    };

    let mut report = options
        .report
        .as_ref()
        .map(|path| Report::open(path, &source.metadata()?))
        .transpose()
        .map_err(|e| e.to_string())?;
    if let Some(report) = &mut report {
        // Clear any older guest status before a classified startup can fail.
        report.write(RUNNING).map_err(|e| e.to_string())?;
    }
    let result = run_console(options, source);
    if let Some(report) = &mut report {
        match &result {
            Ok(outcome) => report.write(&completed_report(*outcome)),
            Err(_) => report.write(FAILED),
        }
        .map_err(|e| e.to_string())?;
    }
    // Keep the full guest status in the report; the CLI status is eight bits.
    match result?.stop {
        ConsoleStop::GuestExit(code) => Ok(Some(code as u8)),
        ConsoleStop::TimeLimit => Err("AMD64 guest reached the time limit".into()),
        ConsoleStop::InstructionLimit => Err("AMD64 guest reached the instruction limit".into()),
    }
}

fn completed_report(outcome: ConsoleResult) -> String {
    let (reason, exit) = match outcome.stop {
        ConsoleStop::GuestExit(code) => ("guest_exit", code.to_string()),
        ConsoleStop::TimeLimit => ("time_limit", "null".into()),
        ConsoleStop::InstructionLimit => ("instruction_limit", "null".into()),
    };
    format!(
        concat!(
            "{{\"backend\":\"interpreter\",\"guest_arch\":\"amd64\",",
            "\"stop_reason\":\"{}\",\"guest_exit_code\":{},",
            "\"guest_entry\":{},\"instructions\":{}}}\n"
        ),
        reason, exit, outcome.entry, outcome.instructions
    )
}

fn run_console(options: &Options, source: Amd64Source) -> Result<ConsoleResult, String> {
    if let Some(option) = &options.win64_unsupported_option {
        return Err(format!(
            "AMD64 freestanding console does not support {option}"
        ));
    }
    if !options.headless || options.jit {
        return Err("AMD64 freestanding console requires --headless --backend interpreter".into());
    }
    let limit = options
        .seconds
        .map(Duration::try_from_secs_f64)
        .transpose()
        .map_err(|e| e.to_string())?
        .unwrap_or(Duration::from_secs(5));
    let image = source.snapshot().map_err(|e| e.to_string())?;
    image.run_console(limit).map_err(|e| e.to_string())
}

struct Report(File);

impl Report {
    fn open(path: &Path, source: &Metadata) -> io::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let target = file.metadata()?;
        if !target.is_file() || (target.dev(), target.ino()) == (source.dev(), source.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AMD64 report must be a separate regular file",
            ));
        }
        Ok(Self(file))
    }

    fn write(&mut self, contents: &str) -> io::Result<()> {
        self.0.set_len(0)?;
        self.0.rewind()?;
        self.0.write_all(contents.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: EXEC-AMD64-17
    #[test]
    fn budget_reports_have_no_guest_exit_and_keep_retired_count() {
        for (stop, reason, instructions) in [
            (ConsoleStop::TimeLimit, "time_limit", 0),
            (ConsoleStop::InstructionLimit, "instruction_limit", 3),
        ] {
            assert_eq!(
                completed_report(ConsoleResult {
                    stop,
                    instructions,
                    entry: 16
                }),
                format!(
                    concat!(
                        "{{\"backend\":\"interpreter\",\"guest_arch\":\"amd64\",",
                        "\"stop_reason\":\"{}\",\"guest_exit_code\":null,",
                        "\"guest_entry\":16,\"instructions\":{}}}\n"
                    ),
                    reason, instructions
                ),
            );
        }
    }
}
