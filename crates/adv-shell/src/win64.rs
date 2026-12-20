//! The CLI boundary for a freestanding AMD64 console image, before Wine setup.
use super::Options;
use adv_runtime::win64::{Amd64Source, ConsoleExit};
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
            Ok(exit) => report.write(&format!(
                concat!(
                    "{{\"backend\":\"interpreter\",\"guest_arch\":\"amd64\",",
                    "\"stop_reason\":\"guest_exit\",\"guest_exit_code\":{},",
                    "\"guest_entry\":{},\"instructions\":{}}}\n"
                ),
                exit.code, exit.entry, exit.instructions
            )),
            Err(_) => report.write(FAILED),
        }
        .map_err(|e| e.to_string())?;
    }
    // Keep the full guest status in the report; the CLI status is eight bits.
    result.map(|exit| Some(exit.code as u8))
}

fn run_console(options: &Options, source: Amd64Source) -> Result<ConsoleExit, String> {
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
