//! Preferred-address image, app-local DLL binding, minimal builtin
//! `kernel32.dll` thunks and initial stack geometry for an AMD64 guest.

#[path = "win64_kernel32.rs"]
mod kernel32;

use adv_cpu::amd64::{GuestAddressSpace, PAGE_SIZE, Permissions, ScalarState, ScalarStep};
use adv_pe::{Export, ExportTarget, ImportName, Pe64Headers, Pe64Image, dir, scn};
use kernel32::{Kernel32Host, Thunk, ThunkTable};
use std::{
    collections::HashMap,
    fs::{self, File, Metadata},
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
    path::Path,
    time::{Duration, Instant},
};

#[cfg(all(
    target_arch = "aarch64",
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )
))]
mod jit_console;

const PAGE: u64 = PAGE_SIZE as u64;
const ALLOC_GRANULARITY: u64 = 0x10000;
const IMAGE_LIMIT: u64 = 128 << 20;
const STACK_LIMIT: u64 = 16 << 20;
const MAX_MODULES: usize = 64;
const USER_END: u64 = 1 << 47;
const STACK_TOP: u64 = USER_END - PAGE;
const ENTRY_FRAME: u64 = 8 + 32; // Return address and four home slots.
const ROOT_RETURN: u64 = USER_END - 8; // Above the stack, never mapped.
const RETIRE_LIMIT: u64 = 1_000_000;

/// Owned file bytes for a candidate AMD64 executable. The pathname is not
/// opened again after probing; only this snapshot supplies layout and data.
pub struct Executable(Box<[u8]>);

/// An open regular file whose machine header was classified as AMD64.
/// Classification and snapshot errors are separate so callers can report
/// AMD64 setup failure without claiming that an ordinary Win32 file ran.
pub struct Amd64Source(File);

impl Amd64Source {
    pub fn probe(mut file: File) -> io::Result<Option<Self>> {
        if !file.metadata()?.is_file() || !is_amd64(&mut file)? {
            return Ok(None);
        }
        Ok(Some(Self(file)))
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        self.0.metadata()
    }

    pub fn snapshot(self) -> io::Result<Executable> {
        if self.metadata()?.len() > IMAGE_LIMIT {
            return Err(unsupported("AMD64 executable exceeds the file limit"));
        }
        Executable::snapshot(self.0)
    }
}

/// Preferred guest mappings and the frame a caller would create for the entry
/// point. This is layout information, not a completed Windows process.
pub struct ConsoleLayout<'a> {
    pub image: Pe64Image<'a>,
    pub entry: u64,
    /// Initially committed guest stack range, with unmapped reserve below it.
    pub stack: Range<u64>,
    stack_reserve_low: u64,
    pub rsp: u64,
}

/// Distinguishes a guest return from exhaustion of a host execution budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleStop {
    GuestExit(u32),
    TimeLimit,
    InstructionLimit,
}

/// Outcome of the bounded guest entry with the number of retired instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleResult {
    pub stop: ConsoleStop,
    pub instructions: u64,
    pub entry: u64,
}

/// Outcome of the explicitly selected native console, not the interpreter ABI.
pub struct JitConsoleResult {
    pub outcome: ConsoleResult,
    pub native_instructions: u64,
}

impl Executable {
    /// The narrow native console has no import or Windows loader path.
    #[cfg(all(
        target_arch = "aarch64",
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        )
    ))]
    pub fn run_jit_console(&self, limit: Duration) -> io::Result<JitConsoleResult> {
        jit_console::run(self, limit)
    }

    #[cfg(not(all(
        target_arch = "aarch64",
        any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        )
    )))]
    pub fn run_jit_console(&self, _limit: Duration) -> io::Result<JitConsoleResult> {
        Err(unsupported(
            "AMD64 console JIT requires a supported AArch64 host",
        ))
    }

    /// A short machine probe keeps non-AMD64 inputs on the existing loader path
    /// without reading their entire file. The complete owned bytes are parsed
    /// again before use, independently of the probe.
    pub fn read_amd64(file: File) -> io::Result<Option<Self>> {
        Amd64Source::probe(file)?
            .map(Amd64Source::snapshot)
            .transpose()
    }

    #[cfg(test)]
    fn read_candidate(mut file: impl Read + Seek) -> io::Result<Option<Self>> {
        if is_amd64(&mut file)? {
            Ok(Some(Self::snapshot(file)?))
        } else {
            Ok(None)
        }
    }

    fn snapshot(mut file: impl Read + Seek) -> io::Result<Self> {
        file.rewind()?;
        let mut bytes = Vec::new();
        file.take(IMAGE_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > IMAGE_LIMIT {
            return Err(unsupported("AMD64 executable exceeds the file limit"));
        }
        Ok(Self(bytes.into_boxed_slice()))
    }

    /// Run a console image at its preferred address with a bounded private
    /// guest stack and no external DLL search directory.
    pub fn run_console(&self, limit: Duration) -> io::Result<ConsoleResult> {
        self.run_console_in(limit, None)
    }

    /// Run a console image, resolving single-file app-local AMD64 DLL imports
    /// from `search_dir` when present. This path implements no Wine or NT calls.
    pub fn run_console_in(
        &self,
        limit: Duration,
        search_dir: Option<&Path>,
    ) -> io::Result<ConsoleResult> {
        self.run_console_with_loader(limit, RETIRE_LIMIT, |name| match search_dir {
            Some(dir) => read_app_local_dll(dir, name),
            None => Ok(None),
        })
    }

    #[cfg(test)]
    fn run_console_with_retire_limit(
        &self,
        limit: Duration,
        retire_limit: u64,
    ) -> io::Result<ConsoleResult> {
        self.run_console_with_loader(limit, retire_limit, |_| Ok(None))
    }

    fn run_console_with_loader(
        &self,
        limit: Duration,
        retire_limit: u64,
        mut load_dll: impl FnMut(&str) -> io::Result<Option<Executable>>,
    ) -> io::Result<ConsoleResult> {
        let started = Instant::now();
        let layout = self.console_layout()?;
        let headers = layout.image.headers();
        validate_loader_directories(headers)?;

        let stack_guard = layout.stack_reserve_low - PAGE;
        let peb_base = stack_guard - PAGE;
        let teb_base = peb_base - PAGE;
        let thunk_base = teb_base - PAGE;
        let module_limit = thunk_base - PAGE;
        let exe_base = headers.image_base;
        let exe_size = u64::from(layout.image.mapped_size());
        let mut occupied = Vec::new();
        occupied.push(exe_base..exe_base + exe_size);
        let mut total_image_bytes = exe_size;

        let mut dll_bytes: Vec<Executable> = Vec::new();
        let mut dll_bases: Vec<u64> = Vec::new();
        let mut by_name: HashMap<String, usize> = HashMap::new();
        let mut pending: Vec<String> = Vec::new();
        for module in layout.image.imports().map_err(invalid_pe)? {
            pending.push(module.dll);
        }

        let mut builtin_kernel32 = false;
        let mut cursor = 0;
        while cursor < pending.len() {
            let dll_name = pending[cursor].clone();
            cursor += 1;
            validate_dll_name(&dll_name)?;
            let key = dll_name.to_ascii_lowercase();
            if by_name.contains_key(&key) || (builtin_kernel32 && key == "kernel32.dll") {
                continue;
            }
            if by_name.len() >= MAX_MODULES {
                return Err(unsupported("AMD64 image exceeds the module limit"));
            }
            let Some(dll_exe) = load_dll(&dll_name)? else {
                if key == "kernel32.dll" {
                    builtin_kernel32 = true;
                    continue;
                }
                return Err(unsupported(
                    "AMD64 console image requires Windows loader services",
                ));
            };
            let dll_image = Pe64Image::parse(&dll_exe.0).map_err(invalid_pe)?;
            let dll_headers = dll_image.headers();
            if !dll_image.is_dll() {
                return Err(unsupported("AMD64 imported module is not a DLL"));
            }
            if dll_headers.entry_rva != 0 {
                return Err(unsupported("AMD64 DLL entry points are not supported"));
            }
            validate_loader_directories(dll_headers)?;
            validate_page_aligned_regions(&dll_image)?;
            let dll_size = u64::from(dll_image.mapped_size());
            total_image_bytes = total_image_bytes
                .checked_add(dll_size)
                .filter(|&total| total <= IMAGE_LIMIT)
                .ok_or_else(|| unsupported("AMD64 loaded images exceed the memory limit"))?;
            let base =
                allocate_module_base(dll_headers.image_base, dll_size, module_limit, &occupied)?;
            if base != dll_headers.image_base {
                // Verify relocations up front before mapping.
                let _ = dll_image.relocations_for(base).map_err(invalid_pe)?;
            }
            for import_module in dll_image.imports().map_err(invalid_pe)? {
                pending.push(import_module.dll);
            }
            occupied.push(base..base + dll_size);
            let index = dll_bytes.len();
            by_name.insert(key, index);
            dll_bytes.push(dll_exe);
            dll_bases.push(base);
        }

        let dll_images: Vec<Pe64Image<'_>> = dll_bytes
            .iter()
            .map(|exe| Pe64Image::parse(&exe.0).map_err(invalid_pe))
            .collect::<io::Result<_>>()?;
        let dll_exports: Vec<Vec<Export>> = dll_images
            .iter()
            .map(|image| image.exports().map_err(invalid_pe))
            .collect::<io::Result<_>>()?;

        let mut memory = GuestAddressSpace::new(((IMAGE_LIMIT + STACK_LIMIT) / PAGE) as usize);
        let map_write = Permissions {
            read: true,
            write: true,
            execute: false,
        };

        // Map all modules writable first, apply DIR64 relocations, patch all
        // IAT slots, and then apply final section permissions.
        map_image_writable(&mut memory, &layout.image, exe_base, map_write)?;
        for (image, &base) in dll_images.iter().zip(&dll_bases) {
            map_image_writable(&mut memory, image, base, map_write)?;
            if base != image.headers().image_base {
                for fixup in image.relocations_for(base).map_err(invalid_pe)? {
                    memory
                        .write(base + u64::from(fixup.rva), &fixup.value.to_le_bytes())
                        .map_err(runtime_error)?;
                }
            }
        }

        let mut thunks = ThunkTable::new(thunk_base);
        bind_imports(
            &mut memory,
            &layout.image,
            exe_base,
            &by_name,
            &dll_bases,
            &dll_exports,
            &mut thunks,
        )?;
        for (image, &base) in dll_images.iter().zip(&dll_bases) {
            bind_imports(
                &mut memory,
                image,
                base,
                &by_name,
                &dll_bases,
                &dll_exports,
                &mut thunks,
            )?;
        }

        protect_image(&mut memory, &layout.image, exe_base)?;
        for (image, &base) in dll_images.iter().zip(&dll_bases) {
            protect_image(&mut memory, image, base)?;
        }

        memory
            .map_zeroed(
                layout.stack.start,
                layout.stack.end - layout.stack.start,
                map_write,
            )
            .map_err(runtime_error)?;
        memory
            .write(layout.rsp, &ROOT_RETURN.to_le_bytes())
            .map_err(runtime_error)?;
        // Map minimal Win64 TEB and PEB pages below the stack guard.
        memory
            .map_zeroed(teb_base, 2 * PAGE, map_write)
            .map_err(runtime_error)?;
        let mut committed_low = layout.stack.start;
        init_teb_peb(
            &mut memory,
            teb_base,
            peb_base,
            exe_base,
            layout.stack.end,
            committed_low,
        )?;

        let loaded_modules: Vec<(String, u64)> = by_name
            .iter()
            .map(|(name, &index)| (name.clone(), dll_bases[index]))
            .collect();
        let mut k32 = Kernel32Host::new(
            exe_base,
            teb_base,
            module_limit,
            loaded_modules,
            occupied,
            total_image_bytes,
            started,
        );

        let mut state = ScalarState::new(layout.entry);
        const RSP: usize = 4;
        state.regs[RSP] = layout.rsp;
        state.gs_base = teb_base;

        let finish = |stop, instructions| {
            Ok(ConsoleResult {
                stop,
                instructions,
                entry: layout.entry,
            })
        };
        for instructions in 1..=retire_limit {
            if started.elapsed() >= limit {
                return finish(ConsoleStop::TimeLimit, instructions - 1);
            }
            let previous_rsp = state.regs[RSP];
            let step = state.step(&mut memory).map_err(runtime_error)?;
            if state.rip == ROOT_RETURN {
                if step != ScalarStep::Returned || state.regs[RSP] != layout.rsp + 8 {
                    return Err(unsupported(
                        "AMD64 guest did not return from its root entry",
                    ));
                }
                return finish(ConsoleStop::GuestExit(state.regs[0] as u32), instructions);
            }
            if let Some(thunk) = thunks.lookup(state.rip) {
                if let Some(exit_code) = k32.dispatch(thunk, &mut state, &mut memory)? {
                    return finish(ConsoleStop::GuestExit(exit_code), instructions);
                }
                continue;
            }
            // A completed stack-pointer decrement may open one reserved page.
            // Existing data accesses are never retried to grow the stack.
            let rsp = state.regs[RSP];
            if rsp < committed_low
                && (committed_low..layout.stack.end).contains(&previous_rsp)
                && let Some(adjacent) = committed_low.checked_sub(PAGE)
                && rsp >= adjacent
                && adjacent >= layout.stack_reserve_low
            {
                memory
                    .map_zeroed(adjacent, PAGE, map_write)
                    .map_err(runtime_error)?;
                committed_low = adjacent;
                memory
                    .write(teb_base + 0x10, &committed_low.to_le_bytes())
                    .map_err(runtime_error)?;
            }
        }
        finish(ConsoleStop::InstructionLimit, retire_limit)
    }

    /// Validate layout for the bounded console startup path. The caller must
    /// separately initialize Windows services or refuse unhandled loader features.
    pub fn console_layout(&self) -> io::Result<ConsoleLayout<'_>> {
        let image = Pe64Image::parse(&self.0).map_err(invalid_pe)?;
        let h = image.headers();
        // IMAGE_FILE_EXECUTABLE_IMAGE and IMAGE_SUBSYSTEM_WINDOWS_CUI.
        if image.is_dll() || h.characteristics & 2 == 0 || h.subsystem != 3 {
            return Err(unsupported("AMD64 console executable required"));
        }
        let commit = stack_size(h.stack_commit)?;
        let reserve = stack_size(h.stack_reserve)?;
        if commit > reserve {
            return Err(unsupported("AMD64 stack commit exceeds its reserve"));
        }
        let stack_reserve_low = STACK_TOP - reserve;
        let module_limit = stack_reserve_low - 5 * PAGE;
        let base = h.image_base;
        let size = u64::from(image.mapped_size());
        if base < PAGE
            || !base.is_multiple_of(PAGE)
            || size > IMAGE_LIMIT
            || base.checked_add(size).is_none_or(|end| end > module_limit)
        {
            return Err(unsupported("AMD64 preferred image range cannot be mapped"));
        }

        validate_page_aligned_regions(&image)?;
        if !image.regions().iter().any(|r| {
            r.characteristics & scn::MEM_EXECUTE != 0
                && h.entry_rva >= r.rva
                && h.entry_rva - r.rva < r.virtual_size
        }) {
            return Err(unsupported("AMD64 entry is not executable"));
        }

        Ok(ConsoleLayout {
            entry: base + u64::from(h.entry_rva),
            image,
            stack: STACK_TOP - commit..STACK_TOP,
            stack_reserve_low,
            rsp: STACK_TOP - ENTRY_FRAME,
        })
    }
}

fn validate_loader_directories(headers: &Pe64Headers) -> io::Result<()> {
    // Import RVAs can carry real entries even when their advisory size is
    // zero. Reject one-sided import directories and unsupported loader tables.
    let imports = headers.dirs[dir::IMPORT];
    const CLR: usize = 14;
    if (imports.rva == 0) != (imports.size == 0)
        || [
            dir::TLS,
            dir::LOAD_CONFIG,
            dir::BOUND_IMPORT,
            dir::DELAY_IMPORT,
            CLR,
        ]
        .iter()
        .any(|&i| {
            let directory = headers.dirs[i];
            directory.rva != 0 || directory.size != 0
        })
    {
        return Err(unsupported(
            "AMD64 console image requires Windows loader services",
        ));
    }
    Ok(())
}

fn validate_page_aligned_regions(image: &Pe64Image<'_>) -> io::Result<()> {
    if image.regions().iter().any(|r| {
        !u64::from(r.rva).is_multiple_of(PAGE) || !u64::from(r.virtual_size).is_multiple_of(PAGE)
    }) {
        return Err(unsupported("AMD64 image regions must be page-aligned"));
    }
    Ok(())
}

fn validate_dll_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.bytes().any(|b| matches!(b, b'/' | b'\\' | b':' | 0))
    {
        return Err(unsupported("AMD64 import name must be a single file name"));
    }
    Ok(())
}

fn read_app_local_dll(dir: &Path, name: &str) -> io::Result<Option<Executable>> {
    validate_dll_name(name)?;
    let exact = dir.join(name);
    let candidate = match fs::metadata(&exact) {
        Ok(meta) if meta.is_file() => Some(exact),
        Ok(_) => return Err(unsupported("AMD64 imported DLL must be a regular file")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut found = None;
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let file_name = entry.file_name();
                if file_name
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(name))
                {
                    if !entry.metadata()?.is_file() {
                        return Err(unsupported("AMD64 imported DLL must be a regular file"));
                    }
                    found = Some(entry.path());
                    break;
                }
            }
            found
        }
        Err(err) => return Err(err),
    };
    let Some(path) = candidate else {
        return Ok(None);
    };
    let file = File::open(path)?;
    let Some(source) = Amd64Source::probe(file)? else {
        return Err(unsupported("AMD64 imported module is not an AMD64 PE"));
    };
    Ok(Some(source.snapshot()?))
}

fn overlaps(occupied: &[Range<u64>], range: &Range<u64>) -> bool {
    occupied
        .iter()
        .any(|used| range.start < used.end && used.start < range.end)
}

fn allocate_module_base(
    preferred: u64,
    size: u64,
    stack_guard: u64,
    occupied: &[Range<u64>],
) -> io::Result<u64> {
    if preferred >= PAGE
        && preferred.is_multiple_of(PAGE)
        && preferred
            .checked_add(size)
            .is_some_and(|end| end <= stack_guard)
        && !overlaps(occupied, &(preferred..preferred + size))
    {
        return Ok(preferred);
    }
    let start = preferred
        .max(ALLOC_GRANULARITY)
        .checked_next_multiple_of(ALLOC_GRANULARITY)
        .unwrap_or(ALLOC_GRANULARITY);
    for initial in [start, ALLOC_GRANULARITY] {
        let mut candidate = initial;
        while let Some(end) = candidate.checked_add(size) {
            if end > stack_guard {
                break;
            }
            if let Some(conflict) = occupied
                .iter()
                .find(|used| candidate < used.end && used.start < end)
            {
                let Some(next) = conflict.end.checked_next_multiple_of(ALLOC_GRANULARITY) else {
                    break;
                };
                if next <= candidate {
                    break;
                }
                candidate = next;
            } else {
                return Ok(candidate);
            }
        }
    }
    Err(unsupported("AMD64 module address space exhausted"))
}

fn map_image_writable(
    memory: &mut GuestAddressSpace,
    image: &Pe64Image<'_>,
    base: u64,
    map_write: Permissions,
) -> io::Result<()> {
    for region in image.regions() {
        let address = base + u64::from(region.rva);
        let size = u64::from(region.virtual_size);
        memory
            .map_zeroed(address, size, map_write)
            .map_err(runtime_error)?;
        memory.write(address, region.data).map_err(runtime_error)?;
    }
    Ok(())
}

fn protect_image(
    memory: &mut GuestAddressSpace,
    image: &Pe64Image<'_>,
    base: u64,
) -> io::Result<()> {
    for region in image.regions() {
        let address = base + u64::from(region.rva);
        let size = u64::from(region.virtual_size);
        memory
            .protect(
                address,
                size,
                Permissions {
                    read: region.characteristics & scn::MEM_READ != 0,
                    write: region.characteristics & scn::MEM_WRITE != 0,
                    execute: region.characteristics & scn::MEM_EXECUTE != 0,
                },
            )
            .map_err(runtime_error)?;
    }
    Ok(())
}

fn bind_imports(
    memory: &mut GuestAddressSpace,
    image: &Pe64Image<'_>,
    module_base: u64,
    by_name: &HashMap<String, usize>,
    dll_bases: &[u64],
    dll_exports: &[Vec<Export>],
    thunks: &mut ThunkTable,
) -> io::Result<()> {
    for import_module in image.imports().map_err(invalid_pe)? {
        let key = import_module.dll.to_ascii_lowercase();
        if let Some(&dll_index) = by_name.get(&key) {
            let dll_base = dll_bases[dll_index];
            let exports = &dll_exports[dll_index];
            for import in import_module.imports {
                let export = match &import.name {
                    ImportName::Name { name, .. } => exports
                        .iter()
                        .find(|entry| entry.name.as_deref() == Some(name.as_str())),
                    ImportName::Ordinal(ordinal) => {
                        exports.iter().find(|entry| entry.ordinal == *ordinal)
                    }
                }
                .ok_or_else(|| unsupported("AMD64 imported symbol not found"))?;
                let target_va = match &export.target {
                    ExportTarget::Rva(rva) => dll_base + u64::from(*rva),
                    ExportTarget::Forwarder(_) => {
                        return Err(unsupported("AMD64 forwarded exports are not supported"));
                    }
                };
                memory
                    .write(
                        module_base + u64::from(import.iat_rva),
                        &target_va.to_le_bytes(),
                    )
                    .map_err(runtime_error)?;
            }
        } else if key == "kernel32.dll" {
            for import in import_module.imports {
                let thunk = match &import.name {
                    ImportName::Name { name, .. } => {
                        Thunk::resolve(&key, name).ok_or_else(|| {
                            unsupported("AMD64 imported kernel32 symbol is not supported")
                        })?
                    }
                    ImportName::Ordinal(_) => {
                        return Err(unsupported(
                            "AMD64 builtin kernel32 ordinal imports are not supported",
                        ));
                    }
                };
                let target_va = thunks.register(thunk)?;
                memory
                    .write(
                        module_base + u64::from(import.iat_rva),
                        &target_va.to_le_bytes(),
                    )
                    .map_err(runtime_error)?;
            }
        } else {
            return Err(unsupported("AMD64 imported DLL not loaded"));
        }
    }
    Ok(())
}

fn init_teb_peb(
    memory: &mut GuestAddressSpace,
    teb_base: u64,
    peb_base: u64,
    image_base: u64,
    stack_base: u64,
    stack_limit: u64,
) -> io::Result<()> {
    for (offset, value) in [
        (0x00u64, u64::MAX), // NT_TIB64.ExceptionList
        (0x08, stack_base),  // NT_TIB64.StackBase
        (0x10, stack_limit), // NT_TIB64.StackLimit
        (0x30, teb_base),    // NT_TIB64.Self
        (0x40, 1),           // ClientId.UniqueProcess
        (0x48, 1),           // ClientId.UniqueThread
        (0x60, peb_base),    // TEB64.ProcessEnvironmentBlock
    ] {
        memory
            .write(teb_base + offset, &value.to_le_bytes())
            .map_err(runtime_error)?;
    }
    // PEB64.ImageBaseAddress
    memory
        .write(peb_base + 0x10, &image_base.to_le_bytes())
        .map_err(runtime_error)?;
    Ok(())
}

fn is_amd64(file: &mut (impl Read + Seek)) -> io::Result<bool> {
    file.rewind()?;
    let mut dos = [0; 64];
    if !prefix(file, &mut dos)? || &dos[..2] != b"MZ" {
        return Ok(false);
    }
    let nt = u32::from_le_bytes(dos[0x3c..].try_into().unwrap());
    file.seek(SeekFrom::Start(u64::from(nt)))?;
    let mut coff = [0; 6];
    Ok(prefix(file, &mut coff)? && &coff == b"PE\0\0\x64\x86")
}

fn prefix(file: &mut impl Read, bytes: &mut [u8]) -> io::Result<bool> {
    match file.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

fn stack_size(bytes: u64) -> io::Result<u64> {
    bytes
        .max(PAGE)
        .checked_next_multiple_of(PAGE)
        .filter(|size| *size <= STACK_LIMIT)
        .ok_or_else(|| unsupported("AMD64 stack exceeds its limit"))
}

fn invalid_pe(error: adv_pe::PeError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn runtime_error(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("AMD64 guest: {error:?}"))
}

fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const BASE: u64 = 0x140000000;
    const OPTIONAL: usize = 0x98;
    const SECTION: usize = OPTIONAL + 0xf0;

    fn put(v: &mut [u8], offset: usize, data: &[u8]) {
        v[offset..offset + data.len()].copy_from_slice(data);
    }

    fn console_image() -> Vec<u8> {
        let mut v = vec![0; 0x400];
        put(&mut v, 0, b"MZ");
        put(&mut v, 0x3c, &0x80u32.to_le_bytes());
        put(&mut v, 0x80, b"PE\0\0\x64\x86\x01\0");
        put(&mut v, 0x94, b"\xf0\0\x22\0");
        put(&mut v, OPTIONAL, &0x20bu16.to_le_bytes());
        put(&mut v, OPTIONAL + 16, &0x1000u32.to_le_bytes());
        put(&mut v, OPTIONAL + 24, &BASE.to_le_bytes());
        for (offset, value) in [(32, 0x1000u32), (36, 0x200), (56, 0x2000), (60, 0x200)] {
            put(&mut v, OPTIONAL + offset, &value.to_le_bytes());
        }
        put(&mut v, OPTIONAL + 68, &3u16.to_le_bytes());
        put(&mut v, OPTIONAL + 72, &0x8000u64.to_le_bytes());
        put(&mut v, OPTIONAL + 80, &0x1000u64.to_le_bytes());
        put(&mut v, SECTION, b".text\0\0\0");
        for (offset, value) in [
            (8, 1u32),
            (12, 0x1000),
            (16, 0x200),
            (20, 0x200),
            (36, scn::MEM_READ | scn::MEM_EXECUTE),
        ] {
            put(&mut v, SECTION + offset, &value.to_le_bytes());
        }
        v[0x200] = 0xc3;
        v
    }

    #[test]
    fn candidate_uses_owned_bytes_and_high_guest_entry() {
        let mut file = console_image();
        let snapshot = Executable::read_candidate(Cursor::new(&file))
            .unwrap()
            .unwrap();
        file[0x200] = 0xcc;
        let layout = snapshot.console_layout().unwrap();
        assert_eq!(layout.entry, BASE + 0x1000);
        assert_eq!(layout.rsp % 16, 8);
        assert_eq!(layout.stack.end - layout.rsp, ENTRY_FRAME);
        assert_eq!(layout.stack.end - layout.stack.start, PAGE);
        let mut instruction = [0];
        layout.image.read(0x1000, &mut instruction).unwrap();
        assert_eq!(instruction, [0xc3]);
    }

    #[test]
    fn probe_keeps_i386_on_its_existing_path() {
        let mut file = console_image();
        put(&mut file, 0x84, &0x14cu16.to_le_bytes());
        assert!(
            Executable::read_candidate(Cursor::new(&file))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn malformed_amd64_never_gets_a_console_layout() {
        let mut file = console_image();
        put(&mut file, OPTIONAL, &0x10bu16.to_le_bytes());
        let snapshot = Executable::read_candidate(Cursor::new(&file))
            .unwrap()
            .unwrap();
        assert!(snapshot.console_layout().is_err());
    }

    #[test]
    fn refuses_unmapped_entry_and_invalid_stack() {
        for (offset, patch) in [
            (OPTIONAL + 16, 4u32.to_le_bytes().to_vec()),
            (OPTIONAL + 80, 0x9000u64.to_le_bytes().to_vec()),
            (OPTIONAL + 24, (STACK_TOP - PAGE).to_le_bytes().to_vec()),
        ] {
            let mut file = console_image();
            put(&mut file, offset, &patch);
            let snapshot = Executable::read_candidate(Cursor::new(&file))
                .unwrap()
                .unwrap();
            assert!(snapshot.console_layout().is_err(), "field at {offset:#x}");
        }
    }

    #[test]
    fn console_result_is_a_completed_guest_return() {
        let mut file = console_image();
        put(&mut file, 0x200, &[0xb8, 0x49, 0, 0, 0, 0xc3]); // mov eax, 73; ret
        let exe = Executable::read_candidate(Cursor::new(&file))
            .unwrap()
            .unwrap();
        let exit = exe
            .run_console_with_retire_limit(Duration::from_secs(1), 2)
            .unwrap();
        assert_eq!(
            exit,
            ConsoleResult {
                stop: ConsoleStop::GuestExit(73),
                instructions: 2,
                entry: BASE + 0x1000
            }
        );
    }

    // spec: EXEC-AMD64-17
    #[test]
    fn bounded_console_reports_only_completed_instructions_at_each_limit() {
        let mut file = console_image();
        // mov eax, 4; sub eax, 1; jne to sub; ret
        put(
            &mut file,
            0x200,
            &[0xb8, 4, 0, 0, 0, 0x83, 0xe8, 1, 0x75, 0xfb, 0xc3],
        );
        let exe = Executable::read_candidate(Cursor::new(&file))
            .unwrap()
            .unwrap();
        for (duration, stop, instructions) in [
            (Duration::ZERO, ConsoleStop::TimeLimit, 0),
            (Duration::MAX, ConsoleStop::InstructionLimit, 3),
        ] {
            assert_eq!(
                exe.run_console_with_retire_limit(duration, 3).unwrap(),
                ConsoleResult {
                    stop,
                    instructions,
                    entry: BASE + 0x1000
                },
            );
        }
    }

    // spec: EXEC-AMD64-18
    #[test]
    fn completed_stack_decrement_commits_one_reserved_page_for_local_values() {
        let mut file = console_image();
        put(
            &mut file,
            0x200,
            &[
                0x48, 0x81, 0xec, 0x48, 0x10, 0, 0, // sub rsp, 4168
                0x48, 0xc7, 0x04, 0x24, 26, 0, 0, 0, // mov qword [rsp], 26
                0x8b, 0x04, 0x24, // mov eax, [rsp]
                0x48, 0x81, 0xc4, 0x48, 0x10, 0, 0,    // add rsp, 4168
                0xc3, // ret
            ],
        );
        let exe = Executable::read_candidate(Cursor::new(&file))
            .unwrap()
            .unwrap();
        assert_eq!(
            exe.console_layout().unwrap().stack,
            STACK_TOP - PAGE..STACK_TOP
        );
        assert_eq!(
            exe.run_console(Duration::from_secs(1)).unwrap(),
            ConsoleResult {
                stop: ConsoleStop::GuestExit(26),
                instructions: 5,
                entry: BASE + 0x1000,
            }
        );
    }

    #[test]
    fn refuses_one_sided_loader_directories() {
        for (directory, rva, size) in [
            (dir::TLS, 0x1100u32, 0u32),
            (dir::TLS, 0, 40),
            (dir::LOAD_CONFIG, 0x1100, 4),
            (dir::DELAY_IMPORT, 0x1100, 0),
            (14, 0x1100, 0),
            (dir::IMPORT, 0x1100, 0),
            (dir::IMPORT, 0, 20),
        ] {
            let mut file = console_image();
            put(&mut file, OPTIONAL + 108, &16u32.to_le_bytes());
            let at = OPTIONAL + 112 + directory * 8;
            put(&mut file, at, &rva.to_le_bytes());
            put(&mut file, at + 4, &size.to_le_bytes());
            let exe = Executable::read_candidate(Cursor::new(&file))
                .unwrap()
                .unwrap();
            assert_eq!(
                exe.run_console(Duration::from_secs(1)).unwrap_err().kind(),
                io::ErrorKind::Unsupported,
                "directory {directory}: {rva:#x}+{size:#x}",
            );
        }
    }

    #[test]
    fn refuses_a_non_root_return() {
        let mut file = console_image();
        put(&mut file, 0x200, &[0x48, 0xb8]); // movabs rax, ROOT_RETURN
        put(&mut file, 0x202, &ROOT_RETURN.to_le_bytes());
        // mov [rsp+8], rax; add rsp, 8; ret (a different stack slot)
        put(
            &mut file,
            0x20a,
            &[0x48, 0x89, 0x44, 0x24, 8, 0x48, 0x83, 0xc4, 8, 0xc3],
        );
        let exe = Executable::read_candidate(Cursor::new(&file))
            .unwrap()
            .unwrap();
        assert_eq!(
            exe.run_console(Duration::from_secs(1))
                .unwrap_err()
                .to_string(),
            "AMD64 guest did not return from its root entry",
        );
    }
}
