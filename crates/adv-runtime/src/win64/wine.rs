//! Wine64 process: PE modules, Unix libraries, NT dispatch and shared fronts.
//!
//! A paired AMD64 application starts through this session. Drawing, mixing
//! and decoding stay in the shared `adv-device` store. Win32k system calls
//! from guest `win32u` use those same fronts.

mod clock;
mod threads;

pub(in crate::win64) use threads::{ThreadOp, parse_nt_timeout};

use super::win32k64::WIN32K;
use super::wine_fronts::{FRONT_CALLS, FrontCall, Fronts};
use super::wine_nt::{Nt, SyscallEffect, map_pe_bytes};
use super::wine_server::{Client, ServerProcess};
use adv_cpu::amd64::{GuestAddressSpace, Permissions, ScalarState, ScalarStep};
use adv_pe::{ExportTarget, Pe64Image};
use adv_unix::elf64_image::{
    self, Image as ElfImage, R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT, R_X86_64_RELATIVE,
};
use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const PAGE: u64 = 4096;
const USER_END: u64 = 1 << 47;
const STACK_TOP: u64 = USER_END - PAGE;
const KUSER: u64 = 0x7ffe_0000;
const RCX: usize = 1;
const RDX: usize = 2;
const RSP: usize = 4;
const R8: usize = 8;
const R9: usize = 9;

#[derive(Clone, Debug)]
pub struct WineOutcome {
    pub exit: u32,
    pub instructions: u64,
    pub dist: PathBuf,
    pub presented: u64,
    pub missing: Vec<String>,
}

pub fn dist_ready(dist: &Path) -> bool {
    dist.join("lib/wine/x86_64-windows/ntdll.dll").is_file()
        && dist.join("lib/wine/x86_64-unix/ntdll.so").is_file()
        && dist.join("lib/wine/x86_64-unix/win32u.so").is_file()
        && dist.join("bin/wineserver").is_file()
}

pub fn run_wine(
    exe: &Path,
    dist: &Path,
    prefix: &Path,
    limit: Duration,
) -> io::Result<WineOutcome> {
    if !dist_ready(dist) {
        return Err(unsupported(
            "Wine64 distribution is missing PE modules or Unix libraries",
        ));
    }
    fs::create_dir_all(prefix.join("drive_c/windows/system32"))?;
    let windows = dist.join("lib/wine/x86_64-windows");
    populate_system32(prefix, &windows)?;
    copy_exe(prefix, exe)?;
    let server = ServerProcess::start(dist, prefix)?;
    let mut client = Some(Client::connect(&server.socket_dir)?);

    let exe_bytes = fs::read(exe)?;
    let exe_image = Pe64Image::parse(&exe_bytes).map_err(invalid_pe)?;
    let ntdll_bytes = fs::read(windows.join("ntdll.dll"))?;
    let ntdll_image = Pe64Image::parse(&ntdll_bytes).map_err(invalid_pe)?;

    let mut memory = GuestAddressSpace::new(262_144);
    let map_rw = Permissions {
        read: true,
        write: true,
        execute: false,
    };
    memory
        .map_zeroed(KUSER, PAGE * 2, map_rw)
        .map_err(map_error)?;
    memory
        .write(KUSER + 0x26c, &10u32.to_le_bytes())
        .map_err(map_error)?;
    // SharedUserData SystemCall stays clear so Wine x64 stubs use SYSCALL.

    let ntdll_base = ntdll_image.headers().image_base;
    map_pe_bytes(&mut memory, &ntdll_image, ntdll_base, &ntdll_bytes).map_err(io::Error::other)?;
    let exe_base = exe_image.headers().image_base;
    map_pe_bytes(&mut memory, &exe_image, exe_base, &exe_bytes).map_err(io::Error::other)?;

    // Keep the thunk page below the committed stack.
    let thunk_base = STACK_TOP - 0x40_0000;
    memory
        .map_zeroed(
            thunk_base,
            0x10_0000,
            Permissions {
                read: true,
                write: false,
                execute: true,
            },
        )
        .map_err(map_error)?;

    let mut nt = Nt::new(prefix.to_path_buf(), dist.join("lib/wine/x86_64-windows"));
    if let Some(root) = exe
        .canonicalize()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
    {
        nt.set_game_root(root);
    }
    let mut session = Session {
        memory,
        thunks: Thunks::new(thunk_base),
        modules: HashMap::new(),
        windows,
        unix: dist.join("lib/wine/x86_64-unix"),
        nt,
        fronts: None,
        front_thunks: HashMap::new(),
        syscall_thunk: 0,
        unix_thunk: 0,
        peb: 0,
        teb: 0,
        started: Instant::now(),
        limit,
        retired: 0,
        front_scan_at: 0,
        elf_next: 0x0000_7f00_0000_0000,
        host_sysv: HashMap::new(),
        exe_name: exe
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("app.exe")
            .to_string(),
    };
    session.syscall_thunk = session.thunks.alloc(Thunk::Syscall)?;
    session.unix_thunk = session.thunks.alloc(Thunk::UnixCall)?;
    session
        .memory
        .write(KUSER + 0x1000, &session.syscall_thunk.to_le_bytes())
        .map_err(map_error)?;
    session.register_front_thunks()?;
    session.add_module("ntdll.dll", ntdll_base, &ntdll_image)?;
    session.add_module(&session.exe_name.clone(), exe_base, &exe_image)?;
    session.nt.note_image(ntdll_base, "ntdll.dll");
    session.nt.note_image(exe_base, &session.exe_name.clone());
    session.patch_dispatchers(ntdll_base, &ntdll_image)?;
    session.install_process(exe_base)?;
    session.install_fronts()?;
    session.load_unix_libraries()?;
    if let Some(client) = client.as_mut() {
        client.init_process_done(session.teb, session.peb)?;
    }

    let ldr = session.export(ntdll_base, &ntdll_image, "LdrInitializeThunk")?;
    let rtl = session.export(ntdll_base, &ntdll_image, "RtlUserThreadStart")?;
    let entry = exe_base + u64::from(exe_image.headers().entry_rva);
    let exit = session.start_thread(ldr, rtl, entry, client)?;
    let missing = session.nt.missing.clone();
    let presented = session.fronts.as_ref().map(Fronts::presented).unwrap_or(0);
    drop(server);
    Ok(WineOutcome {
        exit,
        instructions: session.retired,
        dist: dist.to_path_buf(),
        presented,
        missing,
    })
}

struct Session {
    memory: GuestAddressSpace,
    thunks: Thunks,
    modules: HashMap<String, Module>,
    windows: PathBuf,
    unix: PathBuf,
    nt: Nt,
    fronts: Option<Fronts>,
    front_thunks: HashMap<FrontCall, u64>,
    syscall_thunk: u64,
    unix_thunk: u64,
    peb: u64,
    teb: u64,
    started: Instant,
    limit: Duration,
    retired: u64,
    front_scan_at: u64,
    elf_next: u64,
    host_sysv: HashMap<u64, String>,
    exe_name: String,
}

struct Module {
    exports: HashMap<String, u64>,
}

#[derive(Clone, Copy, Debug)]
enum Thunk {
    Syscall,
    UnixCall,
    Front(FrontCall),
    ReturnZero,
}

enum DispatchStep {
    Continue,
    Yield,
    Exit(u32),
}

struct Thunks {
    base: u64,
    next: u64,
    slots: HashMap<u64, Thunk>,
}

impl Thunks {
    fn new(base: u64) -> Self {
        Self {
            base,
            next: 0,
            slots: HashMap::new(),
        }
    }
    fn alloc(&mut self, thunk: Thunk) -> io::Result<u64> {
        let va = self.base + self.next * 8;
        self.next += 1;
        if self.next * 8 >= 0x10_0000 {
            return Err(unsupported("Win64 thunk table exhausted"));
        }
        self.slots.insert(va, thunk);
        Ok(va)
    }
    fn lookup(&self, rip: u64) -> Option<Thunk> {
        self.slots.get(&rip).copied()
    }
}

impl Session {
    fn add_module(&mut self, name: &str, base: u64, image: &Pe64Image<'_>) -> io::Result<()> {
        let mut exports = HashMap::new();
        for export in image.exports().map_err(invalid_pe)? {
            let address = match export.target {
                ExportTarget::Rva(rva) => base + u64::from(rva),
                ExportTarget::Forwarder(_) => continue,
            };
            if let Some(export_name) = export.name {
                exports.insert(export_name, address);
            }
        }
        self.modules
            .insert(name.to_ascii_lowercase(), Module { exports });
        Ok(())
    }

    fn export(&self, base: u64, image: &Pe64Image<'_>, name: &str) -> io::Result<u64> {
        image
            .exports()
            .map_err(invalid_pe)?
            .into_iter()
            .find(|export| export.name.as_deref() == Some(name))
            .and_then(|export| match export.target {
                ExportTarget::Rva(rva) => Some(base + u64::from(rva)),
                ExportTarget::Forwarder(_) => None,
            })
            .ok_or_else(|| unsupported(&format!("ntdll export {name} is missing")))
    }

    fn patch_dispatchers(&mut self, base: u64, image: &Pe64Image<'_>) -> io::Result<()> {
        let syscall = self.export(base, image, "__wine_syscall_dispatcher")?;
        let unix = self.export(base, image, "__wine_unix_call_dispatcher")?;
        self.memory
            .write(syscall, &self.syscall_thunk.to_le_bytes())
            .map_err(map_error)?;
        self.memory
            .write(unix, &self.unix_thunk.to_le_bytes())
            .map_err(map_error)?;
        if let Ok(handle) = self.export(base, image, "__wine_unixlib_handle") {
            self.memory
                .write(handle, &1u64.to_le_bytes())
                .map_err(map_error)?;
        }
        Ok(())
    }

    fn register_front_thunks(&mut self) -> io::Result<()> {
        for call in FRONT_CALLS {
            let va = self.thunks.alloc(Thunk::Front(*call))?;
            self.front_thunks.insert(*call, va);
        }
        Ok(())
    }

    fn install_process(&mut self, exe_base: u64) -> io::Result<()> {
        let stack_size = 0x20_0000;
        let stack_base = STACK_TOP;
        let stack_limit = stack_base - stack_size;
        self.memory
            .map_zeroed(
                stack_limit,
                stack_size,
                Permissions {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .map_err(map_error)?;
        // TEB64 is 0x1838 bytes. Keep process parameters and the PEB off that range.
        self.teb = stack_limit - 0x5000;
        self.peb = self.teb + 0x2000;
        let params = self.teb + 0x3000;
        for (address, size) in [(self.teb, 0x2000), (self.peb, 0x1000), (params, 0x2000)] {
            self.memory
                .map_zeroed(
                    address,
                    size,
                    Permissions {
                        read: true,
                        write: true,
                        execute: false,
                    },
                )
                .map_err(map_error)?;
        }
        write_u64(&mut self.memory, self.teb, u64::MAX)?;
        write_u64(&mut self.memory, self.teb + 0x08, stack_base)?;
        write_u64(&mut self.memory, self.teb + 0x10, stack_limit)?;
        write_u64(&mut self.memory, self.teb + 0x30, self.teb)?;
        write_u64(&mut self.memory, self.teb + 0x40, 1)?;
        write_u64(&mut self.memory, self.teb + 0x48, 1)?;
        write_u64(&mut self.memory, self.teb + 0x58, self.teb + 0x1480)?;
        write_u64(&mut self.memory, self.teb + 0x60, self.peb)?;
        write_u64(&mut self.memory, self.teb + 0x298, self.teb + 0x298)?;
        write_u64(&mut self.memory, self.teb + 0x2a0, self.teb + 0x298)?;
        write_u64(&mut self.memory, self.teb + 0x2c8, self.teb + 0x290)?;
        // file_name_AtoW converts into the TEB static Unicode buffer.
        self.memory
            .write(self.teb + 0x125a, &(261u16 * 2).to_le_bytes())
            .map_err(map_error)?;
        write_u64(&mut self.memory, self.teb + 0x1260, self.teb + 0x1268)?;
        write_u64(&mut self.memory, self.teb + 0x1478, stack_limit)?;
        write_u64(&mut self.memory, self.peb + 0x10, exe_base)?;
        write_u32(&mut self.memory, self.peb + 0x118, 10)?;
        write_u32(&mut self.memory, self.peb + 0x11c, 0)?;
        write_u32(&mut self.memory, self.peb + 0x120, 19045)?;
        write_u32(&mut self.memory, self.peb + 0x124, 2)?;
        write_u64(&mut self.memory, self.peb + 0x20, params)?;
        let path = format!("C:\\windows\\system32\\{}", self.exe_name);
        self.nt.image_path = format!(r"\??\{path}");
        // UNICODE_STRING headers sit inside RTL_USER_PROCESS_PARAMETERS.
        // Keep each Buffer after the 1040-byte structure so ImagePathName
        // cannot overwrite CommandLine.
        let mut data = params + 0x410;
        write_u32(&mut self.memory, params + 4, 0x410)?;
        write_u32(&mut self.memory, params + 8, 1)?;
        // RtlSetCurrentDirectory_U appends a trailing slash into DosPath.
        data = write_unicode_at(
            &mut self.memory,
            params + 0x38,
            data,
            r"C:\windows\system32",
            260 * 2,
        )?;
        data = write_unicode_at(&mut self.memory, params + 0x60, data, &path, 260 * 2)?;
        data = write_unicode_at(&mut self.memory, params + 0x70, data, &path, 260 * 2)?;
        data = write_unicode_at(&mut self.memory, params + 0xb0, data, &path, 260 * 2)?;
        let env = [0u8; 4];
        self.memory.write(data, &env).map_err(map_error)?;
        write_u64(&mut self.memory, params + 0x80, data)?;
        write_u64(&mut self.memory, params + 0x3f0, 4)?;
        write_u32(&mut self.memory, params, (data + 4 - params) as u32)?;
        self.nt.peb = self.peb;
        self.nt.teb = self.teb;
        Ok(())
    }

    fn install_fronts(&mut self) -> io::Result<()> {
        let arena = 0x0000_0002_0000_0000;
        let fronts = Fronts::new(
            &mut self.memory,
            arena,
            16 * 1024 * 1024,
            self.front_thunks.clone(),
        )
        .map_err(io::Error::other)?;
        self.fronts = Some(fronts);
        Ok(())
    }

    fn load_unix_libraries(&mut self) -> io::Result<()> {
        let mut names: Vec<String> = fs::read_dir(&self.unix)?
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                name.ends_with(".so").then_some(name)
            })
            .collect();
        names.sort();
        for name in names {
            self.load_unix(&name)?;
        }
        Ok(())
    }

    fn load_unix(&mut self, name: &str) -> io::Result<u64> {
        let path = self.unix.join(name);
        let bytes = fs::read(&path)?;
        let image =
            elf64_image::load(&bytes).map_err(|error| io::Error::other(error.to_string()))?;
        let base = self.elf_next;
        self.elf_next += image.span.div_ceil(PAGE) * PAGE + PAGE;
        map_elf(&mut self.memory, &image, base)?;
        self.reloc_elf(&image, base)?;
        if let Some(&funcs) = image.exports().get("__wine_unix_call_funcs") {
            self.nt.note_unix(name, base + funcs);
        }
        Ok(base)
    }

    fn reloc_elf(&mut self, image: &ElfImage, base: u64) -> io::Result<()> {
        for rela in &image.relocations {
            let place = base + rela.offset;
            let symbol = image.symbols.get(rela.symbol as usize);
            let value = match rela.kind {
                R_X86_64_RELATIVE => (base as i64 + rela.addend) as u64,
                R_X86_64_64 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT => {
                    let resolved = match symbol {
                        Some(symbol) if symbol.defined => base + symbol.value,
                        Some(symbol) => self.host_symbol(&symbol.name)?,
                        None => 0,
                    };
                    if rela.kind == R_X86_64_64 {
                        (resolved as i64 + rela.addend) as u64
                    } else {
                        resolved
                    }
                }
                _ => continue,
            };
            self.memory
                .write(place, &value.to_le_bytes())
                .map_err(map_error)?;
        }
        Ok(())
    }

    fn host_symbol(&mut self, name: &str) -> io::Result<u64> {
        if (name.starts_with("Nt") || name.starts_with("__wine"))
            && let Some(ntdll) = self.modules.get("ntdll.dll")
            && let Some(&address) = ntdll.exports.get(name)
        {
            return Ok(address);
        }
        let thunk = self.thunks.alloc(Thunk::ReturnZero)?;
        self.host_sysv.insert(thunk, name.to_string());
        let _ = self.host_sysv.get(&thunk);
        Ok(thunk)
    }

    fn start_thread(
        &mut self,
        ldr: u64,
        rtl: u64,
        entry: u64,
        client: Option<Client>,
    ) -> io::Result<u32> {
        let stack_base = STACK_TOP;
        let stack_limit = stack_base - 0x20_0000;
        let context = stack_base - 0x600;
        // Wine starts RtlUserThreadStart at StackBase-0x28, so RSP is 8 mod 16.
        let rsp = stack_base - 0x28;
        write_u64(&mut self.memory, context + 0x30, 0x0010_0007)?;
        self.memory
            .write(context + 0x38, &0x33u16.to_le_bytes())
            .map_err(map_error)?;
        self.memory
            .write(context + 0x3a, &0x2bu16.to_le_bytes())
            .map_err(map_error)?;
        self.memory
            .write(context + 0x3c, &0x2bu16.to_le_bytes())
            .map_err(map_error)?;
        self.memory
            .write(context + 0x3e, &0x53u16.to_le_bytes())
            .map_err(map_error)?;
        self.memory
            .write(context + 0x40, &0x2bu16.to_le_bytes())
            .map_err(map_error)?;
        self.memory
            .write(context + 0x42, &0x2bu16.to_le_bytes())
            .map_err(map_error)?;
        write_u64(&mut self.memory, context + 0x80, entry)?;
        write_u64(&mut self.memory, context + 0x88, self.peb)?;
        write_u64(&mut self.memory, context + 0x98, rsp)?;
        write_u64(&mut self.memory, context + 0xf8, rtl)?;
        let mut state = ScalarState::new(ldr);
        state.regs[RSP] = ((context - 0x80) & !0xf) - 0x28;
        state.regs[RCX] = context;
        state.regs[RDX] = 0;
        state.regs[R8] = 0;
        state.regs[R9] = 0;
        state.gs_base = self.teb;
        write_u64(&mut self.memory, state.regs[RSP], 0)?;
        let pid = client.as_ref().map_or(1, |c| c.pid);
        let mut threads = threads::ThreadTable::new(
            state,
            self.teb,
            stack_base,
            stack_limit,
            entry,
            client,
            pid,
            self.peb,
            self.teb.saturating_sub(0x10_0000),
            ldr,
            rtl,
        );
        self.run_threads(&mut threads)
    }

    #[cfg(test)]
    pub(super) fn for_unit_test(
        memory: GuestAddressSpace,
        nt: Nt,
        thunk_base: u64,
        peb: u64,
        teb: u64,
    ) -> Self {
        Self {
            memory,
            thunks: Thunks::new(thunk_base),
            modules: HashMap::new(),
            windows: PathBuf::new(),
            unix: PathBuf::new(),
            nt,
            fronts: None,
            front_thunks: HashMap::new(),
            syscall_thunk: 0,
            unix_thunk: 0,
            peb,
            teb,
            started: Instant::now(),
            limit: Duration::from_secs(10),
            retired: 0,
            front_scan_at: u64::MAX,
            elf_next: 0x0000_7f00_0000_0000,
            host_sysv: HashMap::new(),
            exe_name: "test.exe".to_string(),
        }
    }

    #[cfg(test)]
    pub(super) fn run_unit_test(&mut self, entry: u64, stack_base: u64) -> io::Result<u32> {
        let mut state = ScalarState::new(entry);
        state.regs[RSP] = stack_base - 0x28;
        state.gs_base = self.teb;
        write_u64(&mut self.memory, state.regs[RSP], 0)?;
        let mut threads = threads::ThreadTable::new(
            state,
            self.teb,
            stack_base,
            stack_base - 0x2_0000,
            entry,
            None,
            1,
            self.peb,
            self.teb.saturating_sub(0x10_0000),
            0,
            0,
        );
        self.run_threads(&mut threads)
    }

    fn run_threads(&mut self, threads: &mut threads::ThreadTable) -> io::Result<u32> {
        let mut shared_clock = clock::SharedClock::default();
        loop {
            let elapsed = self.started.elapsed();
            if elapsed >= self.limit {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "AMD64 Wine guest reached the time limit; missing {:?}",
                        self.nt.missing
                    ),
                ));
            }
            shared_clock.refresh(&mut self.memory, elapsed)?;
            let now = Instant::now();
            threads.wake_expired(now);
            self.poll_waiting_threads(threads)?;

            let next = if threads.current().is_runnable() {
                Some(threads.current)
            } else {
                threads.pick_next_runnable()
            };
            let Some(active_idx) = next else {
                if threads.live_count() == 0 {
                    return Ok(threads.current().exit_code.unwrap_or(0));
                }
                let remaining_limit = self.limit.saturating_sub(elapsed);
                let sleep_for = threads
                    .nearest_deadline()
                    .map_or(Duration::from_millis(1), |d| {
                        d.saturating_duration_since(now)
                            .min(Duration::from_millis(1))
                    })
                    .min(remaining_limit);
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for);
                }
                continue;
            };
            threads.current = active_idx;
            let mut quantum = 0u64;
            let mut yield_turn = false;
            while quantum < threads::QUANTUM_INSTRUCTIONS && !yield_turn {
                let elapsed = self.started.elapsed();
                if elapsed >= self.limit {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "AMD64 Wine guest reached the time limit; missing {:?}",
                            self.nt.missing
                        ),
                    ));
                }
                shared_clock.refresh(&mut self.memory, elapsed)?;
                self.patch_loaded_fronts().map_err(|error| {
                    let cur = threads.current();
                    io::Error::other(format!(
                        "{error} at {:#x}; rsp={:#x}; retired {}; missing {:?}",
                        cur.state.rip, cur.state.regs[RSP], self.retired, self.nt.missing
                    ))
                })?;
                if !threads.current().is_runnable() {
                    break;
                }
                let rip = threads.current().state.rip;
                if let Some(thunk) = self.thunks.lookup(rip) {
                    match self.dispatch(thunk, threads).map_err(|error| {
                        io::Error::other(format!(
                            "{error} at {:#x}; retired {}; missing {:?}",
                            rip, self.retired, self.nt.missing
                        ))
                    })? {
                        DispatchStep::Continue => {}
                        DispatchStep::Yield => yield_turn = true,
                        DispatchStep::Exit(code) => return Ok(code),
                    }
                    quantum += 1;
                    continue;
                }
                if is_syscall(&self.memory, rip) {
                    // Wine x64 stubs use the SYSCALL instruction. The dispatcher
                    // returns like the stub: NtContinue keeps the restored RIP,
                    // other calls pop or advance past the instruction.
                    match self.dispatch_syscall(threads).map_err(|error| {
                        let cur = threads.current();
                        io::Error::other(format!(
                            "{error} at {:#x}; rsp={:#x}; retired {}; missing {:?}",
                            rip, cur.state.regs[RSP], self.retired, self.nt.missing
                        ))
                    })? {
                        DispatchStep::Continue => {}
                        DispatchStep::Yield => yield_turn = true,
                        DispatchStep::Exit(code) => return Ok(code),
                    }
                    self.patch_loaded_fronts()?;
                    self.retired += 1;
                    quantum += 1;
                    continue;
                }
                let step = threads.current_mut().state.step(&mut self.memory);
                match step {
                    Ok(ScalarStep::Returned | ScalarStep::Advanced) => {
                        self.retired += 1;
                        quantum += 1;
                    }
                    Err(error) => {
                        let cur = threads.current();
                        return Err(io::Error::other(format!(
                            "AMD64 Wine guest stopped: {error:?} at {:#x}; retired {}; missing {:?}",
                            cur.state.rip, self.retired, self.nt.missing
                        )));
                    }
                }
            }
            if threads.pick_next_runnable().is_none() {
                threads.current = active_idx;
            }
        }
    }

    fn poll_waiting_threads(&mut self, threads: &mut threads::ThreadTable) -> io::Result<()> {
        for idx in 0..threads.slots.len() {
            if threads.slots[idx].suspend_count != 0 {
                continue;
            }
            let wait = match &threads.slots[idx].status {
                threads::ThreadStatus::Waiting(w) => w.clone(),
                _ => continue,
            };
            if let Some(status) = self.evaluate_wait(threads, idx, &wait)? {
                threads.slots[idx].state.regs[0] = u64::from(status);
                threads.slots[idx].status = threads::ThreadStatus::Ready;
            }
        }
        Ok(())
    }

    fn evaluate_wait(
        &mut self,
        threads: &mut threads::ThreadTable,
        waiter_idx: usize,
        wait: &threads::PendingWait,
    ) -> io::Result<Option<u32>> {
        if wait.handles.is_empty() {
            return Ok(Some(threads::STATUS_INVALID_PARAMETER));
        }
        let mut all_ready = true;
        let mut first_ready = None;
        for (i, &h) in wait.handles.iter().enumerate() {
            let signaled = if let Some(sig) = threads.is_signaled_handle(h) {
                Ok(sig)
            } else if self.nt.has_sync_object(h) {
                let mut client = threads.slots[waiter_idx].client.take();
                let res = self.nt.poll_sync_handle(&self.memory, h, client.as_mut());
                threads.slots[waiter_idx].client = client;
                match res {
                    Ok(Some(0)) => Ok(true),
                    Ok(Some(0x102)) => Ok(false),
                    Ok(Some(other)) => Err(other),
                    Ok(None) => Ok(true),
                    Err(e) => return Err(io::Error::other(e)),
                }
            } else {
                // Unknown / legacy dummy handle: treat as signaled to avoid
                // regressing pre-Milestone-2 callers until Event objects land.
                Ok(true)
            };
            match signaled {
                Ok(true) => {
                    if first_ready.is_none() {
                        first_ready = Some(i as u32);
                    }
                    if !wait.wait_all {
                        return Ok(Some(i as u32));
                    }
                }
                Ok(false) => all_ready = false,
                Err(code) => return Ok(Some(code)),
            }
        }
        if wait.wait_all && all_ready && first_ready.is_some() {
            return Ok(Some(0));
        }
        Ok(None)
    }

    fn dispatch(
        &mut self,
        thunk: Thunk,
        threads: &mut threads::ThreadTable,
    ) -> io::Result<DispatchStep> {
        match thunk {
            Thunk::Syscall => {
                return self.dispatch_syscall(threads);
            }
            Thunk::UnixCall => {
                let mut client = threads.current_mut().client.take();
                let state = &threads.current().state;
                let status = self
                    .nt
                    .unix_call(&mut self.memory, state, client.as_mut())
                    .map_err(io::Error::other)?;
                threads.current_mut().client = client;
                threads.current_mut().state.regs[0] = u64::from(status);
            }
            Thunk::Front(call) => {
                let args = win64_args(&self.memory, &threads.current().state);
                let fronts = self
                    .fronts
                    .as_mut()
                    .ok_or_else(|| unsupported("Win64 fronts are not installed"))?;
                let value = match fronts.dispatch(call, &mut self.memory, &args) {
                    Ok(value) => value,
                    Err(error) if guest_memory_fault(&error) => 0,
                    Err(error) => return Err(io::Error::other(error)),
                };
                threads.current_mut().state.regs[0] = value;
            }
            Thunk::ReturnZero => threads.current_mut().state.regs[0] = 0,
        }
        ret_from_thunk(&self.memory, &mut threads.current_mut().state);
        Ok(DispatchStep::Continue)
    }

    fn dispatch_thread_op(
        &mut self,
        op: threads::ThreadOp,
        threads: &mut threads::ThreadTable,
    ) -> io::Result<DispatchStep> {
        let mut advance = true;
        let status: u32 = match op {
            ThreadOp::CreateThreadEx { args } => threads.create_worker(&mut self.memory, &args)?,
            ThreadOp::OpenThread {
                handle_out,
                client_id_ptr,
            } => threads.open_thread(&mut self.memory, handle_out, client_id_ptr)?,
            ThreadOp::SuspendThread {
                handle,
                prev_count_ptr,
            } => threads.suspend(&mut self.memory, handle, prev_count_ptr)?,
            ThreadOp::ResumeThread {
                handle,
                prev_count_ptr,
            } => threads.resume(&mut self.memory, handle, prev_count_ptr)?,
            ThreadOp::TerminateThread { handle, exit_code } => {
                match threads.terminate_thread(handle, exit_code)? {
                    Ok(Some(code)) => return Ok(DispatchStep::Exit(code)),
                    Ok(None) => {
                        if !threads.current().is_alive() {
                            return Ok(DispatchStep::Yield);
                        }
                        threads::STATUS_SUCCESS
                    }
                    Err(code) => code,
                }
            }
            ThreadOp::TerminateProcess { handle, exit_code } => {
                if let Some(code) = threads.terminate_process(handle, exit_code) {
                    return Ok(DispatchStep::Exit(code));
                }
                threads::STATUS_SUCCESS
            }
            ThreadOp::GetContext { handle, ctx_ptr } => {
                threads.get_context(&mut self.memory, handle, ctx_ptr)?
            }
            ThreadOp::SetContext { handle, ctx_ptr } => {
                threads.set_context(&self.memory, handle, ctx_ptr)?
            }
            ThreadOp::QueryInfo {
                handle,
                class,
                info_ptr,
                len,
                ret_len_ptr,
            } => threads.query_info(&mut self.memory, handle, class, info_ptr, len, ret_len_ptr)?,
            ThreadOp::SetInfo { .. } => threads::STATUS_SUCCESS,
            ThreadOp::GetNextThread { prev, out_handle } => {
                threads.get_next_thread(&mut self.memory, prev, out_handle)?
            }
            ThreadOp::AlertThread { handle } => threads.alert_thread(handle),
            ThreadOp::TestAlert => threads.test_alert(),
            ThreadOp::QueueApc {
                handle,
                routine,
                arg1,
                arg2,
                arg3,
            } => threads.queue_apc(
                handle,
                threads::QueuedApc {
                    routine,
                    arg1,
                    arg2,
                    arg3,
                },
            ),
            ThreadOp::WaitKeyed {
                handle,
                key,
                alertable,
                timeout_ptr,
                is_release,
            } => {
                let deadline =
                    match threads::parse_nt_timeout(&self.memory, timeout_ptr, Instant::now(), 0) {
                        Ok(d) => d,
                        Err(code) => {
                            threads.current_mut().state.regs[0] = u64::from(code);
                            advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                            return Ok(DispatchStep::Continue);
                        }
                    };
                match threads.keyed_op(handle, key, alertable, deadline, is_release) {
                    Some(code) => code,
                    None => {
                        advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                        return Ok(DispatchStep::Yield);
                    }
                }
            }
            ThreadOp::WaitAlertById {
                address,
                timeout_ptr,
            } => {
                let deadline =
                    match threads::parse_nt_timeout(&self.memory, timeout_ptr, Instant::now(), 0) {
                        Ok(d) => d,
                        Err(code) => {
                            threads.current_mut().state.regs[0] = u64::from(code);
                            advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                            return Ok(DispatchStep::Continue);
                        }
                    };
                match threads.wait_alert_by_id(address, deadline) {
                    Some(code) => code,
                    None => {
                        advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                        return Ok(DispatchStep::Yield);
                    }
                }
            }
            ThreadOp::AlertById { tid } => threads.alert_by_id(tid),
            ThreadOp::AlertMultipleById { tids_ptr, count } => {
                let mut res = threads::STATUS_SUCCESS;
                for i in 0..count.min(64) {
                    if let Ok(tid_val) = read_u64(&self.memory, tids_ptr + u64::from(i) * 8) {
                        let s = threads.alert_by_id(tid_val as u32);
                        if s != threads::STATUS_SUCCESS {
                            res = s;
                        }
                    }
                }
                res
            }
            ThreadOp::DuplicateHandle { .. } => {
                advance = true;
                threads::STATUS_NOT_IMPLEMENTED
            }
        };
        threads.current_mut().state.regs[0] = u64::from(status);
        if advance {
            advance_after_syscall(&self.memory, &mut threads.current_mut().state);
        }
        Ok(DispatchStep::Continue)
    }

    fn win32k(&mut self, state: &ScalarState) -> Result<u64, String> {
        let number = state.regs[0] as usize;
        let Some(&(name, _)) = WIN32K.get(number - 0x1000) else {
            self.nt.missing.push(format!("syscall {number}"));
            return Ok(0);
        };
        let args = win64_args(&self.memory, state);
        let fronts = self
            .fronts
            .as_mut()
            .ok_or_else(|| "Win64 fronts are not installed".to_string())?;
        let call = match name {
            "NtUserGetSystemDpiForProcess" => return Ok(96),
            "NtUserSetProcessDpiAwarenessContext" => {
                return Ok(u64::from(fronts.set_process_dpi(args[0] as u32)));
            }
            "NtUserGetProcessDpiAwarenessContext" => {
                return Ok(u64::from(fronts.process_dpi(args[0])));
            }
            "NtUserInitializeClientPfnArrays" | "NtUserInitialize" => return Ok(0),
            "NtGdiOpenDCW" | "NtGdiCreateCompatibleDC" => FrontCall::GdiCreateCompatibleDc,
            "NtUserCallNoParam" => {
                return win32k_call_no_param(fronts, &mut self.memory, args[0] as u32);
            }
            "NtUserCallOneParam" => {
                return win32k_call_one_param(fronts, &mut self.memory, args[0], args[1] as u32);
            }
            "NtUserFindExistingCursorIcon" => return Ok(fronts.find_cursor(args[2])),
            "NtUserSetCursorIconData" => {
                return fronts.set_cursor_data(&self.memory, args[0], args[3]);
            }
            "NtUserDestroyCursor" => return Ok(fronts.destroy_cursor(args[0])),
            "NtUserGetIconSize" => {
                return write_icon_size(&mut self.memory, args[2], args[3]);
            }
            "NtGdiCreateBitmap" => {
                return fronts.create_bitmap(&mut self.memory, args[0] as u32, args[1] as u32);
            }
            "NtGdiCreateCompatibleBitmap" => {
                return fronts.create_bitmap(&mut self.memory, args[1] as u32, args[2] as u32);
            }
            "NtGdiGetDCObject" => {
                return fronts.create_bitmap(&mut self.memory, 64, 64);
            }
            "NtGdiExtGetObjectW" => {
                return fronts.write_bitmap_object(
                    &mut self.memory,
                    args[0],
                    args[1] as u32,
                    args[2],
                );
            }
            "NtGdiGetDeviceCaps" => return Ok(device_cap(args[1] as i32)),
            "NtGdiCreateDIBSection" => FrontCall::GdiCreateDibSection,
            "NtGdiBitBlt" => FrontCall::GdiBitBlt,
            "NtGdiPatBlt" => FrontCall::GdiPatBlt,
            "NtGdiDeleteObjectApp" => FrontCall::GdiDeleteObject,
            "NtUserGetDC" | "NtUserGetDCEx" | "NtUserGetWindowDC" => FrontCall::UserGetDc,
            "NtUserReleaseDC" => FrontCall::UserReleaseDc,
            "NtUserGetAsyncKeyState" => FrontCall::UserGetAsyncKeyState,
            "NtUserGetKeyboardState" => FrontCall::UserGetKeyboardState,
            "NtUserCreateWindowEx" => FrontCall::UserCreateWindow,
            "NtUserShowWindow" => FrontCall::UserShowWindow,
            "NtUserDestroyWindow" => FrontCall::UserDestroyWindow,
            _ => {
                self.nt.missing.push(name.to_string());
                return Ok(0);
            }
        };
        match fronts.dispatch(call, &mut self.memory, &args) {
            Ok(value) => Ok(value),
            Err(error) if guest_memory_fault(&error) => Ok(0),
            Err(error) => Err(error),
        }
    }

    fn dispatch_syscall(&mut self, threads: &mut threads::ThreadTable) -> io::Result<DispatchStep> {
        let rax = threads.current().state.regs[0];
        if rax >= 0x1000 {
            let status = self.win32k(&threads.current().state).map_err(|error| {
                io::Error::other(format!(
                    "{error}; win32k rip={:#x}",
                    threads.current().state.rip
                ))
            })?;
            threads.current_mut().state.regs[0] = status;
            advance_after_syscall(&self.memory, &mut threads.current_mut().state);
            return Ok(DispatchStep::Continue);
        }
        if let Some(&(name, _)) = super::syscalls64::SYSCALLS.get(rax as usize) {
            if name == "NtClose" {
                let handle = threads.current().state.regs[RCX];
                if threads.close_handle(handle) {
                    threads.current_mut().state.regs[0] = u64::from(threads::STATUS_SUCCESS);
                    advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                    return Ok(DispatchStep::Continue);
                }
            } else if matches!(name, "NtWaitForSingleObject" | "NtWaitForMultipleObjects") {
                return self.dispatch_wait(name, threads);
            }
        }
        let mut client = threads.current_mut().client.take();
        let effect = {
            let state = &mut threads.current_mut().state;
            self.nt.syscall(&mut self.memory, state, client.as_mut())
        };
        threads.current_mut().client = client;
        let effect = match effect {
            Err(error) if guest_memory_fault(&error) => SyscallEffect::Status(0xc000_0005),
            Err(error) => {
                let cur = threads.current();
                return Err(io::Error::other(format!(
                    "{error}; syscall rax={} rip={:#x}",
                    cur.state.regs[0], cur.state.rip
                )));
            }
            Ok(effect) => effect,
        };
        match effect {
            SyscallEffect::Continue => Ok(DispatchStep::Continue),
            SyscallEffect::Exit(code) => Ok(DispatchStep::Exit(code)),
            SyscallEffect::Yield => {
                threads.current_mut().state.regs[0] = u64::from(threads::STATUS_SUCCESS);
                advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                Ok(DispatchStep::Yield)
            }
            SyscallEffect::Sleep { until, alertable } => {
                advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                threads.current_mut().status = threads::ThreadStatus::Sleeping { until, alertable };
                Ok(DispatchStep::Yield)
            }
            SyscallEffect::ThreadOp(op) => self.dispatch_thread_op(op, threads),
            SyscallEffect::Status(status) => {
                threads.current_mut().state.regs[0] = u64::from(status);
                advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                Ok(DispatchStep::Continue)
            }
        }
    }

    fn dispatch_wait(
        &mut self,
        name: &str,
        threads: &mut threads::ThreadTable,
    ) -> io::Result<DispatchStep> {
        let args = win64_args(&self.memory, &threads.current().state);
        let now_inst = Instant::now();
        let now_ft = super::wine_nt::windows_time();
        let (handles, wait_all, alertable, timeout_ptr) = if name == "NtWaitForSingleObject" {
            (vec![args[0]], false, args[1] as u8 != 0, args[2])
        } else {
            let count = args[0] as usize;
            if count == 0 || count > 64 || args[2] > 1 {
                threads.current_mut().state.regs[0] = u64::from(threads::STATUS_INVALID_PARAMETER);
                advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                return Ok(DispatchStep::Continue);
            }
            let mut list = Vec::with_capacity(count);
            for i in 0..count {
                match read_u64(&self.memory, args[1] + 8 * i as u64) {
                    Ok(h) => list.push(h),
                    Err(()) => {
                        threads.current_mut().state.regs[0] =
                            u64::from(threads::STATUS_ACCESS_VIOLATION);
                        advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                        return Ok(DispatchStep::Continue);
                    }
                }
            }
            (list, args[2] == 0, args[3] as u8 != 0, args[4])
        };
        let deadline = match threads::parse_nt_timeout(&self.memory, timeout_ptr, now_inst, now_ft)
        {
            Ok(d) => d,
            Err(code) => {
                threads.current_mut().state.regs[0] = u64::from(code);
                advance_after_syscall(&self.memory, &mut threads.current_mut().state);
                return Ok(DispatchStep::Continue);
            }
        };
        if alertable && (threads.current().alerted || !threads.current().apcs.is_empty()) {
            threads.current_mut().alerted = false;
            threads.current_mut().state.regs[0] = u64::from(threads::STATUS_ALERTED);
            advance_after_syscall(&self.memory, &mut threads.current_mut().state);
            return Ok(DispatchStep::Continue);
        }
        let pending = threads::PendingWait {
            handles,
            wait_all,
            alertable,
            deadline,
        };
        let cur = threads.current;
        if let Some(status) = self.evaluate_wait(threads, cur, &pending)? {
            threads.current_mut().state.regs[0] = u64::from(status);
            advance_after_syscall(&self.memory, &mut threads.current_mut().state);
            return Ok(DispatchStep::Continue);
        }
        if deadline.is_some_and(|d| now_inst >= d) {
            threads.current_mut().state.regs[0] = u64::from(threads::STATUS_TIMEOUT);
            advance_after_syscall(&self.memory, &mut threads.current_mut().state);
            return Ok(DispatchStep::Continue);
        }
        advance_after_syscall(&self.memory, &mut threads.current_mut().state);
        threads.current_mut().status = threads::ThreadStatus::Waiting(pending);
        Ok(DispatchStep::Yield)
    }

    fn patch_loaded_fronts(&mut self) -> io::Result<()> {
        // Wine maps builtins after startup. Scan sparsely so each guest
        // instruction does not reopen the distribution files.
        if self.retired < self.front_scan_at {
            return Ok(());
        }
        self.front_scan_at = self.retired.saturating_add(256);
        for name in [
            "gdi32.dll",
            "user32.dll",
            "ddraw.dll",
            "d3d9.dll",
            "wined3d.dll",
            "opengl32.dll",
            "dsound.dll",
            "ole32.dll",
            "combase.dll",
            "quartz.dll",
        ] {
            if self.modules.contains_key(name) {
                continue;
            }
            let path = self.windows.join(name);
            if !path.is_file() {
                continue;
            }
            let bytes = fs::read(&path)?;
            let image = Pe64Image::parse(&bytes).map_err(invalid_pe)?;
            if let Some(base) = self.find_mapped_module(&image) {
                self.add_module(name, base, &image)?;
                self.hook_front_exports(name, base, &image)?;
            }
        }
        Ok(())
    }

    fn find_mapped_module(&self, image: &Pe64Image<'_>) -> Option<u64> {
        let headers = image.headers();
        let mut candidates = self.nt.mapped_images.clone();
        if !candidates.contains(&headers.image_base) {
            candidates.push(headers.image_base);
        }
        for base in candidates {
            if self.memory.page_permissions(base).is_none() {
                continue;
            }
            let mut mz = [0u8; 2];
            if self.memory.read(base, &mut mz).is_err() || mz != *b"MZ" {
                continue;
            }
            let lfanew = {
                let mut bytes = [0u8; 4];
                if self.memory.read(base + 0x3c, &mut bytes).is_err() {
                    continue;
                }
                u32::from_le_bytes(bytes) as u64
            };
            let mut stamp = [0u8; 4];
            let mut size = [0u8; 4];
            if self.memory.read(base + lfanew + 8, &mut stamp).is_err()
                || self
                    .memory
                    .read(base + lfanew + 24 + 56, &mut size)
                    .is_err()
            {
                continue;
            }
            if u32::from_le_bytes(stamp) == headers.timestamp
                && u32::from_le_bytes(size) == headers.size_of_image
            {
                return Some(base);
            }
        }
        None
    }

    fn hook_front_exports(
        &mut self,
        dll: &str,
        base: u64,
        image: &Pe64Image<'_>,
    ) -> io::Result<()> {
        for export in image.exports().map_err(invalid_pe)? {
            let Some(export_name) = export.name.as_deref() else {
                continue;
            };
            let Some(call) = front_export(dll, export_name) else {
                continue;
            };
            let ExportTarget::Rva(rva) = export.target else {
                continue;
            };
            let target = base + u64::from(rva);
            let thunk = *self
                .front_thunks
                .get(&call)
                .ok_or_else(|| unsupported("front thunk missing"))?;
            hook_export(&mut self.memory, target, thunk)?;
        }
        Ok(())
    }
}

fn front_export(dll: &str, name: &str) -> Option<FrontCall> {
    Some(match (dll, name) {
        ("gdi32.dll", "CreateCompatibleDC") => FrontCall::GdiCreateCompatibleDc,
        ("gdi32.dll", "CreateDIBSection") => FrontCall::GdiCreateDibSection,
        ("gdi32.dll", "BitBlt") => FrontCall::GdiBitBlt,
        ("gdi32.dll", "PatBlt") => FrontCall::GdiPatBlt,
        ("gdi32.dll", "GetStockObject") => FrontCall::GdiGetStockObject,
        ("gdi32.dll", "SelectObject") => FrontCall::GdiSelectObject,
        ("gdi32.dll", "DeleteObject") | ("gdi32.dll", "DeleteDC") => FrontCall::GdiDeleteObject,
        ("user32.dll", "FillRect") => FrontCall::GdiFillRect,
        ("user32.dll", "RegisterClassA")
        | ("user32.dll", "RegisterClassW")
        | ("user32.dll", "RegisterClassExA")
        | ("user32.dll", "RegisterClassExW") => FrontCall::UserRegisterClass,
        ("user32.dll", "CreateWindowExA") | ("user32.dll", "CreateWindowExW") => {
            FrontCall::UserCreateWindow
        }
        ("user32.dll", "ShowWindow") => FrontCall::UserShowWindow,
        ("user32.dll", "GetDesktopWindow") => FrontCall::UserGetDesktopWindow,
        ("user32.dll", "GetDC") => FrontCall::UserGetDc,
        ("user32.dll", "ReleaseDC") => FrontCall::UserReleaseDc,
        ("user32.dll", "BeginPaint") => FrontCall::UserBeginPaint,
        ("user32.dll", "EndPaint") => FrontCall::UserEndPaint,
        ("user32.dll", "DefWindowProcA") | ("user32.dll", "DefWindowProcW") => {
            FrontCall::UserDefWindowProc
        }
        ("user32.dll", "GetMessageA") | ("user32.dll", "GetMessageW") => FrontCall::UserGetMessage,
        ("user32.dll", "PeekMessageA") | ("user32.dll", "PeekMessageW") => {
            FrontCall::UserPeekMessage
        }
        ("user32.dll", "DispatchMessageA") | ("user32.dll", "DispatchMessageW") => {
            FrontCall::UserDispatchMessage
        }
        ("user32.dll", "PostMessageA") | ("user32.dll", "PostMessageW") => {
            FrontCall::UserPostMessage
        }
        ("user32.dll", "SendMessageA") | ("user32.dll", "SendMessageW") => {
            FrontCall::UserSendMessage
        }
        ("user32.dll", "DestroyWindow") => FrontCall::UserDestroyWindow,
        ("user32.dll", "GetAsyncKeyState") => FrontCall::UserGetAsyncKeyState,
        ("user32.dll", "GetKeyboardState") => FrontCall::UserGetKeyboardState,
        ("ddraw.dll", "DirectDrawCreate") | ("ddraw.dll", "DirectDrawCreateEx") => {
            FrontCall::DdCreate
        }
        ("d3d9.dll", "Direct3DCreate9") => FrontCall::D3dCreate9,
        ("dsound.dll", "DirectSoundCreate") | ("dsound.dll", "DirectSoundCreate8") => {
            FrontCall::DsCreate
        }
        ("ole32.dll", "CoInitialize")
        | ("ole32.dll", "CoInitializeEx")
        | ("combase.dll", "CoInitializeEx") => FrontCall::CoInitialize,
        ("ole32.dll", "CoUninitialize") | ("combase.dll", "CoUninitialize") => {
            FrontCall::CoUninitialize
        }
        ("ole32.dll", "CoCreateInstance") | ("combase.dll", "CoCreateInstance") => {
            FrontCall::CoCreateInstance
        }
        _ => return None,
    })
}

fn hook_export(memory: &mut GuestAddressSpace, target: u64, thunk: u64) -> io::Result<()> {
    let page = target & !(PAGE - 1);
    if let Some(perms) = memory.page_permissions(page) {
        let span = if memory.page_permissions(page + PAGE).is_some() {
            PAGE * 2
        } else {
            PAGE
        };
        memory
            .protect(
                page,
                span,
                Permissions {
                    read: true,
                    write: true,
                    execute: perms.execute,
                },
            )
            .map_err(map_error)?;
    }
    let mut stub = [0u8; 14];
    stub[0] = 0xff;
    stub[1] = 0x25;
    stub[6..14].copy_from_slice(&thunk.to_le_bytes());
    memory.write(target, &stub).map_err(map_error)?;
    Ok(())
}

fn map_elf(memory: &mut GuestAddressSpace, image: &ElfImage, base: u64) -> io::Result<()> {
    for segment in &image.segments {
        let address = (base + segment.virtual_address) & !(PAGE - 1);
        let end = base + segment.virtual_address + segment.memory_size;
        let size = (end.div_ceil(PAGE) * PAGE)
            .saturating_sub(address)
            .max(PAGE);
        if memory.page_permissions(address).is_none() {
            memory
                .map_zeroed(
                    address,
                    size,
                    Permissions {
                        read: true,
                        write: true,
                        execute: segment.executable,
                    },
                )
                .map_err(map_error)?;
        }
        if !segment.data.is_empty() {
            memory
                .write(base + segment.virtual_address, &segment.data)
                .map_err(map_error)?;
        }
    }
    Ok(())
}

fn populate_system32(prefix: &Path, windows: &Path) -> io::Result<()> {
    let dest = prefix.join("drive_c/windows/system32");
    for entry in fs::read_dir(windows)? {
        let entry = entry?;
        let target = dest.join(entry.file_name());
        if !target.exists() {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn copy_exe(prefix: &Path, exe: &Path) -> io::Result<()> {
    let name = exe
        .file_name()
        .ok_or_else(|| unsupported("AMD64 image has no file name"))?;
    fs::copy(exe, prefix.join("drive_c/windows/system32").join(name))?;
    fs::copy(exe, prefix.join("drive_c").join(name))?;
    Ok(())
}

fn win64_args(memory: &GuestAddressSpace, state: &ScalarState) -> [u64; 8] {
    let mut args = [0u64; 8];
    args[0] = state.regs[RCX];
    args[1] = state.regs[RDX];
    args[2] = state.regs[R8];
    args[3] = state.regs[R9];
    for (index, slot) in args.iter_mut().enumerate().skip(4) {
        *slot = read_u64(memory, state.regs[RSP] + 0x28 + (index as u64 - 4) * 8).unwrap_or(0);
    }
    args
}

fn write_unicode_at(
    memory: &mut GuestAddressSpace,
    string: u64,
    buffer: u64,
    text: &str,
    maximum: u16,
) -> io::Result<u64> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let maximum = maximum.max(bytes.len() as u16);
    let mut reserved = vec![0u8; maximum as usize];
    reserved[..bytes.len()].copy_from_slice(&bytes);
    memory.write(buffer, &reserved).map_err(map_error)?;
    memory
        .write(string, &(bytes.len() as u16 - 2).to_le_bytes())
        .map_err(map_error)?;
    memory
        .write(string + 2, &maximum.to_le_bytes())
        .map_err(map_error)?;
    write_u64(memory, string + 8, buffer)?;
    Ok((buffer + u64::from(maximum) + 7) & !7)
}

fn write_u32(memory: &mut GuestAddressSpace, address: u64, value: u32) -> io::Result<()> {
    memory
        .write(address, &value.to_le_bytes())
        .map_err(map_error)
}

fn write_u64(memory: &mut GuestAddressSpace, address: u64, value: u64) -> io::Result<()> {
    memory
        .write(address, &value.to_le_bytes())
        .map_err(map_error)
}

fn read_u64(memory: &GuestAddressSpace, address: u64) -> Result<u64, ()> {
    let mut bytes = [0; 8];
    memory.read(address, &mut bytes).map_err(|_| ())?;
    Ok(u64::from_le_bytes(bytes))
}

fn is_syscall(memory: &GuestAddressSpace, rip: u64) -> bool {
    let mut bytes = [0u8; 2];
    memory.read(rip, &mut bytes).is_ok() && bytes == [0x0f, 0x05]
}

fn ret_from_thunk(memory: &GuestAddressSpace, state: &mut ScalarState) {
    let ret = read_u64(memory, state.regs[RSP]).unwrap_or(0);
    state.regs[RSP] = state.regs[RSP].wrapping_add(8);
    state.rip = ret;
}

fn advance_after_syscall(memory: &GuestAddressSpace, state: &mut ScalarState) {
    if is_syscall(memory, state.rip) {
        state.rip = state.rip.wrapping_add(2);
        state.regs[RCX] = state.rip;
    } else {
        ret_from_thunk(memory, state);
    }
}

fn win32k_call_no_param(
    fronts: &mut Fronts,
    memory: &mut adv_cpu::amd64::GuestAddressSpace,
    code: u32,
) -> Result<u64, String> {
    match code {
        0 => fronts.desktop_window(memory),
        1 => Ok(0x0010_0008),
        6 => Ok(1),
        _ => Ok(0),
    }
}

fn win32k_call_one_param(
    fronts: &mut Fronts,
    memory: &mut adv_cpu::amd64::GuestAddressSpace,
    arg: u64,
    code: u32,
) -> Result<u64, String> {
    match code {
        0 => Ok(fronts.create_cursor()),
        1 | 2 | 11 | 12 => Ok(1),
        3 | 4 => Ok(0),
        5 | 10 => fronts.write_screen_rect(memory, arg),
        6 => Ok(0x00c0_c0c0),
        7 | 8 => Ok(0x200),
        9 => Ok(system_metric(arg as u32)),
        13 => write_d3dkmt_adapter(memory, arg),
        14 => {
            if arg != 0 {
                memory
                    .write(arg, &[0u8; 256])
                    .map_err(|error| format!("{error:?}"))?;
            }
            Ok(1)
        }
        15 => {
            if arg != 0 {
                memory
                    .write(arg, &[0u8; 256])
                    .map_err(|error| format!("{error:?}"))?;
            }
            Ok(1)
        }
        _ => Ok(0),
    }
}

fn write_icon_size(
    memory: &mut adv_cpu::amd64::GuestAddressSpace,
    width: u64,
    height: u64,
) -> Result<u64, String> {
    if width != 0 {
        memory
            .write(width, &32i32.to_le_bytes())
            .map_err(|error| format!("{error:?}"))?;
    }
    if height != 0 {
        memory
            .write(height, &32i32.to_le_bytes())
            .map_err(|error| format!("{error:?}"))?;
    }
    Ok(1)
}

fn write_d3dkmt_adapter(
    memory: &mut adv_cpu::amd64::GuestAddressSpace,
    desc: u64,
) -> Result<u64, String> {
    if desc == 0 {
        return Ok(0xc000_000d);
    }
    memory
        .write(desc + 64, &1u32.to_le_bytes())
        .map_err(|error| format!("{error:?}"))?;
    memory
        .write(desc + 72, &1u32.to_le_bytes())
        .map_err(|error| format!("{error:?}"))?;
    memory
        .write(desc + 80, &1u32.to_le_bytes())
        .map_err(|error| format!("{error:?}"))?;
    Ok(0)
}

fn device_cap(index: i32) -> u64 {
    match index {
        8 => 640,
        10 => 480,
        12 => 32,
        14 => 1,
        88 | 90 => 96,
        _ => 1,
    }
}

fn system_metric(index: u32) -> u64 {
    match index {
        0 => 640,
        1 => 480,
        2 | 3 | 20 | 21 => 16,
        _ => 1,
    }
}

fn guest_memory_fault(error: &str) -> bool {
    error.contains("Unmapped")
        || error.contains("NonCanonical")
        || error.contains("AddressOverflow")
        || error.contains("PermissionDenied")
}

fn map_error(error: adv_cpu::amd64::MemoryError) -> io::Error {
    io::Error::other(format!("AMD64 memory fault: {error:?}"))
}

fn invalid_pe(error: adv_pe::PeError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn wine64_dist() -> Option<PathBuf> {
        let dist = std::env::var_os("ADV_WINE64_DIST").map(PathBuf::from)?;
        if dist_ready(&dist) {
            Some(dist)
        } else {
            panic!("ADV_WINE64_DIST is set but is not a complete Wine64 distribution");
        }
    }

    fn sha256(path: &Path) -> String {
        let output = Command::new("sha256sum").arg(path).output().unwrap();
        String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    }

    // spec: EXEC-AMD64-60
    #[test]
    fn wine64_session_starts_a_hashed_amd64_probe() {
        let Some(dist) = wine64_dist() else {
            eprintln!("skipped: ADV_WINE64_DIST is not set");
            return;
        };
        let dir = std::env::temp_dir().join("hitode-win64-wine-probe");
        let _ = fs::create_dir_all(&dir);
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/win64_wine.c");
        let exe = dir.join("win64_wine.exe");
        let status = Command::new("x86_64-w64-mingw32-gcc")
            .args(["-O2", "-s", "-o"])
            .arg(&exe)
            .arg(&source)
            .status()
            .expect("x86_64-w64-mingw32-gcc");
        assert!(status.success(), "Win64 probe compile failed");
        let digest = sha256(&exe);
        assert_eq!(digest.len(), 64);
        eprintln!("win64_wine.exe sha256 {digest}");
        let prefix = dir.join("prefix");
        let outcome = run_wine(&exe, &dist, &prefix, Duration::from_secs(180))
            .unwrap_or_else(|error| panic!("Wine64 session failed: {error}"));
        assert!(outcome.instructions > 0);
        assert_eq!(outcome.dist, dist);
        let written = [
            prefix.join("drive_c/wine64-probe.txt"),
            prefix.join("drive_c/windows/system32/wine64-probe.txt"),
            dir.join("wine64-probe.txt"),
        ];
        let body = written.iter().find_map(|path| fs::read(path).ok());
        assert_eq!(
            body.as_deref(),
            Some(b"ok".as_slice()),
            "hashed probe {digest} wrote {body:?}; exit {}; missing {:?}",
            outcome.exit,
            outcome.missing
        );
        // The Linux session result is not a frozen Windows exit.
        assert_eq!(outcome.exit, 0);
    }

    fn hashed_wine64_probe(
        dist: &Path,
        source_name: &str,
        exe_name: &str,
        libs: &[&str],
        marker: &str,
        expect: &[u8],
    ) {
        let dir = std::env::temp_dir().join(format!("hitode-win64-{exe_name}"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(source_name);
        let exe = dir.join(exe_name);
        let mut command = Command::new("x86_64-w64-mingw32-gcc");
        command.args(["-O2", "-s", "-o"]).arg(&exe).arg(&source);
        command.args(libs);
        let status = command.status().expect("x86_64-w64-mingw32-gcc");
        assert!(status.success(), "{exe_name} compile failed");
        let digest = sha256(&exe);
        assert_eq!(digest.len(), 64);
        eprintln!("{exe_name} sha256 {digest}");
        let prefix = dir.join("prefix");
        let outcome = run_wine(&exe, dist, &prefix, Duration::from_secs(180))
            .unwrap_or_else(|error| panic!("Wine64 session failed for {exe_name}: {error}"));
        let written = [
            prefix.join("drive_c").join(marker),
            prefix.join("drive_c/windows/system32").join(marker),
        ];
        let body = written.iter().find_map(|path| fs::read(path).ok());
        assert_eq!(
            body.as_deref(),
            Some(expect),
            "hashed probe {exe_name} {digest} wrote {body:?}; exit {}; missing {:?}",
            outcome.exit,
            outcome.missing
        );
        // The Linux session result is not a frozen Windows exit.
        assert_eq!(outcome.exit, 0);
        assert!(
            outcome.missing.is_empty(),
            "win32k or NT calls missing: {:?}",
            outcome.missing
        );
    }

    // spec: EXEC-AMD64-61 EXEC-AMD64-64 EXEC-AMD64-65
    #[test]
    fn wine64_session_draws_a_hashed_gdi_probe() {
        let Some(dist) = wine64_dist() else {
            eprintln!("skipped: ADV_WINE64_DIST is not set");
            return;
        };
        hashed_wine64_probe(
            &dist,
            "win64_gdi.c",
            "win64_gdi.exe",
            &["-lgdi32"],
            "wine64-gdi.txt",
            b"gdi",
        );
    }

    // spec: DEV-FRAME-15 EXEC-AMD64-61
    #[test]
    fn wine64_session_locks_a_hashed_directdraw_probe() {
        let Some(dist) = wine64_dist() else {
            eprintln!("skipped: ADV_WINE64_DIST is not set");
            return;
        };
        hashed_wine64_probe(
            &dist,
            "win64_ddraw.c",
            "win64_ddraw.exe",
            &["-lddraw"],
            "wine64-ddraw.txt",
            b"dd",
        );
    }

    // spec: DEV-FRAME-15 EXEC-AMD64-61
    #[test]
    fn wine64_session_presents_a_hashed_d3d9_probe() {
        let Some(dist) = wine64_dist() else {
            eprintln!("skipped: ADV_WINE64_DIST is not set");
            return;
        };
        hashed_wine64_probe(
            &dist,
            "win64_d3d9.c",
            "win64_d3d9.exe",
            &["-ld3d9"],
            "wine64-d3d9.txt",
            b"d3",
        );
    }

    // spec: DEV-FRAME-15 EXEC-AMD64-61
    #[test]
    fn wine64_session_plays_a_hashed_directsound_probe() {
        let Some(dist) = wine64_dist() else {
            eprintln!("skipped: ADV_WINE64_DIST is not set");
            return;
        };
        hashed_wine64_probe(
            &dist,
            "win64_dsound.c",
            "win64_dsound.exe",
            &["-ldsound"],
            "wine64-dsound.txt",
            b"ds",
        );
    }

    // spec: DEV-FRAME-15 EXEC-AMD64-61
    #[test]
    fn wine64_session_opens_a_hashed_directshow_probe() {
        let Some(dist) = wine64_dist() else {
            eprintln!("skipped: ADV_WINE64_DIST is not set");
            return;
        };
        hashed_wine64_probe(
            &dist,
            "win64_dshow.c",
            "win64_dshow.exe",
            &["-lole32", "-lstrmiids", "-luuid"],
            "wine64-dshow.txt",
            b"dv",
        );
    }

    // spec: DEV-FRAME-15 EXEC-AMD64-61
    #[test]
    fn wine64_session_reads_a_hashed_input_probe() {
        let Some(dist) = wine64_dist() else {
            eprintln!("skipped: ADV_WINE64_DIST is not set");
            return;
        };
        hashed_wine64_probe(
            &dist,
            "win64_input.c",
            "win64_input.exe",
            &["-luser32"],
            "wine64-input.txt",
            b"in",
        );
    }

    #[test]
    fn empty_path_is_not_a_wine64_distribution() {
        assert!(!dist_ready(Path::new(".")));
    }
}
