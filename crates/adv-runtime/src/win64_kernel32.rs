//! Minimal builtin Win64 `kernel32.dll` host thunks for freestanding AMD64
//! console executables. Unsupported symbols are rejected at import binding.

use super::{
    ALLOC_GRANULARITY, IMAGE_LIMIT, PAGE, allocate_module_base, runtime_error,
    seh::{FunctionTableRegistry, read_context, virtual_unwind, write_context},
};
use adv_cpu::amd64::{GuestAddressSpace, Permissions, ScalarState};
use adv_pe::{Export, ExportTarget};
use std::{
    collections::HashMap,
    io::{self, Write},
    ops::Range,
    time::Instant,
};

const RCX: usize = 1;
const RDX: usize = 2;
const RSP: usize = 4;
const R8: usize = 8;
const R9: usize = 9;

const PROCESS_HEAP_HANDLE: u64 = 0x0001_0000;
pub(super) const KERNEL32_HANDLE: u64 = 0x0000_7ff0_0001_0000;
pub(super) const NTDLL_HANDLE: u64 = 0x0000_7ff0_0002_0000;
const STD_INPUT_HANDLE: u32 = (-10_i32) as u32;
const STD_OUTPUT_HANDLE: u32 = (-11_i32) as u32;
const STD_ERROR_HANDLE: u32 = (-12_i32) as u32;
const HANDLE_STDIN: u64 = 0x10;
const HANDLE_STDOUT: u64 = 0x14;
const HANDLE_STDERR: u64 = 0x18;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;

pub(super) const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;
pub(super) const ERROR_MOD_NOT_FOUND: u32 = 126;
pub(super) const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_NO_MORE_ITEMS: u32 = 259;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const HEAP_ZERO_MEMORY: u32 = 0x8;
const MAX_WRITE_CHUNK: usize = 1 << 20;
const HEAP_CHUNK_SIZE: u64 = ALLOC_GRANULARITY;

pub(super) struct LoadedModule {
    pub(super) name: String,
    pub(super) base: u64,
    pub(super) entry_va: u64,
    pub(super) exports: Vec<Export>,
    pub(super) ref_count: u32,
    pub(super) pinned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Thunk {
    ExitProcess,
    GetCurrentProcessId,
    GetCurrentThreadId,
    GetCurrentProcess,
    GetCurrentThread,
    GetLastError,
    SetLastError,
    GetStdHandle,
    WriteFile,
    GetModuleHandleA,
    GetModuleHandleW,
    LoadLibraryA,
    LoadLibraryW,
    LoadLibraryExA,
    LoadLibraryExW,
    GetProcAddress,
    FreeLibrary,
    GetProcessHeap,
    HeapAlloc,
    HeapReAlloc,
    HeapFree,
    HeapSize,
    VirtualAlloc,
    VirtualFree,
    VirtualProtect,
    TlsAlloc,
    TlsGetValue,
    TlsSetValue,
    TlsFree,
    QueryPerformanceFrequency,
    QueryPerformanceCounter,
    IsProcessorFeaturePresent,
    RtlLookupFunctionEntry,
    RtlVirtualUnwind,
    RtlCaptureContext,
    RtlRestoreContext,
    RtlAddFunctionTable,
    RtlDeleteFunctionTable,
    RtlUnwindEx,
    RtlUnwind,
    SetUnhandledExceptionFilter,
    UnhandledExceptionFilter,
    RaiseException,
}

pub(super) enum ThunkOutcome {
    Continue,
    Exit(u32),
    RaiseException {
        code: u32,
        flags: u32,
        address: u64,
        params: Vec<u64>,
    },
    UnwindEx {
        target_frame: u64,
        target_ip: u64,
        exception_record: u64,
        return_value: u64,
        context_record: u64,
    },
    LoadLibrary {
        name: String,
        flags: u32,
    },
    FreeLibrary {
        handle: u64,
    },
}

impl Thunk {
    pub(super) fn is_builtin_dll(dll_lower: &str) -> bool {
        matches!(dll_lower, "kernel32.dll" | "ntdll.dll")
    }

    pub(super) fn resolve(dll_lower: &str, name: &str) -> Option<Self> {
        if !Self::is_builtin_dll(dll_lower) {
            return None;
        }
        if let Some(rtl) = match name {
            "RtlLookupFunctionEntry" => Some(Self::RtlLookupFunctionEntry),
            "RtlVirtualUnwind" => Some(Self::RtlVirtualUnwind),
            "RtlCaptureContext" => Some(Self::RtlCaptureContext),
            "RtlRestoreContext" => Some(Self::RtlRestoreContext),
            "RtlAddFunctionTable" => Some(Self::RtlAddFunctionTable),
            "RtlDeleteFunctionTable" => Some(Self::RtlDeleteFunctionTable),
            "RtlUnwindEx" => Some(Self::RtlUnwindEx),
            "RtlUnwind" => Some(Self::RtlUnwind),
            _ => None,
        } {
            return Some(rtl);
        }
        if dll_lower != "kernel32.dll" {
            return None;
        }
        Some(match name {
            "ExitProcess" => Self::ExitProcess,
            "GetCurrentProcessId" => Self::GetCurrentProcessId,
            "GetCurrentThreadId" => Self::GetCurrentThreadId,
            "GetCurrentProcess" => Self::GetCurrentProcess,
            "GetCurrentThread" => Self::GetCurrentThread,
            "GetLastError" => Self::GetLastError,
            "SetLastError" => Self::SetLastError,
            "GetStdHandle" => Self::GetStdHandle,
            "WriteFile" => Self::WriteFile,
            "GetModuleHandleA" => Self::GetModuleHandleA,
            "GetModuleHandleW" => Self::GetModuleHandleW,
            "LoadLibraryA" => Self::LoadLibraryA,
            "LoadLibraryW" => Self::LoadLibraryW,
            "LoadLibraryExA" => Self::LoadLibraryExA,
            "LoadLibraryExW" => Self::LoadLibraryExW,
            "GetProcAddress" => Self::GetProcAddress,
            "FreeLibrary" => Self::FreeLibrary,
            "GetProcessHeap" => Self::GetProcessHeap,
            "HeapAlloc" => Self::HeapAlloc,
            "HeapReAlloc" => Self::HeapReAlloc,
            "HeapFree" => Self::HeapFree,
            "HeapSize" => Self::HeapSize,
            "VirtualAlloc" => Self::VirtualAlloc,
            "VirtualFree" => Self::VirtualFree,
            "VirtualProtect" => Self::VirtualProtect,
            "TlsAlloc" => Self::TlsAlloc,
            "TlsGetValue" => Self::TlsGetValue,
            "TlsSetValue" => Self::TlsSetValue,
            "TlsFree" => Self::TlsFree,
            "QueryPerformanceFrequency" => Self::QueryPerformanceFrequency,
            "QueryPerformanceCounter" => Self::QueryPerformanceCounter,
            "IsProcessorFeaturePresent" => Self::IsProcessorFeaturePresent,
            "SetUnhandledExceptionFilter" => Self::SetUnhandledExceptionFilter,
            "UnhandledExceptionFilter" => Self::UnhandledExceptionFilter,
            "RaiseException" => Self::RaiseException,
            _ => return None,
        })
    }
}

pub(super) struct ThunkTable {
    base: u64,
    slots: Vec<Thunk>,
    by_thunk: HashMap<Thunk, u64>,
}

impl ThunkTable {
    pub(super) fn new(base: u64) -> Self {
        Self {
            base,
            slots: Vec::new(),
            by_thunk: HashMap::new(),
        }
    }

    pub(super) fn register(&mut self, thunk: Thunk) -> io::Result<u64> {
        if let Some(&va) = self.by_thunk.get(&thunk) {
            return Ok(va);
        }
        let index = self.slots.len() as u64;
        if index * 8 >= PAGE {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AMD64 builtin thunk table exhausted",
            ));
        }
        let va = self.base + index * 8;
        self.slots.push(thunk);
        self.by_thunk.insert(thunk, va);
        Ok(va)
    }

    pub(super) fn lookup(&self, rip: u64) -> Option<Thunk> {
        let offset = rip.checked_sub(self.base)?;
        if offset >= PAGE || !offset.is_multiple_of(8) {
            return None;
        }
        self.slots.get((offset / 8) as usize).copied()
    }
}

pub(super) struct Kernel32Host {
    pub(super) exe_base: u64,
    teb_base: u64,
    pub(super) module_limit: u64,
    pub(super) modules: Vec<LoadedModule>,
    pub(super) occupied: Vec<Range<u64>>,
    pub(super) total_mapped: u64,
    virtual_allocs: HashMap<u64, u64>,
    heap_allocs: HashMap<u64, u64>,
    heap_cursor: u64,
    heap_end: u64,
    tls_slots: [Option<u64>; 64],
    started: Instant,
    pub(super) pdata: FunctionTableRegistry,
    pub(super) unhandled_filter: u64,
    pub(super) exception_scratch: u64,
}

impl Kernel32Host {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        exe_base: u64,
        teb_base: u64,
        module_limit: u64,
        modules: Vec<LoadedModule>,
        occupied: Vec<Range<u64>>,
        total_mapped: u64,
        started: Instant,
        pdata: FunctionTableRegistry,
    ) -> Self {
        Self {
            exe_base,
            teb_base,
            module_limit,
            modules,
            occupied,
            total_mapped,
            virtual_allocs: HashMap::new(),
            heap_allocs: HashMap::new(),
            heap_cursor: 0,
            heap_end: 0,
            tls_slots: [None; 64],
            started,
            pdata,
            unhandled_filter: 0,
            exception_scratch: 0,
        }
    }

    pub(super) fn set_last_error(
        &self,
        memory: &mut GuestAddressSpace,
        code: u32,
    ) -> io::Result<()> {
        write_u32(memory, self.teb_base + 0x68, code)
    }

    pub(super) fn dispatch(
        &mut self,
        thunk: Thunk,
        state: &mut ScalarState,
        memory: &mut GuestAddressSpace,
        thunks: &mut ThunkTable,
    ) -> io::Result<ThunkOutcome> {
        let a1 = state.regs[RCX];
        if thunk == Thunk::ExitProcess {
            return Ok(ThunkOutcome::Exit(a1 as u32));
        }
        let old_rsp = state.regs[RSP];
        let ret_addr = read_u64(memory, old_rsp)?;
        if !is_canonical(ret_addr) {
            return Err(runtime_error("non-canonical thunk return address"));
        }
        let a2 = state.regs[RDX];
        let a3 = state.regs[R8];
        let a4 = state.regs[R9];

        let ret_val = match thunk {
            Thunk::ExitProcess => unreachable!(),
            Thunk::GetCurrentProcessId => 1,
            Thunk::GetCurrentThreadId => 1,
            Thunk::GetCurrentProcess => u64::MAX,
            Thunk::GetCurrentThread => u64::MAX - 1,
            Thunk::GetLastError => u64::from(read_u32(memory, self.teb_base + 0x68)?),
            Thunk::SetLastError => {
                write_u32(memory, self.teb_base + 0x68, a1 as u32)?;
                0
            }
            Thunk::GetStdHandle => match a1 as u32 {
                STD_INPUT_HANDLE => HANDLE_STDIN,
                STD_OUTPUT_HANDLE => HANDLE_STDOUT,
                STD_ERROR_HANDLE => HANDLE_STDERR,
                _ => {
                    write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_HANDLE)?;
                    INVALID_HANDLE_VALUE
                }
            },
            Thunk::WriteFile => {
                let overlapped = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                self.write_file(memory, a1, a2, a3 as u32, a4, overlapped)?
            }
            Thunk::GetModuleHandleA => self.get_module_handle(memory, a1, false)?,
            Thunk::GetModuleHandleW => self.get_module_handle(memory, a1, true)?,
            Thunk::LoadLibraryA | Thunk::LoadLibraryW => {
                if a1 == 0 {
                    self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                    0
                } else {
                    let name = if thunk == Thunk::LoadLibraryW {
                        read_utf16_z(memory, a1, 260)?
                    } else {
                        read_ascii_z(memory, a1, 260)?
                    };
                    state.regs[RSP] = old_rsp.wrapping_add(8);
                    state.rip = ret_addr;
                    return Ok(ThunkOutcome::LoadLibrary { name, flags: 0 });
                }
            }
            Thunk::LoadLibraryExA | Thunk::LoadLibraryExW => {
                if a1 == 0 || a2 != 0 {
                    self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                    0
                } else {
                    let name = if thunk == Thunk::LoadLibraryExW {
                        read_utf16_z(memory, a1, 260)?
                    } else {
                        read_ascii_z(memory, a1, 260)?
                    };
                    state.regs[RSP] = old_rsp.wrapping_add(8);
                    state.rip = ret_addr;
                    return Ok(ThunkOutcome::LoadLibrary {
                        name,
                        flags: a3 as u32,
                    });
                }
            }
            Thunk::GetProcAddress => self.get_proc_address(memory, thunks, a1, a2)?,
            Thunk::FreeLibrary => {
                state.regs[RSP] = old_rsp.wrapping_add(8);
                state.rip = ret_addr;
                return Ok(ThunkOutcome::FreeLibrary { handle: a1 });
            }
            Thunk::GetProcessHeap => PROCESS_HEAP_HANDLE,
            Thunk::HeapAlloc => self.heap_alloc(memory, a1, a2 as u32, a3)?,
            Thunk::HeapReAlloc => self.heap_realloc(memory, a1, a2 as u32, a3, a4)?,
            Thunk::HeapFree => self.heap_free(memory, a1, a3)?,
            Thunk::HeapSize => self.heap_size(a1, a3),
            Thunk::VirtualAlloc => self.virtual_alloc(memory, a1, a2, a3 as u32, a4 as u32)?,
            Thunk::VirtualFree => self.virtual_free(memory, a1, a2, a3 as u32)?,
            Thunk::VirtualProtect => self.virtual_protect(memory, a1, a2, a3 as u32, a4)?,
            Thunk::TlsAlloc => self.tls_alloc(memory)?,
            Thunk::TlsGetValue => self.tls_get(memory, a1 as u32)?,
            Thunk::TlsSetValue => self.tls_set(memory, a1 as u32, a2)?,
            Thunk::TlsFree => self.tls_free(memory, a1 as u32)?,
            Thunk::QueryPerformanceFrequency => {
                if a1 == 0 {
                    write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
                    0
                } else {
                    write_u64(memory, a1, 10_000_000)?;
                    1
                }
            }
            Thunk::QueryPerformanceCounter => {
                if a1 == 0 {
                    write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
                    0
                } else {
                    let ticks = (self.started.elapsed().as_nanos() / 100) as u64;
                    write_u64(memory, a1, ticks)?;
                    1
                }
            }
            Thunk::IsProcessorFeaturePresent => {
                // Report only SSE (6), SSE2 (10), and NX (12).
                u64::from(matches!(a1 as u32, 6 | 10 | 12))
            }
            Thunk::RtlLookupFunctionEntry => {
                if let Some((base, va, _)) = self.pdata.lookup(memory, a1)? {
                    if a2 != 0 {
                        write_u64(memory, a2, base)?;
                    }
                    va
                } else {
                    if a2 != 0 {
                        write_u64(memory, a2, 0)?;
                    }
                    0
                }
            }
            Thunk::RtlVirtualUnwind => {
                let context_va = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                let handler_data_ptr = read_u64(memory, old_rsp.wrapping_add(0x30))?;
                let establisher_ptr = read_u64(memory, old_rsp.wrapping_add(0x38))?;
                let res = virtual_unwind(memory, a1 as u32, a2, a3, a4, context_va)?;
                if handler_data_ptr != 0 {
                    write_u64(memory, handler_data_ptr, res.handler_data_va)?;
                }
                if establisher_ptr != 0 {
                    write_u64(memory, establisher_ptr, res.establisher_frame)?;
                }
                res.handler_va
            }
            Thunk::RtlCaptureContext => {
                if a1 != 0 {
                    let mut captured = state.clone();
                    captured.regs[RSP] = old_rsp.wrapping_add(8);
                    captured.rip = ret_addr;
                    write_context(memory, a1, &captured)?;
                }
                0
            }
            Thunk::RtlRestoreContext => {
                if a1 == 0 {
                    return Err(runtime_error("RtlRestoreContext called with null CONTEXT"));
                }
                read_context(memory, a1, state)?;
                if !is_canonical(state.rip) {
                    return Err(runtime_error("non-canonical RtlRestoreContext RIP"));
                }
                return Ok(ThunkOutcome::Continue);
            }
            Thunk::RtlAddFunctionTable => {
                if a1 == 0 || a2 == 0 {
                    0
                } else {
                    self.pdata.add_dynamic(a1, a2 as u32, a3);
                    1
                }
            }
            Thunk::RtlDeleteFunctionTable => u64::from(self.pdata.delete_dynamic(a1)),
            Thunk::RtlUnwindEx => {
                let context_record = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                state.regs[RSP] = old_rsp.wrapping_add(8);
                state.rip = ret_addr;
                return Ok(ThunkOutcome::UnwindEx {
                    target_frame: a1,
                    target_ip: a2,
                    exception_record: a3,
                    return_value: a4,
                    context_record,
                });
            }
            Thunk::RtlUnwind => {
                state.regs[RSP] = old_rsp.wrapping_add(8);
                state.rip = ret_addr;
                return Ok(ThunkOutcome::UnwindEx {
                    target_frame: a1,
                    target_ip: a2,
                    exception_record: a3,
                    return_value: a4,
                    context_record: 0,
                });
            }
            Thunk::SetUnhandledExceptionFilter => {
                let prev = self.unhandled_filter;
                self.unhandled_filter = a1;
                prev
            }
            Thunk::UnhandledExceptionFilter => 0,
            Thunk::RaiseException => {
                let count = (a3 as usize).min(15);
                let mut params = Vec::with_capacity(count);
                if count > 0 && a4 != 0 {
                    for i in 0..count {
                        params.push(read_u64(memory, a4 + (i as u64) * 8)?);
                    }
                }
                state.regs[RSP] = old_rsp.wrapping_add(8);
                state.rip = ret_addr;
                return Ok(ThunkOutcome::RaiseException {
                    code: a1 as u32,
                    flags: a2 as u32,
                    address: ret_addr,
                    params,
                });
            }
        };

        state.regs[0] = ret_val;
        state.regs[RSP] = old_rsp.wrapping_add(8);
        state.rip = ret_addr;
        Ok(ThunkOutcome::Continue)
    }

    fn write_file(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        buf_ptr: u64,
        len: u32,
        written_ptr: u64,
        overlapped: u64,
    ) -> io::Result<u64> {
        if overlapped != 0 || !matches!(handle, HANDLE_STDOUT | HANDLE_STDERR) {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        let count = len as usize;
        if count > MAX_WRITE_CHUNK {
            write_u32(memory, self.teb_base + 0x68, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        }
        let mut buf = vec![0u8; count];
        if count > 0 {
            memory.read(buf_ptr, &mut buf).map_err(runtime_error)?;
        }
        let write_res = if handle == HANDLE_STDOUT {
            let mut out = io::stdout().lock();
            out.write_all(&buf).and_then(|()| out.flush())
        } else {
            let mut err = io::stderr().lock();
            err.write_all(&buf).and_then(|()| err.flush())
        };
        if write_res.is_err() {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        if written_ptr != 0 {
            write_u32(memory, written_ptr, len)?;
        }
        Ok(1)
    }

    fn get_module_handle(
        &mut self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            return Ok(self.exe_base);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 260)?
        } else {
            read_ascii_z(memory, name_ptr, 260)?
        };
        let query = raw.to_ascii_lowercase();
        let with_dll = if query.ends_with(".dll") {
            query.clone()
        } else {
            format!("{query}.dll")
        };
        for module in &self.modules {
            if module.name == query || module.name == with_dll {
                return Ok(module.base);
            }
        }
        if let Some(handle) = builtin_module_handle(&with_dll) {
            return Ok(handle);
        }
        write_u32(memory, self.teb_base + 0x68, ERROR_MOD_NOT_FOUND)?;
        Ok(0)
    }

    fn get_proc_address(
        &mut self,
        memory: &mut GuestAddressSpace,
        thunks: &mut ThunkTable,
        hmodule: u64,
        proc_name_or_ord: u64,
    ) -> io::Result<u64> {
        if proc_name_or_ord == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let is_ordinal = (proc_name_or_ord >> 16) == 0;
        if let Some(builtin_dll) = builtin_dll_for_handle(hmodule) {
            if is_ordinal {
                self.set_last_error(memory, ERROR_PROC_NOT_FOUND)?;
                return Ok(0);
            }
            let name = read_ascii_z(memory, proc_name_or_ord, 260)?;
            if let Some(thunk) = Thunk::resolve(builtin_dll, &name) {
                return thunks.register(thunk);
            }
            self.set_last_error(memory, ERROR_PROC_NOT_FOUND)?;
            return Ok(0);
        }
        let Some(module) = self.modules.iter().find(|m| m.base == hmodule) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        let export = if is_ordinal {
            let ordinal = proc_name_or_ord as u16;
            module.exports.iter().find(|e| e.ordinal == ordinal)
        } else {
            let name = read_ascii_z(memory, proc_name_or_ord, 260)?;
            module
                .exports
                .iter()
                .find(|e| e.name.as_deref() == Some(name.as_str()))
        };
        if let Some(entry) = export
            && let ExportTarget::Rva(rva) = entry.target
        {
            return Ok(module.base + u64::from(rva));
        }
        self.set_last_error(memory, ERROR_PROC_NOT_FOUND)?;
        Ok(0)
    }

    pub(super) fn alloc_pages(
        &mut self,
        memory: &mut GuestAddressSpace,
        preferred: u64,
        size: u64,
        perms: Permissions,
    ) -> io::Result<Option<u64>> {
        let Some(aligned_size) = size.max(PAGE).checked_next_multiple_of(PAGE) else {
            return Ok(None);
        };
        let Some(next_total) = self.total_mapped.checked_add(aligned_size) else {
            return Ok(None);
        };
        if next_total > IMAGE_LIMIT {
            return Ok(None);
        }
        let Ok(base) =
            allocate_module_base(preferred, aligned_size, self.module_limit, &self.occupied)
        else {
            return Ok(None);
        };
        memory
            .map_zeroed(base, aligned_size, perms)
            .map_err(runtime_error)?;
        self.occupied.push(base..base + aligned_size);
        self.total_mapped = next_total;
        Ok(Some(base))
    }

    fn virtual_alloc(
        &mut self,
        memory: &mut GuestAddressSpace,
        addr: u64,
        size: u64,
        alloc_type: u32,
        protect: u32,
    ) -> io::Result<u64> {
        if size == 0 || (alloc_type & (MEM_COMMIT | MEM_RESERVE)) == 0 {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let Some(perms) = win_protect_to_perms(protect) else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        let Some(aligned_size) = size.checked_next_multiple_of(PAGE) else {
            write_u32(memory, self.teb_base + 0x68, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        };
        let preferred = if addr != 0 {
            addr & !(PAGE - 1)
        } else {
            ALLOC_GRANULARITY
        };
        let Some(base) = self.alloc_pages(memory, preferred, aligned_size, perms)? else {
            write_u32(memory, self.teb_base + 0x68, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        };
        self.virtual_allocs.insert(base, aligned_size);
        Ok(base)
    }

    fn virtual_free(
        &mut self,
        memory: &mut GuestAddressSpace,
        addr: u64,
        size: u64,
        free_type: u32,
    ) -> io::Result<u64> {
        if free_type & MEM_RELEASE == 0 || size != 0 {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let Some(mapped_size) = self.virtual_allocs.remove(&addr) else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        memory.unmap(addr, mapped_size).map_err(runtime_error)?;
        self.occupied
            .retain(|r| !(r.start == addr && r.end == addr + mapped_size));
        self.total_mapped = self.total_mapped.saturating_sub(mapped_size);
        Ok(1)
    }

    fn virtual_protect(
        &mut self,
        memory: &mut GuestAddressSpace,
        addr: u64,
        size: u64,
        new_protect: u32,
        old_protect_ptr: u64,
    ) -> io::Result<u64> {
        if size == 0 || old_protect_ptr == 0 {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let Some(perms) = win_protect_to_perms(new_protect) else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        let start = addr & !(PAGE - 1);
        let Some(end) = addr
            .checked_add(size)
            .and_then(|v| v.checked_next_multiple_of(PAGE))
        else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        if memory.protect(start, end - start, perms).is_err() {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        // Report PAGE_READWRITE (0x04) as previous protection.
        write_u32(memory, old_protect_ptr, 0x04)?;
        Ok(1)
    }

    fn heap_alloc(
        &mut self,
        memory: &mut GuestAddressSpace,
        heap: u64,
        flags: u32,
        bytes: u64,
    ) -> io::Result<u64> {
        if heap != PROCESS_HEAP_HANDLE {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        let Some(aligned) = bytes.max(16).checked_next_multiple_of(16) else {
            write_u32(memory, self.teb_base + 0x68, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        };
        if self
            .heap_cursor
            .checked_add(aligned)
            .is_none_or(|end| end > self.heap_end)
        {
            let chunk = aligned.max(HEAP_CHUNK_SIZE);
            let rw = Permissions {
                read: true,
                write: true,
                execute: false,
            };
            let Some(base) = self.alloc_pages(memory, ALLOC_GRANULARITY, chunk, rw)? else {
                write_u32(memory, self.teb_base + 0x68, ERROR_NOT_ENOUGH_MEMORY)?;
                return Ok(0);
            };
            let chunk_size = chunk.next_multiple_of(PAGE);
            self.heap_cursor = base;
            self.heap_end = base + chunk_size;
        }
        let ptr = self.heap_cursor;
        self.heap_cursor += aligned;
        // Pages from alloc_pages are already zeroed, so HEAP_ZERO_MEMORY is satisfied.
        let _ = flags & HEAP_ZERO_MEMORY;
        self.heap_allocs.insert(ptr, bytes);
        Ok(ptr)
    }

    fn heap_realloc(
        &mut self,
        memory: &mut GuestAddressSpace,
        heap: u64,
        flags: u32,
        ptr: u64,
        new_bytes: u64,
    ) -> io::Result<u64> {
        if heap != PROCESS_HEAP_HANDLE {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        let Some(&old_size) = self.heap_allocs.get(&ptr) else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        let new_ptr = self.heap_alloc(memory, heap, flags, new_bytes)?;
        if new_ptr == 0 {
            return Ok(0);
        }
        let copy_len = old_size.min(new_bytes) as usize;
        if copy_len > 0 {
            let mut tmp = vec![0u8; copy_len];
            memory.read(ptr, &mut tmp).map_err(runtime_error)?;
            memory.write(new_ptr, &tmp).map_err(runtime_error)?;
        }
        self.heap_allocs.remove(&ptr);
        Ok(new_ptr)
    }

    fn heap_free(
        &mut self,
        memory: &mut GuestAddressSpace,
        heap: u64,
        ptr: u64,
    ) -> io::Result<u64> {
        if heap != PROCESS_HEAP_HANDLE {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        if ptr == 0 {
            return Ok(1);
        }
        if self.heap_allocs.remove(&ptr).is_some() {
            Ok(1)
        } else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    fn heap_size(&self, heap: u64, ptr: u64) -> u64 {
        if heap != PROCESS_HEAP_HANDLE {
            return u64::MAX;
        }
        self.heap_allocs.get(&ptr).copied().unwrap_or(u64::MAX)
    }

    fn tls_alloc(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        for (i, slot) in self.tls_slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(0);
                return Ok(i as u64);
            }
        }
        write_u32(memory, self.teb_base + 0x68, ERROR_NO_MORE_ITEMS)?;
        Ok(u64::from(u32::MAX))
    }

    fn tls_get(&mut self, memory: &mut GuestAddressSpace, index: u32) -> io::Result<u64> {
        if let Some(Some(val)) = self.tls_slots.get(index as usize) {
            write_u32(memory, self.teb_base + 0x68, 0)?;
            Ok(*val)
        } else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    fn tls_set(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
        value: u64,
    ) -> io::Result<u64> {
        if let Some(slot @ Some(_)) = self.tls_slots.get_mut(index as usize) {
            *slot = Some(value);
            Ok(1)
        } else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    fn tls_free(&mut self, memory: &mut GuestAddressSpace, index: u32) -> io::Result<u64> {
        if let Some(slot @ Some(_)) = self.tls_slots.get_mut(index as usize) {
            *slot = None;
            Ok(1)
        } else {
            write_u32(memory, self.teb_base + 0x68, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }
}

fn win_protect_to_perms(protect: u32) -> Option<Permissions> {
    Some(match protect & 0xff {
        0x01 => Permissions::default(), // PAGE_NOACCESS
        0x02 => Permissions {
            read: true,
            write: false,
            execute: false,
        }, // PAGE_READONLY
        0x04 | 0x08 => Permissions {
            read: true,
            write: true,
            execute: false,
        }, // PAGE_READWRITE / PAGE_WRITECOPY
        0x10 => Permissions {
            read: false,
            write: false,
            execute: true,
        }, // PAGE_EXECUTE
        0x20 => Permissions {
            read: true,
            write: false,
            execute: true,
        }, // PAGE_EXECUTE_READ
        0x40 | 0x80 => Permissions {
            read: true,
            write: true,
            execute: true,
        }, // PAGE_EXECUTE_READWRITE / PAGE_EXECUTE_WRITECOPY
        _ => return None,
    })
}

fn is_canonical(addr: u64) -> bool {
    !((1 << 47)..0xffff_8000_0000_0000).contains(&addr)
}

fn read_u32(memory: &GuestAddressSpace, addr: u64) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    memory.read(addr, &mut buf).map_err(runtime_error)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64(memory: &GuestAddressSpace, addr: u64) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    memory.read(addr, &mut buf).map_err(runtime_error)?;
    Ok(u64::from_le_bytes(buf))
}

fn write_u32(memory: &mut GuestAddressSpace, addr: u64, val: u32) -> io::Result<()> {
    memory
        .write(addr, &val.to_le_bytes())
        .map_err(runtime_error)
}

fn write_u64(memory: &mut GuestAddressSpace, addr: u64, val: u64) -> io::Result<()> {
    memory
        .write(addr, &val.to_le_bytes())
        .map_err(runtime_error)
}

fn read_ascii_z(memory: &GuestAddressSpace, addr: u64, max_len: usize) -> io::Result<String> {
    let mut out = Vec::new();
    for i in 0..max_len {
        let mut b = [0u8; 1];
        memory
            .read(addr + i as u64, &mut b)
            .map_err(runtime_error)?;
        if b[0] == 0 {
            break;
        }
        out.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn read_utf16_z(memory: &GuestAddressSpace, addr: u64, max_chars: usize) -> io::Result<String> {
    let mut units = Vec::new();
    for i in 0..max_chars {
        let mut b = [0u8; 2];
        memory
            .read(addr + (i as u64) * 2, &mut b)
            .map_err(runtime_error)?;
        let u = u16::from_le_bytes(b);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Ok(String::from_utf16_lossy(&units))
}

pub(super) fn builtin_module_handle(dll_lower_with_ext: &str) -> Option<u64> {
    match dll_lower_with_ext {
        "kernel32.dll" => Some(KERNEL32_HANDLE),
        "ntdll.dll" => Some(NTDLL_HANDLE),
        _ => None,
    }
}

pub(super) fn builtin_dll_for_handle(handle: u64) -> Option<&'static str> {
    match handle {
        KERNEL32_HANDLE => Some("kernel32.dll"),
        NTDLL_HANDLE => Some("ntdll.dll"),
        _ => None,
    }
}
