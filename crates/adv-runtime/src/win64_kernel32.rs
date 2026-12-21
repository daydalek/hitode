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
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
const FIRST_FILE_HANDLE: u64 = 0x100;
const FIRST_FIND_HANDLE: u64 = 0x0002_0000;
const FIRST_EVENT_HANDLE: u64 = 0x0003_0000;
const FIRST_MAPPING_HANDLE: u64 = 0x0004_0000;
const FIRST_MUTEX_HANDLE: u64 = 0x0005_0000;
const FIRST_SEMAPHORE_HANDLE: u64 = 0x0006_0000;
const INVALID_HANDLE_VALUE: u64 = u64::MAX;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
pub(super) const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_FILE_EXISTS: u32 = 80;
pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub(super) const ERROR_MOD_NOT_FOUND: u32 = 126;
pub(super) const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_NEGATIVE_SEEK: u32 = 131;
const ERROR_DIR_NOT_EMPTY: u32 = 145;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_DIRECTORY: u32 = 267;
const ERROR_NO_UNICODE_TRANSLATION: u32 = 1113;
const POINTER_COOKIE: u64 = 0x5A3C_96E1_7B2D_48F5;
const FILETIME_UNIX_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;
const FILE_TYPE_DISK: u64 = 1;
const FILE_TYPE_CHAR: u64 = 2;
const INVALID_FILE_ATTRIBUTES: u64 = u32::MAX as u64;
const FILE_ATTRIBUTE_READONLY: u64 = 0x01;
const FILE_ATTRIBUTE_DIRECTORY: u64 = 0x10;
const FILE_ATTRIBUTE_ARCHIVE: u64 = 0x20;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
const VOLUME_SERIAL: u32 = 0x4854_4431;
const WAIT_OBJECT_0: u64 = 0;
const WAIT_TIMEOUT: u64 = 0x102;
const WAIT_FAILED: u64 = u32::MAX as u64;
const ERROR_LOCK_VIOLATION: u32 = 33;
const ERROR_NOT_LOCKED: u32 = 158;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const ERROR_NOT_OWNER: u32 = 288;
const ERROR_TOO_MANY_POSTS: u32 = 298;
const ERROR_INVALID_FLAGS: u32 = 1004;
const FILE_MAP_COPY: u32 = 0x0001;
const FILE_MAP_WRITE: u32 = 0x0002;
const FILE_MAP_ALL_ACCESS: u32 = 0x000f_001f;
const DUPLICATE_CLOSE_SOURCE: u32 = 0x0001;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0002;
const DEFAULT_EXE_PATH: &str = "C:\\app.exe";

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
    FlsAlloc,
    FlsGetValue,
    FlsSetValue,
    FlsFree,
    InitializeCriticalSection,
    InitializeCriticalSectionAndSpinCount,
    InitializeCriticalSectionEx,
    EnterCriticalSection,
    TryEnterCriticalSection,
    LeaveCriticalSection,
    DeleteCriticalSection,
    GetCommandLineA,
    GetCommandLineW,
    GetEnvironmentStrings,
    GetEnvironmentStringsW,
    FreeEnvironmentStringsA,
    FreeEnvironmentStringsW,
    GetModuleFileNameA,
    GetModuleFileNameW,
    GetStartupInfoA,
    GetStartupInfoW,
    EncodePointer,
    DecodePointer,
    GetSystemTimeAsFileTime,
    GetTickCount,
    GetTickCount64,
    IsDebuggerPresent,
    GetACP,
    GetFileType,
    CloseHandle,
    SetStdHandle,
    GetConsoleMode,
    WriteConsoleA,
    WriteConsoleW,
    FlushFileBuffers,
    ReadFile,
    CreateFileA,
    CreateFileW,
    SetFilePointerEx,
    GetFileSizeEx,
    SetEndOfFile,
    DeleteFileA,
    DeleteFileW,
    GetFileAttributesA,
    GetFileAttributesW,
    CreateDirectoryA,
    CreateDirectoryW,
    GetCurrentDirectoryA,
    GetCurrentDirectoryW,
    SetCurrentDirectoryA,
    SetCurrentDirectoryW,
    GetFullPathNameA,
    GetFullPathNameW,
    FindFirstFileA,
    FindFirstFileW,
    FindNextFileA,
    FindNextFileW,
    FindClose,
    RemoveDirectoryA,
    RemoveDirectoryW,
    MoveFileA,
    MoveFileW,
    MoveFileExA,
    MoveFileExW,
    GetFileInformationByHandle,
    GetTempPathA,
    GetTempPathW,
    CopyFileA,
    CopyFileW,
    SetFileAttributesA,
    SetFileAttributesW,
    GetFileAttributesExA,
    GetFileAttributesExW,
    GetFileTime,
    SetFileTime,
    GetTempFileNameA,
    GetTempFileNameW,
    CreateEventA,
    CreateEventW,
    SetEvent,
    ResetEvent,
    WaitForSingleObject,
    Sleep,
    GetSystemTime,
    GetLocalTime,
    CreateFileMappingA,
    CreateFileMappingW,
    MapViewOfFile,
    UnmapViewOfFile,
    FlushViewOfFile,
    CreateMutexA,
    CreateMutexW,
    ReleaseMutex,
    CreateSemaphoreA,
    CreateSemaphoreW,
    ReleaseSemaphore,
    WaitForMultipleObjects,
    GetSystemInfo,
    GetNativeSystemInfo,
    GetEnvironmentVariableA,
    GetEnvironmentVariableW,
    SetEnvironmentVariableA,
    SetEnvironmentVariableW,
    ExpandEnvironmentStringsA,
    ExpandEnvironmentStringsW,
    GetVersionExA,
    GetVersionExW,
    GetUserDefaultLCID,
    GetLocaleInfoA,
    GetLocaleInfoW,
    DuplicateHandle,
    LockFile,
    UnlockFile,
    LockFileEx,
    UnlockFileEx,
    SetConsoleMode,
    GetCPInfo,
    MultiByteToWideChar,
    WideCharToMultiByte,
    GetStringTypeW,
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
    CallFlsCallback {
        callback: u64,
        value: u64,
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
            "FlsAlloc" => Self::FlsAlloc,
            "FlsGetValue" => Self::FlsGetValue,
            "FlsSetValue" => Self::FlsSetValue,
            "FlsFree" => Self::FlsFree,
            "InitializeCriticalSection" => Self::InitializeCriticalSection,
            "InitializeCriticalSectionAndSpinCount" => Self::InitializeCriticalSectionAndSpinCount,
            "InitializeCriticalSectionEx" => Self::InitializeCriticalSectionEx,
            "EnterCriticalSection" => Self::EnterCriticalSection,
            "TryEnterCriticalSection" => Self::TryEnterCriticalSection,
            "LeaveCriticalSection" => Self::LeaveCriticalSection,
            "DeleteCriticalSection" => Self::DeleteCriticalSection,
            "GetCommandLineA" => Self::GetCommandLineA,
            "GetCommandLineW" => Self::GetCommandLineW,
            "GetEnvironmentStrings" | "GetEnvironmentStringsA" => Self::GetEnvironmentStrings,
            "GetEnvironmentStringsW" => Self::GetEnvironmentStringsW,
            "FreeEnvironmentStringsA" => Self::FreeEnvironmentStringsA,
            "FreeEnvironmentStringsW" => Self::FreeEnvironmentStringsW,
            "GetModuleFileNameA" => Self::GetModuleFileNameA,
            "GetModuleFileNameW" => Self::GetModuleFileNameW,
            "GetStartupInfoA" => Self::GetStartupInfoA,
            "GetStartupInfoW" => Self::GetStartupInfoW,
            "EncodePointer" => Self::EncodePointer,
            "DecodePointer" => Self::DecodePointer,
            "GetSystemTimeAsFileTime" => Self::GetSystemTimeAsFileTime,
            "GetTickCount" => Self::GetTickCount,
            "GetTickCount64" => Self::GetTickCount64,
            "IsDebuggerPresent" => Self::IsDebuggerPresent,
            "GetACP" => Self::GetACP,
            "GetFileType" => Self::GetFileType,
            "CloseHandle" => Self::CloseHandle,
            "SetStdHandle" => Self::SetStdHandle,
            "GetConsoleMode" => Self::GetConsoleMode,
            "WriteConsoleA" => Self::WriteConsoleA,
            "WriteConsoleW" => Self::WriteConsoleW,
            "FlushFileBuffers" => Self::FlushFileBuffers,
            "ReadFile" => Self::ReadFile,
            "CreateFileA" => Self::CreateFileA,
            "CreateFileW" => Self::CreateFileW,
            "SetFilePointerEx" => Self::SetFilePointerEx,
            "GetFileSizeEx" => Self::GetFileSizeEx,
            "SetEndOfFile" => Self::SetEndOfFile,
            "DeleteFileA" => Self::DeleteFileA,
            "DeleteFileW" => Self::DeleteFileW,
            "GetFileAttributesA" => Self::GetFileAttributesA,
            "GetFileAttributesW" => Self::GetFileAttributesW,
            "CreateDirectoryA" => Self::CreateDirectoryA,
            "CreateDirectoryW" => Self::CreateDirectoryW,
            "GetCurrentDirectoryA" => Self::GetCurrentDirectoryA,
            "GetCurrentDirectoryW" => Self::GetCurrentDirectoryW,
            "SetCurrentDirectoryA" => Self::SetCurrentDirectoryA,
            "SetCurrentDirectoryW" => Self::SetCurrentDirectoryW,
            "GetFullPathNameA" => Self::GetFullPathNameA,
            "GetFullPathNameW" => Self::GetFullPathNameW,
            "FindFirstFileA" => Self::FindFirstFileA,
            "FindFirstFileW" => Self::FindFirstFileW,
            "FindNextFileA" => Self::FindNextFileA,
            "FindNextFileW" => Self::FindNextFileW,
            "FindClose" => Self::FindClose,
            "RemoveDirectoryA" => Self::RemoveDirectoryA,
            "RemoveDirectoryW" => Self::RemoveDirectoryW,
            "MoveFileA" => Self::MoveFileA,
            "MoveFileW" => Self::MoveFileW,
            "MoveFileExA" => Self::MoveFileExA,
            "MoveFileExW" => Self::MoveFileExW,
            "GetFileInformationByHandle" => Self::GetFileInformationByHandle,
            "GetTempPathA" => Self::GetTempPathA,
            "GetTempPathW" => Self::GetTempPathW,
            "CopyFileA" => Self::CopyFileA,
            "CopyFileW" => Self::CopyFileW,
            "SetFileAttributesA" => Self::SetFileAttributesA,
            "SetFileAttributesW" => Self::SetFileAttributesW,
            "GetFileAttributesExA" => Self::GetFileAttributesExA,
            "GetFileAttributesExW" => Self::GetFileAttributesExW,
            "GetFileTime" => Self::GetFileTime,
            "SetFileTime" => Self::SetFileTime,
            "GetTempFileNameA" => Self::GetTempFileNameA,
            "GetTempFileNameW" => Self::GetTempFileNameW,
            "CreateEventA" => Self::CreateEventA,
            "CreateEventW" => Self::CreateEventW,
            "SetEvent" => Self::SetEvent,
            "ResetEvent" => Self::ResetEvent,
            "WaitForSingleObject" => Self::WaitForSingleObject,
            "Sleep" => Self::Sleep,
            "GetSystemTime" => Self::GetSystemTime,
            "GetLocalTime" => Self::GetLocalTime,
            "CreateFileMappingA" => Self::CreateFileMappingA,
            "CreateFileMappingW" => Self::CreateFileMappingW,
            "MapViewOfFile" => Self::MapViewOfFile,
            "UnmapViewOfFile" => Self::UnmapViewOfFile,
            "FlushViewOfFile" => Self::FlushViewOfFile,
            "CreateMutexA" => Self::CreateMutexA,
            "CreateMutexW" => Self::CreateMutexW,
            "ReleaseMutex" => Self::ReleaseMutex,
            "CreateSemaphoreA" => Self::CreateSemaphoreA,
            "CreateSemaphoreW" => Self::CreateSemaphoreW,
            "ReleaseSemaphore" => Self::ReleaseSemaphore,
            "WaitForMultipleObjects" => Self::WaitForMultipleObjects,
            "GetSystemInfo" => Self::GetSystemInfo,
            "GetNativeSystemInfo" => Self::GetNativeSystemInfo,
            "GetEnvironmentVariableA" => Self::GetEnvironmentVariableA,
            "GetEnvironmentVariableW" => Self::GetEnvironmentVariableW,
            "SetEnvironmentVariableA" => Self::SetEnvironmentVariableA,
            "SetEnvironmentVariableW" => Self::SetEnvironmentVariableW,
            "ExpandEnvironmentStringsA" => Self::ExpandEnvironmentStringsA,
            "ExpandEnvironmentStringsW" => Self::ExpandEnvironmentStringsW,
            "GetVersionExA" => Self::GetVersionExA,
            "GetVersionExW" => Self::GetVersionExW,
            "GetUserDefaultLCID" => Self::GetUserDefaultLCID,
            "GetLocaleInfoA" => Self::GetLocaleInfoA,
            "GetLocaleInfoW" => Self::GetLocaleInfoW,
            "DuplicateHandle" => Self::DuplicateHandle,
            "LockFile" => Self::LockFile,
            "UnlockFile" => Self::UnlockFile,
            "LockFileEx" => Self::LockFileEx,
            "UnlockFileEx" => Self::UnlockFileEx,
            "SetConsoleMode" => Self::SetConsoleMode,
            "GetCPInfo" => Self::GetCPInfo,
            "MultiByteToWideChar" => Self::MultiByteToWideChar,
            "WideCharToMultiByte" => Self::WideCharToMultiByte,
            "GetStringTypeW" => Self::GetStringTypeW,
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

struct OpenFile {
    file: File,
    readable: bool,
    writable: bool,
    append: bool,
    pos: u64,
    size: u64,
    ctime: u64,
    atime: u64,
    mtime: u64,
}

#[derive(Clone)]
struct FindEntry {
    name: String,
    is_dir: bool,
    size: u64,
    mtime: u64,
}

struct FindState {
    entries: Vec<FindEntry>,
    cursor: usize,
}

#[derive(Clone)]
struct EventState {
    manual_reset: bool,
    signaled: bool,
    name: Option<String>,
}

#[derive(Clone)]
struct FileMapping {
    backing_file: Option<u64>,
    size: u64,
    writable: bool,
    name: Option<String>,
    anon_data: Vec<u8>,
}

#[derive(Clone, Copy)]
struct MappedView {
    mapping: u64,
    backing_file: Option<u64>,
    file_offset: u64,
    view_size: u64,
    mapped_size: u64,
    writable: bool,
}

#[derive(Clone)]
struct MutexState {
    lock_count: u32,
    name: Option<String>,
}

#[derive(Clone)]
struct SemaphoreState {
    count: i32,
    max_count: i32,
    name: Option<String>,
}

struct FileLock {
    handle: u64,
    start: u64,
    end: u64,
    exclusive: bool,
}

pub(super) struct Kernel32Host {
    pub(super) exe_base: u64,
    teb_base: u64,
    pub(super) module_limit: u64,
    app_dir: Option<PathBuf>,
    cwd: Vec<String>,
    files: HashMap<u64, OpenFile>,
    next_file_handle: u64,
    finds: HashMap<u64, FindState>,
    next_find_handle: u64,
    events: HashMap<u64, EventState>,
    next_event_handle: u64,
    mappings: HashMap<u64, FileMapping>,
    next_mapping_handle: u64,
    mapped_views: HashMap<u64, MappedView>,
    mutexes: HashMap<u64, MutexState>,
    next_mutex_handle: u64,
    semaphores: HashMap<u64, SemaphoreState>,
    next_semaphore_handle: u64,
    env_vars: HashMap<String, String>,
    file_locks: Vec<FileLock>,
    console_modes: [u32; 3],
    next_temp_id: u16,
    sleep_offset_ms: u64,
    pub(super) modules: Vec<LoadedModule>,
    pub(super) occupied: Vec<Range<u64>>,
    pub(super) total_mapped: u64,
    virtual_allocs: HashMap<u64, u64>,
    heap_allocs: HashMap<u64, u64>,
    heap_cursor: u64,
    heap_end: u64,
    tls_slots: [Option<u64>; 64],
    fls_slots: [Option<FlsSlot>; 128],
    std_handles: [u64; 3],
    crt_strings_page: u64,
    started: Instant,
    pub(super) pdata: FunctionTableRegistry,
    pub(super) unhandled_filter: u64,
    pub(super) exception_scratch: u64,
}

#[derive(Clone, Copy)]
struct FlsSlot {
    value: u64,
    callback: u64,
}

impl Kernel32Host {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        exe_base: u64,
        teb_base: u64,
        module_limit: u64,
        app_dir: Option<PathBuf>,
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
            app_dir,
            cwd: Vec::new(),
            files: HashMap::new(),
            next_file_handle: FIRST_FILE_HANDLE,
            finds: HashMap::new(),
            next_find_handle: FIRST_FIND_HANDLE,
            events: HashMap::new(),
            next_event_handle: FIRST_EVENT_HANDLE,
            mappings: HashMap::new(),
            next_mapping_handle: FIRST_MAPPING_HANDLE,
            mapped_views: HashMap::new(),
            mutexes: HashMap::new(),
            next_mutex_handle: FIRST_MUTEX_HANDLE,
            semaphores: HashMap::new(),
            next_semaphore_handle: FIRST_SEMAPHORE_HANDLE,
            env_vars: default_env_vars(),
            file_locks: Vec::new(),
            console_modes: [0x0007, 0x0003, 0x0003],
            next_temp_id: 1,
            sleep_offset_ms: 0,
            modules,
            occupied,
            total_mapped,
            virtual_allocs: HashMap::new(),
            heap_allocs: HashMap::new(),
            heap_cursor: 0,
            heap_end: 0,
            tls_slots: [None; 64],
            fls_slots: [None; 128],
            std_handles: [HANDLE_STDIN, HANDLE_STDOUT, HANDLE_STDERR],
            crt_strings_page: 0,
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
                STD_INPUT_HANDLE => self.std_handles[0],
                STD_OUTPUT_HANDLE => self.std_handles[1],
                STD_ERROR_HANDLE => self.std_handles[2],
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
            Thunk::FlsAlloc => self.fls_alloc(memory, a1)?,
            Thunk::FlsGetValue => self.fls_get(memory, a1 as u32)?,
            Thunk::FlsSetValue => self.fls_set(memory, a1 as u32, a2)?,
            Thunk::FlsFree => {
                if let Some((callback, value)) = self.fls_free(memory, a1 as u32)? {
                    if callback != 0 && value != 0 {
                        state.regs[RSP] = old_rsp.wrapping_add(8);
                        state.rip = ret_addr;
                        return Ok(ThunkOutcome::CallFlsCallback { callback, value });
                    }
                    1
                } else {
                    0
                }
            }
            Thunk::InitializeCriticalSection => {
                self.init_critical_section(memory, a1, 0)?;
                0
            }
            Thunk::InitializeCriticalSectionAndSpinCount | Thunk::InitializeCriticalSectionEx => {
                self.init_critical_section(memory, a1, a2 as u32)?
            }
            Thunk::EnterCriticalSection => {
                self.enter_critical_section(memory, a1)?;
                0
            }
            Thunk::TryEnterCriticalSection => self.enter_critical_section(memory, a1)?,
            Thunk::LeaveCriticalSection => {
                self.leave_critical_section(memory, a1)?;
                0
            }
            Thunk::DeleteCriticalSection => {
                self.delete_critical_section(memory, a1)?;
                0
            }
            Thunk::GetCommandLineA => self.ensure_crt_strings(memory)?,
            Thunk::GetCommandLineW => self.ensure_crt_strings(memory)? + 0x100,
            Thunk::GetEnvironmentStrings => self.ensure_crt_strings(memory)? + 0x300,
            Thunk::GetEnvironmentStringsW => self.ensure_crt_strings(memory)? + 0x310,
            Thunk::FreeEnvironmentStringsA | Thunk::FreeEnvironmentStringsW => {
                if a1 == 0 {
                    self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                    0
                } else {
                    1
                }
            }
            Thunk::GetModuleFileNameA => {
                self.get_module_file_name(memory, a1, a2, a3 as u32, false)?
            }
            Thunk::GetModuleFileNameW => {
                self.get_module_file_name(memory, a1, a2, a3 as u32, true)?
            }
            Thunk::GetStartupInfoA | Thunk::GetStartupInfoW => {
                if a1 != 0 {
                    let mut buf = [0u8; 104];
                    buf[..4].copy_from_slice(&104u32.to_le_bytes());
                    memory.write(a1, &buf).map_err(runtime_error)?;
                }
                0
            }
            Thunk::EncodePointer | Thunk::DecodePointer => a1 ^ POINTER_COOKIE,
            Thunk::GetSystemTimeAsFileTime => {
                if a1 != 0 {
                    let nanos = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos();
                    let filetime = FILETIME_UNIX_EPOCH_OFFSET.saturating_add((nanos / 100) as u64);
                    write_u64(memory, a1, filetime)?;
                }
                0
            }
            Thunk::GetTickCount => {
                let ms = (self.started.elapsed().as_millis() as u64)
                    .saturating_add(self.sleep_offset_ms);
                u64::from(ms as u32)
            }
            Thunk::GetTickCount64 => {
                (self.started.elapsed().as_millis() as u64).saturating_add(self.sleep_offset_ms)
            }
            Thunk::IsDebuggerPresent => 0,
            Thunk::GetACP => 65001,
            Thunk::GetFileType => {
                if matches!(a1, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR) {
                    FILE_TYPE_CHAR
                } else if self.files.contains_key(&a1) {
                    FILE_TYPE_DISK
                } else {
                    self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                    0
                }
            }
            Thunk::CloseHandle => {
                if self.files.remove(&a1).is_some() {
                    self.file_locks.retain(|l| l.handle != a1);
                    1
                } else if matches!(a1, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR)
                    || self.events.remove(&a1).is_some()
                    || self.mappings.remove(&a1).is_some()
                    || self.mutexes.remove(&a1).is_some()
                    || self.semaphores.remove(&a1).is_some()
                {
                    1
                } else {
                    self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                    0
                }
            }
            Thunk::SetStdHandle => match a1 as u32 {
                STD_INPUT_HANDLE => {
                    self.std_handles[0] = a2;
                    1
                }
                STD_OUTPUT_HANDLE => {
                    self.std_handles[1] = a2;
                    1
                }
                STD_ERROR_HANDLE => {
                    self.std_handles[2] = a2;
                    1
                }
                _ => {
                    self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                    0
                }
            },
            Thunk::GetConsoleMode => self.get_console_mode(memory, a1, a2)?,
            Thunk::WriteConsoleA => {
                let reserved = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                self.write_file(memory, a1, a2, a3 as u32, a4, reserved)?
            }
            Thunk::WriteConsoleW => {
                let reserved = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                self.write_console_w(memory, a1, a2, a3 as u32, a4, reserved)?
            }
            Thunk::FlushFileBuffers => self.flush_file_buffers(memory, a1)?,
            Thunk::ReadFile => {
                let overlapped = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                self.read_file(memory, a1, a2, a3 as u32, a4, overlapped)?
            }
            Thunk::CreateFileA | Thunk::CreateFileW => {
                let disposition = read_u64(memory, old_rsp.wrapping_add(0x28))? as u32;
                let _flags = read_u64(memory, old_rsp.wrapping_add(0x30))? as u32;
                let _template = read_u64(memory, old_rsp.wrapping_add(0x38))?;
                self.create_file(
                    memory,
                    a1,
                    a2 as u32,
                    disposition,
                    thunk == Thunk::CreateFileW,
                )?
            }
            Thunk::SetFilePointerEx => {
                self.set_file_pointer_ex(memory, a1, a2 as i64, a3, a4 as u32)?
            }
            Thunk::GetFileSizeEx => self.get_file_size_ex(memory, a1, a2)?,
            Thunk::SetEndOfFile => self.set_end_of_file(memory, a1)?,
            Thunk::DeleteFileA => self.delete_file(memory, a1, false)?,
            Thunk::DeleteFileW => self.delete_file(memory, a1, true)?,
            Thunk::GetFileAttributesA => self.get_file_attributes(memory, a1, false)?,
            Thunk::GetFileAttributesW => self.get_file_attributes(memory, a1, true)?,
            Thunk::CreateDirectoryA => self.create_directory(memory, a1, false)?,
            Thunk::CreateDirectoryW => self.create_directory(memory, a1, true)?,
            Thunk::GetCurrentDirectoryA => {
                self.get_current_directory(memory, a1 as u32, a2, false)?
            }
            Thunk::GetCurrentDirectoryW => {
                self.get_current_directory(memory, a1 as u32, a2, true)?
            }
            Thunk::SetCurrentDirectoryA => self.set_current_directory(memory, a1, false)?,
            Thunk::SetCurrentDirectoryW => self.set_current_directory(memory, a1, true)?,
            Thunk::GetFullPathNameA => {
                self.get_full_path_name(memory, a1, a2 as u32, a3, a4, false)?
            }
            Thunk::GetFullPathNameW => {
                self.get_full_path_name(memory, a1, a2 as u32, a3, a4, true)?
            }
            Thunk::FindFirstFileA => self.find_first_file(memory, a1, a2, false)?,
            Thunk::FindFirstFileW => self.find_first_file(memory, a1, a2, true)?,
            Thunk::FindNextFileA => self.find_next_file(memory, a1, a2, false)?,
            Thunk::FindNextFileW => self.find_next_file(memory, a1, a2, true)?,
            Thunk::FindClose => self.find_close(memory, a1)?,
            Thunk::RemoveDirectoryA => self.remove_directory(memory, a1, false)?,
            Thunk::RemoveDirectoryW => self.remove_directory(memory, a1, true)?,
            Thunk::MoveFileA => self.move_file(memory, a1, a2, 0, false)?,
            Thunk::MoveFileW => self.move_file(memory, a1, a2, 0, true)?,
            Thunk::MoveFileExA => self.move_file(memory, a1, a2, a3 as u32, false)?,
            Thunk::MoveFileExW => self.move_file(memory, a1, a2, a3 as u32, true)?,
            Thunk::GetFileInformationByHandle => {
                self.get_file_information_by_handle(memory, a1, a2)?
            }
            Thunk::GetTempPathA => self.get_temp_path(memory, a1 as u32, a2, false)?,
            Thunk::GetTempPathW => self.get_temp_path(memory, a1 as u32, a2, true)?,
            Thunk::CopyFileA => self.copy_file(memory, a1, a2, a3 != 0, false)?,
            Thunk::CopyFileW => self.copy_file(memory, a1, a2, a3 != 0, true)?,
            Thunk::SetFileAttributesA => self.set_file_attributes(memory, a1, a2 as u32, false)?,
            Thunk::SetFileAttributesW => self.set_file_attributes(memory, a1, a2 as u32, true)?,
            Thunk::GetFileAttributesExA => {
                self.get_file_attributes_ex(memory, a1, a2 as u32, a3, false)?
            }
            Thunk::GetFileAttributesExW => {
                self.get_file_attributes_ex(memory, a1, a2 as u32, a3, true)?
            }
            Thunk::GetFileTime => self.get_file_time(memory, a1, a2, a3, a4)?,
            Thunk::SetFileTime => self.set_file_time(memory, a1, a2, a3, a4)?,
            Thunk::GetTempFileNameA => {
                self.get_temp_file_name(memory, a1, a2, a3 as u32, a4, false)?
            }
            Thunk::GetTempFileNameW => {
                self.get_temp_file_name(memory, a1, a2, a3 as u32, a4, true)?
            }
            Thunk::CreateEventA => self.create_event(memory, a2 != 0, a3 != 0, a4, false)?,
            Thunk::CreateEventW => self.create_event(memory, a2 != 0, a3 != 0, a4, true)?,
            Thunk::SetEvent => self.set_event(memory, a1, true)?,
            Thunk::ResetEvent => self.set_event(memory, a1, false)?,
            Thunk::WaitForSingleObject => self.wait_for_single_object(memory, a1)?,
            Thunk::Sleep => {
                self.sleep_offset_ms = self.sleep_offset_ms.saturating_add(u64::from(a1 as u32));
                0
            }
            Thunk::GetSystemTime | Thunk::GetLocalTime => self.get_system_time(memory, a1)?,
            Thunk::CreateFileMappingA => {
                let max_low = read_u64(memory, old_rsp.wrapping_add(0x28))? as u32;
                let name_ptr = read_u64(memory, old_rsp.wrapping_add(0x30))?;
                self.create_file_mapping(
                    memory, a1, a3 as u32, a4 as u32, max_low, name_ptr, false,
                )?
            }
            Thunk::CreateFileMappingW => {
                let max_low = read_u64(memory, old_rsp.wrapping_add(0x28))? as u32;
                let name_ptr = read_u64(memory, old_rsp.wrapping_add(0x30))?;
                self.create_file_mapping(memory, a1, a3 as u32, a4 as u32, max_low, name_ptr, true)?
            }
            Thunk::MapViewOfFile => {
                let bytes = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                self.map_view_of_file(memory, a1, a2 as u32, a3 as u32, a4 as u32, bytes)?
            }
            Thunk::UnmapViewOfFile => self.unmap_view_of_file(memory, a1)?,
            Thunk::FlushViewOfFile => self.flush_view_of_file(memory, a1, a2)?,
            Thunk::CreateMutexA => self.create_mutex(memory, a2 != 0, a3, false)?,
            Thunk::CreateMutexW => self.create_mutex(memory, a2 != 0, a3, true)?,
            Thunk::ReleaseMutex => self.release_mutex(memory, a1)?,
            Thunk::CreateSemaphoreA => {
                self.create_semaphore(memory, a2 as i32, a3 as i32, a4, false)?
            }
            Thunk::CreateSemaphoreW => {
                self.create_semaphore(memory, a2 as i32, a3 as i32, a4, true)?
            }
            Thunk::ReleaseSemaphore => self.release_semaphore(memory, a1, a2 as i32, a3)?,
            Thunk::WaitForMultipleObjects => {
                self.wait_for_multiple_objects(memory, a1 as u32, a2, a3 != 0)?
            }
            Thunk::GetSystemInfo | Thunk::GetNativeSystemInfo => {
                self.get_system_info(memory, a1)?
            }
            Thunk::GetEnvironmentVariableA => {
                self.get_environment_variable(memory, a1, a2, a3 as u32, false)?
            }
            Thunk::GetEnvironmentVariableW => {
                self.get_environment_variable(memory, a1, a2, a3 as u32, true)?
            }
            Thunk::SetEnvironmentVariableA => {
                self.set_environment_variable(memory, a1, a2, false)?
            }
            Thunk::SetEnvironmentVariableW => {
                self.set_environment_variable(memory, a1, a2, true)?
            }
            Thunk::ExpandEnvironmentStringsA => {
                self.expand_environment_strings(memory, a1, a2, a3 as u32, false)?
            }
            Thunk::ExpandEnvironmentStringsW => {
                self.expand_environment_strings(memory, a1, a2, a3 as u32, true)?
            }
            Thunk::GetVersionExA => self.get_version_ex(memory, a1, false)?,
            Thunk::GetVersionExW => self.get_version_ex(memory, a1, true)?,
            Thunk::GetUserDefaultLCID => 0x0409,
            Thunk::GetLocaleInfoA => {
                self.get_locale_info(memory, a2 as u32, a3, a4 as i32, false)?
            }
            Thunk::GetLocaleInfoW => {
                self.get_locale_info(memory, a2 as u32, a3, a4 as i32, true)?
            }
            Thunk::DuplicateHandle => {
                let options = read_u64(memory, old_rsp.wrapping_add(0x38))? as u32;
                self.duplicate_handle(memory, a1, a2, a3, a4, options)?
            }
            Thunk::LockFile => {
                let len_hi = read_u64(memory, old_rsp.wrapping_add(0x28))? as u32;
                let off = (u64::from(a3 as u32) << 32) | u64::from(a2 as u32);
                let len = (u64::from(len_hi) << 32) | u64::from(a4 as u32);
                self.lock_file_range(memory, a1, off, len, true)?
            }
            Thunk::UnlockFile => {
                let len_hi = read_u64(memory, old_rsp.wrapping_add(0x28))? as u32;
                let off = (u64::from(a3 as u32) << 32) | u64::from(a2 as u32);
                let len = (u64::from(len_hi) << 32) | u64::from(a4 as u32);
                self.unlock_file_range(memory, a1, off, len)?
            }
            Thunk::LockFileEx => {
                let len_hi = read_u64(memory, old_rsp.wrapping_add(0x28))? as u32;
                let ov_ptr = read_u64(memory, old_rsp.wrapping_add(0x30))?;
                let len = (u64::from(len_hi) << 32) | u64::from(a4 as u32);
                self.lock_file_ex(memory, a1, a2 as u32, len, ov_ptr)?
            }
            Thunk::UnlockFileEx => {
                let ov_ptr = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                let len = (u64::from(a4 as u32) << 32) | u64::from(a3 as u32);
                self.unlock_file_ex(memory, a1, len, ov_ptr)?
            }
            Thunk::SetConsoleMode => self.set_console_mode(memory, a1, a2 as u32)?,
            Thunk::GetCPInfo => self.get_cp_info(memory, a1 as u32, a2)?,
            Thunk::MultiByteToWideChar => {
                let wide_ptr = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                let wide_cap = read_u64(memory, old_rsp.wrapping_add(0x30))? as i32;
                self.multi_byte_to_wide_char(
                    memory, a1 as u32, a2 as u32, a3, a4 as i32, wide_ptr, wide_cap,
                )?
            }
            Thunk::WideCharToMultiByte => {
                let mb_ptr = read_u64(memory, old_rsp.wrapping_add(0x28))?;
                let mb_cap = read_u64(memory, old_rsp.wrapping_add(0x30))? as i32;
                let default_ptr = read_u64(memory, old_rsp.wrapping_add(0x38))?;
                let used_default_ptr = read_u64(memory, old_rsp.wrapping_add(0x40))?;
                self.wide_char_to_multi_byte(
                    memory,
                    a1 as u32,
                    a2 as u32,
                    a3,
                    a4 as i32,
                    mb_ptr,
                    mb_cap,
                    default_ptr,
                    used_default_ptr,
                )?
            }
            Thunk::GetStringTypeW => {
                self.get_string_type_w(memory, a1 as u32, a2, a3 as i32, a4)?
            }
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
        if overlapped != 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let count = len as usize;
        if count > MAX_WRITE_CHUNK {
            self.set_last_error(memory, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        }
        if matches!(handle, HANDLE_STDOUT | HANDLE_STDERR) {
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
                self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                return Ok(0);
            }
            if written_ptr != 0 {
                write_u32(memory, written_ptr, len)?;
            }
            return Ok(1);
        }
        let Some(open) = self.files.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        if !open.writable {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        let mut buf = vec![0u8; count];
        if count > 0 {
            memory.read(buf_ptr, &mut buf).map_err(runtime_error)?;
        }
        if open.append && open.pos != open.size {
            if let Err(e) = open.file.seek(SeekFrom::End(0)) {
                self.set_last_error(memory, io_err_to_win32(&e))?;
                return Ok(0);
            }
            open.pos = open.size;
        }
        if let Err(e) = open.file.write_all(&buf) {
            self.set_last_error(memory, io_err_to_win32(&e))?;
            return Ok(0);
        }
        open.pos = open.pos.saturating_add(count as u64);
        open.size = open.size.max(open.pos);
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

    fn fls_alloc(&mut self, memory: &mut GuestAddressSpace, callback: u64) -> io::Result<u64> {
        for (i, slot) in self.fls_slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(FlsSlot { value: 0, callback });
                return Ok(i as u64);
            }
        }
        self.set_last_error(memory, ERROR_NO_MORE_ITEMS)?;
        Ok(u64::from(u32::MAX))
    }

    fn fls_get(&mut self, memory: &mut GuestAddressSpace, index: u32) -> io::Result<u64> {
        if let Some(Some(slot)) = self.fls_slots.get(index as usize) {
            self.set_last_error(memory, 0)?;
            Ok(slot.value)
        } else {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    fn fls_set(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
        value: u64,
    ) -> io::Result<u64> {
        if let Some(Some(slot)) = self.fls_slots.get_mut(index as usize) {
            slot.value = value;
            Ok(1)
        } else {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            Ok(0)
        }
    }

    fn fls_free(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
    ) -> io::Result<Option<(u64, u64)>> {
        if let Some(slot) = self.fls_slots.get_mut(index as usize)
            && let Some(taken) = slot.take()
        {
            return Ok(Some((taken.callback, taken.value)));
        }
        self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
        Ok(None)
    }

    fn init_critical_section(
        &self,
        memory: &mut GuestAddressSpace,
        cs_ptr: u64,
        spin_count: u32,
    ) -> io::Result<u64> {
        if cs_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let mut cs = [0u8; 40];
        cs[0x08..0x0c].copy_from_slice(&(-1i32).to_le_bytes());
        cs[0x20..0x28].copy_from_slice(&u64::from(spin_count & 0x00ff_ffff).to_le_bytes());
        memory.write(cs_ptr, &cs).map_err(runtime_error)?;
        Ok(1)
    }

    fn enter_critical_section(
        &self,
        memory: &mut GuestAddressSpace,
        cs_ptr: u64,
    ) -> io::Result<u64> {
        if cs_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let lock_count = (read_u32(memory, cs_ptr + 0x08)? as i32).wrapping_add(1);
        let rec_count = (read_u32(memory, cs_ptr + 0x0c)? as i32).wrapping_add(1);
        write_u32(memory, cs_ptr + 0x08, lock_count as u32)?;
        write_u32(memory, cs_ptr + 0x0c, rec_count as u32)?;
        write_u64(memory, cs_ptr + 0x10, 1)?;
        Ok(1)
    }

    fn leave_critical_section(
        &self,
        memory: &mut GuestAddressSpace,
        cs_ptr: u64,
    ) -> io::Result<()> {
        if cs_ptr == 0 {
            return Ok(());
        }
        let lock_count = (read_u32(memory, cs_ptr + 0x08)? as i32).wrapping_sub(1);
        let rec_count = (read_u32(memory, cs_ptr + 0x0c)? as i32)
            .saturating_sub(1)
            .max(0);
        write_u32(memory, cs_ptr + 0x08, lock_count as u32)?;
        write_u32(memory, cs_ptr + 0x0c, rec_count as u32)?;
        if rec_count == 0 {
            write_u64(memory, cs_ptr + 0x10, 0)?;
        }
        Ok(())
    }

    fn delete_critical_section(
        &self,
        memory: &mut GuestAddressSpace,
        cs_ptr: u64,
    ) -> io::Result<()> {
        if cs_ptr != 0 {
            memory.write(cs_ptr, &[0u8; 40]).map_err(runtime_error)?;
        }
        Ok(())
    }

    fn ensure_crt_strings(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        if self.crt_strings_page != 0 {
            return Ok(self.crt_strings_page);
        }
        let rw = Permissions {
            read: true,
            write: true,
            execute: false,
        };
        let base = self
            .alloc_pages(memory, ALLOC_GRANULARITY, PAGE, rw)?
            .ok_or_else(|| runtime_error("AMD64 CRT strings allocation failed"))?;
        // +0x000: GetCommandLineA, +0x100: GetCommandLineW,
        // +0x300: GetEnvironmentStringsA (double NUL), +0x310: GetEnvironmentStringsW (double NUL).
        memory
            .write(base, DEFAULT_EXE_PATH.as_bytes())
            .map_err(runtime_error)?;
        let wide: Vec<u8> = DEFAULT_EXE_PATH
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        memory.write(base + 0x100, &wide).map_err(runtime_error)?;
        self.crt_strings_page = base;
        Ok(base)
    }

    fn get_module_file_name(
        &self,
        memory: &mut GuestAddressSpace,
        hmodule: u64,
        buf_ptr: u64,
        size: u32,
        wide: bool,
    ) -> io::Result<u64> {
        if buf_ptr == 0 || size == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let path = if hmodule == 0 || hmodule == self.exe_base {
            DEFAULT_EXE_PATH.to_string()
        } else if let Some(builtin) = builtin_dll_for_handle(hmodule) {
            format!("C:\\Windows\\System32\\{builtin}")
        } else if let Some(m) = self.modules.iter().find(|m| m.base == hmodule) {
            format!("C:\\{}", m.name)
        } else {
            self.set_last_error(memory, ERROR_MOD_NOT_FOUND)?;
            return Ok(0);
        };
        let cap = size as usize;
        if wide {
            let units: Vec<u16> = path.encode_utf16().collect();
            let truncated = units.len() >= cap;
            let copy_len = units.len().min(cap - 1);
            let mut out = Vec::with_capacity((copy_len + 1) * 2);
            for &u in &units[..copy_len] {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&0u16.to_le_bytes());
            memory.write(buf_ptr, &out).map_err(runtime_error)?;
            if truncated {
                self.set_last_error(memory, ERROR_INSUFFICIENT_BUFFER)?;
                Ok(u64::from(size))
            } else {
                self.set_last_error(memory, 0)?;
                Ok(copy_len as u64)
            }
        } else {
            let bytes = path.as_bytes();
            let truncated = bytes.len() >= cap;
            let copy_len = bytes.len().min(cap - 1);
            let mut out = Vec::with_capacity(copy_len + 1);
            out.extend_from_slice(&bytes[..copy_len]);
            out.push(0);
            memory.write(buf_ptr, &out).map_err(runtime_error)?;
            if truncated {
                self.set_last_error(memory, ERROR_INSUFFICIENT_BUFFER)?;
                Ok(u64::from(size))
            } else {
                self.set_last_error(memory, 0)?;
                Ok(copy_len as u64)
            }
        }
    }

    fn get_console_mode(
        &self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        mode_ptr: u64,
    ) -> io::Result<u64> {
        if mode_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let idx = match handle {
            HANDLE_STDIN => 0,
            HANDLE_STDOUT => 1,
            HANDLE_STDERR => 2,
            _ => {
                self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                return Ok(0);
            }
        };
        write_u32(memory, mode_ptr, self.console_modes[idx])?;
        Ok(1)
    }

    fn set_console_mode(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        mode: u32,
    ) -> io::Result<u64> {
        let idx = match handle {
            HANDLE_STDIN => 0,
            HANDLE_STDOUT => 1,
            HANDLE_STDERR => 2,
            _ => {
                self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                return Ok(0);
            }
        };
        self.console_modes[idx] = mode;
        Ok(1)
    }

    fn write_console_w(
        &self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        buf_ptr: u64,
        chars: u32,
        written_ptr: u64,
        reserved: u64,
    ) -> io::Result<u64> {
        if reserved != 0 || !matches!(handle, HANDLE_STDOUT | HANDLE_STDERR) {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        let count = chars as usize;
        if count > MAX_WRITE_CHUNK / 2 {
            self.set_last_error(memory, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        }
        let mut raw = vec![0u8; count * 2];
        if count > 0 {
            memory.read(buf_ptr, &mut raw).map_err(runtime_error)?;
        }
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        let text = String::from_utf16_lossy(&units);
        let res = if handle == HANDLE_STDOUT {
            let mut out = io::stdout().lock();
            out.write_all(text.as_bytes()).and_then(|()| out.flush())
        } else {
            let mut err = io::stderr().lock();
            err.write_all(text.as_bytes()).and_then(|()| err.flush())
        };
        if res.is_err() {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        if written_ptr != 0 {
            write_u32(memory, written_ptr, chars)?;
        }
        Ok(1)
    }

    fn flush_file_buffers(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
    ) -> io::Result<u64> {
        let res = match handle {
            HANDLE_STDOUT => io::stdout().lock().flush(),
            HANDLE_STDERR => io::stderr().lock().flush(),
            _ => {
                let Some(open) = self.files.get_mut(&handle) else {
                    self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                    return Ok(0);
                };
                open.file.flush()
            }
        };
        if let Err(e) = res {
            self.set_last_error(memory, io_err_to_win32(&e))?;
            return Ok(0);
        }
        Ok(1)
    }

    fn read_file(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        buf_ptr: u64,
        len: u32,
        read_ptr: u64,
        overlapped: u64,
    ) -> io::Result<u64> {
        if overlapped != 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        if handle == HANDLE_STDIN {
            // Headless console mode reports immediate EOF rather than blocking on host stdin.
            if read_ptr != 0 {
                write_u32(memory, read_ptr, 0)?;
            }
            return Ok(1);
        }
        let Some(open) = self.files.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        if !open.readable {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        let count = len as usize;
        if count > MAX_WRITE_CHUNK {
            self.set_last_error(memory, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        }
        let mut buf = vec![0u8; count];
        let mut total = 0usize;
        while total < count {
            match open.file.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.set_last_error(memory, io_err_to_win32(&e))?;
                    return Ok(0);
                }
            }
        }
        if total > 0 {
            memory
                .write(buf_ptr, &buf[..total])
                .map_err(runtime_error)?;
            open.pos = open.pos.saturating_add(total as u64);
        }
        if read_ptr != 0 {
            write_u32(memory, read_ptr, total as u32)?;
        }
        Ok(1)
    }

    fn normalize_virtual_path(&self, raw: &str) -> Result<(Vec<String>, bool), u32> {
        if raw.is_empty() || raw.contains('\0') {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let trailing_sep = raw.ends_with('\\') || raw.ends_with('/');
        let s = raw
            .strip_prefix("\\\\?\\")
            .or_else(|| raw.strip_prefix("//?/"))
            .unwrap_or(raw);
        if s.starts_with("\\\\") || s.starts_with("//") {
            return Err(ERROR_PATH_NOT_FOUND);
        }
        let bytes = s.as_bytes();
        let (mut parts, rest) = if bytes.len() >= 2 && bytes[1] == b':' {
            if !bytes[0].eq_ignore_ascii_case(&b'C') {
                return Err(ERROR_PATH_NOT_FOUND);
            }
            let after = &s[2..];
            if let Some(stripped) = after.strip_prefix('\\').or_else(|| after.strip_prefix('/')) {
                (Vec::new(), stripped)
            } else {
                (self.cwd.clone(), after)
            }
        } else if let Some(stripped) = s.strip_prefix('\\').or_else(|| s.strip_prefix('/')) {
            (Vec::new(), stripped)
        } else {
            (self.cwd.clone(), s)
        };
        for seg in rest.split(['\\', '/']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if parts.pop().is_none() {
                    return Err(ERROR_PATH_NOT_FOUND);
                }
            } else if seg.contains(':') {
                return Err(ERROR_INVALID_PARAMETER);
            } else {
                parts.push(seg.to_string());
            }
        }
        Ok((parts, trailing_sep))
    }

    fn resolve_host_path(&self, parts: &[String]) -> Result<PathBuf, u32> {
        let Some(root) = &self.app_dir else {
            return Err(ERROR_ACCESS_DENIED);
        };
        let canon_root = fs::canonicalize(root).map_err(|_| ERROR_PATH_NOT_FOUND)?;
        let mut host = canon_root.clone();
        for seg in parts {
            host.push(seg);
        }
        let mut probe = host.as_path();
        while !probe.exists() {
            let Some(parent) = probe.parent() else {
                return Err(ERROR_PATH_NOT_FOUND);
            };
            probe = parent;
        }
        let canon_anc = fs::canonicalize(probe).map_err(|_| ERROR_PATH_NOT_FOUND)?;
        if !canon_anc.starts_with(&canon_root) {
            return Err(ERROR_ACCESS_DENIED);
        }
        Ok(host)
    }

    fn create_file(
        &mut self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        access: u32,
        disposition: u32,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(INVALID_HANDLE_VALUE);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, _) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(INVALID_HANDLE_VALUE);
            }
        };
        if parts.is_empty() {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(INVALID_HANDLE_VALUE);
        }
        let host_path = match self.resolve_host_path(&parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(INVALID_HANDLE_VALUE);
            }
        };
        if host_path.is_dir() {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(INVALID_HANDLE_VALUE);
        }
        let readable = (access & (0x8000_0000 | 0x1000_0000 | 0x0001)) != 0;
        let writable = (access & (0x4000_0000 | 0x1000_0000 | 0x0002 | 0x0004)) != 0;
        let append = (access & 0x0004) != 0 && (access & (0x4000_0000 | 0x1000_0000 | 0x0002)) == 0;
        let existed = host_path.exists();
        let mut opts = OpenOptions::new();
        match disposition {
            1 => {
                opts.create_new(true).write(true).read(readable);
            }
            2 => {
                opts.create(true).truncate(true).write(true).read(readable);
            }
            3 => {
                opts.read(readable || !writable).write(writable);
            }
            4 => {
                opts.create(true)
                    .write(writable || !existed)
                    .read(readable || !writable);
            }
            5 => {
                if !writable {
                    self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                    return Ok(INVALID_HANDLE_VALUE);
                }
                if !existed {
                    self.set_last_error(memory, ERROR_FILE_NOT_FOUND)?;
                    return Ok(INVALID_HANDLE_VALUE);
                }
                opts.truncate(true).write(true).read(readable);
            }
            _ => {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(INVALID_HANDLE_VALUE);
            }
        }
        let file = match opts.open(&host_path) {
            Ok(f) => f,
            Err(e) => {
                let code = if disposition == 1 && e.kind() == io::ErrorKind::AlreadyExists {
                    ERROR_FILE_EXISTS
                } else {
                    io_err_to_win32(&e)
                };
                self.set_last_error(memory, code)?;
                return Ok(INVALID_HANDLE_VALUE);
            }
        };
        let (size, mtime) = file
            .metadata()
            .map(|m| (m.len(), metadata_mtime_filetime(&m)))
            .unwrap_or((0, FILETIME_UNIX_EPOCH_OFFSET));
        let handle = self.next_file_handle;
        self.next_file_handle = self.next_file_handle.wrapping_add(4);
        self.files.insert(
            handle,
            OpenFile {
                file,
                readable,
                writable,
                append,
                pos: 0,
                size,
                ctime: mtime,
                atime: mtime,
                mtime,
            },
        );
        let err = if matches!(disposition, 2 | 4) && existed {
            ERROR_ALREADY_EXISTS
        } else {
            0
        };
        self.set_last_error(memory, err)?;
        Ok(handle)
    }

    fn set_file_pointer_ex(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        distance: i64,
        new_pos_ptr: u64,
        method: u32,
    ) -> io::Result<u64> {
        let Some(open) = self.files.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        let base = match method {
            0 => 0i128,
            1 => i128::from(open.pos),
            2 => i128::from(open.size),
            _ => {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
        };
        let target = base + i128::from(distance);
        if target < 0 {
            self.set_last_error(memory, ERROR_NEGATIVE_SEEK)?;
            return Ok(0);
        }
        let Ok(new_pos) = u64::try_from(target) else {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        if new_pos != open.pos {
            if let Err(e) = open.file.seek(SeekFrom::Start(new_pos)) {
                self.set_last_error(memory, io_err_to_win32(&e))?;
                return Ok(0);
            }
            open.pos = new_pos;
        }
        if new_pos_ptr != 0 {
            write_u64(memory, new_pos_ptr, open.pos)?;
        }
        Ok(1)
    }

    fn get_file_size_ex(
        &self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        size_ptr: u64,
    ) -> io::Result<u64> {
        if size_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let Some(open) = self.files.get(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        write_u64(memory, size_ptr, open.size)?;
        Ok(1)
    }

    fn set_end_of_file(&mut self, memory: &mut GuestAddressSpace, handle: u64) -> io::Result<u64> {
        let Some(open) = self.files.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        if !open.writable {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        if let Err(e) = open.file.set_len(open.pos) {
            self.set_last_error(memory, io_err_to_win32(&e))?;
            return Ok(0);
        }
        open.size = open.pos;
        Ok(1)
    }

    fn delete_file(
        &self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, _) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if parts.is_empty() {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        let host_path = match self.resolve_host_path(&parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if host_path.is_dir() {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        if let Err(e) = fs::remove_file(&host_path) {
            self.set_last_error(memory, io_err_to_win32(&e))?;
            return Ok(0);
        }
        Ok(1)
    }

    fn get_file_attributes(
        &self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(INVALID_FILE_ATTRIBUTES);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, _) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(INVALID_FILE_ATTRIBUTES);
            }
        };
        let host_path = match self.resolve_host_path(&parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(INVALID_FILE_ATTRIBUTES);
            }
        };
        match fs::metadata(&host_path) {
            Ok(meta) => Ok(metadata_file_attributes(&meta)),
            Err(e) => {
                self.set_last_error(memory, io_err_to_win32(&e))?;
                Ok(INVALID_FILE_ATTRIBUTES)
            }
        }
    }

    fn create_directory(
        &self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, _) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if parts.is_empty() {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(0);
        }
        let host_path = match self.resolve_host_path(&parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if let Err(e) = fs::create_dir(&host_path) {
            let code = if e.kind() == io::ErrorKind::NotFound {
                ERROR_PATH_NOT_FOUND
            } else {
                io_err_to_win32(&e)
            };
            self.set_last_error(memory, code)?;
            return Ok(0);
        }
        Ok(1)
    }

    fn get_current_directory(
        &self,
        memory: &mut GuestAddressSpace,
        buf_len: u32,
        buf_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        let path = format_virtual_path(&self.cwd);
        if wide {
            let units: Vec<u16> = path.encode_utf16().collect();
            let needed = units.len() + 1;
            if buf_len == 0 || (buf_len as usize) < needed {
                return Ok(needed as u64);
            }
            if buf_ptr == 0 {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
            let mut out = Vec::with_capacity(needed * 2);
            for &u in &units {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&0u16.to_le_bytes());
            memory.write(buf_ptr, &out).map_err(runtime_error)?;
            Ok(units.len() as u64)
        } else {
            let bytes = path.as_bytes();
            let needed = bytes.len() + 1;
            if buf_len == 0 || (buf_len as usize) < needed {
                return Ok(needed as u64);
            }
            if buf_ptr == 0 {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
            let mut out = Vec::with_capacity(needed);
            out.extend_from_slice(bytes);
            out.push(0);
            memory.write(buf_ptr, &out).map_err(runtime_error)?;
            Ok(bytes.len() as u64)
        }
    }

    fn set_current_directory(
        &mut self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, _) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let host_path = match self.resolve_host_path(&parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        match fs::metadata(&host_path) {
            Ok(meta) if meta.is_dir() => {
                self.cwd = parts;
                Ok(1)
            }
            Ok(_) => {
                self.set_last_error(memory, ERROR_DIRECTORY)?;
                Ok(0)
            }
            Err(e) => {
                let code = if e.kind() == io::ErrorKind::NotFound {
                    ERROR_PATH_NOT_FOUND
                } else {
                    io_err_to_win32(&e)
                };
                self.set_last_error(memory, code)?;
                Ok(0)
            }
        }
    }

    fn get_full_path_name(
        &self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        buf_len: u32,
        buf_ptr: u64,
        file_part_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, trailing_sep) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let mut full = format_virtual_path(&parts);
        if trailing_sep && !parts.is_empty() {
            full.push('\\');
        }
        if wide {
            let units: Vec<u16> = full.encode_utf16().collect();
            let needed = units.len() + 1;
            if buf_len == 0 || (buf_len as usize) < needed {
                return Ok(needed as u64);
            }
            if buf_ptr == 0 {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
            let mut out = Vec::with_capacity(needed * 2);
            for &u in &units {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&0u16.to_le_bytes());
            memory.write(buf_ptr, &out).map_err(runtime_error)?;
            if file_part_ptr != 0 {
                let va = if parts.is_empty() || trailing_sep {
                    0
                } else {
                    let slash = units.iter().rposition(|&u| u == u16::from(b'\\')).unwrap();
                    buf_ptr + ((slash + 1) as u64) * 2
                };
                write_u64(memory, file_part_ptr, va)?;
            }
            Ok(units.len() as u64)
        } else {
            let bytes = full.as_bytes();
            let needed = bytes.len() + 1;
            if buf_len == 0 || (buf_len as usize) < needed {
                return Ok(needed as u64);
            }
            if buf_ptr == 0 {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
            let mut out = Vec::with_capacity(needed);
            out.extend_from_slice(bytes);
            out.push(0);
            memory.write(buf_ptr, &out).map_err(runtime_error)?;
            if file_part_ptr != 0 {
                let va = if parts.is_empty() || trailing_sep {
                    0
                } else {
                    let slash = bytes.iter().rposition(|&b| b == b'\\').unwrap();
                    buf_ptr + (slash + 1) as u64
                };
                write_u64(memory, file_part_ptr, va)?;
            }
            Ok(bytes.len() as u64)
        }
    }

    fn get_cp_info(
        &self,
        memory: &mut GuestAddressSpace,
        code_page: u32,
        info_ptr: u64,
    ) -> io::Result<u64> {
        if info_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let max_char_size = match code_page {
            0 | 1 | 3 | 65001 => 4u32,
            1252 | 20127 | 28591 => 1u32,
            _ => {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
        };
        let mut info = [0u8; 20];
        info[..4].copy_from_slice(&max_char_size.to_le_bytes());
        info[4] = b'?';
        memory.write(info_ptr, &info).map_err(runtime_error)?;
        Ok(1)
    }

    #[allow(clippy::too_many_arguments)]
    fn multi_byte_to_wide_char(
        &self,
        memory: &mut GuestAddressSpace,
        code_page: u32,
        flags: u32,
        src_ptr: u64,
        src_len: i32,
        dst_ptr: u64,
        dst_cap: i32,
    ) -> io::Result<u64> {
        const MB_ERR_INVALID_CHARS: u32 = 0x08;
        if src_ptr == 0 || src_len == 0 || dst_cap < 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let input = if src_len < 0 {
            let mut bytes = Vec::new();
            for i in 0..MAX_WRITE_CHUNK {
                let mut b = [0u8; 1];
                memory
                    .read(src_ptr + i as u64, &mut b)
                    .map_err(runtime_error)?;
                bytes.push(b[0]);
                if b[0] == 0 {
                    break;
                }
            }
            bytes
        } else {
            let count = (src_len as usize).min(MAX_WRITE_CHUNK);
            let mut bytes = vec![0u8; count];
            memory.read(src_ptr, &mut bytes).map_err(runtime_error)?;
            bytes
        };
        let units: Vec<u16> = match code_page {
            0 | 1 | 3 | 65001 => {
                if flags & MB_ERR_INVALID_CHARS != 0 {
                    let Ok(s) = std::str::from_utf8(&input) else {
                        self.set_last_error(memory, ERROR_NO_UNICODE_TRANSLATION)?;
                        return Ok(0);
                    };
                    s.encode_utf16().collect()
                } else {
                    String::from_utf8_lossy(&input).encode_utf16().collect()
                }
            }
            1252 | 20127 | 28591 => input.into_iter().map(u16::from).collect(),
            _ => {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
        };
        if dst_cap == 0 {
            return Ok(units.len() as u64);
        }
        if dst_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        if (dst_cap as usize) < units.len() {
            self.set_last_error(memory, ERROR_INSUFFICIENT_BUFFER)?;
            return Ok(0);
        }
        let mut out = Vec::with_capacity(units.len() * 2);
        for u in &units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        memory.write(dst_ptr, &out).map_err(runtime_error)?;
        Ok(units.len() as u64)
    }

    #[allow(clippy::too_many_arguments)]
    fn wide_char_to_multi_byte(
        &self,
        memory: &mut GuestAddressSpace,
        code_page: u32,
        flags: u32,
        src_ptr: u64,
        src_len: i32,
        dst_ptr: u64,
        dst_cap: i32,
        default_ptr: u64,
        used_default_ptr: u64,
    ) -> io::Result<u64> {
        const WC_ERR_INVALID_CHARS: u32 = 0x80;
        if src_ptr == 0 || src_len == 0 || dst_cap < 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        if code_page == 65001 && (default_ptr != 0 || used_default_ptr != 0) {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let units = if src_len < 0 {
            let mut list = Vec::new();
            for i in 0..(MAX_WRITE_CHUNK / 2) {
                let mut b = [0u8; 2];
                memory
                    .read(src_ptr + (i as u64) * 2, &mut b)
                    .map_err(runtime_error)?;
                let u = u16::from_le_bytes(b);
                list.push(u);
                if u == 0 {
                    break;
                }
            }
            list
        } else {
            let count = (src_len as usize).min(MAX_WRITE_CHUNK / 2);
            let mut raw = vec![0u8; count * 2];
            memory.read(src_ptr, &mut raw).map_err(runtime_error)?;
            raw.as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect()
        };
        let mut used_default = false;
        let bytes: Vec<u8> = match code_page {
            0 | 1 | 3 | 65001 => {
                if flags & WC_ERR_INVALID_CHARS != 0 {
                    let Ok(s) = String::from_utf16(&units) else {
                        self.set_last_error(memory, ERROR_NO_UNICODE_TRANSLATION)?;
                        return Ok(0);
                    };
                    s.into_bytes()
                } else {
                    String::from_utf16_lossy(&units).into_bytes()
                }
            }
            1252 | 20127 | 28591 => {
                let default_ch = if default_ptr != 0 {
                    let mut b = [0u8; 1];
                    memory.read(default_ptr, &mut b).map_err(runtime_error)?;
                    b[0]
                } else {
                    b'?'
                };
                let max_val = if code_page == 20127 { 0x7fu16 } else { 0xffu16 };
                units
                    .into_iter()
                    .map(|u| {
                        if u <= max_val {
                            u as u8
                        } else {
                            used_default = true;
                            default_ch
                        }
                    })
                    .collect()
            }
            _ => {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
        };
        if dst_cap == 0 {
            if used_default_ptr != 0 {
                write_u32(memory, used_default_ptr, u32::from(used_default))?;
            }
            return Ok(bytes.len() as u64);
        }
        if dst_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        if (dst_cap as usize) < bytes.len() {
            self.set_last_error(memory, ERROR_INSUFFICIENT_BUFFER)?;
            return Ok(0);
        }
        memory.write(dst_ptr, &bytes).map_err(runtime_error)?;
        if used_default_ptr != 0 {
            write_u32(memory, used_default_ptr, u32::from(used_default))?;
        }
        Ok(bytes.len() as u64)
    }

    fn get_string_type_w(
        &self,
        memory: &mut GuestAddressSpace,
        info_type: u32,
        src_ptr: u64,
        src_len: i32,
        out_ptr: u64,
    ) -> io::Result<u64> {
        if info_type != 1 || src_ptr == 0 || out_ptr == 0 || src_len == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let units = if src_len < 0 {
            let mut list = Vec::new();
            for i in 0..(MAX_WRITE_CHUNK / 2) {
                let mut b = [0u8; 2];
                memory
                    .read(src_ptr + (i as u64) * 2, &mut b)
                    .map_err(runtime_error)?;
                let u = u16::from_le_bytes(b);
                list.push(u);
                if u == 0 {
                    break;
                }
            }
            list
        } else {
            let count = (src_len as usize).min(MAX_WRITE_CHUNK / 2);
            let mut raw = vec![0u8; count * 2];
            memory.read(src_ptr, &mut raw).map_err(runtime_error)?;
            raw.as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect()
        };
        let mut out = Vec::with_capacity(units.len() * 2);
        for u in units {
            let mut mask = 0u16;
            if let Some(ch) = char::from_u32(u32::from(u)) {
                if ch.is_uppercase() {
                    mask |= 0x0001; // C1_UPPER
                }
                if ch.is_lowercase() {
                    mask |= 0x0002; // C1_LOWER
                }
                if ch.is_ascii_digit() {
                    mask |= 0x0004; // C1_DIGIT
                }
                if ch.is_whitespace() {
                    mask |= 0x0008; // C1_SPACE
                }
                if ch.is_ascii_punctuation() {
                    mask |= 0x0010; // C1_PUNCT
                }
                if ch.is_control() {
                    mask |= 0x0020; // C1_CNTRL
                }
                if matches!(ch, ' ' | '\t') {
                    mask |= 0x0040; // C1_BLANK
                }
                if ch.is_ascii_hexdigit() {
                    mask |= 0x0080; // C1_XDIGIT
                }
                if ch.is_alphabetic() {
                    mask |= 0x0100; // C1_ALPHA
                }
            }
            out.extend_from_slice(&mask.to_le_bytes());
        }
        memory.write(out_ptr, &out).map_err(runtime_error)?;
        Ok(1)
    }

    fn find_first_file(
        &mut self,
        memory: &mut GuestAddressSpace,
        pattern_ptr: u64,
        data_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if pattern_ptr == 0 || data_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(INVALID_HANDLE_VALUE);
        }
        let raw = if wide {
            read_utf16_z(memory, pattern_ptr, 1024)?
        } else {
            read_ascii_z(memory, pattern_ptr, 1024)?
        };
        let (parts, trailing_sep) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(INVALID_HANDLE_VALUE);
            }
        };
        if parts.is_empty() || trailing_sep {
            self.set_last_error(memory, ERROR_FILE_NOT_FOUND)?;
            return Ok(INVALID_HANDLE_VALUE);
        }
        let Some((pattern, parent_parts)) = parts.split_last() else {
            self.set_last_error(memory, ERROR_FILE_NOT_FOUND)?;
            return Ok(INVALID_HANDLE_VALUE);
        };
        let host_parent = match self.resolve_host_path(parent_parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(INVALID_HANDLE_VALUE);
            }
        };
        let read_dir = match fs::read_dir(&host_parent) {
            Ok(rd) => rd,
            Err(e) => {
                let code = if e.kind() == io::ErrorKind::NotFound {
                    ERROR_PATH_NOT_FOUND
                } else {
                    io_err_to_win32(&e)
                };
                self.set_last_error(memory, code)?;
                return Ok(INVALID_HANDLE_VALUE);
            }
        };
        let mut entries = Vec::new();
        for item in read_dir {
            let Ok(entry) = item else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if !win32_wildcard_match(pattern, &name) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let is_dir = meta.is_dir();
            entries.push(FindEntry {
                name,
                is_dir,
                size: if is_dir { 0 } else { meta.len() },
                mtime: metadata_mtime_filetime(&meta),
            });
        }
        entries.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.name.cmp(&b.name))
        });
        if entries.is_empty() {
            self.set_last_error(memory, ERROR_FILE_NOT_FOUND)?;
            return Ok(INVALID_HANDLE_VALUE);
        }
        write_find_data(memory, data_ptr, &entries[0], wide)?;
        let handle = self.next_find_handle;
        self.next_find_handle = self.next_find_handle.wrapping_add(4);
        self.finds.insert(handle, FindState { entries, cursor: 1 });
        self.set_last_error(memory, 0)?;
        Ok(handle)
    }

    fn find_next_file(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        data_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if data_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let next_entry = match self.finds.get_mut(&handle) {
            Some(state) => {
                if state.cursor >= state.entries.len() {
                    None
                } else {
                    let entry = state.entries[state.cursor].clone();
                    state.cursor += 1;
                    Some(entry)
                }
            }
            None => {
                self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                return Ok(0);
            }
        };
        let Some(entry) = next_entry else {
            self.set_last_error(memory, ERROR_NO_MORE_FILES)?;
            return Ok(0);
        };
        write_find_data(memory, data_ptr, &entry, wide)?;
        self.set_last_error(memory, 0)?;
        Ok(1)
    }

    fn find_close(&mut self, memory: &mut GuestAddressSpace, handle: u64) -> io::Result<u64> {
        if self.finds.remove(&handle).is_some() {
            Ok(1)
        } else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            Ok(0)
        }
    }

    fn remove_directory(
        &self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, _) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if parts.is_empty() {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        let host_path = match self.resolve_host_path(&parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if let Err(e) = fs::remove_dir(&host_path) {
            let code = match e.kind() {
                io::ErrorKind::NotFound => ERROR_PATH_NOT_FOUND,
                io::ErrorKind::DirectoryNotEmpty => ERROR_DIR_NOT_EMPTY,
                _ => io_err_to_win32(&e),
            };
            self.set_last_error(memory, code)?;
            return Ok(0);
        }
        Ok(1)
    }

    fn move_file(
        &self,
        memory: &mut GuestAddressSpace,
        src_ptr: u64,
        dst_ptr: u64,
        flags: u32,
        wide: bool,
    ) -> io::Result<u64> {
        if src_ptr == 0 || dst_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let (src_raw, dst_raw) = if wide {
            (
                read_utf16_z(memory, src_ptr, 1024)?,
                read_utf16_z(memory, dst_ptr, 1024)?,
            )
        } else {
            (
                read_ascii_z(memory, src_ptr, 1024)?,
                read_ascii_z(memory, dst_ptr, 1024)?,
            )
        };
        let (src_parts, _) = match self.normalize_virtual_path(&src_raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let (dst_parts, _) = match self.normalize_virtual_path(&dst_raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if src_parts.is_empty() || dst_parts.is_empty() {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        let src_host = match self.resolve_host_path(&src_parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let dst_host = match self.resolve_host_path(&dst_parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if !src_host.exists() {
            self.set_last_error(memory, ERROR_FILE_NOT_FOUND)?;
            return Ok(0);
        }
        if dst_host.exists() && (flags & MOVEFILE_REPLACE_EXISTING) == 0 {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(0);
        }
        if let Err(e) = fs::rename(&src_host, &dst_host) {
            self.set_last_error(memory, io_err_to_win32(&e))?;
            return Ok(0);
        }
        Ok(1)
    }

    fn get_file_information_by_handle(
        &self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        info_ptr: u64,
    ) -> io::Result<u64> {
        if info_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let Some(open) = self.files.get(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        let mut buf = [0u8; 52];
        buf[0x00..0x04].copy_from_slice(&(FILE_ATTRIBUTE_ARCHIVE as u32).to_le_bytes());
        buf[0x04..0x0c].copy_from_slice(&open.ctime.to_le_bytes());
        buf[0x0c..0x14].copy_from_slice(&open.atime.to_le_bytes());
        buf[0x14..0x1c].copy_from_slice(&open.mtime.to_le_bytes());
        buf[0x1c..0x20].copy_from_slice(&VOLUME_SERIAL.to_le_bytes());
        buf[0x20..0x24].copy_from_slice(&((open.size >> 32) as u32).to_le_bytes());
        buf[0x24..0x28].copy_from_slice(&(open.size as u32).to_le_bytes());
        buf[0x28..0x2c].copy_from_slice(&1u32.to_le_bytes());
        buf[0x2c..0x30].copy_from_slice(&((handle >> 32) as u32).to_le_bytes());
        buf[0x30..0x34].copy_from_slice(&(handle as u32).to_le_bytes());
        memory.write(info_ptr, &buf).map_err(runtime_error)?;
        Ok(1)
    }

    fn get_temp_path(
        &self,
        memory: &mut GuestAddressSpace,
        buf_len: u32,
        buf_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        let temp_parts = vec!["temp".to_string()];
        let host_temp = match self.resolve_host_path(&temp_parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if let Err(e) = fs::create_dir_all(&host_temp) {
            self.set_last_error(memory, io_err_to_win32(&e))?;
            return Ok(0);
        }
        let temp_path = "C:\\temp\\";
        let char_len = temp_path.len();
        let needed = char_len + 1;
        if buf_len == 0 || (buf_len as usize) < needed || buf_ptr == 0 {
            return Ok(needed as u64);
        }
        if wide {
            let mut bytes = Vec::with_capacity(needed * 2);
            for unit in temp_path.encode_utf16() {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            bytes.extend_from_slice(&0u16.to_le_bytes());
            memory.write(buf_ptr, &bytes).map_err(runtime_error)?;
        } else {
            let mut bytes = Vec::with_capacity(needed);
            bytes.extend_from_slice(temp_path.as_bytes());
            bytes.push(0);
            memory.write(buf_ptr, &bytes).map_err(runtime_error)?;
        }
        Ok(char_len as u64)
    }

    fn copy_file(
        &self,
        memory: &mut GuestAddressSpace,
        src_ptr: u64,
        dst_ptr: u64,
        fail_if_exists: bool,
        wide: bool,
    ) -> io::Result<u64> {
        if src_ptr == 0 || dst_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let (src_raw, dst_raw) = if wide {
            (
                read_utf16_z(memory, src_ptr, 1024)?,
                read_utf16_z(memory, dst_ptr, 1024)?,
            )
        } else {
            (
                read_ascii_z(memory, src_ptr, 1024)?,
                read_ascii_z(memory, dst_ptr, 1024)?,
            )
        };
        let (src_parts, _) = match self.normalize_virtual_path(&src_raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let (dst_parts, _) = match self.normalize_virtual_path(&dst_raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if src_parts.is_empty() || dst_parts.is_empty() {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        let src_host = match self.resolve_host_path(&src_parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let dst_host = match self.resolve_host_path(&dst_parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if !src_host.exists() {
            self.set_last_error(memory, ERROR_FILE_NOT_FOUND)?;
            return Ok(0);
        }
        if fail_if_exists && dst_host.exists() {
            self.set_last_error(memory, ERROR_FILE_EXISTS)?;
            return Ok(0);
        }
        if let Err(e) = fs::copy(&src_host, &dst_host) {
            self.set_last_error(memory, io_err_to_win32(&e))?;
            return Ok(0);
        }
        Ok(1)
    }

    fn set_file_attributes(
        &self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        attrs: u32,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, _) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if parts.is_empty() {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        let host_path = match self.resolve_host_path(&parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let meta = match fs::metadata(&host_path) {
            Ok(m) => m,
            Err(e) => {
                self.set_last_error(memory, io_err_to_win32(&e))?;
                return Ok(0);
            }
        };
        if meta.is_file() {
            let mut perms = meta.permissions();
            perms.set_readonly((u64::from(attrs) & FILE_ATTRIBUTE_READONLY) != 0);
            if let Err(e) = fs::set_permissions(&host_path, perms) {
                self.set_last_error(memory, io_err_to_win32(&e))?;
                return Ok(0);
            }
        }
        Ok(1)
    }

    fn get_file_attributes_ex(
        &self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        info_level: u32,
        info_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 || info_ptr == 0 || info_level != 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let raw = if wide {
            read_utf16_z(memory, name_ptr, 1024)?
        } else {
            read_ascii_z(memory, name_ptr, 1024)?
        };
        let (parts, _) = match self.normalize_virtual_path(&raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let host_path = match self.resolve_host_path(&parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let meta = match fs::metadata(&host_path) {
            Ok(m) => m,
            Err(e) => {
                self.set_last_error(memory, io_err_to_win32(&e))?;
                return Ok(0);
            }
        };
        let attrs = metadata_file_attributes(&meta) as u32;
        let mtime = metadata_mtime_filetime(&meta);
        let size = if meta.is_dir() { 0 } else { meta.len() };
        let mut buf = [0u8; 36];
        buf[0x00..0x04].copy_from_slice(&attrs.to_le_bytes());
        buf[0x04..0x0c].copy_from_slice(&mtime.to_le_bytes());
        buf[0x0c..0x14].copy_from_slice(&mtime.to_le_bytes());
        buf[0x14..0x1c].copy_from_slice(&mtime.to_le_bytes());
        buf[0x1c..0x20].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
        buf[0x20..0x24].copy_from_slice(&(size as u32).to_le_bytes());
        memory.write(info_ptr, &buf).map_err(runtime_error)?;
        Ok(1)
    }

    fn get_file_time(
        &self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        creation_ptr: u64,
        access_ptr: u64,
        write_ptr: u64,
    ) -> io::Result<u64> {
        let Some(open) = self.files.get(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        if creation_ptr != 0 {
            write_u64(memory, creation_ptr, open.ctime)?;
        }
        if access_ptr != 0 {
            write_u64(memory, access_ptr, open.atime)?;
        }
        if write_ptr != 0 {
            write_u64(memory, write_ptr, open.mtime)?;
        }
        Ok(1)
    }

    fn set_file_time(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        creation_ptr: u64,
        access_ptr: u64,
        write_ptr: u64,
    ) -> io::Result<u64> {
        let ctime = if creation_ptr != 0 {
            Some(read_u64(memory, creation_ptr)?)
        } else {
            None
        };
        let atime = if access_ptr != 0 {
            Some(read_u64(memory, access_ptr)?)
        } else {
            None
        };
        let mtime = if write_ptr != 0 {
            Some(read_u64(memory, write_ptr)?)
        } else {
            None
        };
        let Some(open) = self.files.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        if let Some(t) = ctime {
            open.ctime = t;
        }
        if let Some(t) = atime {
            open.atime = t;
        }
        if let Some(t) = mtime {
            open.mtime = t;
            if let Some(delta_100ns) = t.checked_sub(FILETIME_UNIX_EPOCH_OFFSET) {
                let secs = delta_100ns / 10_000_000;
                let nanos = ((delta_100ns % 10_000_000) * 100) as u32;
                let _ = open
                    .file
                    .set_modified(UNIX_EPOCH + Duration::new(secs, nanos));
            }
        }
        Ok(1)
    }

    fn get_temp_file_name(
        &mut self,
        memory: &mut GuestAddressSpace,
        path_ptr: u64,
        prefix_ptr: u64,
        unique: u32,
        out_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if path_ptr == 0 || prefix_ptr == 0 || out_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let (path_raw, prefix_raw) = if wide {
            (
                read_utf16_z(memory, path_ptr, 1024)?,
                read_utf16_z(memory, prefix_ptr, 64)?,
            )
        } else {
            (
                read_ascii_z(memory, path_ptr, 1024)?,
                read_ascii_z(memory, prefix_ptr, 64)?,
            )
        };
        let (dir_parts, _) = match self.normalize_virtual_path(&path_raw) {
            Ok(v) => v,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        let host_dir = match self.resolve_host_path(&dir_parts) {
            Ok(p) => p,
            Err(code) => {
                self.set_last_error(memory, code)?;
                return Ok(0);
            }
        };
        if !host_dir.is_dir() {
            self.set_last_error(memory, ERROR_DIRECTORY)?;
            return Ok(0);
        }
        let mut prefix: String = prefix_raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(3)
            .collect();
        if prefix.is_empty() {
            prefix.push_str("tmp");
        }
        let chosen_id: u16;
        let file_name: String;
        if unique != 0 {
            chosen_id = (unique & 0xffff) as u16;
            file_name = format!("{prefix}{chosen_id:04X}.TMP");
        } else {
            let mut found = None;
            for _ in 0..=u16::MAX {
                let id = if self.next_temp_id == 0 {
                    1
                } else {
                    self.next_temp_id
                };
                self.next_temp_id = id.wrapping_add(1).max(1);
                let candidate = format!("{prefix}{id:04X}.TMP");
                let host_file = host_dir.join(&candidate);
                if !host_file.exists() {
                    if let Err(e) = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&host_file)
                    {
                        self.set_last_error(memory, io_err_to_win32(&e))?;
                        return Ok(0);
                    }
                    found = Some((id, candidate));
                    break;
                }
            }
            let Some((id, name)) = found else {
                self.set_last_error(memory, ERROR_FILE_EXISTS)?;
                return Ok(0);
            };
            chosen_id = id;
            file_name = name;
        }
        let mut full_parts = dir_parts;
        full_parts.push(file_name);
        let full_virtual = format_virtual_path(&full_parts);
        if wide {
            let mut bytes = Vec::with_capacity((full_virtual.len() + 1) * 2);
            for unit in full_virtual.encode_utf16().take(259) {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            bytes.extend_from_slice(&0u16.to_le_bytes());
            memory.write(out_ptr, &bytes).map_err(runtime_error)?;
        } else {
            let mut bytes = Vec::with_capacity(full_virtual.len() + 1);
            bytes.extend_from_slice(&full_virtual.as_bytes()[..full_virtual.len().min(259)]);
            bytes.push(0);
            memory.write(out_ptr, &bytes).map_err(runtime_error)?;
        }
        self.set_last_error(memory, 0)?;
        Ok(u64::from(chosen_id))
    }

    fn create_event(
        &mut self,
        memory: &mut GuestAddressSpace,
        manual_reset: bool,
        initial_state: bool,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        let name = if name_ptr != 0 {
            let raw = if wide {
                read_utf16_z(memory, name_ptr, 256)?
            } else {
                read_ascii_z(memory, name_ptr, 256)?
            };
            if raw.is_empty() { None } else { Some(raw) }
        } else {
            None
        };
        if let Some(ref target) = name
            && let Some((&existing, _)) = self.events.iter().find(|(_, ev)| {
                ev.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target))
            })
        {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(existing);
        }
        let handle = self.next_event_handle;
        self.next_event_handle = self.next_event_handle.wrapping_add(4);
        self.events.insert(
            handle,
            EventState {
                manual_reset,
                signaled: initial_state,
                name,
            },
        );
        self.set_last_error(memory, 0)?;
        Ok(handle)
    }

    fn set_event(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        signaled: bool,
    ) -> io::Result<u64> {
        let Some(ev) = self.events.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        ev.signaled = signaled;
        Ok(1)
    }

    fn is_waitable_handle(&self, handle: u64) -> bool {
        self.events.contains_key(&handle)
            || self.mutexes.contains_key(&handle)
            || self.semaphores.contains_key(&handle)
            || self.files.contains_key(&handle)
            || matches!(handle, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR)
    }

    fn is_handle_signaled(&self, handle: u64) -> bool {
        if let Some(ev) = self.events.get(&handle) {
            return ev.signaled;
        }
        if self.mutexes.contains_key(&handle) {
            return true;
        }
        if let Some(sem) = self.semaphores.get(&handle) {
            return sem.count > 0;
        }
        self.files.contains_key(&handle)
            || matches!(handle, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR)
    }

    fn consume_wait_handle(&mut self, handle: u64) {
        if let Some(ev) = self.events.get_mut(&handle) {
            if !ev.manual_reset {
                ev.signaled = false;
            }
        } else if let Some(mtx) = self.mutexes.get_mut(&handle) {
            mtx.lock_count = mtx.lock_count.saturating_add(1);
        } else if let Some(sem) = self.semaphores.get_mut(&handle) {
            sem.count -= 1;
        }
    }

    fn wait_for_single_object(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
    ) -> io::Result<u64> {
        if !self.is_waitable_handle(handle) {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(WAIT_FAILED);
        }
        if self.is_handle_signaled(handle) {
            self.consume_wait_handle(handle);
            Ok(WAIT_OBJECT_0)
        } else {
            Ok(WAIT_TIMEOUT)
        }
    }

    fn wait_for_multiple_objects(
        &mut self,
        memory: &mut GuestAddressSpace,
        count: u32,
        handles_ptr: u64,
        wait_all: bool,
    ) -> io::Result<u64> {
        if count == 0 || count > 64 || handles_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(WAIT_FAILED);
        }
        let mut handles = Vec::with_capacity(count as usize);
        for i in 0..u64::from(count) {
            handles.push(read_u64(memory, handles_ptr.wrapping_add(i * 8))?);
        }
        if handles.iter().any(|&h| !self.is_waitable_handle(h)) {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(WAIT_FAILED);
        }
        if wait_all {
            if handles.iter().all(|&h| self.is_handle_signaled(h)) {
                for h in handles {
                    self.consume_wait_handle(h);
                }
                Ok(WAIT_OBJECT_0)
            } else {
                Ok(WAIT_TIMEOUT)
            }
        } else {
            for (i, &h) in handles.iter().enumerate() {
                if self.is_handle_signaled(h) {
                    self.consume_wait_handle(h);
                    return Ok(WAIT_OBJECT_0 + i as u64);
                }
            }
            Ok(WAIT_TIMEOUT)
        }
    }

    fn create_mutex(
        &mut self,
        memory: &mut GuestAddressSpace,
        initial_owner: bool,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        let name = if name_ptr != 0 {
            let raw = if wide {
                read_utf16_z(memory, name_ptr, 256)?
            } else {
                read_ascii_z(memory, name_ptr, 256)?
            };
            if raw.is_empty() { None } else { Some(raw) }
        } else {
            None
        };
        if let Some(ref target) = name
            && let Some((&existing, _)) = self.mutexes.iter().find(|(_, m)| {
                m.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target))
            })
        {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(existing);
        }
        let handle = self.next_mutex_handle;
        self.next_mutex_handle = self.next_mutex_handle.wrapping_add(4);
        self.mutexes.insert(
            handle,
            MutexState {
                lock_count: u32::from(initial_owner),
                name,
            },
        );
        self.set_last_error(memory, 0)?;
        Ok(handle)
    }

    fn release_mutex(&mut self, memory: &mut GuestAddressSpace, handle: u64) -> io::Result<u64> {
        let Some(mtx) = self.mutexes.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        if mtx.lock_count == 0 {
            self.set_last_error(memory, ERROR_NOT_OWNER)?;
            return Ok(0);
        }
        mtx.lock_count -= 1;
        Ok(1)
    }

    fn create_semaphore(
        &mut self,
        memory: &mut GuestAddressSpace,
        initial_count: i32,
        max_count: i32,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if max_count <= 0 || initial_count < 0 || initial_count > max_count {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let name = if name_ptr != 0 {
            let raw = if wide {
                read_utf16_z(memory, name_ptr, 256)?
            } else {
                read_ascii_z(memory, name_ptr, 256)?
            };
            if raw.is_empty() { None } else { Some(raw) }
        } else {
            None
        };
        if let Some(ref target) = name
            && let Some((&existing, _)) = self.semaphores.iter().find(|(_, s)| {
                s.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target))
            })
        {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(existing);
        }
        let handle = self.next_semaphore_handle;
        self.next_semaphore_handle = self.next_semaphore_handle.wrapping_add(4);
        self.semaphores.insert(
            handle,
            SemaphoreState {
                count: initial_count,
                max_count,
                name,
            },
        );
        self.set_last_error(memory, 0)?;
        Ok(handle)
    }

    fn release_semaphore(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        release_count: i32,
        prev_count_ptr: u64,
    ) -> io::Result<u64> {
        if release_count <= 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let Some(sem) = self.semaphores.get_mut(&handle) else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        let Some(next) = sem.count.checked_add(release_count) else {
            self.set_last_error(memory, ERROR_TOO_MANY_POSTS)?;
            return Ok(0);
        };
        if next > sem.max_count {
            self.set_last_error(memory, ERROR_TOO_MANY_POSTS)?;
            return Ok(0);
        }
        let prev = sem.count as u32;
        sem.count = next;
        if prev_count_ptr != 0 {
            write_u32(memory, prev_count_ptr, prev)?;
        }
        Ok(1)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_file_mapping(
        &mut self,
        memory: &mut GuestAddressSpace,
        file_handle: u64,
        protect: u32,
        max_high: u32,
        max_low: u32,
        name_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        let writable = match protect & 0xff {
            0x02 | 0x08 | 0x20 | 0x80 => false,
            0x04 | 0x40 => true,
            _ => {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
        };
        let name = if name_ptr != 0 {
            let raw = if wide {
                read_utf16_z(memory, name_ptr, 256)?
            } else {
                read_ascii_z(memory, name_ptr, 256)?
            };
            if raw.is_empty() { None } else { Some(raw) }
        } else {
            None
        };
        if let Some(ref target) = name
            && let Some((&existing, _)) = self.mappings.iter().find(|(_, m)| {
                m.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target))
            })
        {
            self.set_last_error(memory, ERROR_ALREADY_EXISTS)?;
            return Ok(existing);
        }
        let requested_size = (u64::from(max_high) << 32) | u64::from(max_low);
        let (backing_file, size, anon_data) = if file_handle == INVALID_HANDLE_VALUE {
            if requested_size == 0 {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
            if requested_size > IMAGE_LIMIT {
                self.set_last_error(memory, ERROR_NOT_ENOUGH_MEMORY)?;
                return Ok(0);
            }
            (None, requested_size, vec![0u8; requested_size as usize])
        } else {
            let Some(open) = self.files.get_mut(&file_handle) else {
                self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                return Ok(0);
            };
            if writable && !open.writable {
                self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
                return Ok(0);
            }
            let final_size = if requested_size == 0 {
                open.size
            } else {
                if requested_size > open.size && writable {
                    if let Err(e) = open.file.set_len(requested_size) {
                        self.set_last_error(memory, io_err_to_win32(&e))?;
                        return Ok(0);
                    }
                    open.size = requested_size;
                }
                requested_size
            };
            if final_size == 0 {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
            (Some(file_handle), final_size, Vec::new())
        };
        let handle = self.next_mapping_handle;
        self.next_mapping_handle = self.next_mapping_handle.wrapping_add(4);
        self.mappings.insert(
            handle,
            FileMapping {
                backing_file,
                size,
                writable,
                name,
                anon_data,
            },
        );
        self.set_last_error(memory, 0)?;
        Ok(handle)
    }

    fn map_view_of_file(
        &mut self,
        memory: &mut GuestAddressSpace,
        mapping_handle: u64,
        access: u32,
        offset_high: u32,
        offset_low: u32,
        bytes_to_map: u64,
    ) -> io::Result<u64> {
        let (backing_file, total_size, mapping_writable) = match self.mappings.get(&mapping_handle)
        {
            Some(m) => (m.backing_file, m.size, m.writable),
            None => {
                self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                return Ok(0);
            }
        };
        let offset = (u64::from(offset_high) << 32) | u64::from(offset_low);
        if offset >= total_size {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let view_size = if bytes_to_map == 0 {
            total_size - offset
        } else {
            bytes_to_map
        };
        if view_size == 0 || offset.checked_add(view_size).is_none_or(|e| e > total_size) {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let copy_on_write = (access & FILE_MAP_COPY) != 0;
        let want_write =
            (access & FILE_MAP_WRITE) != 0 || (access & FILE_MAP_ALL_ACCESS) == FILE_MAP_ALL_ACCESS;
        if want_write && !copy_on_write && !mapping_writable {
            self.set_last_error(memory, ERROR_ACCESS_DENIED)?;
            return Ok(0);
        }
        let Some(aligned_size) = view_size.checked_next_multiple_of(PAGE) else {
            self.set_last_error(memory, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        };
        let mut initial = vec![0u8; view_size as usize];
        if let Some(fh) = backing_file {
            let Some(open) = self.files.get_mut(&fh) else {
                self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
                return Ok(0);
            };
            let saved_pos = open.pos;
            if open.file.seek(SeekFrom::Start(offset)).is_err() {
                self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
                return Ok(0);
            }
            let mut filled = 0usize;
            while filled < initial.len() {
                match open.file.read(&mut initial[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) => {
                        let _ = open.file.seek(SeekFrom::Start(saved_pos));
                        self.set_last_error(memory, io_err_to_win32(&e))?;
                        return Ok(0);
                    }
                }
            }
            let _ = open.file.seek(SeekFrom::Start(saved_pos));
        } else if let Some(m) = self.mappings.get(&mapping_handle) {
            let start = offset as usize;
            let end = start + initial.len();
            initial.copy_from_slice(&m.anon_data[start..end]);
        }
        let rw = Permissions {
            read: true,
            write: true,
            execute: false,
        };
        let Some(base) = self.alloc_pages(memory, ALLOC_GRANULARITY, aligned_size, rw)? else {
            self.set_last_error(memory, ERROR_NOT_ENOUGH_MEMORY)?;
            return Ok(0);
        };
        memory.write(base, &initial).map_err(runtime_error)?;
        let final_perms = Permissions {
            read: true,
            write: want_write || copy_on_write,
            execute: false,
        };
        if !final_perms.write {
            memory
                .protect(base, aligned_size, final_perms)
                .map_err(runtime_error)?;
        }
        self.mapped_views.insert(
            base,
            MappedView {
                mapping: mapping_handle,
                backing_file,
                file_offset: offset,
                view_size,
                mapped_size: aligned_size,
                writable: want_write && !copy_on_write,
            },
        );
        Ok(base)
    }

    fn flush_view_slice(
        &mut self,
        memory: &GuestAddressSpace,
        view: &MappedView,
        base_addr: u64,
        start_offset: u64,
        len: u64,
    ) -> io::Result<()> {
        if !view.writable || len == 0 {
            return Ok(());
        }
        let mut buf = vec![0u8; len as usize];
        memory
            .read(base_addr + start_offset, &mut buf)
            .map_err(runtime_error)?;
        if let Some(fh) = view.backing_file {
            if let Some(open) = self.files.get_mut(&fh) {
                let saved_pos = open.pos;
                let write_off = view.file_offset + start_offset;
                if open.file.seek(SeekFrom::Start(write_off)).is_ok() {
                    let _ = open.file.write_all(&buf);
                    let _ = open.file.flush();
                    let end = write_off.saturating_add(len);
                    if end > open.size {
                        open.size = end;
                    }
                }
                let _ = open.file.seek(SeekFrom::Start(saved_pos));
            }
        } else if let Some(m) = self.mappings.get_mut(&view.mapping) {
            let dst_start = (view.file_offset + start_offset) as usize;
            let dst_end = dst_start + buf.len();
            if dst_end <= m.anon_data.len() {
                m.anon_data[dst_start..dst_end].copy_from_slice(&buf);
            }
        }
        Ok(())
    }

    fn flush_view_of_file(
        &mut self,
        memory: &mut GuestAddressSpace,
        addr: u64,
        bytes: u64,
    ) -> io::Result<u64> {
        let found = self.mapped_views.iter().find_map(|(&base, &v)| {
            if addr >= base && addr < base + v.view_size {
                Some((base, v))
            } else {
                None
            }
        });
        let Some((base, view)) = found else {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        let rel = addr - base;
        let max_len = view.view_size - rel;
        let flush_len = if bytes == 0 {
            max_len
        } else {
            bytes.min(max_len)
        };
        self.flush_view_slice(memory, &view, base, rel, flush_len)?;
        Ok(1)
    }

    fn unmap_view_of_file(
        &mut self,
        memory: &mut GuestAddressSpace,
        base_addr: u64,
    ) -> io::Result<u64> {
        let Some(view) = self.mapped_views.remove(&base_addr) else {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        self.flush_view_slice(memory, &view, base_addr, 0, view.view_size)?;
        memory
            .unmap(base_addr, view.mapped_size)
            .map_err(runtime_error)?;
        self.occupied
            .retain(|r| !(r.start == base_addr && r.end == base_addr + view.mapped_size));
        self.total_mapped = self.total_mapped.saturating_sub(view.mapped_size);
        Ok(1)
    }

    fn get_system_info(&self, memory: &mut GuestAddressSpace, out_ptr: u64) -> io::Result<u64> {
        if out_ptr == 0 {
            return Ok(0);
        }
        let mut buf = [0u8; 48];
        buf[0x00..0x02].copy_from_slice(&9u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
        buf[0x04..0x08].copy_from_slice(&(PAGE as u32).to_le_bytes());
        buf[0x08..0x10].copy_from_slice(&ALLOC_GRANULARITY.to_le_bytes());
        buf[0x10..0x18].copy_from_slice(&self.module_limit.saturating_sub(1).to_le_bytes());
        buf[0x18..0x20].copy_from_slice(&1u64.to_le_bytes()); // dwActiveProcessorMask
        buf[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // dwNumberOfProcessors
        buf[0x24..0x28].copy_from_slice(&8664u32.to_le_bytes()); // PROCESSOR_AMD_X8664
        buf[0x28..0x2c].copy_from_slice(&(ALLOC_GRANULARITY as u32).to_le_bytes());
        buf[0x2c..0x2e].copy_from_slice(&6u16.to_le_bytes()); // wProcessorLevel
        memory.write(out_ptr, &buf).map_err(runtime_error)?;
        Ok(0)
    }

    fn get_system_time(&self, memory: &mut GuestAddressSpace, out_ptr: u64) -> io::Result<u64> {
        if out_ptr == 0 {
            return Ok(0);
        }
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let total_secs = dur.as_secs();
        let millis = (dur.subsec_millis()) as u16;
        let days = (total_secs / 86_400) as i64;
        let sod = total_secs % 86_400;
        let hour = (sod / 3_600) as u16;
        let minute = ((sod % 3_600) / 60) as u16;
        let second = (sod % 60) as u16;
        let dow = ((days + 4).rem_euclid(7)) as u16; // 1970-01-01 was Thursday (4)
        let (year, month, day) = civil_from_days(days);
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&year.to_le_bytes());
        buf[2..4].copy_from_slice(&month.to_le_bytes());
        buf[4..6].copy_from_slice(&dow.to_le_bytes());
        buf[6..8].copy_from_slice(&day.to_le_bytes());
        buf[8..10].copy_from_slice(&hour.to_le_bytes());
        buf[10..12].copy_from_slice(&minute.to_le_bytes());
        buf[12..14].copy_from_slice(&second.to_le_bytes());
        buf[14..16].copy_from_slice(&millis.to_le_bytes());
        memory.write(out_ptr, &buf).map_err(runtime_error)?;
        Ok(0)
    }

    fn get_environment_variable(
        &self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        buf_ptr: u64,
        buf_size: u32,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let name = if wide {
            read_utf16_z(memory, name_ptr, 256)?
        } else {
            read_ascii_z(memory, name_ptr, 256)?
        };
        let Some(value) = self.env_vars.get(&name.to_ascii_uppercase()) else {
            self.set_last_error(memory, ERROR_ENVVAR_NOT_FOUND)?;
            return Ok(0);
        };
        write_win32_string_query(memory, buf_ptr, buf_size, value, wide, false)
    }

    fn set_environment_variable(
        &mut self,
        memory: &mut GuestAddressSpace,
        name_ptr: u64,
        value_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if name_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let name = if wide {
            read_utf16_z(memory, name_ptr, 256)?
        } else {
            read_ascii_z(memory, name_ptr, 256)?
        };
        if name.is_empty() || name.contains('=') {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let key = name.to_ascii_uppercase();
        if value_ptr == 0 {
            self.env_vars.remove(&key);
        } else {
            let value = if wide {
                read_utf16_z(memory, value_ptr, 4096)?
            } else {
                read_ascii_z(memory, value_ptr, 4096)?
            };
            self.env_vars.insert(key, value);
        }
        Ok(1)
    }

    fn expand_environment_strings(
        &self,
        memory: &mut GuestAddressSpace,
        src_ptr: u64,
        dst_ptr: u64,
        buf_size: u32,
        wide: bool,
    ) -> io::Result<u64> {
        if src_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let src = if wide {
            read_utf16_z(memory, src_ptr, 4096)?
        } else {
            read_ascii_z(memory, src_ptr, 4096)?
        };
        let mut out = String::with_capacity(src.len());
        let mut rest = src.as_str();
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            if let Some(end) = after.find('%') {
                let var = &after[..end];
                if !var.is_empty() {
                    if let Some(val) = self.env_vars.get(&var.to_ascii_uppercase()) {
                        out.push_str(val);
                    } else {
                        out.push('%');
                        out.push_str(var);
                        out.push('%');
                    }
                } else {
                    out.push_str("%%");
                }
                rest = &after[end + 1..];
            } else {
                out.push('%');
                rest = after;
            }
        }
        out.push_str(rest);
        write_win32_string_query(memory, dst_ptr, buf_size, &out, wide, true)
    }

    fn get_version_ex(
        &self,
        memory: &mut GuestAddressSpace,
        info_ptr: u64,
        wide: bool,
    ) -> io::Result<u64> {
        if info_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let mut sz_bytes = [0u8; 4];
        memory
            .read(info_ptr, &mut sz_bytes)
            .map_err(runtime_error)?;
        let sz = u32::from_le_bytes(sz_bytes) as usize;
        let (base_sz, ex_sz) = if wide { (276, 284) } else { (148, 156) };
        if sz != base_sz && sz != ex_sz {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let mut buf = vec![0u8; sz];
        buf[0x00..0x04].copy_from_slice(&(sz as u32).to_le_bytes());
        buf[0x04..0x08].copy_from_slice(&10u32.to_le_bytes()); // dwMajorVersion
        buf[0x08..0x0c].copy_from_slice(&0u32.to_le_bytes()); // dwMinorVersion
        buf[0x0c..0x10].copy_from_slice(&19045u32.to_le_bytes()); // dwBuildNumber
        buf[0x10..0x14].copy_from_slice(&2u32.to_le_bytes()); // VER_PLATFORM_WIN32_NT
        if sz == ex_sz {
            buf[sz - 2] = 1; // VER_NT_WORKSTATION
        }
        memory.write(info_ptr, &buf).map_err(runtime_error)?;
        Ok(1)
    }

    fn get_locale_info(
        &self,
        memory: &mut GuestAddressSpace,
        lc_type: u32,
        data_ptr: u64,
        cch_data: i32,
        wide: bool,
    ) -> io::Result<u64> {
        if cch_data < 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let value = match lc_type & 0x1fff {
            0x000b => "437",
            0x000e => ".",
            0x000f => ",",
            0x0014 => "$",
            0x001d => "/",
            0x001e => ":",
            0x0059 => "en",
            0x005a => "US",
            0x005c => "en-US",
            0x1004 => "1252",
            _ => {
                self.set_last_error(memory, ERROR_INVALID_FLAGS)?;
                return Ok(0);
            }
        };
        let needed = if wide {
            value.encode_utf16().count() + 1
        } else {
            value.len() + 1
        };
        if cch_data == 0 {
            return Ok(needed as u64);
        }
        if (cch_data as usize) < needed || data_ptr == 0 {
            self.set_last_error(memory, ERROR_INSUFFICIENT_BUFFER)?;
            return Ok(0);
        }
        write_win32_string_query(memory, data_ptr, cch_data as u32, value, wide, true)
    }

    fn duplicate_handle(
        &mut self,
        memory: &mut GuestAddressSpace,
        src_proc: u64,
        src_handle: u64,
        dst_proc: u64,
        dst_ptr: u64,
        options: u32,
    ) -> io::Result<u64> {
        if src_proc != u64::MAX || dst_proc != u64::MAX {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        if dst_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let close_src = (options & DUPLICATE_CLOSE_SOURCE) != 0;
        let new_handle = if matches!(src_handle, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR) {
            src_handle
        } else if let Some(open) = self.files.get(&src_handle) {
            let cloned = match open.file.try_clone() {
                Ok(f) => f,
                Err(e) => {
                    self.set_last_error(memory, io_err_to_win32(&e))?;
                    return Ok(0);
                }
            };
            let dup = OpenFile {
                file: cloned,
                readable: open.readable,
                writable: open.writable,
                append: open.append,
                pos: open.pos,
                size: open.size,
                ctime: open.ctime,
                atime: open.atime,
                mtime: open.mtime,
            };
            let h = self.next_file_handle;
            self.next_file_handle = self.next_file_handle.wrapping_add(4);
            self.files.insert(h, dup);
            if close_src {
                self.files.remove(&src_handle);
                self.file_locks.retain(|l| l.handle != src_handle);
            }
            h
        } else if let Some(ev) = self.events.get(&src_handle).cloned() {
            let h = self.next_event_handle;
            self.next_event_handle = self.next_event_handle.wrapping_add(4);
            self.events.insert(h, ev);
            if close_src {
                self.events.remove(&src_handle);
            }
            h
        } else if let Some(mtx) = self.mutexes.get(&src_handle).cloned() {
            let h = self.next_mutex_handle;
            self.next_mutex_handle = self.next_mutex_handle.wrapping_add(4);
            self.mutexes.insert(h, mtx);
            if close_src {
                self.mutexes.remove(&src_handle);
            }
            h
        } else if let Some(sem) = self.semaphores.get(&src_handle).cloned() {
            let h = self.next_semaphore_handle;
            self.next_semaphore_handle = self.next_semaphore_handle.wrapping_add(4);
            self.semaphores.insert(h, sem);
            if close_src {
                self.semaphores.remove(&src_handle);
            }
            h
        } else if let Some(map) = self.mappings.get(&src_handle).cloned() {
            let h = self.next_mapping_handle;
            self.next_mapping_handle = self.next_mapping_handle.wrapping_add(4);
            self.mappings.insert(h, map);
            if close_src {
                self.mappings.remove(&src_handle);
            }
            h
        } else {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };
        write_u64(memory, dst_ptr, new_handle)?;
        Ok(1)
    }

    fn lock_file_range(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        offset: u64,
        len: u64,
        exclusive: bool,
    ) -> io::Result<u64> {
        if !self.files.contains_key(&handle) {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        if len == 0 {
            return Ok(1);
        }
        let end = offset.saturating_add(len);
        let conflict = self
            .file_locks
            .iter()
            .any(|l| (l.exclusive || exclusive) && l.start < end && offset < l.end);
        if conflict {
            self.set_last_error(memory, ERROR_LOCK_VIOLATION)?;
            return Ok(0);
        }
        self.file_locks.push(FileLock {
            handle,
            start: offset,
            end,
            exclusive,
        });
        Ok(1)
    }

    fn unlock_file_range(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        offset: u64,
        len: u64,
    ) -> io::Result<u64> {
        if !self.files.contains_key(&handle) {
            self.set_last_error(memory, ERROR_INVALID_HANDLE)?;
            return Ok(0);
        }
        if len == 0 {
            return Ok(1);
        }
        let end = offset.saturating_add(len);
        let Some(pos) = self
            .file_locks
            .iter()
            .position(|l| l.handle == handle && l.start == offset && l.end == end)
        else {
            self.set_last_error(memory, ERROR_NOT_LOCKED)?;
            return Ok(0);
        };
        self.file_locks.remove(pos);
        Ok(1)
    }

    fn lock_file_ex(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        flags: u32,
        len: u64,
        overlapped_ptr: u64,
    ) -> io::Result<u64> {
        if overlapped_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let mut off_bytes = [0u8; 8];
        memory
            .read(overlapped_ptr.wrapping_add(0x10), &mut off_bytes)
            .map_err(runtime_error)?;
        let off_lo = u32::from_le_bytes(off_bytes[0..4].try_into().unwrap());
        let off_hi = u32::from_le_bytes(off_bytes[4..8].try_into().unwrap());
        let offset = (u64::from(off_hi) << 32) | u64::from(off_lo);
        let exclusive = (flags & LOCKFILE_EXCLUSIVE_LOCK) != 0;
        self.lock_file_range(memory, handle, offset, len, exclusive)
    }

    fn unlock_file_ex(
        &mut self,
        memory: &mut GuestAddressSpace,
        handle: u64,
        len: u64,
        overlapped_ptr: u64,
    ) -> io::Result<u64> {
        if overlapped_ptr == 0 {
            self.set_last_error(memory, ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let mut off_bytes = [0u8; 8];
        memory
            .read(overlapped_ptr.wrapping_add(0x10), &mut off_bytes)
            .map_err(runtime_error)?;
        let off_lo = u32::from_le_bytes(off_bytes[0..4].try_into().unwrap());
        let off_hi = u32::from_le_bytes(off_bytes[4..8].try_into().unwrap());
        let offset = (u64::from(off_hi) << 32) | u64::from(off_lo);
        self.unlock_file_range(memory, handle, offset, len)
    }
}

fn default_env_vars() -> HashMap<String, String> {
    HashMap::from([
        ("TEMP".to_string(), "C:\\temp".to_string()),
        ("TMP".to_string(), "C:\\temp".to_string()),
        ("SYSTEMDRIVE".to_string(), "C:".to_string()),
        ("SYSTEMROOT".to_string(), "C:\\Windows".to_string()),
        ("WINDIR".to_string(), "C:\\Windows".to_string()),
        ("USERPROFILE".to_string(), "C:\\".to_string()),
    ])
}

fn write_win32_string_query(
    memory: &mut GuestAddressSpace,
    buf_ptr: u64,
    buf_size: u32,
    value: &str,
    wide: bool,
    include_nul_on_success: bool,
) -> io::Result<u64> {
    if wide {
        let units: Vec<u16> = value.encode_utf16().collect();
        let needed = units.len() + 1;
        if buf_size == 0 || (buf_size as usize) < needed || buf_ptr == 0 {
            return Ok(needed as u64);
        }
        let mut bytes = Vec::with_capacity(needed * 2);
        for u in &units {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
        memory.write(buf_ptr, &bytes).map_err(runtime_error)?;
        Ok(if include_nul_on_success {
            needed
        } else {
            units.len()
        } as u64)
    } else {
        let needed = value.len() + 1;
        if buf_size == 0 || (buf_size as usize) < needed || buf_ptr == 0 {
            return Ok(needed as u64);
        }
        let mut bytes = Vec::with_capacity(needed);
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
        memory.write(buf_ptr, &bytes).map_err(runtime_error)?;
        Ok(if include_nul_on_success {
            needed
        } else {
            value.len()
        } as u64)
    }
}

fn metadata_file_attributes(meta: &fs::Metadata) -> u64 {
    if meta.is_dir() {
        FILE_ATTRIBUTE_DIRECTORY
    } else if meta.permissions().readonly() {
        FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY
    } else {
        FILE_ATTRIBUTE_ARCHIVE
    }
}

fn civil_from_days(days: i64) -> (u16, u16, u16) {
    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as u16, m as u16, d as u16)
}

fn write_find_data(
    memory: &mut GuestAddressSpace,
    data_ptr: u64,
    entry: &FindEntry,
    wide: bool,
) -> io::Result<()> {
    let attrs = if entry.is_dir {
        FILE_ATTRIBUTE_DIRECTORY as u32
    } else {
        FILE_ATTRIBUTE_ARCHIVE as u32
    };
    let total_len = if wide { 592 } else { 320 };
    let mut buf = vec![0u8; total_len];
    buf[0x00..0x04].copy_from_slice(&attrs.to_le_bytes());
    buf[0x04..0x0c].copy_from_slice(&entry.mtime.to_le_bytes());
    buf[0x0c..0x14].copy_from_slice(&entry.mtime.to_le_bytes());
    buf[0x14..0x1c].copy_from_slice(&entry.mtime.to_le_bytes());
    buf[0x1c..0x20].copy_from_slice(&((entry.size >> 32) as u32).to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&(entry.size as u32).to_le_bytes());
    if wide {
        for (i, unit) in entry.name.encode_utf16().take(259).enumerate() {
            let off = 0x2c + i * 2;
            buf[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
    } else {
        for (i, byte) in entry.name.as_bytes().iter().take(259).enumerate() {
            buf[0x2c + i] = *byte;
        }
    }
    memory.write(data_ptr, &buf).map_err(runtime_error)
}

fn metadata_mtime_filetime(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| FILETIME_UNIX_EPOCH_OFFSET.saturating_add((d.as_nanos() / 100) as u64))
        .unwrap_or(FILETIME_UNIX_EPOCH_OFFSET)
}

fn win32_wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*.*" {
        return true;
    }
    let pat: Vec<u8> = pattern
        .as_bytes()
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();
    let txt: Vec<u8> = text.as_bytes().iter().map(u8::to_ascii_lowercase).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn format_virtual_path(parts: &[String]) -> String {
    if parts.is_empty() {
        "C:\\".to_string()
    } else {
        format!("C:\\{}", parts.join("\\"))
    }
}

fn io_err_to_win32(err: &io::Error) -> u32 {
    match err.kind() {
        io::ErrorKind::NotFound => ERROR_FILE_NOT_FOUND,
        io::ErrorKind::PermissionDenied => ERROR_ACCESS_DENIED,
        io::ErrorKind::AlreadyExists => ERROR_ALREADY_EXISTS,
        io::ErrorKind::DirectoryNotEmpty => ERROR_DIR_NOT_EMPTY,
        _ => ERROR_INVALID_PARAMETER,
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
