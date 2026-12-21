//! Dynamic CRT (`ucrtbase.dll`, `vcruntime140.dll`, `msvcrt.dll`, `api-ms-win-crt-*`) thunks.

use super::*;
use std::io::Write;

const CRT_MAX_BYTES: usize = 16 << 20;
const CRT_FILE_SIZE: u64 = 0x40;
const CRT_OFF_STDIN: u64 = 0x000;
const CRT_OFF_STDOUT: u64 = 0x040;
const CRT_OFF_STDERR: u64 = 0x080;
const CRT_OFF_ERRNO: u64 = 0x100;
const CRT_OFF_ARGC: u64 = 0x110;
const CRT_OFF_ARGV_PTR: u64 = 0x118;
const CRT_OFF_WARGV_PTR: u64 = 0x120;
const CRT_OFF_ARGV_ARRAY: u64 = 0x140;
const CRT_OFF_WARGV_ARRAY: u64 = 0x160;
const CRT_OFF_ENV_EMPTY: u64 = 0x180;
const CRT_OFF_ARG0_A: u64 = 0x200;
const CRT_OFF_ARG0_W: u64 = 0x300;
const EOF: u64 = (-1_i32 as u32) as u64;

impl Kernel32Host {
    pub(super) fn ensure_crt_state(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        if self.crt_state_page != 0 {
            return Ok(self.crt_state_page);
        }
        let rw = Permissions {
            read: true,
            write: true,
            execute: false,
        };
        let base = self
            .alloc_pages(memory, ALLOC_GRANULARITY, PAGE, rw)?
            .ok_or_else(|| runtime_error("AMD64 CRT state page allocation failed"))?;
        // Narrow & wide argv[0] = "C:\\app.exe"
        memory
            .write(base + CRT_OFF_ARG0_A, DEFAULT_EXE_PATH.as_bytes())
            .map_err(runtime_error)?;
        let wide: Vec<u8> = DEFAULT_EXE_PATH
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        memory
            .write(base + CRT_OFF_ARG0_W, &wide)
            .map_err(runtime_error)?;
        write_u32(memory, base + CRT_OFF_ARGC, 1)?;
        write_u64(memory, base + CRT_OFF_ARGV_ARRAY, base + CRT_OFF_ARG0_A)?;
        write_u64(memory, base + CRT_OFF_ARGV_PTR, base + CRT_OFF_ARGV_ARRAY)?;
        write_u64(memory, base + CRT_OFF_WARGV_ARRAY, base + CRT_OFF_ARG0_W)?;
        write_u64(memory, base + CRT_OFF_WARGV_PTR, base + CRT_OFF_WARGV_ARRAY)?;
        self.crt_state_page = base;
        Ok(base)
    }

    pub(super) fn crt_errno_ptr(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        Ok(self.ensure_crt_state(memory)? + CRT_OFF_ERRNO)
    }

    pub(super) fn crt_iob_func(
        &mut self,
        memory: &mut GuestAddressSpace,
        index: u32,
    ) -> io::Result<u64> {
        let base = self.ensure_crt_state(memory)?;
        Ok(match index {
            0 => base + CRT_OFF_STDIN,
            1 => base + CRT_OFF_STDOUT,
            2 => base + CRT_OFF_STDERR,
            _ => 0,
        })
    }

    pub(super) fn crt_p_argc(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        Ok(self.ensure_crt_state(memory)? + CRT_OFF_ARGC)
    }

    pub(super) fn crt_p_argv(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        Ok(self.ensure_crt_state(memory)? + CRT_OFF_ARGV_PTR)
    }

    pub(super) fn crt_p_wargv(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        Ok(self.ensure_crt_state(memory)? + CRT_OFF_WARGV_PTR)
    }

    pub(super) fn crt_initial_env(&mut self, memory: &mut GuestAddressSpace) -> io::Result<u64> {
        Ok(self.ensure_crt_state(memory)? + CRT_OFF_ENV_EMPTY)
    }

    pub(super) fn crt_malloc(
        &mut self,
        memory: &mut GuestAddressSpace,
        size: u64,
    ) -> io::Result<u64> {
        self.heap_alloc(memory, PROCESS_HEAP_HANDLE, 0, size)
    }

    pub(super) fn crt_calloc(
        &mut self,
        memory: &mut GuestAddressSpace,
        nmemb: u64,
        size: u64,
    ) -> io::Result<u64> {
        let Some(total) = nmemb.checked_mul(size) else {
            return Ok(0);
        };
        self.heap_alloc(memory, PROCESS_HEAP_HANDLE, HEAP_ZERO_MEMORY, total)
    }

    pub(super) fn crt_realloc(
        &mut self,
        memory: &mut GuestAddressSpace,
        ptr: u64,
        size: u64,
    ) -> io::Result<u64> {
        if ptr == 0 {
            return self.heap_alloc(memory, PROCESS_HEAP_HANDLE, 0, size);
        }
        if size == 0 {
            let _ = self.heap_free(memory, PROCESS_HEAP_HANDLE, ptr)?;
            return Ok(0);
        }
        self.heap_realloc(memory, PROCESS_HEAP_HANDLE, 0, ptr, size)
    }

    pub(super) fn crt_free(&mut self, memory: &mut GuestAddressSpace, ptr: u64) -> io::Result<u64> {
        let _ = self.heap_free(memory, PROCESS_HEAP_HANDLE, ptr)?;
        Ok(0)
    }

    pub(super) fn crt_memcpy(
        &self,
        memory: &mut GuestAddressSpace,
        dst: u64,
        src: u64,
        len: u64,
    ) -> io::Result<u64> {
        let n = usize::try_from(len)
            .ok()
            .filter(|&v| v <= CRT_MAX_BYTES)
            .ok_or_else(|| runtime_error("CRT memory copy exceeds limit"))?;
        if n > 0 && dst != src {
            let mut buf = vec![0u8; n];
            memory.read(src, &mut buf).map_err(runtime_error)?;
            memory.write(dst, &buf).map_err(runtime_error)?;
        }
        Ok(dst)
    }

    pub(super) fn crt_memset(
        &self,
        memory: &mut GuestAddressSpace,
        dst: u64,
        val: u32,
        len: u64,
    ) -> io::Result<u64> {
        let n = usize::try_from(len)
            .ok()
            .filter(|&v| v <= CRT_MAX_BYTES)
            .ok_or_else(|| runtime_error("CRT memset exceeds limit"))?;
        if n > 0 {
            let buf = vec![val as u8; n];
            memory.write(dst, &buf).map_err(runtime_error)?;
        }
        Ok(dst)
    }

    pub(super) fn crt_memcmp(
        &self,
        memory: &GuestAddressSpace,
        a: u64,
        b: u64,
        len: u64,
    ) -> io::Result<u64> {
        let n = usize::try_from(len)
            .ok()
            .filter(|&v| v <= CRT_MAX_BYTES)
            .ok_or_else(|| runtime_error("CRT memcmp exceeds limit"))?;
        if n == 0 || a == b {
            return Ok(0);
        }
        let mut ba = vec![0u8; n];
        let mut bb = vec![0u8; n];
        memory.read(a, &mut ba).map_err(runtime_error)?;
        memory.read(b, &mut bb).map_err(runtime_error)?;
        let cmp: i32 = match ba.cmp(&bb) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        };
        Ok(u64::from(cmp as u32))
    }

    pub(super) fn crt_memchr(
        &self,
        memory: &GuestAddressSpace,
        ptr: u64,
        ch: u32,
        len: u64,
    ) -> io::Result<u64> {
        let n = usize::try_from(len)
            .ok()
            .filter(|&v| v <= CRT_MAX_BYTES)
            .ok_or_else(|| runtime_error("CRT memchr exceeds limit"))?;
        let needle = ch as u8;
        let mut buf = vec![0u8; n];
        if n > 0 {
            memory.read(ptr, &mut buf).map_err(runtime_error)?;
        }
        if let Some(pos) = buf.iter().position(|&b| b == needle) {
            Ok(ptr + pos as u64)
        } else {
            Ok(0)
        }
    }

    pub(super) fn crt_strlen(
        &self,
        memory: &GuestAddressSpace,
        s: u64,
        max_len: usize,
    ) -> io::Result<u64> {
        let limit = max_len.min(CRT_MAX_BYTES);
        for i in 0..limit {
            let mut b = [0u8; 1];
            memory
                .read(s.wrapping_add(i as u64), &mut b)
                .map_err(runtime_error)?;
            if b[0] == 0 {
                return Ok(i as u64);
            }
        }
        Ok(limit as u64)
    }

    pub(super) fn crt_strcmp(
        &self,
        memory: &GuestAddressSpace,
        a: u64,
        b: u64,
        max_len: usize,
    ) -> io::Result<u64> {
        let limit = max_len.min(CRT_MAX_BYTES);
        for i in 0..limit {
            let mut ba = [0u8; 1];
            let mut bb = [0u8; 1];
            memory
                .read(a.wrapping_add(i as u64), &mut ba)
                .map_err(runtime_error)?;
            memory
                .read(b.wrapping_add(i as u64), &mut bb)
                .map_err(runtime_error)?;
            if ba[0] != bb[0] {
                let cmp: i32 = if ba[0] < bb[0] { -1 } else { 1 };
                return Ok(u64::from(cmp as u32));
            }
            if ba[0] == 0 {
                return Ok(0);
            }
        }
        Ok(0)
    }

    pub(super) fn crt_strchr(
        &self,
        memory: &GuestAddressSpace,
        s: u64,
        ch: u32,
        last: bool,
    ) -> io::Result<u64> {
        let needle = ch as u8;
        let mut found = 0u64;
        for i in 0..CRT_MAX_BYTES {
            let addr = s.wrapping_add(i as u64);
            let mut b = [0u8; 1];
            memory.read(addr, &mut b).map_err(runtime_error)?;
            if b[0] == needle {
                found = addr;
                if !last {
                    return Ok(found);
                }
            }
            if b[0] == 0 {
                return Ok(found);
            }
        }
        Ok(found)
    }

    pub(super) fn crt_wcslen(&self, memory: &GuestAddressSpace, s: u64) -> io::Result<u64> {
        for i in 0..(CRT_MAX_BYTES / 2) {
            let mut b = [0u8; 2];
            memory
                .read(s.wrapping_add((i as u64) * 2), &mut b)
                .map_err(runtime_error)?;
            if u16::from_le_bytes(b) == 0 {
                return Ok(i as u64);
            }
        }
        Ok((CRT_MAX_BYTES / 2) as u64)
    }

    pub(super) fn crt_wcscmp(&self, memory: &GuestAddressSpace, a: u64, b: u64) -> io::Result<u64> {
        for i in 0..(CRT_MAX_BYTES / 2) {
            let mut ba = [0u8; 2];
            let mut bb = [0u8; 2];
            let off = (i as u64) * 2;
            memory
                .read(a.wrapping_add(off), &mut ba)
                .map_err(runtime_error)?;
            memory
                .read(b.wrapping_add(off), &mut bb)
                .map_err(runtime_error)?;
            let ua = u16::from_le_bytes(ba);
            let ub = u16::from_le_bytes(bb);
            if ua != ub {
                let cmp: i32 = if ua < ub { -1 } else { 1 };
                return Ok(u64::from(cmp as u32));
            }
            if ua == 0 {
                return Ok(0);
            }
        }
        Ok(0)
    }

    fn crt_stream_is_stderr(&self, stream: u64) -> Option<bool> {
        if self.crt_state_page == 0 {
            return None;
        }
        if stream == self.crt_state_page + CRT_OFF_STDOUT {
            Some(false)
        } else if stream == self.crt_state_page + CRT_OFF_STDERR {
            Some(true)
        } else {
            None
        }
    }

    fn write_host_stream(&self, is_stderr: bool, bytes: &[u8]) -> bool {
        if is_stderr {
            let mut err = io::stderr().lock();
            err.write_all(bytes).and_then(|()| err.flush()).is_ok()
        } else {
            let mut out = io::stdout().lock();
            out.write_all(bytes).and_then(|()| out.flush()).is_ok()
        }
    }

    pub(super) fn crt_fwrite(
        &self,
        memory: &GuestAddressSpace,
        ptr: u64,
        size: u64,
        count: u64,
        stream: u64,
    ) -> io::Result<u64> {
        let Some(is_stderr) = self.crt_stream_is_stderr(stream) else {
            return Ok(0);
        };
        let Some(total) = size.checked_mul(count) else {
            return Ok(0);
        };
        if total == 0 {
            return Ok(count);
        }
        let n = usize::try_from(total)
            .ok()
            .filter(|&v| v <= MAX_WRITE_CHUNK)
            .ok_or_else(|| runtime_error("CRT fwrite exceeds limit"))?;
        let mut buf = vec![0u8; n];
        memory.read(ptr, &mut buf).map_err(runtime_error)?;
        if self.write_host_stream(is_stderr, &buf) {
            Ok(count)
        } else {
            Ok(0)
        }
    }

    pub(super) fn crt_fputs(
        &self,
        memory: &GuestAddressSpace,
        s: u64,
        stream: u64,
    ) -> io::Result<u64> {
        let Some(is_stderr) = self.crt_stream_is_stderr(stream) else {
            return Ok(EOF);
        };
        let text = read_ascii_z(memory, s, MAX_WRITE_CHUNK)?;
        if self.write_host_stream(is_stderr, text.as_bytes()) {
            Ok(0)
        } else {
            Ok(EOF)
        }
    }

    pub(super) fn crt_puts(&self, memory: &GuestAddressSpace, s: u64) -> io::Result<u64> {
        let mut bytes = read_ascii_z(memory, s, MAX_WRITE_CHUNK)?.into_bytes();
        bytes.push(b'\n');
        if self.write_host_stream(false, &bytes) {
            Ok(0)
        } else {
            Ok(EOF)
        }
    }

    pub(super) fn crt_putchar(&self, ch: u32) -> u64 {
        let b = [ch as u8];
        if self.write_host_stream(false, &b) {
            u64::from(b[0])
        } else {
            EOF
        }
    }

    pub(super) fn crt_fflush(&self, stream: u64) -> u64 {
        if stream == 0 {
            let _ = io::stdout().lock().flush();
            let _ = io::stderr().lock().flush();
            return 0;
        }
        if self.crt_state_page != 0 && stream == self.crt_state_page + CRT_OFF_STDIN {
            return 0;
        }
        match self.crt_stream_is_stderr(stream) {
            Some(false) => {
                let _ = io::stdout().lock().flush();
                0
            }
            Some(true) => {
                let _ = io::stderr().lock().flush();
                0
            }
            None => EOF,
        }
    }

    pub(super) fn crt_read_initterm_callbacks(
        &self,
        memory: &GuestAddressSpace,
        start: u64,
        end: u64,
    ) -> io::Result<Vec<u64>> {
        if start == 0 || end <= start || (end - start) > 0x10_000 {
            return Ok(Vec::new());
        }
        let mut callbacks = Vec::new();
        let mut cur = start;
        while cur + 8 <= end {
            let cb = read_u64(memory, cur)?;
            if cb != 0 {
                callbacks.push(cb);
            }
            cur += 8;
        }
        Ok(callbacks)
    }

    pub(super) fn crt_init_onexit_table(
        &mut self,
        memory: &mut GuestAddressSpace,
        table_ptr: u64,
    ) -> io::Result<u64> {
        if table_ptr == 0 {
            return Ok(EOF);
        }
        let zeros = [0u8; 24];
        memory.write(table_ptr, &zeros).map_err(runtime_error)?;
        self.onexit_tables.insert(table_ptr, Vec::new());
        Ok(0)
    }

    pub(super) fn crt_register_onexit_function(&mut self, table_ptr: u64, func: u64) -> u64 {
        if table_ptr == 0 {
            return EOF;
        }
        if func != 0 {
            self.onexit_tables.entry(table_ptr).or_default().push(func);
        }
        0
    }

    pub(super) fn crt_take_onexit_table(&mut self, table_ptr: u64) -> Vec<u64> {
        let mut list = self.onexit_tables.remove(&table_ptr).unwrap_or_default();
        list.reverse();
        list
    }

    pub(super) fn crt_register_atexit(&mut self, func: u64) -> u64 {
        if func != 0 {
            self.atexit_handlers.push(func);
        }
        0
    }

    pub(super) fn crt_take_atexit(&mut self) -> Vec<u64> {
        let mut list = std::mem::take(&mut self.atexit_handlers);
        list.reverse();
        list
    }
}

const _: () = assert!(CRT_OFF_STDOUT == CRT_OFF_STDIN + CRT_FILE_SIZE);
const _: () = assert!(CRT_OFF_STDERR == CRT_OFF_STDOUT + CRT_FILE_SIZE);
