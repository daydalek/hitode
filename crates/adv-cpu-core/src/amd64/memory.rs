//! Sparse AMD64 guest pages with optional contiguous backing for low addresses.
//! The guest page table owns permissions even on hosts with larger pages.
use std::{
    collections::BTreeMap,
    iter::from_fn,
    ops::Range,
    sync::atomic::{AtomicU64, Ordering},
};

pub const PAGE_SIZE: usize = 4096;
const PAGE_MASK: u64 = PAGE_SIZE as u64 - 1;
const LOW_END: u64 = (1 << 47) - 1;
const HIGH_START: u64 = !LOW_END;
const FETCH_LEN: usize = 15;
static NEXT_SPACE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Permissions {
    fn allows(self, access: Access) -> bool {
        match access {
            Access::Read => self.read,
            Access::Write => self.write,
            Access::Execute => self.execute,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryError {
    InvalidPageRange,
    AddressOverflow,
    NonCanonical(u64),
    PageLimit,
    AlreadyMapped(u64),
    Unmapped(u64),
    PermissionDenied { address: u64, access: Access },
}

const WINDOW_LEN: u64 = 1 << 34;
// Unmapped, both native access bits clear. The old backing may still
// contain data even after MADV_DONTNEED, especially on a shared host page.
const NEEDS_ZERO: u8 = 1 << 7;
// Keep a bounded pool of recently-unmapped host granules RW (still gated by
// `NEEDS_ZERO` in `flags`) so rapid reuse avoids repeated mprotect/madvise
// kernel page faults while capping resident memory.
const WARM_UNMAPPED_BYTES: usize = 64 << 20;

// The JIT reads one byte per guest page. A host page can contain multiple
// guest pages with independent permissions, mappings and code watches.
struct LowWindow {
    base: usize,
    flags: Box<[u8]>,
    granule: usize,
    committed: Box<[u64]>,
    warm_queued: Box<[u64]>,
    warm: std::collections::VecDeque<(usize, usize)>,
    warm_bytes: usize,
}

impl LowWindow {
    #[cfg(all(unix, target_pointer_width = "64"))]
    fn reserve() -> Option<Self> {
        // SAFETY: sysconf has no pointer arguments. We require a whole number
        // of guest pages per host page for the range calculations below.
        let granule = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
        if !granule.is_power_of_two() || granule < PAGE_SIZE || granule > WINDOW_LEN as usize {
            return None;
        }
        // SAFETY: the OS selects an unused private, non-executable range.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                WINDOW_LEN as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return None;
        }
        if ptr.is_null() {
            // SAFETY: discard a successful mapping at address zero.
            unsafe {
                libc::munmap(ptr, WINDOW_LEN as usize);
            }
            return None;
        }
        let granule_count = WINDOW_LEN as usize / granule;
        Some(Self {
            base: ptr as usize,
            flags: vec![0; WINDOW_LEN as usize / PAGE_SIZE].into_boxed_slice(),
            granule,
            committed: vec![0; granule_count.div_ceil(64)].into_boxed_slice(),
            warm_queued: vec![0; granule_count.div_ceil(64)].into_boxed_slice(),
            warm: std::collections::VecDeque::new(),
            warm_bytes: 0,
        })
    }

    #[cfg(not(all(unix, target_pointer_width = "64")))]
    fn reserve() -> Option<Self> {
        None
    }

    fn is_granule_committed(&self, idx: usize) -> bool {
        (self.committed[idx / 64] >> (idx % 64)) & 1 != 0
    }

    fn set_granule_committed(&mut self, idx: usize, value: bool) {
        let mask = 1u64 << (idx % 64);
        if value {
            self.committed[idx / 64] |= mask;
        } else {
            self.committed[idx / 64] &= !mask;
        }
    }

    fn is_granule_warm(&self, idx: usize) -> bool {
        (self.warm_queued[idx / 64] >> (idx % 64)) & 1 != 0
    }

    fn set_granule_warm(&mut self, idx: usize, value: bool) {
        let mask = 1u64 << (idx % 64);
        if value {
            self.warm_queued[idx / 64] |= mask;
        } else {
            self.warm_queued[idx / 64] &= !mask;
        }
    }

    fn commit(&mut self, address: u64, len: u64) -> bool {
        if address >= WINDOW_LEN {
            return false;
        }
        let start = address as usize & !(self.granule - 1);
        let end =
            (address.saturating_add(len).min(WINDOW_LEN) as usize).next_multiple_of(self.granule);
        let first = start / self.granule;
        let last = end / self.granule;
        if (first..last).all(|idx| self.is_granule_committed(idx)) {
            return true;
        }
        #[cfg(unix)]
        // SAFETY: the aligned range lies wholly within our reservation.
        // Existing neighbors already have RW host backing.
        let ok = unsafe {
            libc::mprotect(
                (self.base + start) as *mut _,
                end - start,
                libc::PROT_READ | libc::PROT_WRITE,
            ) == 0
        };
        #[cfg(not(unix))]
        let ok = false;
        if ok {
            for idx in first..last {
                self.set_granule_committed(idx, true);
            }
        }
        ok
    }

    fn evict_granule_range(&mut self, start: usize, end: usize) {
        let pages_per_granule = self.granule / PAGE_SIZE;
        let mut cursor = start;
        while cursor < end {
            let mut run_start = cursor;
            while run_start < end {
                let idx = run_start / self.granule;
                let p0 = run_start / PAGE_SIZE;
                if self.is_granule_committed(idx)
                    && self.flags[p0..p0 + pages_per_granule]
                        .iter()
                        .all(|&f| f == NEEDS_ZERO)
                {
                    break;
                }
                run_start += self.granule;
            }
            if run_start >= end {
                break;
            }
            let mut run_end = run_start + self.granule;
            while run_end < end {
                let idx = run_end / self.granule;
                let p0 = run_end / PAGE_SIZE;
                if !self.is_granule_committed(idx)
                    || !self.flags[p0..p0 + pages_per_granule]
                        .iter()
                        .all(|&f| f == NEEDS_ZERO)
                {
                    break;
                }
                run_end += self.granule;
            }
            #[cfg(unix)]
            // SAFETY: every guest page in `[run_start..run_end]` is unmapped (`NEEDS_ZERO`).
            unsafe {
                let ptr = (self.base + run_start) as *mut libc::c_void;
                libc::madvise(ptr, run_end - run_start, libc::MADV_DONTNEED);
                libc::mprotect(ptr, run_end - run_start, libc::PROT_NONE);
            }
            for idx in (run_start / self.granule)..(run_end / self.granule) {
                self.set_granule_committed(idx, false);
            }
            cursor = run_end;
        }
    }

    fn release(&mut self, address: u64, len: u64) {
        if address >= WINDOW_LEN {
            return;
        }
        let end = address.saturating_add(len).min(WINDOW_LEN) as usize;
        self.flags[address as usize / PAGE_SIZE..end / PAGE_SIZE].fill(NEEDS_ZERO);
        // Never revoke a sibling's backing on a 16 KiB host.
        let start = (address as usize).next_multiple_of(self.granule);
        let end = end & !(self.granule - 1);
        if start < end {
            let span = end - start;
            if span > WARM_UNMAPPED_BYTES {
                self.evict_granule_range(start, end);
            } else {
                let mut cursor = start;
                while cursor < end {
                    while cursor < end && self.is_granule_warm(cursor / self.granule) {
                        cursor += self.granule;
                    }
                    if cursor >= end {
                        break;
                    }
                    let run_start = cursor;
                    while cursor < end && !self.is_granule_warm(cursor / self.granule) {
                        self.set_granule_warm(cursor / self.granule, true);
                        cursor += self.granule;
                    }
                    let run_end = cursor;
                    self.warm.push_back((run_start, run_end));
                    self.warm_bytes += run_end - run_start;
                }
                while self.warm_bytes > WARM_UNMAPPED_BYTES {
                    let Some((ws, we)) = self.warm.pop_front() else {
                        self.warm_bytes = 0;
                        break;
                    };
                    for idx in (ws / self.granule)..(we / self.granule) {
                        self.set_granule_warm(idx, false);
                    }
                    self.warm_bytes = self.warm_bytes.saturating_sub(we - ws);
                    self.evict_granule_range(ws, we);
                }
            }
        }
    }

    fn publish(&mut self, base: u64, page: &Page) {
        if let PageBytes::Window(_) = page.bytes {
            self.flags[base as usize / PAGE_SIZE] = u8::from(page.permissions.read)
                | (u8::from(page.permissions.write && page.watched_lines == 0) << 1);
        }
    }
}

impl Drop for LowWindow {
    fn drop(&mut self) {
        #[cfg(unix)]
        // SAFETY: the address space exclusively owns the entire reservation.
        unsafe {
            libc::munmap(self.base as *mut _, WINDOW_LEN as usize);
        }
    }
}

enum PageBytes {
    Sparse(Box<[u8; PAGE_SIZE]>),
    Window(usize),
}

impl std::ops::Deref for PageBytes {
    type Target = [u8; PAGE_SIZE];
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Sparse(bytes) => bytes,
            // SAFETY: only map_zeroed creates these pages, after commitment.
            // Pages are private to the space and removed before decommit.
            Self::Window(at) => unsafe { &*(*at as *const Self::Target) },
        }
    }
}

impl std::ops::DerefMut for PageBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Sparse(bytes) => bytes,
            // SAFETY: mapped guest pages do not overlap and the caller
            // exclusively borrows this page for the lifetime of the slice.
            Self::Window(at) => unsafe { &mut *(*at as *mut Self::Target) },
        }
    }
}

struct Page {
    permissions: Permissions,
    bytes: PageBytes,
    version: u64,
    /// 64-byte cache-line bitmap covering this 4 KiB page for translated code.
    watched_lines: u64,
}

fn line_mask(offset: usize, len: usize) -> u64 {
    if len == 0 {
        return 0;
    }
    let start_line = offset / 64;
    let end_line = (offset + len - 1) / 64;
    let count = end_line - start_line + 1;
    if count >= 64 {
        u64::MAX
    } else {
        ((1u64 << count) - 1) << start_line
    }
}

/// A bounded page store over both halves of the 48-bit canonical address space.
pub struct GuestAddressSpace {
    id: u64,
    pages: BTreeMap<u64, Page>,
    window: Option<LowWindow>,
    max_pages: usize,
    mapping_generation: u64,
    code_generation: u64,
    dirty_code_pages: Vec<u64>,
}

impl GuestAddressSpace {
    pub fn new(max_pages: usize) -> Self {
        Self {
            id: NEXT_SPACE_ID.fetch_add(1, Ordering::Relaxed),
            pages: BTreeMap::new(),
            window: None,
            max_pages,
            mapping_generation: 1,
            code_generation: 1,
            dirty_code_pages: Vec::new(),
        }
    }

    /// Prefer a low-address window for native execution. Reservation failure
    /// leaves the sparse address space fully functional.
    pub fn new_windowed(max_pages: usize) -> Self {
        Self {
            window: LowWindow::reserve(),
            ..Self::new(max_pages)
        }
    }

    /// Native ABI: exclusive limit, page permissions (bit 0 read, bit 1
    /// unwatched write), and base. Valid only while this space is borrowed.
    pub fn native_window(&self) -> (u64, usize, usize) {
        self.window.as_ref().map_or((0, 0, 0), |w| {
            (WINDOW_LEN, w.flags.as_ptr() as usize, w.base)
        })
    }

    // Consult the same permission bytes as the JIT. Any sparse page, code
    // watch on a write, or missing permission requires the normal page walk.
    #[inline]
    fn window_range(&self, address: u64, len: usize, access: Access) -> Option<usize> {
        let window = self.window.as_ref()?;
        let last = address.checked_add(len.checked_sub(1)? as u64)?;
        if last >= WINDOW_LEN {
            return None;
        }
        let mask = match access {
            Access::Read => 1,
            Access::Write => 2,
            Access::Execute => return None,
        };
        let pages = &window.flags[address as usize / PAGE_SIZE..=last as usize / PAGE_SIZE];
        pages
            .iter()
            .all(|bits| bits & mask != 0)
            .then(|| window.base + address as usize)
    }

    /// Borrow a contiguous readable span while the address space is immutable.
    /// A miss requires a checked read through the sparse page API.
    pub fn window_bytes(&self, address: u64, len: usize) -> Option<&[u8]> {
        let at = self.window_range(address, len, Access::Read)?;
        // SAFETY: every page is committed in the same reservation. The borrow
        // prevents mutation, execution and unmapping until the view expires.
        Some(unsafe { std::slice::from_raw_parts(at as *const u8, len) })
    }

    /// Borrow an entire readable and writable span for in-place updates.
    /// Watched code and sparse pages still require checked reads and writes.
    pub fn window_bytes_mut(&mut self, address: u64, len: usize) -> Option<&mut [u8]> {
        self.window_range(address, len, Access::Read)?;
        let at = self.window_range(address, len, Access::Write)?;
        // SAFETY: the full span is committed in one reservation and checked
        // for both permissions. The exclusive borrow prevents aliasing,
        // remapping and code watch changes for the lifetime of the slice.
        Some(unsafe { std::slice::from_raw_parts_mut(at as *mut u8, len) })
    }

    /// Try an overlap-safe move entirely within unwatched writable backing.
    /// On a miss no bytes change and the caller can use ordinary read/write.
    pub fn try_window_copy(&mut self, src: u64, dst: u64, len: usize) -> bool {
        let Some(from) = self.window_range(src, len, Access::Read) else {
            return false;
        };
        let Some(to) = self.window_range(dst, len, Access::Write) else {
            return false;
        };
        // SAFETY: both ranges were checked in full under an exclusive borrow.
        // ptr::copy also handles overlapping surface regions.
        unsafe { std::ptr::copy(from as *const u8, to as *mut u8, len) };
        true
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn mapping_generation(&self) -> u64 {
        self.mapping_generation
    }

    pub fn code_generation(&self) -> u64 {
        self.code_generation
    }

    pub fn page_version(&self, page_base: u64) -> Option<u64> {
        self.pages.get(&(page_base & !PAGE_MASK)).map(|p| p.version)
    }

    /// Record translated code bytes as watched, returning deduplicated
    /// `(page_base, version)` dependencies for cache-key binding.
    pub fn watch_code(&mut self, address: u64, len: usize) -> Vec<(u64, u64)> {
        let mut deps = Vec::new();
        if len == 0 || last_address(address, len as u64).is_err() {
            return deps;
        }
        for (at, part) in spans(address, len) {
            let base = at & !PAGE_MASK;
            let offset = (at & PAGE_MASK) as usize;
            if let Some(page) = self.pages.get_mut(&base) {
                page.watched_lines |= line_mask(offset, part.len());
                if let Some(window) = &mut self.window {
                    window.publish(base, page);
                }
                if deps.last().map(|&(p, _)| p) != Some(base) {
                    deps.push((base, page.version));
                }
            }
        }
        deps
    }

    /// Clear all translated-code line watches (for example, on full cache clear).
    pub fn clear_code_watches(&mut self) {
        for (&base, page) in &mut self.pages {
            page.watched_lines = 0;
            if let Some(window) = &mut self.window {
                window.publish(base, page);
            }
        }
        self.dirty_code_pages.clear();
        self.code_generation = self.code_generation.wrapping_add(1);
    }

    /// Drain watched code pages invalidated by writes, protection changes or unmaps.
    pub fn take_dirty_code_pages(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.dirty_code_pages)
    }

    /// Raw host pointer for software-TLB population. Writes to pages containing
    /// watched code always return `None` so stores take the slow path and notify SMC.
    pub fn translate_fast(&self, page_base: u64, write: bool) -> Option<*mut u8> {
        if page_base & PAGE_MASK != 0 || canonical(page_base).is_err() {
            return None;
        }
        let page = self.pages.get(&page_base)?;
        let allowed = if write {
            page.permissions.write && page.watched_lines == 0
        } else {
            page.permissions.read
        };
        if allowed {
            Some(page.bytes.as_ptr() as *mut u8)
        } else {
            None
        }
    }

    /// Borrow contiguous executable bytes up to the end of the page containing `address`.
    pub fn fetch_contiguous(&self, address: u64, max_bytes: usize) -> Result<&[u8], MemoryError> {
        canonical(address)?;
        let page = self.page(address, Access::Execute)?;
        let offset = (address & PAGE_MASK) as usize;
        let avail = (PAGE_SIZE - offset).min(max_bytes);
        Ok(&page.bytes[offset..offset + avail])
    }

    fn record_dirty_code(&mut self, base: u64) {
        self.code_generation = self.code_generation.wrapping_add(1);
        if !self.dirty_code_pages.contains(&base) {
            self.dirty_code_pages.push(base);
        }
    }

    /// Map a nonempty, page-aligned range. Reject overlap before allocating any
    /// page so callers cannot clobber existing data by mapping over it.
    pub fn map_zeroed(
        &mut self,
        address: u64,
        len: u64,
        permissions: Permissions,
    ) -> Result<(), MemoryError> {
        let pages = page_range(address, len)?;
        let count = usize::try_from(len / PAGE_SIZE as u64).map_err(|_| MemoryError::PageLimit)?;
        if count > self.max_pages - self.pages.len() {
            return Err(MemoryError::PageLimit);
        }
        let end = address.saturating_add(len);
        if let Some((&base, _)) = self.pages.range(address..end).next() {
            return Err(MemoryError::AlreadyMapped(base));
        }
        let mut window = self
            .window
            .as_mut()
            .and_then(|w| w.commit(address, len).then_some(w));
        if let Some(w) = window.as_deref_mut() {
            let win_end = end.min(WINDOW_LEN) as usize;
            let mut cur = address as usize;
            while cur < win_end {
                if w.flags[cur / PAGE_SIZE] != NEEDS_ZERO {
                    cur += PAGE_SIZE;
                    continue;
                }
                let run_start = cur;
                cur += PAGE_SIZE;
                while cur < win_end && w.flags[cur / PAGE_SIZE] == NEEDS_ZERO {
                    cur += PAGE_SIZE;
                }
                // SAFETY: committed above. Overlap was rejected before
                // touching these pages, including host-page siblings.
                unsafe {
                    std::ptr::write_bytes((w.base + run_start) as *mut u8, 0, cur - run_start);
                }
            }
        }
        for base in pages {
            let bytes = if let Some(w) = window.as_deref_mut().filter(|_| base < WINDOW_LEN) {
                PageBytes::Window(w.base + base as usize)
            } else {
                PageBytes::Sparse(Box::new([0; PAGE_SIZE]))
            };
            let page = Page {
                permissions,
                bytes,
                version: 1,
                watched_lines: 0,
            };
            if let Some(w) = window.as_deref_mut() {
                w.publish(base, &page);
            }
            self.pages.insert(base, page);
        }
        self.mapping_generation = self.mapping_generation.wrapping_add(1);
        Ok(())
    }

    pub fn protect(
        &mut self,
        address: u64,
        len: u64,
        permissions: Permissions,
    ) -> Result<(), MemoryError> {
        let mut dirty = Vec::new();
        for base in self.mapped_pages(address, len)? {
            let page = self.pages.get_mut(&base).unwrap();
            page.permissions = permissions;
            if let Some(window) = &mut self.window {
                window.publish(base, page);
            }
            page.version = page.version.wrapping_add(1);
            if page.watched_lines != 0 {
                dirty.push(base);
            }
        }
        self.mapping_generation = self.mapping_generation.wrapping_add(1);
        for base in dirty {
            self.record_dirty_code(base);
        }
        Ok(())
    }

    pub fn unmap(&mut self, address: u64, len: u64) -> Result<(), MemoryError> {
        let mut dirty = Vec::new();
        for base in self.mapped_pages(address, len)? {
            if let Some(removed) = self.pages.remove(&base)
                && removed.watched_lines != 0
            {
                dirty.push(base);
            }
        }
        if let Some(window) = &mut self.window {
            window.release(address, len);
        }
        self.mapping_generation = self.mapping_generation.wrapping_add(1);
        for base in dirty {
            self.record_dirty_code(base);
        }
        Ok(())
    }

    /// Permissions of the page that contains `address`, if that page is mapped.
    pub fn page_permissions(&self, address: u64) -> Option<Permissions> {
        self.pages
            .get(&(address & !PAGE_MASK))
            .map(|page| page.permissions)
    }

    /// Lowest mapped page at or above `address`.
    pub fn next_mapped_page(&self, address: u64) -> Option<u64> {
        let page = address & !PAGE_MASK;
        self.pages.range(page..).next().map(|(&base, _)| base)
    }

    /// On error, the caller's output is not changed.
    pub fn read(&self, address: u64, out: &mut [u8]) -> Result<(), MemoryError> {
        if let Some(src) = self.window_bytes(address, out.len()) {
            out.copy_from_slice(src);
            return Ok(());
        }
        self.preflight(address, out.len(), Access::Read)?;
        for (at, bytes) in spans(address, out.len()) {
            let offset = (at & PAGE_MASK) as usize;
            let page = &self.pages[&(at & !PAGE_MASK)];
            let len = bytes.len();
            out[bytes].copy_from_slice(&page.bytes[offset..offset + len]);
        }
        Ok(())
    }

    /// Reject a range that is unmapped or lacks `access` permission.
    pub fn check(&self, address: u64, len: usize, access: Access) -> Result<(), MemoryError> {
        if self.window_range(address, len, access).is_some() {
            return Ok(());
        }
        self.preflight(address, len, access)
    }

    /// Check every destination page before writing any guest bytes.
    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        if let Some(at) = self.window_range(address, bytes.len(), Access::Write) {
            // SAFETY: the exclusive borrow covers all destination pages, and
            // their native write bits rule out code watches and sparse pages.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len()) };
            return Ok(());
        }
        self.preflight(address, bytes.len(), Access::Write)?;
        let mut dirty = Vec::new();
        for (at, part) in spans(address, bytes.len()) {
            let base = at & !PAGE_MASK;
            let offset = (at & PAGE_MASK) as usize;
            let page = self.pages.get_mut(&base).unwrap();
            let len = part.len();
            page.bytes[offset..offset + len].copy_from_slice(&bytes[part]);
            if page.watched_lines & line_mask(offset, len) != 0 {
                page.version = page.version.wrapping_add(1);
                dirty.push(base);
            }
        }
        for base in dirty {
            self.record_dirty_code(base);
        }
        Ok(())
    }

    fn mapped_pages(
        &self,
        address: u64,
        len: u64,
    ) -> Result<impl Iterator<Item = u64> + use<>, MemoryError> {
        let pages = page_range(address, len)?;
        for base in pages.clone() {
            if !self.pages.contains_key(&base) {
                return Err(MemoryError::Unmapped(base));
            }
        }
        Ok(pages)
    }

    fn page(&self, address: u64, access: Access) -> Result<&Page, MemoryError> {
        let page = self
            .pages
            .get(&(address & !PAGE_MASK))
            .ok_or(MemoryError::Unmapped(address))?;
        if !page.permissions.allows(access) {
            return Err(MemoryError::PermissionDenied { address, access });
        }
        Ok(page)
    }

    fn preflight(&self, address: u64, len: usize, access: Access) -> Result<(), MemoryError> {
        if len != 0 {
            last_address(address, len as u64)?;
            for (at, _) in spans(address, len) {
                self.page(at, access)?;
            }
        }
        Ok(())
    }

    /// Give a bounded instruction view using the existing checked execute fetch.
    pub fn with_executable_bytes<T>(
        &self,
        address: u64,
        use_bytes: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, MemoryError> {
        let fetch = self.fetch(address);
        if fetch.bytes().is_empty()
            && let Some(error) = fetch.stopped
        {
            return Err(error);
        }
        Ok(use_bytes(fetch.bytes()))
    }

    /// Read at most one instruction's executable bytes, recording the first
    /// inaccessible address without turning a complete shorter instruction
    /// into a fetch fault.
    pub(super) fn fetch(&self, address: u64) -> Fetch {
        let mut buf = [0; FETCH_LEN];
        let mut len = 0;
        let mut copy = || {
            while len < FETCH_LEN {
                let at = address
                    .checked_add(len as u64)
                    .ok_or(MemoryError::AddressOverflow)?;
                canonical(at)?;
                let page = self.page(at, Access::Execute)?;
                let offset = (at & PAGE_MASK) as usize;
                let take = (PAGE_SIZE - offset).min(FETCH_LEN - len);
                buf[len..len + take].copy_from_slice(&page.bytes[offset..offset + take]);
                len += take;
            }
            Ok(())
        };
        let stopped = copy().err();
        Fetch { buf, len, stopped }
    }
}

pub(super) struct Fetch {
    buf: [u8; FETCH_LEN],
    len: usize,
    pub(super) stopped: Option<MemoryError>,
}

impl Fetch {
    pub(super) fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

pub(super) fn canonical(address: u64) -> Result<(), MemoryError> {
    if address <= LOW_END || address >= HIGH_START {
        Ok(())
    } else {
        Err(MemoryError::NonCanonical(address))
    }
}

// Nonempty ranges only. The full span must stay in one canonical half.
fn last_address(address: u64, len: u64) -> Result<u64, MemoryError> {
    canonical(address)?;
    let last = address
        .checked_add(len - 1)
        .ok_or(MemoryError::AddressOverflow)?;
    if address <= LOW_END && last > LOW_END {
        return Err(MemoryError::NonCanonical(LOW_END + 1));
    }
    Ok(last)
}

fn page_range(address: u64, len: u64) -> Result<impl Iterator<Item = u64> + Clone, MemoryError> {
    if len == 0 || (address | len) & PAGE_MASK != 0 {
        return Err(MemoryError::InvalidPageRange);
    }
    let last = last_address(address, len)?;
    Ok((address..=last & !PAGE_MASK).step_by(PAGE_SIZE))
}

// The caller validates the nonempty range first.
fn spans(address: u64, len: usize) -> impl Iterator<Item = (u64, Range<usize>)> {
    let mut done = 0;
    from_fn(move || {
        if done == len {
            return None;
        }
        let at = address + done as u64;
        let offset = (at & PAGE_MASK) as usize;
        let start = done;
        done += (PAGE_SIZE - offset).min(len - done);
        Some((at, start..done))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1_2345_6000;
    const PAGE: u64 = PAGE_SIZE as u64;
    const RW: Permissions = Permissions {
        read: true,
        write: true,
        execute: false,
    };
    const RO: Permissions = Permissions {
        read: true,
        write: false,
        execute: false,
    };

    // spec: EXEC-AMD64-3
    #[test]
    fn bulk_window_checks_the_whole_span_and_preserves_code_watches() {
        let mut m = GuestAddressSpace::new_windowed(8);
        if m.window.is_none() {
            return;
        }
        m.map_zeroed(BASE, 3 * PAGE, RW).unwrap();
        let at = BASE + PAGE - 3;
        m.window_bytes_mut(at, 6)
            .unwrap()
            .copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        assert!(m.try_window_copy(at, at + 1, 5));
        assert_eq!(m.window_bytes(at, 6).unwrap(), [1, 1, 2, 3, 4, 5]);
        m.protect(BASE + PAGE, PAGE, RO).unwrap();
        assert!(m.window_bytes_mut(at, 6).is_none());
        assert!(!m.try_window_copy(BASE, at, 6));
        assert!(m.write(at, &[0; 6]).is_err());
        assert_eq!(m.window_bytes(at, 6).unwrap(), [1, 1, 2, 3, 4, 5]);
        m.protect(BASE + PAGE, PAGE, Permissions { read: false, ..RW })
            .unwrap();
        assert!(m.window_bytes_mut(at, 6).is_none());
        m.protect(BASE + PAGE, PAGE, RW).unwrap();
        m.watch_code(BASE + PAGE, 4);
        let generation = m.code_generation();
        assert!(m.window_bytes_mut(at, 6).is_none());
        assert!(!m.try_window_copy(BASE, at, 6));
        m.write(at, &[0; 6]).unwrap();
        assert_ne!(m.code_generation(), generation);
        m.unmap(BASE + PAGE, PAGE).unwrap();
        assert!(m.window_bytes(at, 6).is_none());
        assert!(m.window_bytes(u64::MAX, 2).is_none());
        assert!(!m.try_window_copy(at, BASE, 6));
        let mut out = [42; 6];
        assert!(m.read(at, &mut out).is_err());
        assert_eq!(out, [42; 6]);
    }

    #[test]
    fn low_window_respects_subpages_watches_and_remaps() {
        let mut m = GuestAddressSpace::new_windowed(8);
        if m.window.is_none() {
            return;
        }
        m.map_zeroed(BASE, 4 * PAGE, RW).unwrap();
        m.write(BASE, &[31]).unwrap();
        m.write(BASE + PAGE, &[42]).unwrap();
        let flags = |m: &GuestAddressSpace, at: u64| {
            m.window.as_ref().unwrap().flags[at as usize / PAGE_SIZE]
        };
        assert_eq!(flags(&m, BASE), 3);
        m.protect(BASE, PAGE, RO).unwrap();
        assert_eq!(flags(&m, BASE), 1);
        m.watch_code(BASE + PAGE, 1);
        assert_eq!(flags(&m, BASE + PAGE), 1);
        m.clear_code_watches();
        assert_eq!(flags(&m, BASE + PAGE), 3);
        m.unmap(BASE + PAGE, PAGE).unwrap();
        assert_eq!(flags(&m, BASE + PAGE), NEEDS_ZERO);
        m.map_zeroed(BASE + PAGE, PAGE, RW).unwrap();
        let mut data = [0; 1];
        m.read(BASE, &mut data).unwrap();
        assert_eq!(data, [31]);
        m.read(BASE + PAGE, &mut data).unwrap();
        assert_eq!(data, [0]);
        m.unmap(BASE, 4 * PAGE).unwrap();
        m.map_zeroed(BASE, 4 * PAGE, RW).unwrap();
        m.read(BASE, &mut data).unwrap();
        assert_eq!(data, [0]);
        m.map_zeroed(WINDOW_LEN - PAGE, 2 * PAGE, RW).unwrap();
        m.write(WINDOW_LEN - 1, &[10, 20]).unwrap();
        let mut cross = [0; 2];
        m.read(WINDOW_LEN - 1, &mut cross).unwrap();
        assert_eq!(cross, [10, 20]);
    }

    // spec: EXEC-AMD64-3
    #[test]
    fn mappings_are_checked_before_they_change_any_page() {
        let mut m = GuestAddressSpace::new(4);
        m.map_zeroed(BASE + PAGE, PAGE, RW).unwrap();
        assert_eq!(
            m.map_zeroed(BASE, 2 * PAGE, RW),
            Err(MemoryError::AlreadyMapped(BASE + PAGE))
        );
        assert_eq!(m.write(BASE, &[1]), Err(MemoryError::Unmapped(BASE)));
        assert_eq!(
            m.protect(BASE + PAGE, 2 * PAGE, RO),
            Err(MemoryError::Unmapped(BASE + 2 * PAGE))
        );
        assert_eq!(
            m.unmap(BASE + PAGE, 2 * PAGE),
            Err(MemoryError::Unmapped(BASE + 2 * PAGE))
        );
        m.write(BASE + PAGE, &[1]).unwrap();
        assert_eq!(
            m.map_zeroed(BASE + 2 * PAGE, 4 * PAGE, RO),
            Err(MemoryError::PageLimit)
        );
        assert_eq!(
            m.read(BASE + 2 * PAGE, &mut [0]),
            Err(MemoryError::Unmapped(BASE + 2 * PAGE))
        );
        m.unmap(BASE + PAGE, PAGE).unwrap();
        m.map_zeroed(BASE + PAGE, PAGE, RW).unwrap();
        let mut zero = [1];
        m.read(BASE + PAGE, &mut zero).unwrap();
        assert_eq!(zero, [0]);
    }

    // spec: EXEC-AMD64-3
    #[test]
    fn canonical_mapping_and_address_overflow_are_distinct() {
        let mut m = GuestAddressSpace::new(2);
        assert_eq!(
            m.map_zeroed(LOW_END & !PAGE_MASK, 2 * PAGE, RW),
            Err(MemoryError::NonCanonical(LOW_END + 1))
        );
        let last_page = !PAGE_MASK;
        assert_eq!(
            m.map_zeroed(last_page, 2 * PAGE, RW),
            Err(MemoryError::AddressOverflow)
        );
        m.map_zeroed(last_page, PAGE, RW).unwrap();
        m.write(u64::MAX, &[7]).unwrap();
        assert_eq!(
            m.write(u64::MAX, &[0, 0]),
            Err(MemoryError::AddressOverflow)
        );
        let mut value = [0];
        m.read(u64::MAX, &mut value).unwrap();
        assert_eq!(value, [7]);
    }

    // spec: EXEC-AMD64-3
    #[test]
    fn crossing_denied_pages_keeps_memory_and_read_output_intact() {
        let mut m = GuestAddressSpace::new(2);
        m.map_zeroed(BASE, 2 * PAGE, RW).unwrap();
        let edge = BASE + PAGE - 1;
        m.write(edge, &[7, 9]).unwrap();
        m.protect(BASE + PAGE, PAGE, RO).unwrap();
        assert_eq!(
            m.write(edge, &[4, 5]),
            Err(MemoryError::PermissionDenied {
                address: BASE + PAGE,
                access: Access::Write,
            })
        );
        let mut output = [0, 0];
        m.read(edge, &mut output).unwrap();
        assert_eq!(output, [7, 9]);
        m.protect(BASE + PAGE, PAGE, Permissions::default())
            .unwrap();
        assert_eq!(
            m.read(edge, &mut output),
            Err(MemoryError::PermissionDenied {
                address: BASE + PAGE,
                access: Access::Read,
            })
        );
        assert_eq!(output, [7, 9]);
    }

    #[test]
    fn code_watch_and_fast_translation_enforce_smc_invalidation() {
        let mut m1 = GuestAddressSpace::new(4);
        let mut m2 = GuestAddressSpace::new(4);
        assert_ne!(m1.id(), m2.id());
        let g0 = m1.mapping_generation();
        let rx = Permissions {
            read: true,
            write: true,
            execute: true,
        };
        m1.map_zeroed(BASE, 2 * PAGE, rx).unwrap();
        assert!(m1.mapping_generation() > g0);
        m1.write(BASE, &[0x90; 8]).unwrap();
        assert!(m1.translate_fast(BASE, false).is_some());
        assert!(m1.translate_fast(BASE, true).is_some());
        assert!(m1.translate_fast(BASE + 1, false).is_none());

        let deps = m1.watch_code(BASE, 8);
        assert_eq!(deps, vec![(BASE, 1)]);
        // Read stays fast; write MUST drop to slow path once any line is watched.
        assert!(m1.translate_fast(BASE, false).is_some());
        assert!(m1.translate_fast(BASE, true).is_none());
        assert!(m1.translate_fast(BASE + PAGE, true).is_some());

        // Writing a disjoint 64-byte line on the same page keeps the code version.
        let cg0 = m1.code_generation();
        m1.write(BASE + 128, &[0xaa]).unwrap();
        assert_eq!(m1.code_generation(), cg0);
        assert!(m1.take_dirty_code_pages().is_empty());

        // Writing a watched line bumps page version and records dirty code page.
        m1.write(BASE + 4, &[0xc3]).unwrap();
        assert!(m1.code_generation() > cg0);
        assert_eq!(m1.page_version(BASE), Some(2));
        assert_eq!(m1.take_dirty_code_pages(), vec![BASE]);
        assert!(m1.take_dirty_code_pages().is_empty());

        // Protecting or unmapping a watched page reports it dirty too.
        m1.protect(BASE, PAGE, RO).unwrap();
        assert_eq!(m1.page_version(BASE), Some(3));
        assert_eq!(m1.take_dirty_code_pages(), vec![BASE]);
        assert!(m1.translate_fast(BASE, false).is_some());
        assert!(m1.translate_fast(BASE, true).is_none());
        assert!(m1.fetch_contiguous(BASE, 64).is_err());

        m1.unmap(BASE, PAGE).unwrap();
        assert_eq!(m1.take_dirty_code_pages(), vec![BASE]);
        assert!(m1.translate_fast(BASE, false).is_none());
        m2.clear_code_watches();
    }

    // spec: EXEC-AMD64-3
    #[test]
    fn low_window_warm_pool_reuses_zeroed_pages_and_evicts_past_cap() {
        let mut m = GuestAddressSpace::new(32 * 1024);
        let Some(granule) = m.window.as_ref().map(|w| w.granule) else {
            return;
        };
        let chunk = (8usize << 20).next_multiple_of(granule) as u64;
        let hot_base = 0x3_04f0_0000u64 & !(granule as u64 - 1);

        // Repeatedly map, dirty, and unmap the exact same 8 MiB range more than
        // enough times to overflow WARM_UNMAPPED_BYTES if duplicates were queued.
        for iter in 0..12u8 {
            m.map_zeroed(hot_base, chunk, RW).unwrap();
            let mut probe = [0xaa; 64];
            m.read(hot_base, &mut probe).unwrap();
            assert_eq!(probe, [0; 64], "remap {iter} must observe zeroes");
            m.read(hot_base + chunk - 64, &mut probe).unwrap();
            assert_eq!(probe, [0; 64], "tail of remap {iter} must observe zeroes");

            m.write(hot_base, &[iter + 1; 64]).unwrap();
            m.write(hot_base + chunk - 64, &[iter + 2; 64]).unwrap();
            m.unmap(hot_base, chunk).unwrap();
            assert_eq!(
                m.read(hot_base, &mut probe),
                Err(MemoryError::Unmapped(hot_base))
            );
            let w = m.window.as_ref().unwrap();
            assert_eq!(w.flags[hot_base as usize / PAGE_SIZE], NEEDS_ZERO);
            assert!(
                w.is_granule_committed(hot_base as usize / granule),
                "hot range must stay warm across repeated reuse without self-eviction"
            );
            assert_eq!(w.warm_bytes, chunk as usize);
        }

        // Now allocate and release > WARM_UNMAPPED_BYTES of distinct ranges so the
        // older hot range gets evicted back to PROT_NONE.
        let mut cursor = hot_base + chunk;
        let mut released = chunk as usize;
        while released <= WARM_UNMAPPED_BYTES {
            m.map_zeroed(cursor, chunk, RW).unwrap();
            m.unmap(cursor, chunk).unwrap();
            cursor += chunk;
            released += chunk as usize;
        }
        let w = m.window.as_ref().unwrap();
        assert!(w.warm_bytes <= WARM_UNMAPPED_BYTES);
        assert!(
            !w.is_granule_committed(hot_base as usize / granule),
            "oldest warm range must be evicted once cap is exceeded"
        );
        // Remapping after eviction re-commits cleanly and stays zeroed.
        m.map_zeroed(hot_base, chunk, RW).unwrap();
        let mut probe = [0xff; 16];
        m.read(hot_base, &mut probe).unwrap();
        assert_eq!(probe, [0; 16]);
    }
}
