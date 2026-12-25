//! Sparse AMD64 guest pages. This owns bytes and guest permissions, not the
//! host address space or Windows user address policy.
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

struct Page {
    permissions: Permissions,
    bytes: Box<[u8; PAGE_SIZE]>,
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
            max_pages,
            mapping_generation: 1,
            code_generation: 1,
            dirty_code_pages: Vec::new(),
        }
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
                if deps.last().map(|&(p, _)| p) != Some(base) {
                    deps.push((base, page.version));
                }
            }
        }
        deps
    }

    /// Clear all translated-code line watches (for example, on full cache clear).
    pub fn clear_code_watches(&mut self) {
        for page in self.pages.values_mut() {
            page.watched_lines = 0;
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
        for base in pages.clone() {
            if self.pages.contains_key(&base) {
                return Err(MemoryError::AlreadyMapped(base));
            }
        }
        for base in pages {
            self.pages.insert(
                base,
                Page {
                    permissions,
                    bytes: Box::new([0; PAGE_SIZE]),
                    version: 1,
                    watched_lines: 0,
                },
            );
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
        self.preflight(address, len, access)
    }

    /// Check every destination page before writing any guest bytes.
    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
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
        let last_page = u64::MAX & !PAGE_MASK;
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
}
