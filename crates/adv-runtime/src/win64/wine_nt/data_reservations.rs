//! Non-executable private data reservations for the Wine64 application front.
//! The sparse store remains the owner of committed bytes and permissions.
use adv_cpu::amd64::{GuestAddressSpace, MemoryError, Permissions};
use adv_nt::status::{CONFLICTING_ADDRESSES, INVALID_PARAMETER, MEMORY_NOT_ALLOCATED, NO_MEMORY};
use std::collections::{BTreeMap, BTreeSet};

const PAGE: u64 = 4096;
const GRANULARITY: u64 = 65536;
// A bounded private-data arena, disjoint from the existing low image and
// software surface arenas. Reservation alone consumes no guest pages.
const START: u64 = 0x3_0000_0000;
const END: u64 = 0x4_0000_0000;
const RW: Permissions = Permissions {
    read: true,
    write: true,
    execute: false,
};

pub(super) const MEM_COMMIT: u32 = 0x1000;
pub(super) const MEM_RESERVE: u32 = 0x2000;
pub(super) const MEM_RELEASE: u32 = 0x8000;
pub(super) const PAGE_NOACCESS: u32 = 1;
pub(super) const PAGE_READONLY: u32 = 2;
pub(super) const PAGE_READWRITE: u32 = 4;

fn round_up(n: u64, align: u64) -> Option<u64> {
    n.checked_add(align - 1).map(|n| n & !(align - 1))
}
fn page_span(address: u64, bytes: u64) -> Result<(u64, u64), u32> {
    if bytes == 0 {
        return Err(INVALID_PARAMETER);
    }
    let base = address & !(PAGE - 1);
    let end = round_up(address.checked_add(bytes).ok_or(INVALID_PARAMETER)?, PAGE)
        .ok_or(INVALID_PARAMETER)?;
    Ok((base, end))
}
fn permission(protection: u32) -> Option<Permissions> {
    match protection {
        PAGE_NOACCESS => Some(Permissions::default()),
        PAGE_READONLY => Some(Permissions {
            read: true,
            write: false,
            execute: false,
        }),
        PAGE_READWRITE => Some(RW),
        _ => None,
    }
}
fn protection(p: Permissions) -> Option<u32> {
    if p.execute {
        return None;
    }
    Some(if p.write {
        PAGE_READWRITE
    } else if p.read {
        PAGE_READONLY
    } else {
        PAGE_NOACCESS
    })
}

struct Reservation {
    end: u64,
    committed: BTreeSet<u64>,
}

#[derive(Default)]
pub(super) struct DataReservations(BTreeMap<u64, Reservation>);

pub(super) struct Info {
    pub base: u64,
    pub allocation: u64,
    pub len: u64,
    pub state: u32,
    pub protect: u32,
}

impl DataReservations {
    fn at(&self, address: u64) -> Option<(u64, &Reservation)> {
        let (&base, reservation) = self.0.range(..=address).next_back()?;
        (address < reservation.end).then_some((base, reservation))
    }

    pub(super) fn contains(&self, address: u64) -> bool {
        self.at(address).is_some()
    }

    pub(super) fn overlaps(&self, base: u64, size: u64) -> bool {
        let Some(end) = base.checked_add(size) else {
            return true;
        };
        self.overlap_end(base, end).is_some()
    }

    pub(super) fn overlap_end(&self, base: u64, end: u64) -> Option<u64> {
        let (_, region) = self.0.range(..end).next_back()?;
        (region.end > base).then_some(region.end)
    }

    fn reserve(&mut self, memory: &GuestAddressSpace, size: u64) -> Result<(u64, u64), u32> {
        let (_, len) = page_span(0, size)?;
        let mut base = START;
        loop {
            let end = base
                .checked_add(len)
                .filter(|end| *end <= END)
                .ok_or(NO_MEMORY)?;
            if let Some((_, r)) = self
                .0
                .range(..end)
                .next_back()
                .filter(|(_, r)| r.end > base)
            {
                base = round_up(r.end, GRANULARITY).ok_or(NO_MEMORY)?;
                continue;
            }
            if let Some(mapped) = memory.next_mapped_page(base).filter(|page| *page < end) {
                base = round_up(mapped.checked_add(PAGE).ok_or(NO_MEMORY)?, GRANULARITY)
                    .ok_or(NO_MEMORY)?;
                continue;
            }
            self.0.insert(
                base,
                Reservation {
                    end,
                    committed: BTreeSet::new(),
                },
            );
            return Ok((base, len));
        }
    }

    pub(super) fn allocate(
        &mut self,
        memory: &mut GuestAddressSpace,
        base: u64,
        bytes: u64,
        flags: u32,
    ) -> Result<(u64, u64), u32> {
        if base == 0 {
            if flags != MEM_RESERVE {
                return Err(INVALID_PARAMETER);
            }
            return self.reserve(memory, bytes);
        }
        if flags != MEM_COMMIT {
            return Err(CONFLICTING_ADDRESSES);
        }
        self.commit(memory, base, bytes)
    }

    fn commit(
        &mut self,
        memory: &mut GuestAddressSpace,
        address: u64,
        bytes: u64,
    ) -> Result<(u64, u64), u32> {
        let (start, end) = page_span(address, bytes)?;
        let (allocation, reservation) = self.at(start).ok_or(MEMORY_NOT_ALLOCATED)?;
        if end > reservation.end {
            return Err(CONFLICTING_ADDRESSES);
        }
        let mut pending = Vec::<(u64, u64)>::new();
        let mut cursor = start;
        while cursor < end {
            let owned = reservation.committed.contains(&cursor);
            let mapped = memory.page_permissions(cursor);
            if owned != mapped.is_some() || mapped.is_some_and(|p| p.execute) {
                return Err(CONFLICTING_ADDRESSES);
            }
            if !owned {
                if let Some((_, len)) = pending
                    .last_mut()
                    .filter(|(base, len)| *base + *len == cursor)
                {
                    *len += PAGE;
                } else {
                    pending.push((cursor, PAGE));
                }
            }
            cursor += PAGE;
        }
        for (i, &(base, len)) in pending.iter().enumerate() {
            if let Err(e) = memory.map_zeroed(base, len, RW) {
                for &(mapped, length) in &pending[..i] {
                    // These ranges were mapped by this transaction and have
                    // not been published to any caller.
                    memory
                        .unmap(mapped, length)
                        .expect("newly mapped data pages");
                }
                return Err(match e {
                    MemoryError::PageLimit => NO_MEMORY,
                    _ => CONFLICTING_ADDRESSES,
                });
            }
        }
        let reservation = self.0.get_mut(&allocation).unwrap();
        for (base, len) in pending {
            reservation
                .committed
                .extend((base..base + len).step_by(PAGE as usize));
        }
        Ok((start, end - start))
    }

    pub(super) fn release(
        &mut self,
        memory: &mut GuestAddressSpace,
        base: u64,
        size: u64,
        flags: u32,
    ) -> Result<(), u32> {
        if size != 0 || flags != MEM_RELEASE {
            return Err(INVALID_PARAMETER);
        }
        let reservation = self.0.get(&base).ok_or(MEMORY_NOT_ALLOCATED)?;
        // Preflight every page so failure does not discard part of a reservation.
        if reservation
            .committed
            .iter()
            .any(|&page| memory.page_permissions(page).is_none_or(|p| p.execute))
        {
            return Err(CONFLICTING_ADDRESSES);
        }
        for &page in &reservation.committed {
            memory.unmap(page, PAGE).expect("preflighted data page");
        }
        self.0.remove(&base);
        Ok(())
    }

    pub(super) fn protect(
        &self,
        memory: &mut GuestAddressSpace,
        address: u64,
        bytes: u64,
        new: u32,
    ) -> Result<(u64, u64, u32), u32> {
        let p = permission(new).ok_or(INVALID_PARAMETER)?;
        let (base, end) = page_span(address, bytes)?;
        let (_, r) = self.at(base).ok_or(MEMORY_NOT_ALLOCATED)?;
        if end > r.end
            || (base..end).step_by(PAGE as usize).any(|page| {
                !r.committed.contains(&page)
                    || memory.page_permissions(page).is_none_or(|p| p.execute)
            })
        {
            return Err(CONFLICTING_ADDRESSES);
        }
        let old = protection(memory.page_permissions(base).unwrap()).unwrap();
        memory
            .protect(base, end - base, p)
            .map_err(|_| CONFLICTING_ADDRESSES)?;
        Ok((base, end - base, old))
    }

    pub(super) fn info(&self, memory: &GuestAddressSpace, address: u64) -> Option<Info> {
        let page = address & !(PAGE - 1);
        let (allocation, r) = self.at(page)?;
        if !r.committed.contains(&page) {
            if memory.page_permissions(page).is_some() {
                return None;
            }
            let next_owned = r.committed.range(page..).next().copied().unwrap_or(r.end);
            let end = memory
                .next_mapped_page(page)
                .unwrap_or(r.end)
                .min(next_owned)
                .min(r.end);
            return Some(Info {
                base: page,
                allocation,
                len: end - page,
                state: MEM_RESERVE,
                protect: 0,
            });
        }
        let protect = protection(memory.page_permissions(page)?)?;
        let mut end = page + PAGE;
        while end < r.end
            && r.committed.contains(&end)
            && memory.page_permissions(end).and_then(protection) == Some(protect)
        {
            end += PAGE;
        }
        Some(Info {
            base: page,
            allocation,
            len: end - page,
            state: MEM_COMMIT,
            protect,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: EXEC-AMD64-68
    #[test]
    fn large_reservation_skips_existing_pages_and_repeated_commit_preserves_bytes() {
        let mut m = GuestAddressSpace::new(8);
        m.map_zeroed(START, PAGE, RW).unwrap();
        m.write(START, &[0x55]).unwrap();
        let mut r = DataReservations::default();
        let big = 256 * 1024 * 1024;
        let (base, len) = r.allocate(&mut m, 0, big, MEM_RESERVE).unwrap();
        assert_eq!(base, START + GRANULARITY);
        assert_eq!(len, big);
        assert_eq!(m.page_permissions(base), None);
        let mid = base + big / 2;
        let initial = r.info(&m, mid).unwrap();
        assert_eq!(
            (initial.allocation, initial.state, initial.protect),
            (base, MEM_RESERVE, 0)
        );
        assert_eq!(r.allocate(&mut m, mid, PAGE, MEM_COMMIT), Ok((mid, PAGE)));
        m.write(mid, &[0x53]).unwrap();
        m.write(mid + PAGE - 1, &[0xb6]).unwrap();
        assert_eq!(
            r.allocate(&mut m, mid, 2 * PAGE, MEM_COMMIT),
            Ok((mid, 2 * PAGE))
        );
        let mut bytes = [0; 2];
        m.read(mid + PAGE - 1, &mut bytes).unwrap();
        assert_eq!(bytes, [0xb6, 0]);
        m.write(mid + PAGE, &[0x71]).unwrap();
        assert_eq!(r.allocate(&mut m, mid, PAGE, MEM_COMMIT), Ok((mid, PAGE)));
        m.read(mid + PAGE - 1, &mut bytes).unwrap();
        assert_eq!(bytes, [0xb6, 0x71]);
        let info = r.info(&m, mid).unwrap();
        assert_eq!(
            (info.allocation, info.len, info.state, info.protect),
            (base, 2 * PAGE, MEM_COMMIT, PAGE_READWRITE)
        );
        assert_eq!(r.protect(&mut m, mid, PAGE, 0x40), Err(INVALID_PARAMETER));
        assert_eq!(
            r.protect(&mut m, mid, PAGE, PAGE_READONLY),
            Ok((mid, PAGE, PAGE_READWRITE))
        );
        assert!(m.write(mid, &[0]).is_err());
        assert_eq!(r.info(&m, mid).unwrap().protect, PAGE_READONLY);
        assert_eq!(
            r.release(&mut m, mid, 0, MEM_RELEASE),
            Err(MEMORY_NOT_ALLOCATED)
        );
        assert_eq!(r.release(&mut m, base, 0, MEM_RELEASE), Ok(()));
        assert!(m.page_permissions(mid).is_none());
        assert!(m.page_permissions(mid + PAGE).is_none());
        let mut marker = [0];
        m.read(START, &mut marker).unwrap();
        assert_eq!(marker, [0x55]);
    }

    // spec: EXEC-AMD64-68
    #[test]
    fn exhausted_commit_rolls_back_only_new_pages_and_rejects_external_overlap() {
        let mut m = GuestAddressSpace::new(2);
        let mut r = DataReservations::default();
        let (base, _) = r.allocate(&mut m, 0, 4 * PAGE, MEM_RESERVE).unwrap();
        let mid = base + PAGE;
        r.allocate(&mut m, mid, PAGE, MEM_COMMIT).unwrap();
        m.write(mid, &[0x8b]).unwrap();
        assert_eq!(
            r.allocate(&mut m, base, 4 * PAGE, MEM_COMMIT),
            Err(NO_MEMORY)
        );
        assert!(m.page_permissions(base).is_none());
        assert!(m.page_permissions(base + 2 * PAGE).is_none());
        let mut v = [0];
        m.read(mid, &mut v).unwrap();
        assert_eq!(v, [0x8b]);
        m.map_zeroed(base, PAGE, RW).unwrap();
        m.write(base, &[0x22]).unwrap();
        assert_eq!(
            r.allocate(&mut m, base, PAGE, MEM_COMMIT),
            Err(CONFLICTING_ADDRESSES)
        );
        assert_eq!(r.release(&mut m, base, 0, MEM_RELEASE), Ok(()));
        m.read(base, &mut v).unwrap();
        assert_eq!(v, [0x22]);
    }

    // spec: EXEC-AMD64-68
    #[test]
    fn nt_data_reserve_commit_query_and_release_use_the_guest_contract() {
        use super::super::{Nt, STATUS_SUCCESS, read_u32, read_u64, write_u64};
        let mut m = GuestAddressSpace::new(8);
        m.map_zeroed(0x2000, PAGE, RW).unwrap();
        let mut nt = Nt::new(std::path::PathBuf::new(), std::path::PathBuf::new());
        let (base_out, size_out, info) = (0x2000, 0x2008, 0x2100);
        write_u64(&mut m, base_out, 0).unwrap();
        write_u64(&mut m, size_out, 256 * 1024 * 1024).unwrap();
        let alloc = |flags| {
            [
                u64::MAX,
                base_out,
                0,
                size_out,
                u64::from(flags),
                u64::from(PAGE_READWRITE),
                0,
                0,
            ]
        };
        assert_eq!(
            nt.allocate(&mut m, &alloc(MEM_RESERVE)).unwrap(),
            STATUS_SUCCESS
        );
        let base = read_u64(&m, base_out).unwrap();
        let middle = base + 128 * 1024 * 1024;
        assert_eq!(
            nt.query_virtual(&mut m, &[u64::MAX, middle, 0, info, 48, 0, 0, 0])
                .unwrap(),
            STATUS_SUCCESS
        );
        assert_eq!(read_u32(&m, info + 32).unwrap(), MEM_RESERVE);
        write_u64(&mut m, base_out, middle).unwrap();
        write_u64(&mut m, size_out, PAGE).unwrap();
        assert_eq!(
            nt.allocate(&mut m, &alloc(MEM_COMMIT)).unwrap(),
            STATUS_SUCCESS
        );
        m.write(middle, &[0x39]).unwrap();
        write_u64(&mut m, size_out, 2 * PAGE).unwrap();
        assert_eq!(
            nt.allocate(&mut m, &alloc(MEM_COMMIT)).unwrap(),
            STATUS_SUCCESS
        );
        let mut v = [0];
        m.read(middle, &mut v).unwrap();
        assert_eq!(v, [0x39]);
        assert_eq!(
            nt.query_virtual(&mut m, &[u64::MAX, middle, 0, info, 48, 0, 0, 0])
                .unwrap(),
            STATUS_SUCCESS
        );
        assert_eq!(read_u64(&m, info + 8).unwrap(), base);
        assert_eq!(read_u64(&m, info + 24).unwrap(), 2 * PAGE);
        assert_eq!(read_u32(&m, info + 32).unwrap(), MEM_COMMIT);
        assert_eq!(
            nt.are_mapped_files_same(&m, middle, middle + 1),
            CONFLICTING_ADDRESSES
        );
        write_u64(&mut m, base_out, base).unwrap();
        write_u64(&mut m, size_out, 0).unwrap();
        assert_eq!(
            nt.free_data(
                &mut m,
                &[
                    u64::MAX,
                    base_out,
                    size_out,
                    u64::from(MEM_RELEASE),
                    0,
                    0,
                    0,
                    0
                ]
            )
            .unwrap(),
            STATUS_SUCCESS
        );
        assert!(m.page_permissions(middle).is_none());
    }
}
