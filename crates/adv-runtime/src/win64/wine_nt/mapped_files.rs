//! Provenance of successfully created section views. Names are for display, not
//! identity: aliases and replacements must not be confused with one another.
use adv_cpu::shared_memory::{FileIdentity, file_identity};
use std::{collections::BTreeMap, fs::File, os::fd::AsFd, sync::Arc};

pub(super) struct Backing {
    identity: FileIdentity,
    // Retain an open file description so its identity cannot be recycled while
    // an existing section view still refers to it.
    _file: File,
}

impl Backing {
    pub(super) fn from_file(file: &File) -> Option<Arc<Self>> {
        let retained = file.try_clone().ok()?;
        Some(Arc::new(Self {
            identity: file_identity(retained.as_fd()).ok()?,
            _file: retained,
        }))
    }
}

struct View {
    end: u64,
    image: bool,
    backing: Option<Arc<Backing>>,
}

#[derive(Default)]
pub(super) struct Views(BTreeMap<u64, View>);

impl Views {
    pub(super) fn record(
        &mut self,
        base: u64,
        size: u64,
        image: bool,
        backing: Option<Arc<Backing>>,
    ) {
        let Some(end) = base.checked_add(size).filter(|end| *end > base) else {
            return;
        };
        // Only a fresh mapping is recorded by the caller. Remove stale
        // provenance rather than attributing an overlapping range to two files.
        self.0
            .retain(|&start, view| view.end <= base || start >= end);
        self.0.insert(
            base,
            View {
                end,
                image,
                backing,
            },
        );
    }

    fn at(&self, address: u64) -> Option<(u64, &View)> {
        let (&base, view) = self.0.range(..=address).next_back()?;
        (address < view.end).then_some((base, view))
    }

    pub(super) fn forget(&mut self, address: u64) {
        if let Some((base, _)) = self.at(address) {
            self.0.remove(&base);
        }
    }

    /// As with the existing Wine32 service, distinct views must both be
    /// image views backed by the same file. Unknown provenance is not proof
    /// of either equality or inequality.
    pub(super) fn compare(&self, first: u64, second: u64) -> Option<bool> {
        let (a, left) = self.at(first)?;
        let (b, right) = self.at(second)?;
        if a == b {
            return Some(true);
        }
        if !left.image || !right.image {
            return Some(false);
        }
        Some(left.backing.as_ref()?.identity == right.backing.as_ref()?.identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    // spec: WINE-SYS-18
    #[test]
    fn section_service_records_actual_data_view_ranges() {
        use super::super::{Nt, PAGE, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, read_u64, write_u64};
        use adv_cpu::amd64::{GuestAddressSpace, Permissions};
        let mut memory = GuestAddressSpace::new(16);
        memory
            .map_zeroed(
                0x2000,
                PAGE,
                Permissions {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .unwrap();
        let mut nt = Nt::new(std::path::PathBuf::new(), std::path::PathBuf::new());
        assert_eq!(
            nt.create_section(&mut memory, &[0x2000, 0, 0, 0, 0, 0, 0, 0])
                .unwrap(),
            STATUS_SUCCESS
        );
        let section = read_u64(&memory, 0x2000).unwrap();
        let mut map = || {
            write_u64(&mut memory, 0x2008, 0).unwrap();
            write_u64(&mut memory, 0x2010, PAGE).unwrap();
            assert_eq!(
                nt.map_view(&mut memory, &[section, 0, 0x2008, 0, 0, 0, 0x2010, 0])
                    .unwrap(),
                STATUS_SUCCESS
            );
            read_u64(&memory, 0x2008).unwrap()
        };
        let first = map();
        let second = map();
        assert_ne!(first, second);
        assert_eq!(
            nt.are_mapped_files_same(&memory, first, first + PAGE - 1),
            STATUS_SUCCESS
        );
        assert_eq!(
            nt.are_mapped_files_same(&memory, first, second),
            0xc000_00d4
        );
        assert_eq!(
            nt.are_mapped_files_same(&memory, first, 0x3333),
            adv_nt::status::INVALID_ADDRESS
        );
        nt.section_views.forget(first + 1);
        assert_eq!(
            nt.are_mapped_files_same(&memory, first, first + 1),
            STATUS_NOT_IMPLEMENTED
        );
    }

    // spec: WINE-SYS-18
    #[test]
    fn section_views_compare_open_file_identity_not_display_names() {
        let folder = std::env::temp_dir().join(format!(
            "hitode-map-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&folder).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(folder.clone());
        let a = folder.join("a.bin");
        let alias = folder.join("alias.bin");
        fs::write(&a, b"authored file").unwrap();
        fs::hard_link(&a, &alias).unwrap();
        let first = Backing::from_file(&File::open(&a).unwrap()).unwrap();
        let same = Backing::from_file(&File::open(&alias).unwrap()).unwrap();
        fs::remove_file(&a).unwrap();
        fs::remove_file(&alias).unwrap();
        fs::write(&a, b"authored file").unwrap();
        let replacement = Backing::from_file(&File::open(&a).unwrap()).unwrap();
        let mut views = Views::default();
        views.record(0x1000, 0x1000, true, Some(first.clone()));
        views.record(0x3000, 0x1000, true, Some(same));
        views.record(0x5000, 0x1000, true, Some(replacement));
        views.record(0x7000, 0x1000, false, Some(first));
        views.record(0x9000, 0x1000, true, None);
        assert_eq!(views.compare(0x1100, 0x1fff), Some(true));
        assert_eq!(views.compare(0x1200, 0x3300), Some(true));
        assert_eq!(views.compare(0x1100, 0x5100), Some(false));
        assert_eq!(views.compare(0x1100, 0x7100), Some(false));
        assert_eq!(views.compare(0x1100, 0x9100), None);
        assert_eq!(views.compare(0x1000, 0x2000), None);
        views.forget(0x3300);
        assert_eq!(views.compare(0x1000, 0x3000), None);
        views.record(0x3000, 0x1000, false, None);
        assert_eq!(views.compare(0x3000, 0x3fff), Some(true));
        assert_eq!(views.compare(0x1000, 0x3000), Some(false));
    }
}
