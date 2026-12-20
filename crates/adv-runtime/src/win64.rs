//! Preferred-address image and initial stack geometry for an AMD64 guest.
//! Mapping, Windows loader services and guest execution are separate steps.

use adv_pe::{Pe64Image, scn};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
};

const PAGE: u64 = 0x1000;
const IMAGE_LIMIT: u64 = 128 << 20;
const STACK_LIMIT: u64 = 16 << 20;
const USER_END: u64 = 1 << 47;
const STACK_TOP: u64 = USER_END - PAGE;
const ENTRY_FRAME: u64 = 8 + 32; // Return address and four home slots.

/// Owned file bytes for a candidate AMD64 executable. The pathname is not
/// opened again after probing; only this snapshot supplies layout and data.
pub struct Executable(Box<[u8]>);

/// Preferred guest mappings and the frame a caller would create for the entry
/// point. This is layout information, not a completed Windows process.
pub struct ConsoleLayout<'a> {
    pub image: Pe64Image<'a>,
    pub entry: u64,
    /// Initially committed guest stack range, with unmapped reserve below it.
    pub stack: Range<u64>,
    pub rsp: u64,
}

impl Executable {
    /// A short machine probe keeps non-AMD64 inputs on the existing loader path
    /// without reading their entire file. The complete owned bytes are parsed
    /// again before use, independently of the probe.
    pub fn read_amd64(file: File) -> io::Result<Option<Self>> {
        if !file.metadata()?.is_file() {
            return Ok(None);
        }
        Self::read_candidate(file)
    }

    fn read_candidate(mut file: impl Read + Seek) -> io::Result<Option<Self>> {
        let mut dos = [0; 64];
        if !prefix(&mut file, &mut dos)? || &dos[..2] != b"MZ" {
            return Ok(None);
        }
        let nt = u32::from_le_bytes(dos[0x3c..].try_into().unwrap());
        file.seek(SeekFrom::Start(u64::from(nt)))?;
        let mut coff = [0; 6];
        if !prefix(&mut file, &mut coff)? || &coff != b"PE\0\0\x64\x86" {
            return Ok(None);
        }

        file.rewind()?;
        let mut bytes = Vec::new();
        file.take(IMAGE_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > IMAGE_LIMIT {
            return Err(unsupported("AMD64 executable exceeds the file limit"));
        }
        Ok(Some(Self(bytes.into_boxed_slice())))
    }

    /// Validate layout for the bounded console startup path. The caller must
    /// separately initialize Windows services or refuse unhandled loader features.
    pub fn console_layout(&self) -> io::Result<ConsoleLayout<'_>> {
        let image = Pe64Image::parse(&self.0)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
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
        let stack_guard = STACK_TOP - reserve - PAGE;
        let base = h.image_base;
        let size = u64::from(image.mapped_size());
        if base < PAGE
            || !base.is_multiple_of(PAGE)
            || size > IMAGE_LIMIT
            || base.checked_add(size).is_none_or(|end| end > stack_guard)
        {
            return Err(unsupported("AMD64 preferred image range cannot be mapped"));
        }

        if image.regions().iter().any(|r| {
            !u64::from(r.rva).is_multiple_of(PAGE)
                || !u64::from(r.virtual_size).is_multiple_of(PAGE)
        }) {
            return Err(unsupported("AMD64 image regions must be page-aligned"));
        }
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
            rsp: STACK_TOP - ENTRY_FRAME,
        })
    }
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
}
