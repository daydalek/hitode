use crate::{CoffHeader, DataDir, PeError, Result, Section, le16, le32, parse_dirs};

/// AMD64 PE32+ headers. Image addresses and allocation sizes are 64-bit; all
/// relative virtual addresses, section sizes, and directory entries remain 32-bit.
#[derive(Clone, Debug)]
pub struct Pe64Headers {
    pub characteristics: u16,
    pub timestamp: u32,
    pub image_base: u64,
    pub entry_rva: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    /// Offset (and RVA) of the PE signature.
    pub nt_headers: u32,
    pub dirs: [DataDir; 16],
    pub sections: Vec<Section>,
}

impl Pe64Headers {
    /// Read metadata without allocating a mapped image or interpreting directory payloads.
    pub fn parse(file: &[u8]) -> Result<Self> {
        const FIXED_SIZE: usize = 112;
        let header = CoffHeader::parse(file)?;
        if header.machine != 0x8664 {
            return Err(PeError::NotAmd64(header.machine));
        }
        let opt_end = header.optional_end()?;
        let oh = file
            .get(header.optional_start..opt_end)
            .filter(|oh| oh.len() >= FIXED_SIZE)
            .ok_or_else(|| PeError::Malformed("PE32+ optional header truncated".into()))?;
        if le16(oh, 0)? != 0x20b {
            return Err(PeError::Malformed("optional header is not PE32+".into()));
        }
        // These reads are confined to the fixed prefix checked above.
        let wide = |off: usize| u64::from_le_bytes(oh[off..off + 8].try_into().unwrap());
        let image_base = wide(24);
        let size_of_image = le32(oh, 56)?;
        if size_of_image == 0 || image_base.checked_add(u64::from(size_of_image)).is_none() {
            return Err(PeError::Malformed("invalid PE32+ image range".into()));
        }
        Ok(Self {
            characteristics: header.characteristics,
            timestamp: header.timestamp,
            image_base,
            entry_rva: le32(oh, 16)?,
            size_of_image,
            size_of_headers: le32(oh, 60)?,
            section_alignment: le32(oh, 32)?,
            file_alignment: le32(oh, 36)?,
            subsystem: le16(oh, 68)?,
            dll_characteristics: le16(oh, 70)?,
            stack_reserve: wide(72),
            stack_commit: wide(80),
            heap_reserve: wide(88),
            heap_commit: wide(96),
            nt_headers: header.nt_headers,
            dirs: parse_dirs(&oh[FIXED_SIZE..], le32(oh, 108)?)?,
            sections: header.sections(file, opt_end)?,
        })
    }
}
