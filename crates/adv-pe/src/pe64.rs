use crate::{
    CoffHeader, DataDir, PeError, Result, Section, add, dir, file_flags, le16, le32, parse_dirs,
    reserve, scn,
};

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
    section_table_end: usize,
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
            section_table_end: header.section_table_end(opt_end)?,
        })
    }
}

const PAGE: u32 = 0x1000;
const DIR64: u16 = 10;

fn round_page(size: u32) -> Result<u32> {
    size.checked_next_multiple_of(PAGE)
        .ok_or_else(|| PeError::Malformed("PE32+ page extent overflows".into()))
}

/// One nonoverlapping virtual range. Copy the initialized data to its start and
/// zero the remaining bytes. Guest mapping and protection belong to the loader.
#[derive(Clone, Copy, Debug)]
pub struct Pe64Region<'a> {
    pub rva: u32,
    pub virtual_size: u32,
    pub characteristics: u32,
    pub data: &'a [u8],
}

/// One 64-bit write for a rebased image, relative to the mapped base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pe64Fixup {
    pub rva: u32,
    pub value: u64,
}

/// A checked, sparse AMD64 image layout. The only owned allocations are metadata;
/// section data borrows the input, and neither BSS nor gaps allocate host buffers.
#[derive(Debug)]
pub struct Pe64Image<'a> {
    headers: Pe64Headers,
    mapped_size: u32,
    regions: Vec<Pe64Region<'a>>,
}

impl<'a> Pe64Image<'a> {
    /// Build the preferred-base layout, without applying fixups or resolving imports.
    pub fn parse(file: &'a [u8]) -> Result<Self> {
        let headers = Pe64Headers::parse(file)?;
        let mapped_size = round_page(headers.size_of_image)?;
        headers
            .image_base
            .checked_add(u64::from(mapped_size))
            .ok_or_else(|| PeError::Malformed("PE32+ mapped address range overflows".into()))?;
        let page_sections = headers.section_alignment >= PAGE;
        let extent = |size| {
            if page_sections {
                round_page(size)
            } else {
                Ok(size)
            }
        };

        let header_len = headers.size_of_headers as usize;
        let header_data = file
            .get(..header_len)
            .filter(|bytes| bytes.len() >= headers.section_table_end)
            .ok_or_else(|| PeError::Malformed("PE32+ mapped headers are truncated".into()))?;
        let mut regions = Vec::new();
        reserve(&mut regions, headers.sections.len() + 1)?;
        regions.push(Pe64Region {
            rva: 0,
            virtual_size: extent(headers.size_of_headers)?,
            characteristics: scn::MEM_READ,
            data: header_data,
        });
        for s in &headers.sections {
            let virtual_size = extent(s.mem_size())?;
            if virtual_size == 0 {
                continue;
            }
            if page_sections && !s.virtual_address.is_multiple_of(PAGE) {
                return Err(PeError::Malformed(format!(
                    "section {} is not page-aligned",
                    s.name
                )));
            }
            let data = if s.raw_size == 0 {
                &[][..]
            } else {
                let start = s.raw_offset as usize;
                let data = start
                    .checked_add(s.raw_size as usize)
                    .and_then(|end| file.get(start..end))
                    .ok_or_else(|| {
                        PeError::Malformed(format!("section {} raw data truncated", s.name))
                    })?;
                // Like PE32, retain raw padding in the final virtual page
                // without allowing excess raw pages to overwrite another section.
                &data[..data.len().min(virtual_size as usize)]
            };
            regions.push(Pe64Region {
                rva: s.virtual_address,
                virtual_size,
                characteristics: s.characteristics,
                data,
            });
        }

        regions.sort_unstable_by_key(|region| region.rva);
        let mut previous_end = 0;
        for region in &regions {
            let end = region
                .rva
                .checked_add(region.virtual_size)
                .filter(|&end| end <= mapped_size && region.rva >= previous_end)
                .ok_or_else(|| {
                    PeError::Malformed("overlapping or out-of-image PE32+ region".into())
                })?;
            previous_end = end;
        }
        Ok(Self {
            headers,
            mapped_size,
            regions,
        })
    }

    pub fn headers(&self) -> &Pe64Headers {
        &self.headers
    }

    pub fn mapped_size(&self) -> u32 {
        self.mapped_size
    }

    pub fn regions(&self) -> &[Pe64Region<'a>] {
        &self.regions
    }

    pub fn is_dll(&self) -> bool {
        self.headers.characteristics & file_flags::DLL != 0
    }

    /// Plan the DIR64 fixups and mapped ImageBase update for a different load address.
    /// The entire plan is verified before returning any writes; this image stays unchanged.
    pub fn relocations_for(&self, base: u64) -> Result<Vec<Pe64Fixup>> {
        if base == self.headers.image_base {
            return Ok(Vec::new());
        }
        base.checked_add(u64::from(self.mapped_size))
            .ok_or_else(|| PeError::Malformed("PE32+ relocated address range overflows".into()))?;
        let directory = self.headers.dirs[dir::BASERELOC];
        if !directory.is_present()
            || self.headers.characteristics & file_flags::RELOCS_STRIPPED != 0
        {
            return Err(PeError::Malformed(
                "PE32+ image requires its preferred base".into(),
            ));
        }
        // Directory records are file-backed metadata, not synthesized zero fill.
        let (region, offset) = self.locate(directory.rva, directory.size)?;
        let end = offset + directory.size as usize;
        let mut blocks = region.data.get(offset..end).ok_or(PeError::OutOfImage {
            rva: directory.rva,
            len: directory.size,
        })?;

        let delta = base.wrapping_sub(self.headers.image_base);
        let mut writes = Vec::new();
        while !blocks.is_empty() {
            if blocks.len() < 8 || le32(blocks, 4)? == 0 {
                if blocks.iter().all(|&byte| byte == 0) {
                    break;
                }
                return Err(PeError::Malformed(
                    "PE32+ relocation block is truncated".into(),
                ));
            }
            let page = le32(blocks, 0)?;
            let size = le32(blocks, 4)? as usize;
            if size < 8
                || size > blocks.len()
                || !size.is_multiple_of(2)
                || !page.is_multiple_of(PAGE)
            {
                return Err(PeError::Malformed("invalid PE32+ relocation block".into()));
            }
            let (block, remaining) = blocks.split_at(size);
            for &entry in block[8..].as_chunks::<2>().0 {
                let entry = u16::from_le_bytes(entry);
                match entry >> 12 {
                    0 => (),
                    DIR64 => {
                        let rva = add(page, u32::from(entry & 0xfff))?;
                        let mut old = [0; 8];
                        self.read(rva, &mut old)?;
                        reserve(&mut writes, 1)?;
                        writes.push(Pe64Fixup {
                            rva,
                            value: u64::from_le_bytes(old).wrapping_add(delta),
                        });
                    }
                    kind => {
                        return Err(PeError::Malformed(format!(
                            "unsupported PE32+ relocation type {kind}"
                        )));
                    }
                }
            }
            blocks = remaining;
        }
        // The mapped optional header advertises the actual base, not the preferred one.
        let rva = add(self.headers.nt_headers, 24 + 24)?;
        self.locate(rva, 8)?;
        reserve(&mut writes, 1)?;
        writes.push(Pe64Fixup { rva, value: base });
        writes.sort_unstable_by_key(|write| write.rva);
        if writes.windows(2).any(|pair| pair[1].rva - pair[0].rva < 8) {
            return Err(PeError::Malformed("overlapping PE32+ fixups".into()));
        }
        Ok(writes)
    }

    /// Read a range fully contained in one image region, including its zero-filled tail.
    /// A failed read leaves the destination unchanged.
    pub fn read(&self, rva: u32, out: &mut [u8]) -> Result<()> {
        let len =
            u32::try_from(out.len()).map_err(|_| PeError::OutOfImage { rva, len: u32::MAX })?;
        let (region, offset) = self.locate(rva, len)?;
        let data = region.data.get(offset..).unwrap_or_default();
        let initialized = out.len().min(data.len());
        out[..initialized].copy_from_slice(&data[..initialized]);
        out[initialized..].fill(0);
        Ok(())
    }

    fn locate(&self, rva: u32, len: u32) -> Result<(&Pe64Region<'a>, usize)> {
        let end = add(rva, len)?;
        let index = self.regions.partition_point(|region| region.rva <= rva);
        let region = index
            .checked_sub(1)
            .and_then(|index| self.regions.get(index))
            .filter(|region| end <= region.rva + region.virtual_size)
            .ok_or(PeError::OutOfImage { rva, len })?;
        Ok((region, (rva - region.rva) as usize))
    }
}
