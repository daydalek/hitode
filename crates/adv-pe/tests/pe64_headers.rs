//! Authored PE32+ headers and section metadata; no third-party executable bytes.

use adv_pe::{DataDir, Pe, Pe64Headers, Pe64Image, PeError, dir, scn};

const NT: usize = 0x80;
const OH: usize = NT + 24;
const OPTIONAL_SIZE: usize = 112 + 16 * 8;
const SECTION: usize = OH + OPTIONAL_SIZE;

fn field<const N: usize>(file: &mut [u8], offset: usize, bytes: [u8; N]) {
    file[offset..offset + N].copy_from_slice(&bytes);
}

fn headers() -> Vec<u8> {
    let mut file = vec![0; 0x400];
    field(&mut file, 0, *b"MZ");
    field(&mut file, 0x3c, (NT as u32).to_le_bytes());
    field(&mut file, NT, *b"PE\0\0");
    field(&mut file, NT + 4, 0x8664u16.to_le_bytes());
    field(&mut file, NT + 6, 1u16.to_le_bytes());
    field(&mut file, NT + 8, 0x1234_5678u32.to_le_bytes());
    field(&mut file, NT + 20, (OPTIONAL_SIZE as u16).to_le_bytes());
    field(&mut file, NT + 22, 0x22u16.to_le_bytes());

    field(&mut file, OH, 0x20bu16.to_le_bytes());
    field(&mut file, OH + 16, 0x1000u32.to_le_bytes());
    field(&mut file, OH + 24, 0x1_4000_0000u64.to_le_bytes());
    field(&mut file, OH + 32, 0x1000u32.to_le_bytes());
    field(&mut file, OH + 36, 0x200u32.to_le_bytes());
    field(&mut file, OH + 56, 0x3000u32.to_le_bytes());
    field(&mut file, OH + 60, 0x200u32.to_le_bytes());
    field(&mut file, OH + 68, 3u16.to_le_bytes());
    field(&mut file, OH + 70, 0x8160u16.to_le_bytes());
    field(&mut file, OH + 72, 0x2_0000_1000u64.to_le_bytes());
    field(&mut file, OH + 80, 0x1_0000_2000u64.to_le_bytes());
    field(&mut file, OH + 88, 0x4_0000_3000u64.to_le_bytes());
    field(&mut file, OH + 96, 0x3_0000_4000u64.to_le_bytes());
    field(&mut file, OH + 108, 16u32.to_le_bytes());
    field(
        &mut file,
        OH + 112 + 8 * dir::IMPORT,
        0x2000u32.to_le_bytes(),
    );
    field(&mut file, OH + 116 + 8 * dir::IMPORT, 40u32.to_le_bytes());
    field(&mut file, OH + 112 + 8 * 15, 0x2200u32.to_le_bytes());
    field(&mut file, OH + 116 + 8 * 15, 16u32.to_le_bytes());

    field(&mut file, SECTION, *b".text\0\0\0");
    field(&mut file, SECTION + 8, 0x20u32.to_le_bytes());
    field(&mut file, SECTION + 12, 0x1000u32.to_le_bytes());
    field(&mut file, SECTION + 16, 0x200u32.to_le_bytes());
    field(&mut file, SECTION + 20, 0x200u32.to_le_bytes());
    field(
        &mut file,
        SECTION + 36,
        (scn::CNT_CODE | scn::MEM_EXECUTE | scn::MEM_READ).to_le_bytes(),
    );
    file
}

#[test]
fn decodes_wide_fields_and_preserves_32_bit_relative_metadata() {
    let pe = Pe64Headers::parse(&headers()).unwrap();
    assert_eq!(pe.nt_headers, NT as u32);
    assert_eq!((pe.timestamp, pe.characteristics), (0x1234_5678, 0x22));
    assert_eq!((pe.image_base, pe.entry_rva), (0x1_4000_0000, 0x1000));
    assert_eq!((pe.size_of_image, pe.size_of_headers), (0x3000, 0x200));
    assert_eq!((pe.section_alignment, pe.file_alignment), (0x1000, 0x200));
    assert_eq!((pe.subsystem, pe.dll_characteristics), (3, 0x8160));
    assert_eq!(
        (
            pe.stack_reserve,
            pe.stack_commit,
            pe.heap_reserve,
            pe.heap_commit
        ),
        (0x2_0000_1000, 0x1_0000_2000, 0x4_0000_3000, 0x3_0000_4000)
    );
    assert_eq!(
        pe.dirs[dir::IMPORT],
        DataDir {
            rva: 0x2000,
            size: 40
        }
    );
    assert!(pe.dirs[15].is_present());
    assert_eq!(pe.sections.len(), 1);
    let section = &pe.sections[0];
    assert_eq!(section.name, ".text");
    assert_eq!(
        (section.virtual_address, section.mem_size()),
        (0x1000, 0x20)
    );
    assert_eq!((section.raw_offset, section.raw_size), (0x200, 0x200));
    assert!(section.is_executable());
}

#[test]
fn architecture_and_format_are_checked_without_widening_the_legacy_loader() {
    let mut file = headers();
    assert!(matches!(Pe::parse(&file), Err(PeError::NotI386(0x8664))));
    field(&mut file, OH, 0x10bu16.to_le_bytes());
    assert!(matches!(
        Pe64Headers::parse(&file),
        Err(PeError::Malformed(_))
    ));
    field(&mut file, OH, 0x20bu16.to_le_bytes());
    for machine in [0x14cu16, 0xaa64] {
        field(&mut file, NT + 4, machine.to_le_bytes());
        assert!(matches!(Pe64Headers::parse(&file), Err(PeError::NotAmd64(m)) if m == machine));
    }
}

#[test]
fn optional_header_and_section_table_require_complete_bytes() {
    let mut file = headers();
    for end in 0..SECTION + 40 {
        assert!(Pe64Headers::parse(&file[..end]).is_err(), "prefix {end:#x}");
    }
    assert!(Pe64Headers::parse(&file[..SECTION + 40]).is_ok());
    for size in [0u16, 2, 111] {
        field(&mut file, NT + 20, size.to_le_bytes());
        assert!(Pe64Headers::parse(&file).is_err(), "declared size {size}");
    }
}

#[test]
fn only_complete_declared_directory_entries_are_decoded() {
    let mut file = headers();
    field(&mut file, NT + 6, 0u16.to_le_bytes());
    field(&mut file, OH + 108, u32::MAX.to_le_bytes());
    for size in [
        112u16,
        127,
        128,
        OPTIONAL_SIZE as u16 - 1,
        OPTIONAL_SIZE as u16,
    ] {
        field(&mut file, NT + 20, size.to_le_bytes());
        let pe = Pe64Headers::parse(&file).unwrap();
        assert_eq!(pe.dirs[dir::IMPORT].is_present(), size >= 128);
        assert_eq!(pe.dirs[15].is_present(), size == OPTIONAL_SIZE as u16);
    }
}

#[test]
fn rejects_empty_or_wrapping_image_ranges() {
    let mut file = headers();
    field(&mut file, OH + 24, 0xffff_ffff_ffff_f000u64.to_le_bytes());
    assert!(Pe64Headers::parse(&file).is_err());
    field(&mut file, OH + 24, 0x1_4000_0000u64.to_le_bytes());
    field(&mut file, OH + 56, 0u32.to_le_bytes());
    assert!(Pe64Headers::parse(&file).is_err());
}

#[test]
fn preferred_layout_borrows_data_and_does_not_allocate_virtual_tails() {
    let mut file = headers();
    file[0x230] = 0x5a; // Raw padding in the final text page is preserved.
    let bss = SECTION + 40;
    field(&mut file, NT + 6, 2u16.to_le_bytes());
    field(&mut file, OH + 56, 0x4010_1000u32.to_le_bytes());
    field(&mut file, bss, *b".bss\0\0\0\0");
    field(&mut file, bss + 8, 0x4000_0010u32.to_le_bytes());
    field(&mut file, bss + 12, 0x10_0000u32.to_le_bytes());
    field(
        &mut file,
        bss + 36,
        (scn::MEM_READ | scn::MEM_WRITE).to_le_bytes(),
    );

    let image = Pe64Image::parse(&file).unwrap();
    assert_eq!(image.headers().image_base, 0x1_4000_0000);
    assert_eq!(image.mapped_size(), 0x4010_1000);
    assert!(!image.is_dll());
    let [head, text, zero] = image.regions() else {
        panic!("expected headers, text, and BSS");
    };
    assert_eq!((head.rva, head.characteristics), (0, scn::MEM_READ));
    assert_eq!(text.data.as_ptr(), file[0x200..].as_ptr());
    assert_eq!(
        (text.rva, text.virtual_size, text.data[0x30]),
        (0x1000, 0x1000, 0x5a)
    );
    assert_eq!(zero.rva, 0x10_0000);
    assert_eq!(zero.virtual_size, 0x4000_1000);
    assert!(zero.data.is_empty());
    let mut read = [0xff; 4];
    image.read(0x1030, &mut read).unwrap();
    assert_eq!(read, [0x5a, 0, 0, 0]);
    image.read(0x4010_0ffc, &mut read).unwrap();
    assert_eq!(read, [0; 4]);
    assert!(image.read(0x2000, &mut read).is_err()); // Unmapped gap.
    assert_eq!(read, [0; 4]);
}

#[test]
fn preferred_layout_rejects_missing_raw_bytes_and_invalid_virtual_extents() {
    let mut file = headers();
    assert!(Pe64Image::parse(&file[..0x3ff]).is_err());
    assert!(Pe64Image::parse(&file[..SECTION + 40]).is_err());
    for rva in [0u32, 0x1100, 0x3000, 0xffff_f000] {
        field(&mut file, SECTION + 12, rva.to_le_bytes());
        assert!(Pe64Image::parse(&file).is_err(), "RVA {rva:#x}");
    }
}
