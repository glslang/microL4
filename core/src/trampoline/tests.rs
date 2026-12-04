//! Host tests for the trampoline's layout: where it goes on the recorded
//! and hand-made memory maps and on random ones against a model, what its
//! tables map, and the data block's round trip.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use std::string::ToString;

use proptest::prelude::*;

use super::*;
use crate::boot::tests::{hyperv_log, q35_log};
use crate::trap;
use crate::vspace::{self, G, PCD, PWT, US, XD};

const U: RegionKind = RegionKind::USABLE;
const L: RegionKind = RegionKind::LOADER;
const R: RegionKind = RegionKind::RESERVED;
const K4: u64 = 0x1000;

fn region(base: u64, end: u64, kind: RegionKind) -> MemoryRegion {
    MemoryRegion::new(base, end - base, kind)
}

fn found(map: &[MemoryRegion], avoid: &[Span]) -> Option<u64> {
    find_pages(map, avoid).map(Trampoline::base)
}

// ---------------------------------------------------------------------
// Where it goes.

#[test]
fn bases_and_vectors() {
    assert_eq!(Trampoline::new(0), None, "page 0 is never used");
    assert_eq!(Trampoline::new(0x1000).map(Trampoline::vector), Some(1));
    assert_eq!(Trampoline::new(0x9C000).map(Trampoline::vector), Some(0x9C));
    assert_eq!(
        Trampoline::new(0x9D000),
        None,
        "its last page would be 0xA0000"
    );
    assert_eq!(Trampoline::new(0x8800), None, "unaligned");
    assert_eq!(Trampoline::new(0x10_0000), None);
    assert_eq!(Trampoline::new(!0xFFF), None);
    let t = Trampoline::new(0x8000).unwrap();
    assert_eq!(
        (t.base(), t.pml4(), t.pdpt(), t.directory()),
        (0x8000, 0x9000, 0xA000, 0xB000)
    );
    assert_eq!(t.phys(STARTED), 0x8F70);
    // Every place a trampoline can take has a start-up IPI.
    for page in 0..0x100u64 {
        if let Some(t) = Trampoline::new(page << 12) {
            assert_eq!(apic::startup_vector(t.base()), Some(t.vector()));
            assert!(t.base() + SIZE <= HIGH && t.base() >= LOW);
        }
    }
}

#[test]
fn recorded_maps_put_it_at_0x1000() {
    // Both firmwares give [0, 0xA0000) as usable.
    for rec in [q35_log(), hyperv_log()] {
        assert_eq!(found(&rec.regions, &[rec.kernel]), Some(0x1000));
    }
}

#[test]
fn page_0_is_never_used() {
    // [0, 0x5000) holds page 0 and four more.
    assert_eq!(found(&[region(0, 0x5000, U)], &[]), Some(0x1000));
    // [0, 0x4000) holds only three past page 0.
    assert_eq!(found(&[region(0, 0x4000, U)], &[]), None);
    assert_eq!(found(&[region(0, 0x4000, L)], &[]), None);
}

#[test]
fn runs_crossing_0xa0000() {
    // Three pages below 0xA0000, the rest above: no.
    assert_eq!(found(&[region(0x9D000, 0x20_0000, U)], &[]), None);
    // Four below: the last four.
    assert_eq!(found(&[region(0x9C000, 0x20_0000, U)], &[]), Some(0x9C000));
    assert_eq!(
        found(
            &[region(0x1000, 0x3000, U), region(0x9C000, 0xA1000, L)],
            &[]
        ),
        Some(0x9C000)
    );
    // Memory above 1 MiB alone does nothing.
    assert_eq!(found(&[region(0x10_0000, 0x800_0000, U)], &[]), None);
}

#[test]
fn fragmented_maps() {
    let map = [
        region(0x1000, 0x3000, U),
        region(0x3000, 0x4000, R),
        region(0x4000, 0x6000, U),
        region(0x6000, 0x7000, L),
        region(0x7000, 0x9000, RegionKind::ACPI_RECLAIMABLE),
        region(0x9000, 0xB000, L),
        region(0xB000, 0xD000, U),
    ];
    // 0x4000-0x7000 is three pages, then ACPI memory; 0x9000-0xD000 is
    // LOADER then USABLE, four pages.
    assert_eq!(found(&map, &[]), Some(0x9000));
    // Unsorted, the same.
    let mut rev = map;
    rev.reverse();
    assert_eq!(found(&rev, &[]), Some(0x9000));
    // A gap in the map is not memory.
    let gap = [region(0x1000, 0x3000, U), region(0x4000, 0x7000, U)];
    assert_eq!(found(&gap, &[]), None);
}

#[test]
fn only_usable_and_loader_memory() {
    for kind in (0..=9).map(RegionKind) {
        let expected = (kind == U || kind == L).then_some(0x1000);
        assert_eq!(
            found(&[region(0, 0xA0000, kind)], &[]),
            expected,
            "{kind:?}"
        );
    }
}

#[test]
fn other_regions_and_avoided_spans_win() {
    let usable = region(0, 0xA0000, U);
    // A reserved page inside a usable region (a malformed map).
    let map = [usable, region(0x2000, 0x3000, R)];
    assert_eq!(found(&map, &[]), Some(0x3000));
    // Even one overlapping byte.
    let map = [usable, region(0x4FFF, 0x5000, R)];
    assert_eq!(found(&map, &[]), Some(0x5000));
    // An empty region overlaps nothing.
    let map = [usable, MemoryRegion::new(0x2000, 0, R)];
    assert_eq!(found(&map, &[]), Some(0x1000));
    // The kernel image, wherever the loader put it.
    let image = Span {
        start: 0x1000,
        end: 0x1001,
    };
    assert_eq!(found(&[usable], &[image]), Some(0x2000));
    let image = Span {
        start: 0x3000,
        end: 0x9_0000,
    };
    assert_eq!(found(&[usable], &[image]), Some(0x9_0000));
    let empty = Span {
        start: 0x3000,
        end: 0x3000,
    };
    assert_eq!(found(&[usable], &[empty]), Some(0x1000));
}

#[test]
fn unaligned_and_extreme_regions() {
    // A page must lie wholly inside a region.
    assert_eq!(found(&[region(0x1800, 0x6000, U)], &[]), Some(0x2000));
    assert_eq!(found(&[region(0x1000, 0x4FFF, U)], &[]), None);
    assert_eq!(found(&[region(0x1000, 0x5FFF, U)], &[]), Some(0x1000));
    // A region running to the end of the address space.
    let top = MemoryRegion::new(0x5000, u64::MAX, U);
    assert_eq!(found(&[top], &[]), Some(0x5000));
    let top = MemoryRegion::new(0x5000, u64::MAX, R);
    assert_eq!(found(&[region(0, 0xA0000, U), top], &[]), Some(0x1000));
}

#[test]
fn none_found() {
    assert_eq!(found(&[], &[]), None);
    assert_eq!(found(&[region(0, 0xA0000, R)], &[]), None);
    // Every third page reserved.
    let map: Vec<_> = (0..0xA0u64)
        .map(|p| region(p << 12, (p + 1) << 12, if p % 3 == 0 { R } else { U }))
        .collect();
    assert_eq!(found(&map, &[]), None);
    let full = [Span {
        start: 0,
        end: u64::MAX,
    }];
    assert_eq!(found(&[region(0, 0xA0000, U)], &full), None);
}

/// The first run, computed differently: paint each 4 KiB page below
/// 0xA0000 free when a usable or loader region covers it, then busy when
/// anything else touches it, and scan for four free pages from page 1.
fn model_find(map: &[MemoryRegion], avoid: &[Span]) -> Option<u64> {
    let mut free = [false; 0xA0];
    for r in map.iter().filter(|r| r.len > 0) {
        if r.kind == U || r.kind == L {
            for (p, f) in free.iter_mut().enumerate() {
                let (start, end) = (p as u64 * K4, (p as u64 + 1) * K4);
                if r.base <= start && end <= r.base.saturating_add(r.len) {
                    *f = true;
                }
            }
        }
    }
    let busy = map
        .iter()
        .filter(|r| r.len > 0 && r.kind != U && r.kind != L)
        .map(|r| (r.base, r.base.saturating_add(r.len)))
        .chain(avoid.iter().map(|s| (s.start, s.end)));
    for (start, end) in busy {
        for (p, f) in free.iter_mut().enumerate() {
            let page = p as u64 * K4;
            if start < page + K4 && page < end {
                *f = false;
            }
        }
    }
    (1..=0xA0 - 4)
        .find(|&p| free[p..p + 4].iter().all(|&f| f))
        .map(|p| p as u64 * K4)
}

// ---------------------------------------------------------------------
// The tables.

/// Pages 1 to 3, filled.
struct Tables {
    pml4: Table,
    pdpt: Table,
    directory: Table,
}

fn tables(t: Trampoline, kernel: &Table) -> Box<Tables> {
    // Junk first, so a missed entry shows.
    let mut out = Box::new(Tables {
        pml4: [0xDEAD; ENTRIES],
        pdpt: [0xDEAD; ENTRIES],
        directory: [0xDEAD; ENTRIES],
    });
    let Tables {
        pml4,
        pdpt,
        directory,
    } = &mut *out;
    t.fill_tables(kernel, pml4, pdpt, directory);
    out
}

/// A kernel PML4 with every entry distinct and present, lower half
/// included, so a copied lower-half entry would show.
fn kernel_pml4() -> Table {
    core::array::from_fn(|i| (0x0123_4000 + ((i as u64) << 13)) | P | RW)
}

/// What a translation through the trampoline PML4 reaches.
#[derive(Debug, PartialEq, Eq)]
enum Walk {
    /// No translation.
    Unmapped,
    /// The kernel half: the kernel PML4's entry, so the kernel's walk.
    Kernel(u64),
    /// A leaf: physical address, page size, effective W, U, X and G.
    Leaf {
        phys: u64,
        size: u64,
        write: bool,
        user: bool,
        execute: bool,
        global: bool,
    },
}

/// Walks `virt` through the trampoline's tables as the CPU would with
/// CR0.WP and EFER.NXE set, following only entries that point into the
/// trampoline's own pages.
fn walk(t: Trampoline, tables: &Tables, kernel: &Table, virt: u64) -> Walk {
    let mut table = &tables.pml4;
    let (mut write, mut user, mut nx) = (true, true, false);
    for level in (1..=3u32).rev() {
        let i = vspace::index(virt, level);
        let e = table[i];
        if level == 3 && KERNEL_HALF.contains(&i) {
            assert_eq!(e, kernel[i], "kernel half entry {i}");
            return Walk::Kernel(e);
        }
        if e & P == 0 {
            return Walk::Unmapped;
        }
        write &= e & RW != 0;
        user &= e & US != 0;
        nx |= e & XD != 0;
        if e & PS != 0 {
            assert_eq!(level, 1, "a PS bit above the directory");
            return Walk::Leaf {
                phys: (e & vspace::ADDR_2M) + (virt & (vspace::PAGE_2M - 1)),
                size: vspace::PAGE_2M,
                write,
                user,
                execute: !nx,
                global: e & G != 0,
            };
        }
        let next = e & ADDR_4K;
        table = match next {
            n if n == t.pdpt() => &tables.pdpt,
            n if n == t.directory() => &tables.directory,
            n => panic!("an entry points at {n:#x}, outside the trampoline"),
        };
    }
    panic!("the directory's entries are leaves or empty")
}

#[test]
fn tables_map_the_identity_2_mib_and_the_kernel_half_only() {
    let kernel = kernel_pml4();
    for base in [0x1000, 0x8000, 0x9C000] {
        let t = Trampoline::new(base).unwrap();
        let tb = tables(t, &kernel);
        // Entry by entry.
        for i in 0..ENTRIES {
            let expected = match i {
                0 => t.pdpt() | P | RW | ACCESSED,
                256..=511 => kernel[i],
                _ => 0,
            };
            assert_eq!(tb.pml4[i], expected, "PML4 entry {i}");
            assert_eq!(tb.pml4[i], t.pml4_entry(&kernel, i));
            let pdpt = if i == 0 {
                t.directory() | P | RW | ACCESSED
            } else {
                0
            };
            assert_eq!(tb.pdpt[i], pdpt, "PDPT entry {i}");
            assert_eq!(tb.pdpt[i], t.pdpt_entry(i));
            let pde = if i == 0 { IDENTITY_PDE } else { 0 };
            assert_eq!(tb.directory[i], pde, "directory entry {i}");
            assert_eq!(tb.directory[i], Trampoline::directory_entry(i));
        }
        // The identity page: present, writable, executable, supervisor,
        // not global, write-back.
        let leaf = |virt| Walk::Leaf {
            phys: virt,
            size: vspace::PAGE_2M,
            write: true,
            user: false,
            execute: true,
            global: false,
        };
        for virt in [0, 0xFFF, base, base + SIZE - 1, 0x9_FFFF, 0x1F_FFFF] {
            assert_eq!(walk(t, &tb, &kernel, virt), leaf(virt), "{virt:#x}");
        }
        assert_eq!(IDENTITY_PDE & (PWT | PCD | vspace::PAT_2M), 0, "WB");
        assert_eq!(IDENTITY_PDE & vspace::ADDR_2M, 0, "physical 0");
        // Nothing else in the lower half.
        for virt in [
            0x20_0000,
            0x3FFF_FFFF,
            0x4000_0000,
            0x80_0000_0000,
            0x7FFF_FFFF_FFFF,
        ] {
            assert_eq!(walk(t, &tb, &kernel, virt), Walk::Unmapped, "{virt:#x}");
        }
        // The upper half is the kernel's, entry for entry.
        for virt in [PHYS_MAP_BASE, PHYS_MAP_BASE + base, 0xFFFF_FFFF_8000_0000] {
            let i = vspace::index(virt, 3);
            assert_eq!(walk(t, &tb, &kernel, virt), Walk::Kernel(kernel[i]));
        }
    }
}

// ---------------------------------------------------------------------
// The data block.

/// A trampoline's code, as the kernel might assemble it: 16-bit code with
/// a direct `66 EA` far jump at 0x10, 32-bit code at 0x20 with an `EA` far
/// jump at 0x30, 64-bit code at 0x40.
fn sample_code() -> Vec<u8> {
    let mut code = vec![0x90; 0x50];
    code[0x0F] = 0x66;
    code[0x10] = FAR_JMP;
    code[0x30] = FAR_JMP;
    code
}

fn sample_labels(bytes: &[u8]) -> Code<'_> {
    Code {
        bytes,
        protected: 0x20,
        long: 0x40,
        protected_jump: Some(0x11),
        long_jump: Some(0x31),
    }
}

fn sample_start() -> ApStart {
    ApStart {
        kernel_pml4: 0x0dea_d000,
        entry: 0xFFFF_FFFF_8012_3450,
        core: 3,
        apic_id: 0x0602_0304,
        stack_top: 0xFFFF_FFFF_8040_0000,
        per_core: 0xFFFF_FFFF_8050_0180,
    }
}

#[test]
fn layout() {
    assert_eq!(
        [
            GDT,
            GDTR,
            FAR32,
            FAR64,
            TRAMPOLINE_PML4,
            KERNEL_PML4,
            ENTRY,
            CORE,
            APIC_ID,
            STACK_TOP,
            PER_CORE,
            STARTED,
            READY,
            FAILED,
            DATA_END
        ],
        [
            0xF00, 0xF20, 0xF28, 0xF30, 0xF38, 0xF40, 0xF48, 0xF50, 0xF58, 0xF60, 0xF68, 0xF70,
            0xF78, 0xF80, 0xF88
        ]
    );
    // The u64 fields are 8-byte aligned, and the flags have 8 bytes each,
    // so `arch` can read and write them atomically through the direct map.
    for at in [
        TRAMPOLINE_PML4,
        KERNEL_PML4,
        ENTRY,
        CORE,
        APIC_ID,
        STACK_TOP,
        PER_CORE,
        STARTED,
        READY,
        FAILED,
    ] {
        assert_eq!(at % 8, 0, "{at:#x}");
    }
    assert_eq!(
        (CODE64_SELECTOR, DATA_SELECTOR, CODE32_SELECTOR),
        (0x08, 0x10, 0x18)
    );
    assert_eq!(
        (PML4_OFFSET, PDPT_OFFSET, DIRECTORY_OFFSET, SIZE),
        (0x1000, 0x2000, 0x3000, 0x4000)
    );
}

#[test]
fn gdt_descriptors() {
    // Base 0, limit 0xFFFFF in 4 KiB units, present, DPL 0, code or data.
    for (sel, code, l, d) in [
        (CODE64_SELECTOR, true, 1, 0),
        (DATA_SELECTOR, false, 0, 1),
        (CODE32_SELECTOR, true, 0, 1),
    ] {
        let g = GDT_VALUE[usize::from(sel) / 8];
        let base = (g >> 16 & 0xFF_FFFF) | (g >> 56) << 24;
        let limit = (g & 0xFFFF) | (g >> 48 & 0xF) << 16;
        assert_eq!((base, limit), (0, 0xF_FFFF), "{sel:#x}");
        assert_eq!(g >> 55 & 1, 1, "{sel:#x} 4 KiB granularity");
        assert_eq!(g >> 47 & 1, 1, "{sel:#x} present");
        assert_eq!(g >> 45 & 3, 0, "{sel:#x} DPL 0");
        assert_eq!(g >> 44 & 1, 1, "{sel:#x} code or data");
        assert_eq!(g >> 43 & 1, u64::from(code), "{sel:#x} executable");
        assert_eq!(g >> 41 & 1, 1, "{sel:#x} readable or writable");
        assert_eq!(g >> 53 & 1, l, "{sel:#x} L");
        assert_eq!(g >> 54 & 1, d, "{sel:#x} D/B");
    }
    assert_eq!(GDT_VALUE[0], 0);
    // The 64-bit code and data are the kernel's own, at its selectors.
    let kernel = trap::gdt(0);
    assert_eq!(GDT_VALUE[1], kernel[usize::from(trap::KERNEL_CS) / 8]);
    assert_eq!(GDT_VALUE[2], kernel[usize::from(trap::KERNEL_DS) / 8]);
}

#[test]
fn fill_page_round_trip() {
    let t = Trampoline::new(0x8000).unwrap();
    let bytes = sample_code();
    let code = sample_labels(&bytes);
    let start = sample_start();
    let mut page = [0xCC; 4096];
    t.fill_page(&mut page, &code, &start).unwrap();
    let d = DataBlock::read(&page);
    assert_eq!(
        d,
        DataBlock {
            gdt: GDT_VALUE,
            gdtr_limit: 31,
            gdtr_base: 0x8F00,
            far32: (0x8020, 0x18),
            far64: (0x8040, 0x08),
            trampoline_pml4: 0x9000,
            start,
            started: 0,
            ready: 0,
            failed: 0,
        }
    );
    // The code, its direct jumps patched to the same targets.
    assert_eq!(page[0x0F..0x11], [0x66, FAR_JMP]);
    assert_eq!(page[0x11..0x17], [0x20, 0x80, 0, 0, 0x18, 0]);
    assert_eq!(page[0x31..0x37], [0x40, 0x80, 0, 0, 0x08, 0]);
    let mut unpatched = page;
    unpatched[0x11..0x17].copy_from_slice(&bytes[0x11..0x17]);
    unpatched[0x31..0x37].copy_from_slice(&bytes[0x31..0x37]);
    assert_eq!(unpatched[..bytes.len()], bytes[..]);
    // Zeros around the data block.
    assert!(page[bytes.len()..DATA].iter().all(|&b| b == 0));
    assert!(page[DATA_END..].iter().all(|&b| b == 0));
    // Field bytes, little-endian.
    assert_eq!(page[GDTR..GDTR + 6], [31, 0, 0x00, 0x8F, 0, 0]);
    assert_eq!(page[CORE..CORE + 8], [3, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(page[APIC_ID..APIC_ID + 8], [4, 3, 2, 6, 0, 0, 0, 0]);
}

#[test]
fn a_refill_resets_the_flags() {
    let t = Trampoline::new(0x1000).unwrap();
    let bytes = sample_code();
    let code = Code {
        protected_jump: None,
        long_jump: None,
        ..sample_labels(&bytes)
    };
    let mut page = [0; 4096];
    t.fill_page(&mut page, &code, &sample_start()).unwrap();
    // The AP ran, or failed, and the BSP fills the page for the next.
    page[STARTED] = 1;
    page[READY] = 1;
    page[FAILED] = 1;
    let next = ApStart {
        core: 4,
        apic_id: 6,
        ..sample_start()
    };
    t.fill_page(&mut page, &code, &next).unwrap();
    let d = DataBlock::read(&page);
    assert_eq!((d.started, d.ready, d.failed, d.start), (0, 0, 0, next));
    // Without direct jumps, the code is copied unchanged.
    assert_eq!(page[..bytes.len()], bytes[..]);
    assert_eq!((d.far32, d.far64), ((0x1020, 0x18), (0x1040, 0x08)));
}

#[test]
fn fill_page_refuses_bad_code_and_addresses() {
    let t = Trampoline::new(0x8000).unwrap();
    let bytes = sample_code();
    let good = sample_labels(&bytes);
    let start = sample_start();
    let long = vec![0u8; CODE_MAX + 1];
    let fits = vec![0u8; CODE_MAX];
    let cases: [(Code<'_>, ApStart, Error); 12] = [
        (
            Code {
                bytes: &long,
                ..good
            },
            start,
            Error::CodeTooLong { len: CODE_MAX + 1 },
        ),
        (
            Code {
                protected: 0x50,
                ..good
            },
            start,
            Error::Label { offset: 0x50 },
        ),
        (
            Code {
                long: usize::MAX,
                ..good
            },
            start,
            Error::Label { offset: usize::MAX },
        ),
        // Not after an EA.
        (
            Code {
                protected_jump: Some(0x12),
                ..good
            },
            start,
            Error::FarJump { operand: 0x12 },
        ),
        // At 0, with nothing before it.
        (
            Code {
                long_jump: Some(0),
                ..good
            },
            start,
            Error::FarJump { operand: 0 },
        ),
        // Running past the code.
        (
            Code {
                bytes: &bytes[..0x36],
                long: 0x20,
                ..good
            },
            start,
            Error::FarJump { operand: 0x31 },
        ),
        (
            Code {
                long_jump: Some(usize::MAX),
                ..good
            },
            start,
            Error::FarJump {
                operand: usize::MAX,
            },
        ),
        (
            good,
            ApStart {
                kernel_pml4: 0x1234,
                ..start
            },
            Error::KernelPml4(0x1234),
        ),
        (
            good,
            ApStart {
                kernel_pml4: 1 << 52,
                ..start
            },
            Error::KernelPml4(1 << 52),
        ),
        (
            good,
            ApStart {
                entry: 0x40_0000,
                ..start
            },
            Error::Address {
                field: "entry",
                value: 0x40_0000,
            },
        ),
        (
            good,
            ApStart {
                stack_top: start.stack_top - 8,
                ..start
            },
            Error::Address {
                field: "stack top",
                value: start.stack_top - 8,
            },
        ),
        (
            good,
            ApStart {
                per_core: 0x7FFF_FFFF_F000,
                ..start
            },
            Error::Address {
                field: "per-core area",
                value: 0x7FFF_FFFF_F000,
            },
        ),
    ];
    for (code, start, err) in cases {
        let mut page = [0xA5; 4096];
        assert_eq!(t.fill_page(&mut page, &code, &start), Err(err));
        assert!(page.iter().all(|&b| b == 0xA5), "{err}: page unchanged");
        assert!(!err.to_string().is_empty());
    }
    // A full code area is fine; its labels need only be inside it.
    let code = Code {
        bytes: &fits,
        protected: 1,
        long: CODE_MAX - 1,
        protected_jump: None,
        long_jump: None,
    };
    let mut page = [0; 4096];
    t.fill_page(&mut page, &code, &start).unwrap();
    assert_eq!(DataBlock::read(&page).far64, (0x8000 + 0xEFF, 0x08));
}

#[test]
fn patching_one_far_jump() {
    let t = Trampoline::new(0x2000).unwrap();
    let bytes = sample_code();
    let mut page = [0; 4096];
    page[..bytes.len()].copy_from_slice(&bytes);
    t.patch_far_jump(&mut page, bytes.len(), 0x11, 0x20, CODE32_SELECTOR)
        .unwrap();
    assert_eq!(page[0x11..0x17], [0x20, 0x20, 0, 0, 0x18, 0]);
    // The neighbours are untouched.
    assert_eq!((page[0x10], page[0x17]), (FAR_JMP, 0x90));
    let before = page;
    for (operand, target, err) in [
        (0x12, 0x20, Error::FarJump { operand: 0x12 }),
        (0, 0x20, Error::FarJump { operand: 0 }),
        (0x31, 0x50, Error::Label { offset: 0x50 }),
        (0x4B, 0x20, Error::FarJump { operand: 0x4B }),
    ] {
        assert_eq!(
            t.patch_far_jump(&mut page, bytes.len(), operand, target, 8),
            Err(err)
        );
    }
    // Nothing past CODE_MAX counts as code, whatever the length given.
    page[DATA] = FAR_JMP;
    assert_eq!(
        t.patch_far_jump(&mut page, 4096, DATA + 1, 0x20, 8),
        Err(Error::FarJump { operand: DATA + 1 })
    );
    page[DATA] = 0;
    assert_eq!(page, before);
}

#[test]
fn messages() {
    assert_eq!(
        Error::CodeTooLong { len: 5000 }.to_string(),
        "trampoline code of 5000 bytes; at most 3840 fit"
    );
    assert_eq!(
        Error::Address {
            field: "entry",
            value: 0x1000
        }
        .to_string(),
        "entry 0x1000 unusable"
    );
}

// ---------------------------------------------------------------------
// Random input.

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: if cfg!(miri) { 4 } else { 512 },
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// A region somewhere around low memory, often page-aligned, of any kind.
fn low_region() -> impl Strategy<Value = MemoryRegion> {
    (
        prop_oneof![(0u64..0xB0).prop_map(|p| p << 12), 0u64..0xB_0000],
        prop_oneof![(0u64..0x30).prop_map(|p| p << 12), 0u64..0x3_0000],
        prop_oneof![Just(U), Just(L), Just(R), (0u32..10).prop_map(RegionKind)],
    )
        .prop_map(|(base, len, kind)| MemoryRegion::new(base, len, kind))
}

fn kernel_addr() -> impl Strategy<Value = u64> {
    PHYS_MAP_BASE..=u64::MAX
}

proptest! {
    #![proptest_config(config())]

    /// `find_pages` agrees with the painted model, and what it finds is
    /// four whole free pages.
    #[test]
    fn find_pages_matches_the_model(
        map in prop::collection::vec(low_region(), 0..12),
        avoid in prop::collection::vec((0u64..0xB_0000, 0u64..0x8000), 0..2),
    ) {
        let avoid: Vec<Span> = avoid
            .into_iter()
            .map(|(start, len)| Span { start, end: start + len })
            .collect();
        let got = found(&map, &avoid);
        prop_assert_eq!(got, model_find(&map, &avoid));
        if let Some(base) = got {
            prop_assert!(base >= LOW && base + SIZE <= HIGH && base % K4 == 0);
            for page in (base..base + SIZE).step_by(K4 as usize) {
                prop_assert!(map.iter().any(|r| (r.kind == U || r.kind == L)
                    && r.base <= page && page + K4 <= r.end()));
            }
        }
    }

    /// Any place and any kernel PML4: the lower half maps exactly the
    /// identity 2 MiB, the upper half is the kernel's.
    #[test]
    fn tables_for_any_place(
        page in 1u64..=0x9C,
        kernel in prop::collection::vec(any::<u64>(), ENTRIES),
        virt in prop_oneof![0u64..0x40_0000, 0u64..(1 << 47), any::<u64>()],
    ) {
        let t = Trampoline::new(page << 12).unwrap();
        let kernel: Table = kernel.try_into().unwrap();
        let tb = tables(t, &kernel);
        let virt = ((virt << 16) as i64 >> 16) as u64; // canonical
        let w = walk(t, &tb, &kernel, virt);
        match virt {
            0..0x20_0000 => {
                let identity = matches!(w, Walk::Leaf { phys, .. } if phys == virt);
                prop_assert!(identity, "{:#x} maps to {:?}", virt, w);
            }
            0x20_0000..0x8000_0000_0000 => prop_assert_eq!(w, Walk::Unmapped),
            _ => prop_assert_eq!(w, Walk::Kernel(kernel[vspace::index(virt, 3)])),
        }
    }

    /// Whatever the place, code and values, the data block reads back as
    /// written and the code survives.
    #[test]
    fn data_block_round_trips(
        page_no in 1u64..=0x9C,
        mut bytes in prop::collection::vec(any::<u8>(), 8..CODE_MAX),
        protected in any::<prop::sample::Index>(),
        long in any::<prop::sample::Index>(),
        start in (
            any::<u64>(),
            kernel_addr(),
            any::<u64>(),
            kernel_addr(),
            kernel_addr(),
        ),
    ) {
        let t = Trampoline::new(page_no << 12).unwrap();
        let (protected, long) = (protected.index(bytes.len()), long.index(bytes.len()));
        // A direct jump right at the start: EA, then its operand.
        bytes[0] = FAR_JMP;
        let code = Code {
            bytes: &bytes,
            protected,
            long,
            protected_jump: Some(1),
            long_jump: None,
        };
        let start = ApStart {
            kernel_pml4: start.0 & ADDR_4K,
            entry: start.1,
            core: start.2,
            apic_id: start.2 as u32 ^ 0x5A5A_5A5A,
            stack_top: start.3 & !15,
            per_core: start.4,
        };
        let mut page = [0xFF; 4096];
        t.fill_page(&mut page, &code, &start).unwrap();
        let d = DataBlock::read(&page);
        let base = t.base() as u32;
        prop_assert_eq!(d.start, start);
        prop_assert_eq!((d.started, d.ready, d.failed), (0, 0, 0));
        prop_assert_eq!(d.gdt, GDT_VALUE);
        prop_assert_eq!((d.gdtr_limit, d.gdtr_base), (31, base + DATA as u32));
        prop_assert_eq!(d.far32, (base + protected as u32, CODE32_SELECTOR));
        prop_assert_eq!(d.far64, (base + long as u32, CODE64_SELECTOR));
        prop_assert_eq!(d.trampoline_pml4, t.pml4());
        prop_assert_eq!(&page[1..7], &d.far32.0.to_le_bytes().iter()
            .chain(&CODE32_SELECTOR.to_le_bytes()).copied().collect::<Vec<u8>>()[..]);
        prop_assert_eq!(&page[7..bytes.len()], &bytes[7..]);
        prop_assert!(page[bytes.len()..DATA].iter().all(|&b| b == 0));
        prop_assert!(page[DATA_END..].iter().all(|&b| b == 0));
    }
}
