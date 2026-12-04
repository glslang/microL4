//! The AP start-up trampoline's four pages (`docs/design.md`, "Start-up",
//! steps 1 and 2; ADR 0030).
//!
//! Boot step 11 takes four consecutive free 4 KiB pages below `0xA0000`
//! ([`find_pages`]) and fills them through the direct map:
//!
//! | Page | Offset | Holds |
//! | --- | --- | --- |
//! | 0 | `0x0000` | the code, then from [`DATA`] the data block ([`Trampoline::fill_page`]) |
//! | 1 | `0x1000` | the trampoline PML4: the kernel half copied, entry 0 to the PDPT |
//! | 2 | `0x2000` | the PDPT: entry 0 to the directory |
//! | 3 | `0x3000` | the page directory: entry 0 maps `[0, 2 MiB)` as one 2 MiB page |
//!
//! A start-up IPI whose vector is page 0's number ([`Trampoline::vector`])
//! starts an AP in real mode at page 0 with CS = `base >> 4` and IP = 0, so
//! in real mode an offset in page 0 is also its offset in the code segment.
//! The code loads the data block's GDT ([`GDTR`]), enters protected mode
//! through the far pointer at [`FAR32`] (or a patched direct jump), loads
//! CR3 with [`TRAMPOLINE_PML4`], enables long mode, far-jumps to 64-bit code
//! through [`FAR64`], and jumps through the copied kernel half to [`ENTRY`].
//! The AP entry then loads [`KERNEL_PML4`] and never uses the identity map
//! again.
//!
//! The data block is for one AP at a time, named by [`APIC_ID`]. An AP whose
//! local APIC ID differs, one that answered late say, never claims it: it
//! halts without writing anything. The one it names claims it by setting
//! [`STARTED`], then [`READY`] when its set-up is done, or [`FAILED`] if it
//! halts instead (it lacks a CPU feature, say), so the BSP stops waiting.
//!
//! Every field is at a fixed offset from the page's base: in real mode
//! `%cs:offset`, in protected and long mode `offset(%ebx)` or
//! `offset(%rbx)` with the base in a register (from `%cs << 4`), or base
//! plus offset through the direct map.
//!
//! Everything here is byte offsets and plain values: the kernel assembles
//! the code into `.rodata.trampoline`, knows its labels' offsets, and
//! writes what these functions compute (`kernel/src/arch/x86_64/smp.rs`).

use core::fmt;

use crate::apic;
use crate::handoff::{MemoryRegion, PHYS_MAP_BASE, RegionKind};
use crate::trap::{KERNEL_CODE, KERNEL_CS, KERNEL_DATA, KERNEL_DS};
use crate::vspace::{
    ACCESSED, ADDR_4K, DIRTY, ENTRIES, KERNEL_HALF, P, PAGE_4K, PS, RW, Span, Table, kernel_table,
};

/// The trampoline's pages.
pub const PAGES: u64 = 4;
/// Its bytes.
pub const SIZE: u64 = PAGES * PAGE_4K;
/// The lowest address it may use: page 0 holds the real-mode interrupt
/// table, and no kernel object lies at physical address 0.
pub const LOW: u64 = 0x1000;
/// One past the highest address it may use: a start-up IPI's vector is a
/// page number below `0xA0` ([`apic::STARTUP_LIMIT`]).
pub const HIGH: u64 = apic::STARTUP_LIMIT;

/// The trampoline PML4's offset from the base: page 1.
pub const PML4_OFFSET: u64 = 0x1000;
/// The PDPT's offset: page 2.
pub const PDPT_OFFSET: u64 = 0x2000;
/// The page directory's offset: page 3.
pub const DIRECTORY_OFFSET: u64 = 0x3000;

/// The directory's one leaf: `[0, 2 MiB)` at physical 0, present, writable,
/// executable (XD clear), supervisor-only, not global, write-back (PAT
/// index 0). Accessed and Dirty are preset, as in the kernel's own leaves.
pub const IDENTITY_PDE: u64 = P | RW | PS | ACCESSED | DIRTY;

// ---------------------------------------------------------------------------
// The data block, in page 0
// ---------------------------------------------------------------------------

/// The code area is `[0, DATA)` of page 0, and the data block starts here.
/// Every offset below is from the start of page 0, so in real mode it is
/// also the field's offset in the code segment.
pub const DATA: usize = 0xF00;
/// The longest code: everything below the data block.
pub const CODE_MAX: usize = DATA;

/// The GDT: [`GDT_ENTRIES`] descriptors, 8-byte aligned.
pub const GDT: usize = DATA;
/// The `lgdt` operand: the limit (`u16`), then the GDT's physical address
/// (`u32`, which `lgdtl` loads in full even in real mode).
pub const GDTR: usize = DATA + 0x20;
/// A far pointer (`m16:32`: a `u32` offset, then a `u16` selector) to the
/// 32-bit code, for `ljmpl *%cs:FAR32` in real mode.
pub const FAR32: usize = DATA + 0x28;
/// A far pointer to the 64-bit code, for `ljmpl *FAR64(base)` in protected
/// mode.
pub const FAR64: usize = DATA + 0x30;
/// The trampoline PML4's physical address (`u64`, below 1 MiB, so its low
/// `u32` is what the 32-bit code loads into CR3).
pub const TRAMPOLINE_PML4: usize = DATA + 0x38;
/// The kernel PML4's physical address (`u64`), which the AP entry loads.
pub const KERNEL_PML4: usize = DATA + 0x40;
/// The AP entry's virtual address (`u64`), in the kernel half.
pub const ENTRY: usize = DATA + 0x48;
/// The number the AP gets as a core (`u64`).
pub const CORE: usize = DATA + 0x50;
/// The local APIC ID of the AP this block is for (`u32`, the next 4 bytes
/// 0). The AP compares it with its own before it claims the block.
pub const APIC_ID: usize = DATA + 0x58;
/// The top of its kernel stack (`u64`, virtual).
pub const STACK_TOP: usize = DATA + 0x60;
/// Its per-core area (`u64`, virtual), which `IA32_GS_BASE` names.
pub const PER_CORE: usize = DATA + 0x68;
/// `started` (`u64`): 0 until the AP named by [`APIC_ID`] claims the block
/// by writing non-zero, once it runs on its own stack.
pub const STARTED: usize = DATA + 0x70;
/// `ready` (`u64`): 0 until that AP writes non-zero, once its per-core
/// set-up is done.
pub const READY: usize = DATA + 0x78;
/// `failed` (`u64`): 0 until that AP writes non-zero just before it halts
/// instead of becoming a core (a missing CPU feature, say), so the BSP
/// stops waiting for `ready`.
pub const FAILED: usize = DATA + 0x80;
/// One past the data block's last field; the rest of page 0 is zero.
pub const DATA_END: usize = DATA + 0x88;

/// Descriptors in the trampoline's GDT.
pub const GDT_ENTRIES: usize = 4;
/// The 64-bit code selector: the kernel's own [`KERNEL_CS`], with the same
/// descriptor, so the AP arrives in the kernel with the selector it uses.
pub const CODE64_SELECTOR: u16 = KERNEL_CS;
/// The flat data selector, for protected mode and after: the kernel's own
/// [`KERNEL_DS`], whose descriptor is also flat 32-bit data.
pub const DATA_SELECTOR: u16 = KERNEL_DS;
/// The 32-bit flat code selector, used only between real and long mode.
pub const CODE32_SELECTOR: u16 = 0x18;
/// Present, DPL 0, code execute/read accessed, base 0, limit 4 GiB, D = 1.
pub const CODE32: u64 = 0x00CF_9B00_0000_FFFF;
/// The trampoline's GDT: null, 64-bit kernel code, flat data, 32-bit code.
pub const GDT_VALUE: [u64; GDT_ENTRIES] = [0, KERNEL_CODE, KERNEL_DATA, CODE32];

const _: () = {
    assert!(DATA_END <= PAGE_4K as usize);
    assert!(GDT.is_multiple_of(8) && GDT + 8 * GDT_ENTRIES <= GDTR);
    assert!(CODE64_SELECTOR as usize / 8 == 1 && DATA_SELECTOR as usize / 8 == 2);
    assert!(CODE32_SELECTOR as usize / 8 == 3);
    assert!(SIZE <= HIGH - LOW);
};

// ---------------------------------------------------------------------------
// Finding the pages
// ---------------------------------------------------------------------------

/// Whether the 4 KiB page at `page` is free for the trampoline: inside a
/// `USABLE` or `LOADER` region, overlapped by no region of another kind (a
/// malformed map), and outside every span of `avoid`.
fn free(map: &[MemoryRegion], avoid: &[Span], page: u64) -> bool {
    let end = page + PAGE_4K;
    let overlaps = |start: u64, stop: u64| start < end && page < stop;
    let mut covered = false;
    for r in map.iter().filter(|r| r.len != 0) {
        if matches!(r.kind, RegionKind::USABLE | RegionKind::LOADER) {
            covered |= r.base <= page && end <= r.end();
        } else if overlaps(r.base, r.end()) {
            return false;
        }
    }
    covered && !avoid.iter().any(|s| overlaps(s.start, s.end))
}

/// The trampoline's place (`docs/design.md`, "Start-up", step 1): the first
/// four consecutive 4 KiB pages in `[0x1000, 0xA0000)` that `map` gives as
/// `USABLE` or `LOADER`, free after `ExitBootServices` and the boot steps
/// before 11, and that touch no span of `avoid`. The kernel passes its
/// image, which is `LOADER` memory too; nothing else live is below 1 MiB.
/// `None` if there are none; the kernel then runs on the BSP alone.
///
/// `map` need not be sorted. The pages of a run may come from neighbouring
/// regions, a `USABLE` one and a `LOADER` one say, but a page that any
/// other kind of region overlaps is never used.
pub fn find_pages(map: &[MemoryRegion], avoid: &[Span]) -> Option<Trampoline> {
    let mut start = LOW;
    let mut page = LOW;
    while page < HIGH {
        if !free(map, avoid, page) {
            start = page + PAGE_4K;
        } else if page + PAGE_4K - start == SIZE {
            return Trampoline::new(start);
        }
        page += PAGE_4K;
    }
    None
}

// ---------------------------------------------------------------------------
// The trampoline
// ---------------------------------------------------------------------------

/// Why [`Trampoline::fill_page`] or [`Trampoline::patch_far_jump`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The code is longer than [`CODE_MAX`].
    CodeTooLong { len: usize },
    /// A label is not inside the code.
    Label { offset: usize },
    /// A far jump's 6-byte operand is not inside the code, or the byte
    /// before it is not [`FAR_JMP`].
    FarJump { operand: usize },
    /// The kernel PML4 is not a 4 KiB-aligned physical address below
    /// 2^52.
    KernelPml4(u64),
    /// The entry, the stack top or the per-core area is not in the kernel
    /// half, or the stack top is not 16-byte aligned.
    Address { field: &'static str, value: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::CodeTooLong { len } => {
                write!(f, "trampoline code of {len} bytes; at most {CODE_MAX} fit")
            }
            Self::Label { offset } => write!(f, "label at {offset:#x} outside the code"),
            Self::FarJump { operand } => {
                write!(f, "no far jump operand at {operand:#x} in the code")
            }
            Self::KernelPml4(a) => write!(f, "kernel PML4 at {a:#x} unusable"),
            Self::Address { field, value } => write!(f, "{field} {value:#x} unusable"),
        }
    }
}

/// The trampoline's code and its labels, as the kernel assembled it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code<'a> {
    /// The code, copied to the start of page 0; at most [`CODE_MAX`]
    /// bytes, its first byte the real-mode entry.
    pub bytes: &'a [u8],
    /// The offset of the first 32-bit instruction, where the far jump out
    /// of real mode lands; [`FAR32`] points there.
    pub protected: usize,
    /// The offset of the first 64-bit instruction, where the far jump out
    /// of compatibility mode lands; [`FAR64`] points there.
    pub long: usize,
    /// The offset of the `ptr16:32` operand of a direct far jump to
    /// `protected` (`66 EA` in 16-bit code), to patch; `None` if the code
    /// jumps through [`FAR32`] instead.
    pub protected_jump: Option<usize>,
    /// The same for the direct far jump to `long` (`EA` in 32-bit code).
    pub long_jump: Option<usize>,
}

/// What one AP needs from the data block, besides what the trampoline's
/// place fixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApStart {
    /// The kernel PML4's physical address.
    pub kernel_pml4: u64,
    /// The AP entry's virtual address.
    pub entry: u64,
    /// The core number the AP gets.
    pub core: u64,
    /// The local APIC ID of the AP the block is for: the MADT's
    /// (`crate::acpi::Processor::apic_id`).
    pub apic_id: u32,
    /// The top of its kernel stack.
    pub stack_top: u64,
    /// Its per-core area.
    pub per_core: u64,
}

impl ApStart {
    fn check(&self) -> Result<(), Error> {
        let p = self.kernel_pml4;
        if p & !ADDR_4K != 0 {
            return Err(Error::KernelPml4(p));
        }
        for (field, value, align) in [
            ("entry", self.entry, 1),
            ("stack top", self.stack_top, 16),
            ("per-core area", self.per_core, 1),
        ] {
            if value < PHYS_MAP_BASE || !value.is_multiple_of(align) {
                return Err(Error::Address { field, value });
            }
        }
        Ok(())
    }
}

/// The data block as page 0 holds it, field by field; [`DataBlock::read`]
/// decodes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataBlock {
    pub gdt: [u64; GDT_ENTRIES],
    pub gdtr_limit: u16,
    pub gdtr_base: u32,
    /// `(offset, selector)`.
    pub far32: (u32, u16),
    pub far64: (u32, u16),
    pub trampoline_pml4: u64,
    pub start: ApStart,
    pub started: u64,
    pub ready: u64,
    pub failed: u64,
}

fn get<const N: usize>(page: &[u8; 4096], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&page[at..at + N]);
    out
}

fn get_u64(page: &[u8; 4096], at: usize) -> u64 {
    u64::from_le_bytes(get(page, at))
}

fn put(page: &mut [u8; 4096], at: usize, bytes: &[u8]) {
    page[at..at + bytes.len()].copy_from_slice(bytes);
}

/// The opcode of `jmp ptr16:32`, a direct far jump, in 16-bit code after
/// an operand-size prefix and in 32-bit code alone.
pub const FAR_JMP: u8 = 0xEA;

/// Whether `code` has a direct far jump's 6-byte operand at `operand`:
/// inside `code`, right after a [`FAR_JMP`] opcode.
fn far_jump_at(code: &[u8], operand: usize) -> bool {
    operand >= 1
        && operand.checked_add(6).is_some_and(|end| end <= code.len())
        && code[operand - 1] == FAR_JMP
}

impl DataBlock {
    /// The data block in `page`, page 0 of a trampoline.
    pub fn read(page: &[u8; 4096]) -> DataBlock {
        let far = |at| {
            (
                u32::from_le_bytes(get(page, at)),
                u16::from_le_bytes(get(page, at + 4)),
            )
        };
        DataBlock {
            gdt: core::array::from_fn(|i| get_u64(page, GDT + 8 * i)),
            gdtr_limit: u16::from_le_bytes(get(page, GDTR)),
            gdtr_base: u32::from_le_bytes(get(page, GDTR + 2)),
            far32: far(FAR32),
            far64: far(FAR64),
            trampoline_pml4: get_u64(page, TRAMPOLINE_PML4),
            start: ApStart {
                kernel_pml4: get_u64(page, KERNEL_PML4),
                entry: get_u64(page, ENTRY),
                core: get_u64(page, CORE),
                apic_id: u32::from_le_bytes(get(page, APIC_ID)),
                stack_top: get_u64(page, STACK_TOP),
                per_core: get_u64(page, PER_CORE),
            },
            started: get_u64(page, STARTED),
            ready: get_u64(page, READY),
            failed: get_u64(page, FAILED),
        }
    }
}

/// A trampoline's place: a 4 KiB-aligned base with all four pages in
/// `[LOW, HIGH)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trampoline {
    base: u64,
}

impl Trampoline {
    /// The trampoline at `base`, if it is 4 KiB-aligned and its four pages
    /// lie in `[LOW, HIGH)`.
    pub const fn new(base: u64) -> Option<Self> {
        if base.is_multiple_of(PAGE_4K) && base >= LOW && base <= HIGH - SIZE {
            Some(Self { base })
        } else {
            None
        }
    }

    /// Page 0's physical address, where the code starts.
    pub const fn base(self) -> u64 {
        self.base
    }

    /// The start-up IPI's vector: page 0's number.
    pub const fn vector(self) -> u8 {
        (self.base >> 12) as u8
    }

    /// The trampoline PML4's physical address.
    pub const fn pml4(self) -> u64 {
        self.base + PML4_OFFSET
    }

    /// The PDPT's physical address.
    pub const fn pdpt(self) -> u64 {
        self.base + PDPT_OFFSET
    }

    /// The page directory's physical address.
    pub const fn directory(self) -> u64 {
        self.base + DIRECTORY_OFFSET
    }

    /// The physical address of page 0's byte `offset`, a field of the data
    /// block for one; the kernel reaches it at `PHYS_MAP_BASE` plus this.
    pub const fn phys(self, offset: usize) -> u64 {
        self.base + offset as u64
    }

    /// Entry `i` of the trampoline PML4: entry 0 points to the PDPT,
    /// entries 256 to 511 are the kernel PML4's, and the rest are 0. Table
    /// entries are [`kernel_table`]'s: supervisor, present, writable,
    /// executable.
    pub fn pml4_entry(self, kernel_pml4: &Table, i: usize) -> u64 {
        match i {
            0 => kernel_table(self.pdpt()),
            i if KERNEL_HALF.contains(&i) => kernel_pml4[i],
            _ => 0,
        }
    }

    /// Entry `i` of the PDPT: entry 0 points to the directory; the rest are
    /// 0.
    pub const fn pdpt_entry(self, i: usize) -> u64 {
        if i == 0 {
            kernel_table(self.directory())
        } else {
            0
        }
    }

    /// Entry `i` of the page directory: entry 0 is [`IDENTITY_PDE`]; the
    /// rest are 0.
    pub const fn directory_entry(i: usize) -> u64 {
        if i == 0 { IDENTITY_PDE } else { 0 }
    }

    /// Fills pages 1 to 3, every entry, from the entry functions, given the
    /// kernel PML4 once the kernel half is final (after boot step 8).
    pub fn fill_tables(
        self,
        kernel_pml4: &Table,
        pml4: &mut Table,
        pdpt: &mut Table,
        directory: &mut Table,
    ) {
        for i in 0..ENTRIES {
            pml4[i] = self.pml4_entry(kernel_pml4, i);
            pdpt[i] = self.pdpt_entry(i);
            directory[i] = Self::directory_entry(i);
        }
    }

    /// Writes the far pointer `ptr16:32` to page-0 offset `target` with
    /// `selector` at `page[at..at + 6]`: the target's physical address as a
    /// `u32`, then the selector. The same 6 bytes are a direct far jump's
    /// operand and an indirect one's `m16:32`.
    fn write_far(self, page: &mut [u8; 4096], at: usize, target: usize, selector: u16) {
        // Below 0xA0000 + 4 KiB, so the address fits.
        put(page, at, &(self.phys(target) as u32).to_le_bytes());
        put(page, at + 4, &selector.to_le_bytes());
    }

    /// Patches a direct far jump in the code already in `page`: the
    /// `ptr16:32` operand at `operand` gets `target`'s physical address and
    /// `selector`. Refuses unless the operand lies inside `[0, code_len)`
    /// right after a [`FAR_JMP`] opcode, and `target` inside the code.
    pub fn patch_far_jump(
        self,
        page: &mut [u8; 4096],
        code_len: usize,
        operand: usize,
        target: usize,
        selector: u16,
    ) -> Result<(), Error> {
        let code_len = code_len.min(CODE_MAX);
        if !far_jump_at(&page[..code_len], operand) {
            return Err(Error::FarJump { operand });
        }
        if target >= code_len {
            return Err(Error::Label { offset: target });
        }
        self.write_far(page, operand, target, selector);
        Ok(())
    }

    /// Fills page 0 for one AP (`docs/design.md`, "Start-up", steps 2 and
    /// 3.1): the code at offset 0 with its direct far jumps patched, zeros
    /// up to [`DATA`], the data block, and zeros after it. `started`,
    /// `ready` and `failed` are 0. Checks everything before it writes
    /// anything, so on an error `page` is unchanged.
    pub fn fill_page(
        self,
        page: &mut [u8; 4096],
        code: &Code<'_>,
        start: &ApStart,
    ) -> Result<(), Error> {
        let len = code.bytes.len();
        if len > CODE_MAX {
            return Err(Error::CodeTooLong { len });
        }
        for offset in [code.protected, code.long] {
            if offset >= len {
                return Err(Error::Label { offset });
            }
        }
        for operand in [code.protected_jump, code.long_jump].into_iter().flatten() {
            if !far_jump_at(code.bytes, operand) {
                return Err(Error::FarJump { operand });
            }
        }
        start.check()?;

        page.fill(0);
        put(page, 0, code.bytes);
        let jumps = [
            (code.protected_jump, code.protected, CODE32_SELECTOR),
            (code.long_jump, code.long, CODE64_SELECTOR),
        ];
        for (operand, target, selector) in jumps {
            if let Some(at) = operand {
                self.write_far(page, at, target, selector);
            }
        }
        for (i, d) in GDT_VALUE.iter().enumerate() {
            put(page, GDT + 8 * i, &d.to_le_bytes());
        }
        let limit = (8 * GDT_ENTRIES - 1) as u16;
        put(page, GDTR, &limit.to_le_bytes());
        put(page, GDTR + 2, &(self.phys(GDT) as u32).to_le_bytes());
        self.write_far(page, FAR32, code.protected, CODE32_SELECTOR);
        self.write_far(page, FAR64, code.long, CODE64_SELECTOR);
        for (at, value) in [
            (TRAMPOLINE_PML4, self.pml4()),
            (KERNEL_PML4, start.kernel_pml4),
            (ENTRY, start.entry),
            (CORE, start.core),
            (APIC_ID, u64::from(start.apic_id)),
            (STACK_TOP, start.stack_top),
            (PER_CORE, start.per_core),
        ] {
            put(page, at, &value.to_le_bytes());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
