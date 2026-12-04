//! The kernel's GDTs and TSSs, the per-CPU areas and the stacks, one of
//! each for every core from M11, and step 3 of the M3 boot sequence (`docs/design.md`, "Rings and segments", "Descriptor tables and
//! MSRs", "The per-CPU area and `swapgs`"), which also loads the IDT built
//! by [`super::idt`] and, from M5, writes the syscall MSRs
//! ([`super::entry::init`]) and the x87 and SSE control state
//! ([`super::fpu::init`]).
//!
//! The descriptor values come from `l4core::trap`, which tests them on the
//! host; this module places the tables, loads them and sets the registers
//! that go with them.

use core::arch::asm;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};

use l4core::smp::MAX_CORES;
use l4core::trap::{self, StackLayout, Tss};
use l4core::vspace::{GUARD_PAGES, GUARDS_PER_CORE};

use super::{StaticCell, cpu, entry, fpu, idt, smp};

/// `IA32_GS_BASE`: the GS base in ring 0, which points at [`PerCpu`].
const IA32_GS_BASE: u32 = 0xC000_0101;
/// CR4.MCE: a machine check raises `#MC` instead of shutting the core down.
const CR4_MCE: u64 = 1 << 6;
/// DR7's reset value: no breakpoint enabled, so the only ring-0 `#DB` is a
/// single step (`docs/design.md`, "NMI, double fault, machine check and
/// debug").
const DR7_RESET: u64 = 0x400;
/// The size of the kernel stack and of each IST stack, as `kernel/linker.ld`
/// reserves them.
const KERNEL_STACK_SIZE: u64 = 64 * 1024;
pub const IST_STACK_SIZE: u64 = 8 * 1024;
/// The guard page the linker script leaves below each stack.
const GUARD_SIZE: u64 = 4096;

/// One core's stack set, as `kernel/linker.ld` lays it out (M11): a guard
/// page, the kernel stack, then four times a guard page and an IST stack.
pub const STACK_SET: u64 = GUARD_SIZE + KERNEL_STACK_SIZE + 4 * (GUARD_SIZE + IST_STACK_SIZE);

// SAFETY: `kernel/linker.ld` defines each of these symbols. Only their
// addresses are used; nothing reads or writes them as `u8`s.
#[allow(non_upper_case_globals)]
unsafe extern "C" {
    safe static __stacks_start: u8;
    safe static __stacks_end: u8;
    safe static __kernel_stack_top: u8;
}

/// Where core `core`'s stack set starts: its kernel stack's guard page.
fn stack_set(core: usize) -> u64 {
    assert!(core < MAX_CORES, "core {core}");
    &raw const __stacks_start as u64 + core as u64 * STACK_SET
}

/// The guard pages of every core's stack set, core by core: below the
/// kernel stack, then below IST1 to IST4 (`l4core::vspace::KernelLayout`'s
/// `guards`).
pub fn guard_pages() -> [u64; GUARD_PAGES] {
    let mut guards = [0; GUARD_PAGES];
    for (core, set) in guards.chunks_mut(GUARDS_PER_CORE).enumerate() {
        let s = stack_layout_of(core);
        set[0] = s.kernel.start - GUARD_SIZE;
        for (g, ist) in set[1..].iter_mut().zip(&s.ist) {
            *g = ist.start - GUARD_SIZE;
        }
    }
    guards
}

/// The top of this core's kernel stack: RSP0, and where the idle loop
/// runs.
pub fn kernel_stack_top() -> u64 {
    stack_layout_of(smp::core()).kernel.end
}

/// Where this core's kernel stack and four IST stacks lie. Found from RSP,
/// which is on one of them on every kernel path, so that the IST handlers
/// and the panic path can call it whatever GS holds.
pub fn stack_layout() -> StackLayout {
    stack_layout_of(core_by_stack())
}

/// This core's number found from RSP, for the paths that may run with the
/// user's GS: the IST handlers and the panic path (M11). 0 off every stack
/// set, which only the loader's stack before `_start` switches is.
pub fn core_by_stack() -> usize {
    core_of_stack(rsp()).unwrap_or(0)
}

/// Where core `core`'s kernel stack and four IST stacks lie.
pub fn stack_layout_of(core: usize) -> StackLayout {
    let kernel = stack_set(core) + GUARD_SIZE;
    let mut ist = [0..0, 0..0, 0..0, 0..0];
    let mut below = kernel + KERNEL_STACK_SIZE;
    for r in &mut ist {
        *r = below + GUARD_SIZE..below + GUARD_SIZE + IST_STACK_SIZE;
        below = r.end;
    }
    StackLayout {
        kernel: kernel..kernel + KERNEL_STACK_SIZE,
        ist,
    }
}

/// The core whose stack set holds `addr`, if any.
pub fn core_of_stack(addr: u64) -> Option<usize> {
    let start = &raw const __stacks_start as u64;
    let core = addr.checked_sub(start)? / STACK_SET;
    (core < MAX_CORES as u64).then_some(core as usize)
}

/// RSP.
fn rsp() -> u64 {
    let v;
    // SAFETY: reading RSP has no side effects.
    unsafe { asm!("mov {}, rsp", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[repr(C, align(16))]
struct Gdt([u64; trap::GDT_ENTRIES]);

/// The TSS, aligned beyond `Tss`'s own 4 bytes.
#[repr(C, align(16))]
struct TssCell(Tss);

// The CPU reads these tables; it writes only the TSS descriptor's busy bit
// in the GDT (`ltr`), into the cell's `UnsafeCell`, and no Rust code reads
// the GDT after loading it. Each core has its own GDT, so its `ltr` marks
// only its own TSS descriptor busy, and its own TSS (M11).
static GDT: [StaticCell<Gdt>; MAX_CORES] = [const { StaticCell::new() }; MAX_CORES];
static TSS: [StaticCell<TssCell>; MAX_CORES] = [const { StaticCell::new() }; MAX_CORES];

/// The per-CPU area (`docs/design.md`, "The per-CPU area and `swapgs`"):
/// `IA32_GS_BASE` points at the core's own in ring 0. The entry stubs
/// reach it through GS (`syscall_entry` and `compat_entry` in
/// [`super::entry`]), and so does [`smp::core`]; other Rust code uses the
/// static. Each field is an atomic because those stubs write it.
#[repr(C)]
pub struct PerCpu {
    /// Its own address, so a stub can turn GS into a pointer (offset 0).
    this: AtomicU64,
    /// The top of the core's kernel stack (offset 8).
    kernel_stack_top: AtomicU64,
    /// The user's RSP, saved by `syscall_entry` (offset 16).
    user_rsp: AtomicU64,
    /// The core's number (offset 24, M11).
    core: AtomicU64,
}

/// `gs:[PER_CPU_KERNEL_STACK_TOP]` is the kernel stack top in ring 0.
pub const PER_CPU_KERNEL_STACK_TOP: usize = offset_of!(PerCpu, kernel_stack_top);
/// `gs:[PER_CPU_USER_RSP]` holds the user's RSP during `syscall_entry`.
pub const PER_CPU_USER_RSP: usize = offset_of!(PerCpu, user_rsp);
/// `gs:[PER_CPU_CORE]` is the core's number in ring 0.
pub const PER_CPU_CORE: usize = offset_of!(PerCpu, core);

const _: () = {
    assert!(offset_of!(PerCpu, this) == 0);
    assert!(PER_CPU_KERNEL_STACK_TOP == 8);
    assert!(PER_CPU_USER_RSP == 16);
    assert!(PER_CPU_CORE == 24);
};

static PER_CPU: [PerCpu; MAX_CORES] = [const {
    PerCpu {
        this: AtomicU64::new(0),
        kernel_stack_top: AtomicU64::new(0),
        user_rsp: AtomicU64::new(0),
        core: AtomicU64::new(0),
    }
}; MAX_CORES];

/// The operand of `lgdt` and `lidt`.
#[repr(C, packed(2))]
pub(super) struct DescriptorPointer {
    pub limit: u16,
    pub base: u64,
}

/// Step 3 of the M3 boot sequence (`docs/design.md`, "Boot sequence"), on
/// the BSP, core 0: [`init_core`] with the IDT [`idt::build`] makes, then
/// the syscall MSRs and the x87 and SSE control state (CR0, CR4, XCR0),
/// from M5. Runs once, with interrupts off. The firmware's GDT and IDT are
/// dead afterwards.
pub fn init() {
    check_stacks();
    init_core(0, idt::build());
    // M5: the way into ring 0 by `syscall`, ready before anything runs in
    // ring 3, and the x87 and SSE control state threads run with.
    entry::init();
    fpu::init();
}

/// Core `core`'s descriptor tables and per-CPU area (`docs/design.md`,
/// "Boot sequence", step 3, and from M11 "Per-core state"): builds its GDT
/// and TSS, then loads the GDT, its TSS and `idt` in that order, so no
/// table is loaded before it is complete and no gate names an IST before
/// the TSS is in place, and loads a null LDT; then sets CR4.MCE, points
/// `IA32_GS_BASE` at the core's per-CPU area and resets DR7. Once per core,
/// with interrupts off, on the core's own kernel stack.
pub fn init_core(core: usize, idt: &'static idt::Idt) {
    let stacks = stack_layout_of(core);
    let [ist1, ist2, ist3, ist4] = &stacks.ist;
    let tss = TSS[core].init(TssCell(Tss::new(
        stacks.kernel.end,
        [ist1.end, ist2.end, ist3.end, ist4.end],
    )));
    let gdt = GDT[core].init(Gdt(trap::gdt(tss as *const TssCell as u64)));

    load_gdt(gdt);
    // SAFETY: the GDT just loaded has the TSS descriptor at this selector,
    // describing the complete, static TSS. `ltr` marks it busy in this
    // core's GDT, which nothing reads.
    unsafe {
        asm!("ltr {:x}", in(reg) trap::TSS_SELECTOR, options(nostack, preserves_flags));
    }
    // SAFETY: a null selector leaves LDTR unusable, whatever the firmware
    // loaded, so no segment can come from an LDT and there is no 32-bit code
    // segment anywhere (`docs/design.md`, "Rings and segments"). Nothing the
    // kernel runs uses an LDT selector.
    unsafe {
        asm!("lldt {:x}", in(reg) 0u16, options(nostack, preserves_flags));
    }
    idt::load(idt);

    // The kernel reads GS only in the entry stubs and `smp::core`; it holds
    // nothing the firmware set.
    let area = &PER_CPU[core];
    let per_cpu = area as *const PerCpu as u64;
    area.this.store(per_cpu, Ordering::Relaxed);
    area.kernel_stack_top
        .store(stacks.kernel.end, Ordering::Relaxed);
    area.user_rsp.store(0, Ordering::Relaxed);
    area.core.store(core as u64, Ordering::Relaxed);
    // SAFETY: setting CR4.MCE changes no translation. A CPU without the
    // machine-check architecture would raise #GP here, which the IDT just
    // loaded reports. Writing IA32_GS_BASE changes only what GS-relative
    // accesses reach; only the entry stubs and `smp::core` make one, and
    // the area is complete.
    unsafe {
        cpu::write_cr4(cpu::read_cr4() | CR4_MCE);
        cpu::write_msr(IA32_GS_BASE, per_cpu);
    }
    // SAFETY: writing DR7's reset value disables every hardware breakpoint;
    // it touches no memory.
    unsafe {
        asm!("mov dr7, {}", in(reg) DR7_RESET, options(nomem, nostack, preserves_flags));
    }
}

/// Core `core`'s per-CPU area's address, which its `IA32_GS_BASE` holds
/// in ring 0 once [`init_core`] has run there.
pub fn per_cpu_of(core: usize) -> u64 {
    &PER_CPU[core] as *const PerCpu as u64
}

/// This core's per-CPU area's address, as `IA32_GS_BASE` holds it in ring
/// 0.
#[cfg(feature = "selftest")]
pub fn per_cpu() -> u64 {
    &PER_CPU[smp::core()] as *const PerCpu as u64
}

/// Panics unless the linker script laid the stacks out as this module and
/// the TSS assume: [`MAX_CORES`] sets of [`STACK_SET`] bytes, core 0's
/// kernel stack top where `_start` put RSP.
fn check_stacks() {
    let (start, end) = (
        &raw const __stacks_start as u64,
        &raw const __stacks_end as u64,
    );
    assert_eq!(end - start, MAX_CORES as u64 * STACK_SET, "stack sets");
    assert_eq!(
        &raw const __kernel_stack_top as u64,
        stack_layout_of(0).kernel.end,
        "core 0's kernel stack"
    );
}

/// Loads the GDT, reloads CS with a far return and the data segment
/// registers: SS, DS and ES with kernel data, FS and GS with the null
/// selector. Any selector the firmware left would otherwise name a slot of
/// this GDT the next time the CPU reloads it, as `iretq` reloads SS.
fn load_gdt(gdt: &'static Gdt) {
    // The limit covers the entries only, not `Gdt`'s alignment padding,
    // whose bytes are undefined: a selector past the last entry must fault.
    let pointer = DescriptorPointer {
        limit: (size_of::<[u64; trap::GDT_ENTRIES]>() - 1) as u16,
        base: gdt as *const Gdt as u64,
    };
    // SAFETY: the GDT is complete and static, and its kernel code and data
    // descriptors are what the loader's flat 64-bit segments were, so the
    // reloads change no address. FS and GS bases are not used by the kernel;
    // `init` writes IA32_GS_BASE afterwards. The pushes stay within the
    // kernel stack, which has no red zone on this target.
    unsafe {
        asm!(
            "lgdt [{pointer}]",
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov {tmp:e}, {ds}",
            "mov ss, {tmp:x}",
            "mov ds, {tmp:x}",
            "mov es, {tmp:x}",
            "xor {tmp:e}, {tmp:e}",
            "mov fs, {tmp:x}",
            "mov gs, {tmp:x}",
            pointer = in(reg) &pointer,
            cs = const trap::KERNEL_CS,
            ds = const trap::KERNEL_DS,
            tmp = out(reg) _,
        );
    }
}

/// Where the CPU finds the descriptor tables and the per-CPU area, as
/// virtual ranges read from its registers (`sgdt`, `sidt`, `IA32_GS_BASE`)
/// and, for the TSS, from the static its descriptor names: for
/// `test=bootinfo`, which checks that no untyped covers them.
#[cfg(feature = "selftest")]
pub fn tables_in_use() -> [(&'static str, core::ops::Range<u64>); 4] {
    let mut gdtr = DescriptorPointer { limit: 0, base: 0 };
    let mut idtr = DescriptorPointer { limit: 0, base: 0 };
    // SAFETY: `sgdt` and `sidt` store the 10-byte register image into their
    // operand, which is exactly a `DescriptorPointer` on this stack frame.
    unsafe {
        asm!("sgdt [{}]", in(reg) &raw mut gdtr, options(nostack, preserves_flags));
        asm!("sidt [{}]", in(reg) &raw mut idtr, options(nostack, preserves_flags));
    }
    let range = |p: &DescriptorPointer| {
        let (base, limit) = (p.base, p.limit);
        base..base + u64::from(limit) + 1
    };
    let tss = TSS[smp::core()]
        .get()
        .map_or(0, |t| t as *const TssCell as u64);
    let per_cpu = cpu::read_msr(IA32_GS_BASE);
    [
        ("the GDT", range(&gdtr)),
        ("the IDT", range(&idtr)),
        ("the TSS", tss..tss + size_of::<TssCell>() as u64),
        (
            "the per-CPU area",
            per_cpu..per_cpu + size_of::<PerCpu>() as u64,
        ),
    ]
}
