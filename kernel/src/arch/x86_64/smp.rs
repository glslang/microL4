//! Multi-core (`docs/design.md`, "Multi-core (M11)"; ADR 0030): each
//! core's number, the cores the kernel runs on, and the big kernel lock.
//!
//! - [`core`] reads the core's number from its per-CPU area (`gs:[core]`),
//!   which every ring-0 path but the IST handlers holds in GS.
//! - The lock is a ticket lock, `next` and `serving`, that records its
//!   holder's core. Every kernel entry that may touch shared state takes it
//!   ([`lock`]) before any `Objects::begin` and releases it ([`unlock`]) as
//!   the last thing before the exit stub or the idle loop's `sti; hlt`. A
//!   preemption point also preempts while another core waits for it
//!   ([`contended`]).
//! - Reschedule IPIs the lock holder asked for go out at the release,
//!   before `serving` moves on.
//! - Remote calls ([`remote_call`]): the holder writes a request to the
//!   mailbox, sets each target's bit in `pending` and sends it the `0xF0`
//!   IPI, then waits. A target serves the request in the lock's spin loop
//!   or in the IPI's own entry ([`remote_call_entry`]), without the lock.
//!   For a `Stall`, each core records the entry from ring 3 it is in until
//!   it holds the lock ([`lock_from_user`]), so the stall can save the
//!   current thread from that entry's frame and give the entry up.
//! - Boot step 11 ([`start_cores`]) starts the APs through a trampoline in
//!   low memory; each enters [`ap_start`], sets itself up, and waits for
//!   [`go`].
//! - Ending the run ([`stop`]): the first core to panic, or to end the run
//!   outside QEMU, stops every other started core by NMI; a core that finds
//!   the run ending halts.

use core::arch::{asm, global_asm};
use core::ptr;
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence,
};

use l4core::apic as a;
use l4core::handoff::{MemoryRegion, PHYS_MAP_BASE};
use l4core::smp::{CoreMask, MAX_CORES, REMOTE_CALL_VECTOR, RESCHEDULE_VECTOR, RemoteCall};
use l4core::tcb::TcbRef;
use l4core::trampoline::{self, ApStart, Code};
use l4core::trap::TrapFrame;
use l4core::vspace::{Span, Table};

use super::{
    FACTS, acpi, apic, cpu, entry, fpu, gdt, hyperv, idt, objects, paging, phys_to_virt, timer,
};

/// This core's number, from its per-CPU area. Ring 0 with GS on the
/// per-CPU area, which is every path after an entry's `swapgs` and before
/// the exit's; not the IST handlers, which find their stacks from RSP
/// ([`gdt::stack_layout`]).
pub fn core() -> usize {
    let n: u64;
    // SAFETY: GS is the per-CPU area in ring 0 on every path that calls
    // this (`gdt::init_core` set `IA32_GS_BASE` before anything did); its
    // `core` field is an aligned word that only `init_core` writes.
    unsafe {
        asm!(
            "mov {}, qword ptr gs:[{core}]",
            out(reg) n,
            core = const gdt::PER_CPU_CORE,
            options(nostack, readonly, preserves_flags),
        );
    }
    n as usize
}

/// The number of cores the kernel runs on: 1 until boot step 11 has
/// started the APs (M11), then BootInfo's `cores`.
static CORES: AtomicUsize = AtomicUsize::new(1);

/// The cores the kernel runs on, numbered from 0, the BSP.
pub fn cores() -> usize {
    CORES.load(Ordering::Relaxed)
}

/// Each core's local APIC ID, for its IPIs: core 0's from boot step 5, an
/// AP's from step 11.
static APIC_IDS: [AtomicU8; MAX_CORES] = [const { AtomicU8::new(0) }; MAX_CORES];

/// Records the BSP's local APIC ID, core 0's, in boot step 5.
pub fn set_bsp_apic_id(id: u8) {
    APIC_IDS[0].store(id, Ordering::Relaxed);
}

/// Core `core`'s local APIC ID.
pub fn apic_id(core: usize) -> u8 {
    APIC_IDS[core].load(Ordering::Relaxed)
}

/// No core holds the lock.
const NO_HOLDER: usize = usize::MAX;

/// The big kernel lock (`docs/design.md`, "The big kernel lock"): a
/// ticket lock that serves cores in the order they arrive.
struct Lock {
    /// The next ticket to hand out.
    next: AtomicU32,
    /// The ticket that may hold the lock.
    serving: AtomicU32,
    /// The holder's core, or [`NO_HOLDER`]: for the debug checks.
    holder: AtomicUsize,
}

static LOCK: Lock = Lock {
    next: AtomicU32::new(0),
    serving: AtomicU32::new(0),
    holder: AtomicUsize::new(NO_HOLDER),
};

/// The cores the lock holder marked for a reschedule IPI
/// (`Scheduling::request_reschedule`), sent at the release. Only the
/// holder touches it.
static RESCHEDULE: AtomicU8 = AtomicU8::new(0);

/// Takes the lock, spinning until this core's ticket is served and serving
/// the holder's remote calls meanwhile: for an entry that has no ring-3
/// frame, which runs no thread (the idle loop's, and an AP's first). Use
/// [`lock_from_user`] for an entry from ring 3. Interrupts are off. Panics
/// in debug builds if this core holds it already.
pub fn lock() {
    let me = core();
    acquire(me);
    let stalled = ENTRIES[me].stalled.swap(false, Ordering::Relaxed);
    debug_assert!(!stalled, "core {me} was stalled with no thread current");
}

/// Takes the lock for an entry from ring 3 whose frame is `frame`, as
/// [`lock`] does, with the entry recorded meanwhile for a `Stall`
/// (`docs/design.md`, "Stall"): `give_up` for a system call or an
/// exception, which a stall that takes the current thread gives up.
/// Returns whether a stall took the current thread while this core waited:
/// its registers are then in its TCB, and the entry, which now holds the
/// lock, must not save its frame, only handle its interrupt if it is one,
/// and choose anew.
pub fn lock_from_user(frame: &TrapFrame, give_up: bool) -> bool {
    let me = core();
    let e = &ENTRIES[me];
    e.frame
        .store(frame as *const TrapFrame as u64, Ordering::Relaxed);
    e.give_up.store(give_up, Ordering::Relaxed);
    acquire(me);
    e.frame.store(0, Ordering::Relaxed);
    e.stalled.swap(false, Ordering::Relaxed)
}

/// The ticket lock's acquisition: one ticket, then the spin loop, which
/// serves every remote call the holders send this core meanwhile.
fn acquire(me: usize) {
    debug_assert_ne!(
        LOCK.holder.load(Ordering::Relaxed),
        me,
        "core {me} takes the kernel lock twice"
    );
    let ticket = LOCK.next.fetch_add(1, Ordering::Relaxed);
    while LOCK.serving.load(Ordering::Acquire) != ticket {
        if serve(me) {
            #[cfg(feature = "selftest")]
            count_served(me, SERVED_IN_SPIN);
        }
        core::hint::spin_loop();
    }
    LOCK.holder.store(me, Ordering::Relaxed);
}

/// Releases the lock this core holds, after sending the reschedule IPIs
/// the holder asked for: the last thing before the exit stub or the idle
/// loop. Panics in debug builds unless this core holds it.
pub fn unlock() {
    debug_assert!(held(), "core {} releases a lock it does not hold", core());
    let marked = CoreMask::from_bits(RESCHEDULE.swap(0, Ordering::Relaxed));
    for k in marked.iter() {
        apic::send_fixed(apic_id(k), RESCHEDULE_VECTOR);
    }
    LOCK.holder.store(NO_HOLDER, Ordering::Relaxed);
    let serving = LOCK.serving.load(Ordering::Relaxed);
    LOCK.serving
        .store(serving.wrapping_add(1), Ordering::Release);
}

/// Whether this core holds the lock.
pub fn held() -> bool {
    LOCK.holder.load(Ordering::Relaxed) == core()
}

/// The lock holder's core, for a core serving its remote call: the
/// holder waits meanwhile, so the value cannot change.
pub fn holder() -> usize {
    LOCK.holder.load(Ordering::Relaxed)
}

/// Whether another core waits for the lock: `next - serving > 1`, which
/// makes a preemption point preempt (`docs/design.md`, "The big kernel
/// lock").
pub fn contended() -> bool {
    let next = LOCK.next.load(Ordering::Relaxed);
    let serving = LOCK.serving.load(Ordering::Relaxed);
    next.wrapping_sub(serving) > 1
}

/// Marks core `core`, another core, for a reschedule IPI at the release.
/// The lock holder only.
pub fn request_reschedule(core: usize) {
    debug_assert!(held() && core != self::core() && core < cores());
    let mut marked = CoreMask::from_bits(RESCHEDULE.load(Ordering::Relaxed));
    marked.set(core);
    RESCHEDULE.store(marked.bits(), Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// Remote calls
// ---------------------------------------------------------------------------

/// The shared mailbox (`docs/design.md`, "Remote calls"): the request's
/// two words, [`RemoteCall::encode`]'s, which the holder writes before it
/// publishes them with [`PENDING`].
static MAILBOX: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// The cores yet to serve the request in [`MAILBOX`]: the holder sets
/// their bits with a release store, each target clears its own with a
/// release read-modify-write once it has served the request, and the
/// holder waits, with acquire loads, until it reads 0.
static PENDING: AtomicU8 = AtomicU8::new(0);

/// What a core's entry from ring 3 is doing until it holds the lock, for a
/// `Stall` it serves meanwhile (`docs/design.md`, "Per-core state" and
/// "Stall"). Only its own core touches it: the core records an entry and
/// serves the calls itself.
struct Entry {
    /// The frame of the entry from ring 3 this core is in, while it waits
    /// for the lock or serves a remote call from the `0xF0` entry; 0 for
    /// none (the idle loop's entry, an AP's first lock).
    frame: AtomicU64,
    /// Whether that entry is a system call's or an exception's, which a
    /// stall gives up; an interrupt's is kept.
    give_up: AtomicBool,
    /// A stall took this core's current thread; cleared once the entry
    /// holds the lock, which then chooses anew.
    stalled: AtomicBool,
    /// Whether this core is serving a remote call now: `Objects` may then
    /// be used for what the call names.
    serving: AtomicBool,
}

static ENTRIES: [Entry; MAX_CORES] = [const {
    Entry {
        frame: AtomicU64::new(0),
        give_up: AtomicBool::new(false),
        stalled: AtomicBool::new(false),
        serving: AtomicBool::new(false),
    }
}; MAX_CORES];

/// How long the holder waits for a remote call before a debug build
/// panics: ten seconds, so a host that deschedules a virtual processor
/// for a while does not panic the guest, well inside a boot's 60.
const REMOTE_CALL_LIMIT_US: u64 = 10_000_000;

/// Sends `call` to `targets`, other cores that run, and waits until each
/// has served it (`docs/design.md`, "Remote calls"). The lock holder only,
/// one call at a time; nothing when `targets` is empty. Debug builds panic
/// after [`REMOTE_CALL_LIMIT_US`] of waiting, naming the cores that did not
/// answer.
pub fn remote_call(call: RemoteCall, targets: CoreMask) {
    if targets.is_empty() {
        return;
    }
    let me = core();
    debug_assert!(held(), "core {me} sends {call} without the lock");
    debug_assert!(
        !targets.contains(me) && targets.iter().all(|k| k < cores()),
        "core {me} sends {call} to cores {targets}"
    );
    debug_assert_eq!(
        PENDING.load(Ordering::Relaxed),
        0,
        "a remote call under way"
    );
    let [kind, arg] = call.encode();
    MAILBOX[0].store(kind, Ordering::Relaxed);
    MAILBOX[1].store(arg, Ordering::Relaxed);
    PENDING.store(targets.bits(), Ordering::Release);
    for k in targets.iter() {
        apic::send_fixed(apic_id(k), REMOTE_CALL_VECTOR);
    }
    let (start, limit) = (cpu::rdtsc(), tsc_ticks(REMOTE_CALL_LIMIT_US));
    loop {
        let left = PENDING.load(Ordering::Acquire);
        if left == 0 {
            return;
        }
        if cfg!(debug_assertions) && cpu::rdtsc().wrapping_sub(start) > limit {
            panic!(
                "smp: core {me}: cores {} did not serve \"{call}\" in ten seconds",
                CoreMask::from_bits(left)
            );
        }
        core::hint::spin_loop();
    }
}

/// Serves the request in the mailbox if this core's bit is set in
/// [`PENDING`], with the holder's authority over what it names, then
/// clears the bit; whether there was one. Called by the lock's spin loop
/// and the `0xF0` entry.
fn serve(me: usize) -> bool {
    let bit = CoreMask::single(me).bits();
    if PENDING.load(Ordering::Acquire) & bit == 0 {
        return false;
    }
    let words = [
        MAILBOX[0].load(Ordering::Relaxed),
        MAILBOX[1].load(Ordering::Relaxed),
    ];
    let e = &ENTRIES[me];
    e.serving.store(true, Ordering::Relaxed);
    match RemoteCall::decode(words) {
        Some(RemoteCall::Flush(f)) => paging::apply_here(f),
        Some(RemoteCall::Unload(pml4)) => paging::unload(pml4),
        Some(RemoteCall::Stall(t)) => {
            let t = TcbRef::new(t).expect("a Stall names a TCB");
            let frame = e.frame.load(Ordering::Relaxed) as *const TrapFrame;
            // SAFETY: a non-zero `frame` is the frame of the entry from
            // ring 3 this core is in (`lock_from_user` or
            // `remote_call_entry` recorded it), which lies on this core's
            // kernel stack or IST4 below the frames of the code running
            // now, was pushed whole before it was recorded, and is not
            // written while the entry waits; the record is cleared before
            // the entry goes on.
            let frame = unsafe { frame.as_ref() };
            let entry = frame.map(|f| (f, e.give_up.load(Ordering::Relaxed)));
            if objects::serve_stall(t, entry) {
                e.stalled.store(true, Ordering::Relaxed);
            }
        }
        Some(RemoteCall::Sint(action)) => {
            debug_assert_eq!(me, 0, "a SINT write served off core 0");
            hyperv::sint_action(action);
        }
        None => panic!("smp: core {me}: a remote call {words:#x?} that names nothing"),
    }
    e.serving.store(false, Ordering::Relaxed);
    PENDING.fetch_and(!bit, Ordering::Release);
    true
}

/// Whether this core is serving the holder's remote call, so that
/// `Objects` may act for the holder on what the call names.
pub fn serving() -> bool {
    ENTRIES[core()].serving.load(Ordering::Relaxed)
}

/// The remote-call IPI's entry (`0xF0`), from ring 3 with its `frame` or
/// from the idle loop with `None`, before it takes a ticket: serves the
/// request, if the lock's spin loop has not already, and EOIs. Returns
/// whether a `Stall` took this core's current thread; if so, the entry
/// takes the lock ([`lock_from_user`]) and chooses anew. Otherwise it goes
/// back to ring 3 or the idle loop without the lock.
pub fn remote_call_entry(frame: Option<&TrapFrame>) -> bool {
    let me = core();
    let e = &ENTRIES[me];
    if let Some(f) = frame {
        e.frame
            .store(f as *const TrapFrame as u64, Ordering::Relaxed);
        e.give_up.store(false, Ordering::Relaxed);
    }
    let served = serve(me);
    #[cfg(feature = "selftest")]
    count_served(
        me,
        if served {
            SERVED_IN_ENTRY
        } else {
            STALE_ENTRIES
        },
    );
    #[cfg(not(feature = "selftest"))]
    let _ = served;
    apic::eoi();
    e.frame.store(0, Ordering::Relaxed);
    e.stalled.load(Ordering::Relaxed)
}

/// For `test=smp`, each core's remote calls served in the lock's spin
/// loop and in the `0xF0` entry, and its `0xF0` entries that found the call
/// served already.
#[cfg(feature = "selftest")]
static SERVED: [[AtomicU64; 3]; MAX_CORES] =
    [const { [const { AtomicU64::new(0) }; 3] }; MAX_CORES];
#[cfg(feature = "selftest")]
const SERVED_IN_SPIN: usize = 0;
#[cfg(feature = "selftest")]
const SERVED_IN_ENTRY: usize = 1;
#[cfg(feature = "selftest")]
const STALE_ENTRIES: usize = 2;

#[cfg(feature = "selftest")]
fn count_served(me: usize, what: usize) {
    SERVED[me][what].fetch_add(1, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// Ending the run
// ---------------------------------------------------------------------------

/// The core that is ending the run, by a panic or by an exit outside QEMU,
/// or [`NO_HOLDER`] (`docs/design.md`, "Panics and the debug output").
static STOPPING: AtomicUsize = AtomicUsize::new(NO_HOLDER);

/// How a core stands when it starts to end the run.
pub enum Stop {
    /// It is the first: every other started core has been sent an NMI.
    First,
    /// It started already: a panic while it ended the run.
    Again,
    /// Another core is ending the run: halt at once, printing nothing.
    Elsewhere,
}

/// Starts to end the run on this core, found from RSP, so that a panic on
/// an IST stack, with the user's GS, finds it too. The first core to call
/// it sends each other started core an NMI, by its APIC ID, never by
/// shorthand, so no processor the kernel did not start gets one; the NMI
/// handler of each finds the run ending and halts.
pub fn stop() -> Stop {
    let me = gdt::core_by_stack();
    match STOPPING.compare_exchange(NO_HOLDER, me, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {
            for k in (0..cores()).filter(|&k| k != me) {
                apic::send_nmi(apic_id(k));
            }
            Stop::First
        }
        Err(c) if c == me => Stop::Again,
        Err(_) => Stop::Elsewhere,
    }
}

/// Whether the run is ending: for the print lock.
#[cfg(feature = "debug")]
pub fn stopping() -> bool {
    STOPPING.load(Ordering::Relaxed) != NO_HOLDER
}

/// Whether another core is ending the run, so that this one halts at once:
/// for the NMI handler, which an NMI from that core enters.
pub fn stopped_elsewhere() -> bool {
    let c = STOPPING.load(Ordering::Acquire);
    c != NO_HOLDER && c != gdt::core_by_stack()
}

// ---------------------------------------------------------------------------
// Boot step 11: starting the APs
// ---------------------------------------------------------------------------

// The AP trampoline (`docs/design.md`, "Start-up", step 4;
// `l4core::trampoline`), assembled as data into `.rodata.trampoline`: it is
// only ever executed at its copy in low memory, page 0 of the trampoline,
// so the release kernel's disassembly check, which reads only executable
// sections, never decodes its 16-bit code as 64-bit. It starts in real mode
// at CS = base >> 4, IP = 0, and reaches every data-block field at its
// offset from the page: through DS = CS in real mode, through EBX = base in
// protected and long mode. Both mode switches jump through the data
// block's far pointers (`FAR32`, `FAR64`), so nothing in the code needs
// patching. It ends in 64-bit mode on the trampoline PML4, whose upper half
// is the kernel's, jumping to `ap_entry` with RDI = base.
global_asm!(
    ".pushsection .rodata.trampoline, \"a\", @progbits",
    ".balign 16",
    ".global ap_trampoline, ap_trampoline_protected, ap_trampoline_long, ap_trampoline_end",
    ".code16",
    "ap_trampoline:",
    "    cli",
    "    cld",
    "    movw %cs, %ax",
    "    movw %ax, %ds",
    "    xorl %ebx, %ebx",
    "    movw %ax, %bx",
    "    shll $4, %ebx",
    "    lgdtl {gdtr}",
    "    movl %cr0, %eax",
    "    orl $1, %eax",
    "    movl %eax, %cr0",
    "    ljmpl *{far32}",
    ".code32",
    "ap_trampoline_protected:",
    "    movw ${data}, %ax",
    "    movw %ax, %ds",
    "    movw %ax, %es",
    "    movw %ax, %ss",
    "    xorl %eax, %eax",
    "    movw %ax, %fs",
    "    movw %ax, %gs",
    "    movl %cr4, %eax",
    "    orl ${cr4_pae}, %eax",
    "    movl %eax, %cr4",
    "    movl {pml4}(%ebx), %eax",
    "    movl %eax, %cr3",
    "    movl ${efer}, %ecx",
    "    movl ${efer_value}, %eax",
    "    xorl %edx, %edx",
    "    wrmsr",
    "    movl ${cr0_value}, %eax",
    "    movl %eax, %cr0",
    "    ljmpl *{far64}(%ebx)",
    ".code64",
    "ap_trampoline_long:",
    "    movl %ebx, %ebx",
    "    movq {stack_top}(%rbx), %rsp",
    "    movq %rbx, %rdi",
    "    jmpq *{entry}(%rbx)",
    "ap_trampoline_end:",
    ".popsection",
    gdtr = const trampoline::GDTR,
    far32 = const trampoline::FAR32,
    data = const trampoline::DATA_SELECTOR,
    cr4_pae = const CR4_PAE,
    pml4 = const trampoline::TRAMPOLINE_PML4,
    efer = const cpu::IA32_EFER,
    efer_value = const EFER_LME | EFER_NXE,
    cr0_value = const AP_CR0,
    far64 = const trampoline::FAR64,
    stack_top = const trampoline::STACK_TOP,
    entry = const trampoline::ENTRY,
    options(att_syntax),
);

// The AP entry, in the kernel's text, where the trampoline jumps with RSP
// on the AP's kernel stack and RDI the trampoline's physical base: it loads
// the kernel PML4, which may lie anywhere in physical memory now that the
// load is 64-bit, and calls `ap_start` with the data block's address in
// the direct map. The identity map is never used again.
global_asm!(
    ".pushsection .text.ap_entry, \"ax\", @progbits",
    ".global ap_entry",
    "ap_entry:",
    "    mov rax, qword ptr [rdi + {kernel_pml4}]",
    "    mov cr3, rax",
    "    movabs rax, {phys_map_base}",
    "    add rdi, rax",
    "    xor ebp, ebp",
    "    call {ap_start}",
    "    ud2",
    ".popsection",
    kernel_pml4 = const trampoline::KERNEL_PML4,
    phys_map_base = const PHYS_MAP_BASE,
    ap_start = sym ap_start,
);

/// CR4.PAE, which long mode needs.
const CR4_PAE: u32 = 1 << 5;
/// EFER.LME and EFER.NXE: long mode, and the NX bit the kernel half uses.
const EFER_LME: u32 = 1 << 8;
const EFER_NXE: u32 = 1 << 11;
/// CR0 as the trampoline writes it whole: PE, ET, NE, WP and PG set; CD,
/// NW and everything else clear (`docs/design.md`, "Start-up", step 4).
/// `fpu::init_ap` sets MP later, as `fpu::init` does on the BSP.
const AP_CR0: u32 = 1 | 1 << 4 | 1 << 5 | 1 << 16 | 1 << 31;

// SAFETY: the `global_asm!` blocks above define each symbol: the first four
// as labels in read-only data, read here only as bytes to copy, never
// called or written; `ap_entry` as code, whose address the data block
// carries and which only the trampoline enters.
unsafe extern "C" {
    safe static ap_trampoline: u8;
    safe static ap_trampoline_protected: u8;
    safe static ap_trampoline_long: u8;
    safe static ap_trampoline_end: u8;
    fn ap_entry();
}

/// The trampoline's code as the kernel assembled it, with its labels'
/// offsets.
fn trampoline_code() -> Code<'static> {
    let start = &raw const ap_trampoline as usize;
    let at = |label: *const u8| label as usize - start;
    let len = at(&raw const ap_trampoline_end);
    // SAFETY: `ap_trampoline` to `ap_trampoline_end` is the trampoline's
    // code, assembled into read-only data in the kernel image, which is
    // mapped and never written.
    let bytes = unsafe { core::slice::from_raw_parts(start as *const u8, len) };
    Code {
        bytes,
        protected: at(&raw const ap_trampoline_protected),
        long: at(&raw const ap_trampoline_long),
        protected_jump: None,
        long_jump: None,
    }
}

/// Set just before boot step 10, or before the kernel self-test that
/// replaces it: each AP waits for it, then takes the lock and schedules.
static GO: AtomicBool = AtomicBool::new(false);

/// `test=smp-late` (M11): boot step 11 gives up on the first AP at once,
/// as if it never set `started`, and after its INIT sends it the STARTUP
/// IPI a real INIT may leave pending, so that it starts late.
#[cfg(feature = "selftest")]
static LATE_TEST: AtomicBool = AtomicBool::new(false);

/// APs that set `started` after the BSP gave up on them, and halted at
/// `go` (`ap_start`), for `test=smp-late`.
#[cfg(feature = "selftest")]
static LATE_HALTS: AtomicU64 = AtomicU64::new(0);

/// Makes boot step 11 start the first AP late, for `test=smp-late`.
/// Before [`start_cores`].
#[cfg(feature = "selftest")]
pub fn late_start_test() {
    LATE_TEST.store(true, Ordering::Relaxed);
}

/// Lets the APs run (`docs/design.md`, "Start-up", step 7). The BSP holds
/// the lock, so each AP waits for it until the BSP first idles or leaves
/// for ring 3.
pub fn go() {
    GO.store(true, Ordering::Release);
}

/// TSC ticks in `us` microseconds, by step 5's calibration; 0 before it.
pub fn tsc_ticks(us: u64) -> u64 {
    let hz = FACTS.get().map_or(0, |f| f.tsc_hz);
    (u128::from(hz) * u128::from(us) / 1_000_000) as u64
}

/// Spins for `us` microseconds by the TSC.
fn delay(us: u64) {
    let (start, ticks) = (cpu::rdtsc(), tsc_ticks(us));
    while cpu::rdtsc().wrapping_sub(start) < ticks {
        core::hint::spin_loop();
    }
}

/// Spins until `done` holds, for at most `us` microseconds by the TSC;
/// whether it held.
fn wait_for(us: u64, done: impl Fn() -> bool) -> bool {
    let (start, ticks) = (cpu::rdtsc(), tsc_ticks(us));
    loop {
        if done() {
            return true;
        }
        if cpu::rdtsc().wrapping_sub(start) >= ticks {
            return done();
        }
        core::hint::spin_loop();
    }
}

/// One of the data block's flags, `started`, `ready` or `failed`, at
/// virtual address `at`.
fn flag(at: u64) -> &'static AtomicU64 {
    // SAFETY: `at` is a field of the trampoline's page 0 in the direct map:
    // RAM below 1 MiB that boot step 11 owns (no untyped or boot region
    // lies there), 8-byte aligned, and reached by both cores only through
    // atomic accesses while an AP runs. The page lives as long as the
    // kernel; step 11 zeroes it only once no AP will touch it again.
    unsafe { AtomicU64::from_ptr(at as *mut u64) }
}

/// How one AP's start went.
enum Started {
    /// It set `ready`: a core.
    Ready,
    /// It never set `started`.
    Silent,
    /// It set `failed`: it lacks something the BSP has.
    Failed,
    /// It set `started` but neither `ready` nor `failed`.
    Stuck,
}

/// Boot step 11 (M11; `docs/design.md`, "Start-up"), after step 8 and
/// before step 10: starts every enabled MADT processor but the BSP, up to
/// [`MAX_CORES`] cores, through the trampoline in the first four free pages
/// below `0xA0000` that `map` gives and that touch no span of `avoid`.
/// Prints each and the total, zeroes the trampoline, and returns the
/// number of cores running, which is BootInfo's `cores`. The APs then wait
/// for [`go`].
pub fn start_cores(map: &[MemoryRegion], avoid: &[Span]) -> u32 {
    let bsp = apic_id(0);
    let madt = &acpi::platform().madt;
    let candidates = madt.aps(bsp).count();
    if candidates == 0 {
        kprintln!("smp: 1 core: the MADT lists no other processor");
        return 1;
    }
    let Some(t) = trampoline::find_pages(map, avoid) else {
        kprintln!(
            "smp: 1 core: no four free pages below {:#x} for the AP trampoline",
            trampoline::HIGH
        );
        return 1;
    };
    let (kernel_pml4, kernel_entries) = paging::kernel_pml4_for_aps();
    let table = |phys: u64| phys_to_virt(phys) as *mut Table;
    // SAFETY: pages 1 to 3 of the trampoline are RAM below 1 MiB, free
    // after ExitBootServices and the boot steps before this one, which no
    // untyped or boot region covers (`trampoline::find_pages` checked them
    // against the memory map and `avoid`); the direct map maps them RW.
    // Nothing else refers to them, and no AP runs yet.
    unsafe {
        t.fill_tables(
            kernel_entries,
            &mut *table(t.pml4()),
            &mut *table(t.pdpt()),
            &mut *table(t.directory()),
        );
    }
    let code = trampoline_code();
    kprintln!(
        "smp: trampoline at {:#x}, start-up vector {:#04x}, {} bytes of code; {candidates} processors to start",
        t.base(),
        t.vector(),
        code.bytes.len()
    );
    // Every other processor to wait-for-SIPI, wherever the firmware parked
    // it.
    apic::send_ipi(a::icr_init_others());
    delay(10_000);

    let field = |offset: usize| phys_to_virt(t.phys(offset));
    let mut cores = 1;
    // Whether a processor sent INIT may still run the trampoline: one that
    // never set `started` may yet start from a SIPI the INIT left pending,
    // and one that did may have begun on its core's tables.
    let mut late = false;
    for (i, p) in madt.aps(bsp).enumerate() {
        let start = ApStart {
            kernel_pml4,
            entry: ap_entry as *const () as u64,
            core: cores as u64,
            apic_id: u32::from(p.apic_id),
            stack_top: gdt::stack_layout_of(cores).kernel.end,
            per_core: gdt::per_cpu_of(cores),
        };
        let mut page = [0u8; 4096];
        if let Err(e) = t.fill_page(&mut page, &code, &start) {
            panic!("smp: the trampoline's page: {e}");
        }
        // SAFETY: page 0 of the trampoline, as for the tables above. No
        // AP runs it now: each earlier one set `ready` or `failed`, after
        // which it touches nothing of the page, or was sent INIT.
        unsafe {
            ptr::copy_nonoverlapping(page.as_ptr(), field(0) as *mut u8, page.len());
        }
        // The page is in memory before the start-up IPIs.
        fence(Ordering::SeqCst);
        let sipi = a::icr_startup(p.apic_id, t.base()).expect("the trampoline is below 0xa0000");
        // `test=smp-late`'s AP gets no STARTUP IPI before its INIT: the
        // INIT to all has parked it, so it runs the trampoline once, from
        // the one sent after its INIT below, and never claims a core's
        // tables twice.
        #[cfg(feature = "selftest")]
        let forced = i == 0 && LATE_TEST.load(Ordering::Relaxed);
        #[cfg(not(feature = "selftest"))]
        let forced = {
            let _ = i;
            false
        };
        if !forced {
            apic::send_ipi(sipi);
            delay(200);
            apic::send_ipi(sipi);
        }
        let set = |offset: usize| flag(field(offset)).load(Ordering::Acquire) != 0;
        let outcome = if forced || !wait_for(100_000, || set(trampoline::STARTED)) {
            Started::Silent
        } else if !wait_for(100_000, || {
            set(trampoline::READY) || set(trampoline::FAILED)
        }) {
            Started::Stuck
        } else if set(trampoline::READY) {
            Started::Ready
        } else {
            Started::Failed
        };
        match outcome {
            Started::Ready => {
                APIC_IDS[cores].store(p.apic_id, Ordering::Relaxed);
                kprintln!("smp: core {cores}: APIC ID {} ready", p.apic_id);
                cores += 1;
                continue;
            }
            Started::Silent if forced => kprintln!(
                "smp: test: APIC ID {} given up on at once: INIT, no core, and no more processors",
                p.apic_id
            ),
            Started::Silent => kprintln!(
                "smp: APIC ID {} did not start in 100 ms: INIT, no core, and no more processors",
                p.apic_id
            ),
            Started::Failed => kprintln!(
                "smp: APIC ID {} lacks what the BSP has (a CPU feature, XSAVE or an integrated local APIC): INIT, no core",
                p.apic_id
            ),
            Started::Stuck => kprintln!(
                "smp: APIC ID {} started but was not ready in 100 ms: INIT, no core, and no more processors",
                p.apic_id
            ),
        }
        apic::send_ipi(a::icr_init(p.apic_id));
        if forced {
            // The STARTUP IPI a real INIT may leave pending, once the INIT
            // has parked the AP in wait-for-SIPI.
            delay(10_000);
            apic::send_ipi(sipi);
            kprintln!(
                "smp: test: APIC ID {} sent a STARTUP IPI after its INIT",
                p.apic_id
            );
        }
        if matches!(outcome, Started::Silent | Started::Stuck) {
            // It may run the trampoline yet, with this block, or have
            // begun on core `cores`' tables: the number is not given
            // again, and the block stays its own. If it starts, it finds
            // its number past the cores at `go` and halts (`ap_start`).
            late = true;
            break;
        }
    }
    if !late {
        // SAFETY: as above: the four pages are the trampoline's, and no
        // AP touches them any more: each set `ready` or `failed`.
        unsafe { ptr::write_bytes(field(0) as *mut u8, 0, trampoline::SIZE as usize) };
    }
    CORES.store(cores, Ordering::Relaxed);
    kprintln!(
        "smp: {cores} cores running; the MADT lists {} enabled processors",
        madt.processors
    );
    cores as u32
}

/// An AP's way into the kernel (`docs/design.md`, "Start-up", step 5),
/// from `ap_entry` on its own kernel stack, on the kernel PML4, with
/// interrupts off; `block` is the data block's page in the direct map.
/// Claims the block if its local APIC ID is the one it names, sets itself
/// up as the core the block numbers, sets `ready` and waits for [`go`].
/// Prints nothing. Every check that can fail comes before the core's
/// per-core state is touched, so a failed AP's number goes to the next.
extern "C" fn ap_start(block: u64) -> ! {
    let field = |offset: usize| block + offset as u64;
    // SAFETY: the BSP wrote the data block before the start-up IPIs and
    // writes it again only after this AP set `ready` or `failed`, or was
    // sent INIT; the fields are aligned words in the direct map.
    let (core, want) = unsafe {
        (
            ptr::read_volatile(field(trampoline::CORE) as *const u64) as usize,
            ptr::read_volatile(field(trampoline::APIC_ID) as *const u32),
        )
    };
    apic::xapic_mode();
    if u32::from(apic::id()) != want || !(1..MAX_CORES).contains(&core) {
        // A processor that started late, or a block that is not its own.
        super::halt()
    }
    flag(field(trampoline::STARTED)).store(1, Ordering::Release);
    let failed = || -> ! {
        flag(field(trampoline::FAILED)).store(1, Ordering::Release);
        super::halt()
    };
    if cpu::cpuid_features().lacks().is_some() || !fpu::init_ap() || !apic::integrated() {
        failed()
    }
    gdt::init_core(core, idt::shared());
    entry::init_ap();
    paging::init_ap();
    hyperv::init_ap();
    apic::init_ap();
    timer::start_ap();
    flag(field(trampoline::READY)).store(1, Ordering::Release);
    // The block is the BSP's again.
    while !GO.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    if core >= cores() {
        // A processor that set `started` after the BSP gave up on it: its
        // number is no core's (`start_cores`).
        #[cfg(feature = "selftest")]
        LATE_HALTS.fetch_add(1, Ordering::Release);
        super::halt()
    }
    lock();
    // Its queues are empty: it idles.
    super::thread::exit_to_scheduled()
}

/// `test=smp` (M11): every processor the MADT lists started as a core,
/// every AP serves remote calls, and each AP takes timer ticks. Core 0
/// idles; on its fifth tick, holding the lock, it sends
/// [`SMP_TEST_CALLS`] remote calls to every AP, which serves the first
/// half in its `0xF0` entry while it idles, and the second in the lock's
/// spin loop, which a reschedule IPI has sent it to ([`smp_test_calls`]).
/// Then core 0 idles again while the APs tick; after 50 more of its own
/// ticks it checks each AP's count.
#[cfg(feature = "selftest")]
pub fn test_smp() -> ! {
    let n = cores();
    let expected = 1 + acpi::platform().madt.aps(apic_id(0)).count();
    kprintln!("smp: test: {n} cores, {expected} expected; core 0 idles while the others tick");
    if n != expected {
        kprintln!("TEST FAIL: {n} cores running, not {expected}");
        super::exit(super::ExitCode::Failure)
    }
    record_smp_test_start();
    super::irq::set_tick_hook(smp_test_tick);
    super::idle()
}

/// `test=smp-late` (M11; the red team's late AP): boot step 11 gave up on
/// the first AP at once, as on one that never set `started`, sent it INIT
/// and then a STARTUP IPI, as a pending one would start it late
/// ([`late_start_test`]). No processor got a number after it, so the
/// machine has one core; the late AP ran on its own block, found at `go`
/// that its number is past the cores, and halted. Core 0 checks that after
/// 50 of its ticks.
#[cfg(feature = "selftest")]
pub fn test_smp_late() -> ! {
    let n = cores();
    kprintln!("smp-late: {n} cores; the first AP was given up on, then started");
    if n != 1 {
        kprintln!("TEST FAIL: {n} cores running, not 1");
        super::exit(super::ExitCode::Failure)
    }
    SMP_TEST_START[0].store(super::irq::ticks(0), Ordering::Relaxed);
    super::irq::set_tick_hook(smp_late_tick);
    super::idle()
}

/// `test=smp-late`'s tick hook, on core 0.
#[cfg(feature = "selftest")]
fn smp_late_tick(n: u64) {
    const WAIT: u64 = 50;
    if n < SMP_TEST_START[0].load(Ordering::Relaxed) + WAIT {
        return;
    }
    let late = LATE_HALTS.load(Ordering::Acquire);
    kprintln!("smp-late: {late} late AP halted at go, its number past the cores");
    if late == 1 {
        kprintln!("TEST PASS");
        super::exit(super::ExitCode::Success)
    }
    kprintln!("TEST FAIL: {late} late APs halted, not 1");
    super::exit(super::ExitCode::Failure)
}

/// The remote calls `test=smp` sends every AP: half while it idles, half
/// while it waits for the lock.
#[cfg(feature = "selftest")]
const SMP_TEST_CALLS: u64 = 3000;

/// Each core's tick count when `test=smp`'s current phase started.
#[cfg(feature = "selftest")]
static SMP_TEST_START: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];

/// Whether `test=smp` has sent its remote calls.
#[cfg(feature = "selftest")]
static SMP_TEST_CALLED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "selftest")]
fn record_smp_test_start() {
    for (k, start) in SMP_TEST_START.iter().enumerate().take(cores()) {
        start.store(super::irq::ticks(k), Ordering::Relaxed);
    }
}

/// `test=smp`'s remote calls, from core 0's tick hook under the lock. The
/// first half go to the APs while they idle, so each serves them in its
/// `0xF0` entry: an idle AP's timer tick takes no lock (`irq::idle_tick`),
/// and nothing else sends it an interrupt. Then a reschedule IPI takes each
/// AP from the idle loop to the lock, where it waits behind core 0, and
/// once every AP has its ticket the second half go out, so each serves
/// them in the lock's spin loop with interrupts off. Each AP must have
/// served exactly the first half in the entry and the second in the spin
/// loop. Once core 0 lets go of the lock, each AP takes it in turn, finds
/// nothing to run and idles again.
#[cfg(feature = "selftest")]
fn smp_test_calls() {
    const LOCK_WAIT_US: u64 = 1_000_000;
    let mut aps = CoreMask::first(cores());
    aps.clear(0);
    let calls = [
        RemoteCall::Flush(l4core::vspace::Flush::All),
        RemoteCall::Flush(l4core::vspace::Flush::Page(0)),
        RemoteCall::Unload(0),
    ];
    let idle = SMP_TEST_CALLS / 2;
    let waiting = SMP_TEST_CALLS - idle;
    let mut sent = calls.iter().cycle().take(SMP_TEST_CALLS as usize);
    let start = cpu::rdtsc();
    for c in sent.by_ref().take(idle as usize) {
        remote_call(*c, aps);
    }
    for k in aps.iter() {
        apic::send_fixed(apic_id(k), RESCHEDULE_VECTOR);
    }
    // Core 0's ticket and one per AP.
    let tickets = 1 + aps.len() as u32;
    let queued = || {
        let next = LOCK.next.load(Ordering::Relaxed);
        next.wrapping_sub(LOCK.serving.load(Ordering::Relaxed)) == tickets
    };
    if !wait_for(LOCK_WAIT_US, queued) {
        kprintln!(
            "TEST FAIL: the APs did not all wait for the lock within {LOCK_WAIT_US} us of a reschedule IPI"
        );
        super::exit(super::ExitCode::Failure)
    }
    for c in sent {
        remote_call(*c, aps);
    }
    let hz = FACTS.get().map_or(0, |f| f.tsc_hz).max(1);
    let us = u128::from(cpu::rdtsc().wrapping_sub(start)) * 1_000_000 / u128::from(hz);
    kprintln!(
        "smp: {SMP_TEST_CALLS} remote calls (flush all, flush a page, unload nothing) to cores {aps} took {us} us, {idle} while they idled and {waiting} while they waited for the lock"
    );
    for k in aps.iter() {
        let [spin, entry, _] = SERVED[k].each_ref().map(|c| c.load(Ordering::Relaxed));
        kprintln!(
            "smp: core {k} served {} of them: {spin} in the lock's spin loop, {entry} in the 0xF0 entry",
            spin + entry
        );
        if spin != waiting || entry != idle {
            kprintln!(
                "TEST FAIL: core {k} served {spin} in the spin loop and {entry} in the 0xF0 entry, not {waiting} and {idle}"
            );
            super::exit(super::ExitCode::Failure)
        }
    }
}

/// `test=smp`'s tick hook, on core 0.
#[cfg(feature = "selftest")]
fn smp_test_tick(n: u64) {
    const CALLS_AT: u64 = 5;
    const WAIT: u64 = 50;
    const AT_LEAST: u64 = 10;
    let start = SMP_TEST_START[0].load(Ordering::Relaxed);
    if !SMP_TEST_CALLED.load(Ordering::Relaxed) {
        if n >= start + CALLS_AT {
            SMP_TEST_CALLED.store(true, Ordering::Relaxed);
            smp_test_calls();
            record_smp_test_start();
        }
        return;
    }
    if n < start + WAIT {
        return;
    }
    let mut ok = true;
    for (k, start) in SMP_TEST_START.iter().enumerate().take(cores()).skip(1) {
        let ticks = super::irq::ticks(k) - start.load(Ordering::Relaxed);
        let stale = SERVED[k][STALE_ENTRIES].load(Ordering::Relaxed);
        kprintln!(
            "smp: core {k}, APIC ID {}: {ticks} timer ticks while core 0 took {WAIT}; {stale} 0xF0 entries found their call served",
            apic_id(k)
        );
        ok &= ticks >= AT_LEAST;
    }
    if ok {
        kprintln!("smp: every AP started, serves remote calls and takes timer ticks");
        kprintln!("TEST PASS");
        super::exit(super::ExitCode::Success)
    }
    kprintln!("TEST FAIL: an AP took fewer than {AT_LEAST} ticks");
    super::exit(super::ExitCode::Failure)
}
