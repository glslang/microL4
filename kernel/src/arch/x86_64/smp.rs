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

use core::arch::asm;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicUsize, Ordering};

use l4core::smp::{CoreMask, MAX_CORES, RESCHEDULE_VECTOR};

use super::{apic, gdt};

/// This core's number, from its per-CPU area. Ring 0 with GS on the
/// per-CPU area, which is every path after an entry's `swapgs` and before
/// the exit's; not the IST handlers, which use [`gdt::core_from_stack`].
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

/// Takes the lock, spinning until this core's ticket is served. Interrupts
/// are off. Panics in debug builds if this core holds it already.
pub fn lock() {
    let me = core();
    debug_assert_ne!(
        LOCK.holder.load(Ordering::Relaxed),
        me,
        "core {me} takes the kernel lock twice"
    );
    let ticket = LOCK.next.fetch_add(1, Ordering::Relaxed);
    while LOCK.serving.load(Ordering::Acquire) != ticket {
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
