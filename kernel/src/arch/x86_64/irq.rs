//! The interrupt path (`docs/design.md`, "Vector map", "Timer tick", "Idle
//! thread"): what the kernel does with an interrupt, a vector of 32 or
//! more, taken in the idle loop or in ring 3.
//!
//! - `0xFD`, the local APIC timer: EOI, then the tick.
//! - `0xFE`, the local APIC error: read and clear ESR, log, EOI.
//! - `0xFF`, the spurious vector: EOI only if the ISR bit is set, which a
//!   real spurious interrupt never sets and an MSI on `0xFF` does (R23).
//! - `0x20`-`0x2F`, the masked PIC: log; EOI only if the ISR bit is set.
//! - `0xF0`-`0xFC`, IPIs: log, EOI.
//! - `0x30`-`0xEF`, devices (M7): `l4core::irq::deliver` masks the pin as
//!   its trigger asks and signals the notification bound to its handler,
//!   or drops an interrupt whose IRQ is no longer issued; then EOI. The
//!   caller's scheduler then runs a thread the signal woke if it outranks
//!   the one interrupted (`docs/design.md`, "Delivery", "Scheduler action
//!   and decision").
//!
//! `l4core::apic::needs_eoi` decides every EOI.

use core::sync::atomic::{AtomicU64, Ordering};

use l4core::apic::needs_eoi;
use l4core::sched;
use l4core::smp::{MAX_CORES, RESCHEDULE_VECTOR};
use l4core::trap::{self, Kind};

#[cfg(feature = "selftest")]
use super::StaticCell;
use super::{Objects, apic, smp};

/// Each core's timer ticks since its periodic timer started (M11: each
/// core's local APIC timer ticks for it alone).
static TICKS: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];
/// Called on every tick of core 0 with its tick count, if a test installed
/// it.
#[cfg(feature = "selftest")]
static TICK_HOOK: StaticCell<fn(u64)> = StaticCell::new();

/// Handles interrupt `vector`, taken in the idle loop or in ring 3. Runs
/// with interrupts off; the caller schedules afterwards.
pub fn handle(vector: u8) {
    let kind = trap::kind(vector);
    let in_service = match kind {
        Kind::Pic { .. } | Kind::Spurious => apic::in_service(vector),
        _ => false,
    };
    match kind {
        Kind::Timer => {}
        Kind::Spurious if in_service => {
            kprintln!("irq: vector 0xff in service, an MSI rather than a spurious interrupt: EOI");
        }
        Kind::Spurious => {}
        Kind::ApicError => {
            let esr = apic::read_esr();
            kprintln!("irq: local APIC error, ESR {:#x} ({esr})", esr.0);
        }
        Kind::Pic { line } => kprintln!(
            "irq: spurious PIC vector {vector:#04x} (line {line}), {}",
            if in_service {
                "in service: EOI"
            } else {
                "not in service"
            }
        ),
        // M11: the reschedule IPI needs only its EOI; the sender set this
        // core's action, and the caller schedules.
        Kind::Ipi if vector == RESCHEDULE_VECTOR => {}
        Kind::Ipi => kprintln!("irq: unexpected IPI vector {vector:#04x}"),
        Kind::Device { irq } => {
            l4core::irq::deliver(&mut Objects::begin(), irq);
        }
        Kind::Exception | Kind::Fatal | Kind::CannotOccur => {
            panic!("vector {vector:#04x} is not an interrupt")
        }
    }
    if needs_eoi(vector, in_service) {
        apic::eoi();
    }
    if kind == Kind::Timer {
        tick();
    }
}

/// The timer tick, after its EOI: the current thread's slice shrinks, and
/// at its end the thread goes to the tail of its queue (`sched::tick`).
fn tick() {
    sched::tick(&mut Objects::begin());
    let core = smp::core();
    let n = TICKS[core].fetch_add(1, Ordering::Relaxed) + 1;
    #[cfg(feature = "selftest")]
    if core == 0
        && let Some(hook) = TICK_HOOK.get()
    {
        hook(n);
    }
    #[cfg(not(feature = "selftest"))]
    let _ = n;
}

/// An AP's timer tick taken in its idle loop (M11), handled without the
/// kernel lock: the EOI and the count, and `true`; `false` for any other
/// vector, or on core 0, whose idle ticks run the self-test hooks under
/// the lock. An idle core has no current thread for `sched::tick` to
/// charge, and a thread made runnable for it always brings a reschedule
/// IPI (`sched::wake_remote`), whose entry takes the lock and schedules;
/// taking the lock for the tick would only make the holder's preemption
/// points fire (`smp::contended`), a hundred times a second for each idle
/// core.
pub fn idle_tick(vector: u8) -> bool {
    let core = smp::core();
    if core == 0 || trap::kind(vector) != Kind::Timer {
        return false;
    }
    // The core's own local APIC and its own counter: no shared state.
    apic::eoi();
    TICKS[core].fetch_add(1, Ordering::Relaxed);
    true
}

/// Core `core`'s timer ticks so far.
#[cfg(feature = "selftest")]
pub fn ticks(core: usize) -> u64 {
    TICKS[core].load(Ordering::Relaxed)
}

/// Installs `hook`, called with core 0's tick count on each of its timer
/// ticks from now on. Once per boot: tests use it.
#[cfg(feature = "selftest")]
pub fn set_tick_hook(hook: fn(u64)) {
    TICK_HOOK.init(hook);
}
