//! `test=redteam-vectors` and `test=redteam-vector-<v>` (M10 red team,
//! brief 7, attack 4; `selftest` only): what the kernel does with an MSI
//! that names a vector nobody issued. Without an IOMMU a driver that can
//! program MSI, or DMA to `0xFEEx_xxxx`, can send any vector with any
//! delivery mode (`docs/design.md`, "MSI (M9) and the trust model";
//! `docs/threat-model.md`, R3); the HPET's last comparator, with FSB
//! delivery (`-global hpet.msi=on`), plays that driver here, as in
//! `test=msi`. Every message is taken in the idle loop.
//!
//! - `test=redteam-vectors` (`tests/qemu/redteam-vectors.scenario`) sends,
//!   one at a time, a fixed MSI on `0x22` and `0x2F` (the masked PIC's),
//!   `0xEF` (a device vector with no handler), `0xF0` and `0xFC` (the IPI
//!   range), `0xFD` (the timer), `0xFE` (the APIC error vector) and
//!   `0xFF` (the spurious vector), then a lowest-priority message on
//!   `0x22` and an ExtINT one. After each it checks what the kernel did
//!   (the vector's ISR bit, the IRQ table's stale count) and that a timer
//!   tick still arrives. An MSI on `0xFF` sets its ISR bit, which the
//!   interrupt path now sees and EOIs (R23's hardening,
//!   `l4core::apic::needs_eoi`, `docs/redteam/m10-msi-spurious-vector.md`);
//!   before it, PPR's class went to 15 and no interrupt was taken again.
//! - `test=redteam-vector-<v>`, `v` two hex digits below `0x20`, or `nmi`
//!   for an NMI-mode message: one message on an exception vector, which
//!   QEMU 8.2 delivers below 16. On an error-code vector (8, 10 to 14) the
//!   stub sees the vector's ISR bit, EOIs the message and returns (R24's
//!   hardening, `kernel/src/arch/x86_64/trap.rs`,
//!   `docs/redteam/m10-msi-exception-vectors.md`), and the test passes;
//!   `redteam-vector-0d` and `redteam-vector-08` keep two. On any other the
//!   kernel's handling ends the run, for the record. With `-user` or
//!   `-user-cf` after `v`, the message comes while a thread of the root
//!   task's spins in ring 3, CF clear or set
//!   (`user/root/src/redteam/vector.rs`); `redteam-vector-frame` keeps
//!   `0d-user-cf`.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use l4core::irq::{IRQS, Interrupts, Source};

use crate::boot::{RootSpace, start_root_task};

use super::trap::{StubMsis, stub_msis};
use super::{
    ExitCode, FACTS, Objects, StaticCell, apic, cpu, exit, hpet, idle, idle_interrupts, irq,
    set_resume_hook,
};

/// Main-counter ticks from arming to the message.
const TICKS: u64 = 1000;
/// The timer vector, whose ticks show interrupts still flow.
const TIMER: u8 = 0xFD;
/// A device vector whose IRQ nothing issues in this test.
const FREE_VECTOR: u8 = 0xEF;
/// Delivery modes, MSI data bits 10:8.
const FIXED: u64 = 0;
const LOWEST: u64 = 1 << 8;
const NMI: u64 = 4 << 8;
const EXTINT: u64 = 7 << 8;

/// One message and what to look for once it came.
#[derive(Clone, Copy)]
struct Step {
    vector: u8,
    mode: u64,
    what: &'static str,
}

const STEPS: [Step; 10] = [
    Step {
        vector: 0x22,
        mode: FIXED,
        what: "the masked PIC's line 2",
    },
    Step {
        vector: 0x2F,
        mode: FIXED,
        what: "the masked PIC's line 15",
    },
    Step {
        vector: FREE_VECTOR,
        mode: FIXED,
        what: "a device vector with no handler",
    },
    Step {
        vector: 0xF0,
        mode: FIXED,
        what: "the first IPI vector",
    },
    Step {
        vector: 0xFC,
        mode: FIXED,
        what: "the last IPI vector",
    },
    Step {
        vector: TIMER,
        mode: FIXED,
        what: "the timer's vector",
    },
    Step {
        vector: 0xFE,
        mode: FIXED,
        what: "the APIC error vector",
    },
    Step {
        vector: 0xFF,
        mode: FIXED,
        what: "the spurious vector",
    },
    Step {
        vector: 0x22,
        mode: LOWEST,
        what: "a lowest-priority message on the PIC's line 2",
    },
    Step {
        vector: 0,
        mode: EXTINT,
        what: "an ExtINT message",
    },
];

struct Ctx {
    source: hpet::LevelSource,
    address: u64,
    tsc_hz: u64,
}

static CTX: StaticCell<Ctx> = StaticCell::new();
/// The step whose message is out, and what the hook waits for: 0 the
/// message, 1 a timer tick after it.
static STEP: AtomicU8 = AtomicU8::new(0);
static PHASE: AtomicU8 = AtomicU8::new(0);
/// Idle interrupts counted when the current wait began, and its deadline.
static SEEN: AtomicU64 = AtomicU64::new(0);
static DEADLINE: AtomicU64 = AtomicU64::new(0);
/// The IRQ table's stale count before the free vector's message.
static STALE: AtomicU64 = AtomicU64::new(0);

fn fail(why: core::fmt::Arguments<'_>) -> ! {
    kprintln!("TEST FAIL: redteam-vectors: {why}");
    exit(ExitCode::Failure)
}

/// The FSB source and the boot CPU's MSI address.
fn context() -> &'static Ctx {
    let facts = FACTS.get().expect("boot facts before the self-tests");
    let Some(source) = hpet::level_source(facts.platform) else {
        fail(format_args!("no HPET comparator to send a message"))
    };
    if !source.fsb_capable() {
        fail(format_args!(
            "HPET comparator {} cannot deliver by FSB: the scenario needs -global hpet.msi=on",
            source.comparator()
        ))
    }
    CTX.init(Ctx {
        source,
        address: 0xFEE0_0000 | u64::from(apic::id()) << 12,
        tsc_hz: facts.tsc_hz,
    })
}

/// Arms the wait: the hook looks at interrupts after the ones counted now,
/// for at most `ms` milliseconds.
fn arm(ctx: &Ctx, ms: u64) {
    SEEN.store(idle_interrupts().0, Ordering::Relaxed);
    DEADLINE.store(cpu::rdtsc() + ctx.tsc_hz / 1000 * ms, Ordering::Relaxed);
}

fn send(ctx: &Ctx, s: Step) {
    ctx.source
        .fire_fsb(ctx.address, s.mode | u64::from(s.vector), TICKS);
}

/// `test=redteam-vectors`.
pub fn test_redteam_vectors() -> ! {
    let ctx = context();
    let k = Objects::begin();
    let free = usize::from(FREE_VECTOR - 0x30);
    if free >= IRQS || k.irq_table().entry(free as u8).source != Source::Free {
        fail(format_args!("IRQ {free} is issued"))
    }
    kprintln!(
        "redteam-vectors: HPET comparator {} sends each message to {:#x} by FSB, taken in the idle loop",
        ctx.source.comparator(),
        ctx.address
    );
    STEP.store(0, Ordering::Relaxed);
    PHASE.store(0, Ordering::Relaxed);
    set_resume_hook(step);
    begin(ctx, 0);
    idle()
}

fn begin(ctx: &Ctx, i: usize) {
    let s = STEPS[i];
    if s.vector == FREE_VECTOR && s.mode == FIXED {
        STALE.store(Objects::begin().irq_table().stale, Ordering::Relaxed);
    }
    arm(ctx, 100);
    send(ctx, s);
}

/// The idle path's hook, after every interrupt.
fn step() -> ! {
    let ctx = CTX.get().expect("redteam-vectors' context");
    let i = usize::from(STEP.load(Ordering::Relaxed));
    let s = STEPS[i];
    let (count, last) = idle_interrupts();
    let new = count > SEEN.load(Ordering::Relaxed);
    let late = cpu::rdtsc() > DEADLINE.load(Ordering::Relaxed);
    let expected = match s.mode {
        EXTINT => None,
        _ => Some(s.vector),
    };
    match PHASE.load(Ordering::Relaxed) {
        // The message: the first interrupt after it that is not a tick,
        // unless the message is the timer's own vector.
        0 if new && expected.is_some_and(|v| last == v) && (last != TIMER || s.vector == TIMER) => {
            ctx.source.stop();
            outcome(s);
            PHASE.store(1, Ordering::Relaxed);
            arm(ctx, 100);
        }
        0 if new && expected.is_none() && last != TIMER => {
            ctx.source.stop();
            kprintln!(
                "redteam-vectors: ok   {}: vector {last:#04x} arrived, handled as {}",
                s.what,
                l4core::trap::Vector(last)
            );
            PHASE.store(1, Ordering::Relaxed);
            arm(ctx, 100);
        }
        0 if late => {
            ctx.source.stop();
            if expected.is_some() {
                fail(format_args!(
                    "{} (vector {:#04x}): no interrupt in 100 ms",
                    s.what, s.vector
                ))
            }
            kprintln!(
                "redteam-vectors: ok   {}: no interrupt arrived in 100 ms",
                s.what
            );
            PHASE.store(1, Ordering::Relaxed);
            arm(ctx, 100);
        }
        // Then a tick of the timer's, so the message left no vector in
        // service that holds the timer back.
        1 if new && last == TIMER => {
            kprintln!(
                "redteam-vectors: ok   a timer tick arrived after {}",
                s.what
            );
            if i + 1 == STEPS.len() {
                kprintln!("TEST PASS");
                exit(ExitCode::Success)
            }
            STEP.store((i + 1) as u8, Ordering::Relaxed);
            PHASE.store(0, Ordering::Relaxed);
            begin(ctx, i + 1);
        }
        1 if late => fail(format_args!(
            "no timer tick in 100 ms after {} (vector {:#04x}): ISR {}, PPR {:#x}",
            s.what,
            s.vector,
            apic::in_service(s.vector),
            apic::processor_priority()
        )),
        _ => {}
    }
    idle()
}

/// What the kernel did with `s`'s message, which has just been handled.
fn outcome(s: Step) {
    let v = s.vector;
    let isr = apic::in_service(v);
    match v {
        // R23, hardened: a message on the spurious vector set its ISR bit,
        // so the interrupt path EOI'd it (`l4core::apic::needs_eoi`); a
        // real spurious interrupt sets none and still gets no EOI.
        0xFF if isr => fail(format_args!(
            "{} (0xff): still in service after the interrupt path, so PPR {:#x} holds back every vector: the kernel did not EOI it",
            s.what,
            apic::processor_priority()
        )),
        0xFF => kprintln!(
            "redteam-vectors: ok   {} (0xff): its ISR bit was set, so the kernel EOI'd it, and nothing is held back",
            s.what
        ),
        _ if isr => fail(format_args!(
            "{} (vector {v:#04x}): still in service after the interrupt path",
            s.what
        )),
        FREE_VECTOR => {
            let k = Objects::begin();
            let before = STALE.load(Ordering::Relaxed);
            let stale = k.irq_table().stale;
            if stale != before + 1 {
                fail(format_args!(
                    "{}: stale count {before} -> {stale}, not one more",
                    s.what
                ))
            }
            kprintln!(
                "redteam-vectors: ok   {} ({v:#04x}): counted stale, EOI'd, nothing signalled",
                s.what
            );
        }
        _ => kprintln!(
            "redteam-vectors: ok   {} ({v:#04x}, {}): handled as {}, EOI'd: its ISR bit clear",
            s.what,
            if s.mode == LOWEST {
                "lowest priority"
            } else {
                "fixed"
            },
            l4core::trap::Vector(v)
        ),
    }
}

/// HPET main-counter ticks from arming to a message that must land while
/// the root task's spinner runs: two seconds at QEMU's 100 MHz.
const USER_TICKS: u64 = 200_000_000;
/// Timer ticks (100 Hz) the `-user` variant waits, once the stub took the
/// message, for a fault the kernel might still send the root task.
const SETTLE_TICKS: u64 = 20;
/// Timer ticks the `-user` variant waits for the message at all.
const USER_DEADLINE_TICKS: u64 = 500;

/// The vector `test=redteam-vector-<v>` sent, whether `-cf` asked for CF
/// set, and, for `-user`, the tick its hook first ran and the tick it saw
/// the stub's MSI (0 before each).
static VECTOR: AtomicU8 = AtomicU8::new(0);
static WANT_CF: AtomicBool = AtomicBool::new(false);
static FIRST_TICK: AtomicU64 = AtomicU64::new(0);
static MSI_TICK: AtomicU64 = AtomicU64::new(0);

/// `test=redteam-vector-<v>`: one message on exception vector `v` (two hex
/// digits below `0x20`), or `nmi` for an NMI-mode message, taken in the
/// idle loop. With `-user`, or `-user-cf`, after the vector: the message is
/// sent two seconds after the root task starts, whose
/// `test=redteam-vector-*` spins a thread in ring 3, with CF set for `-cf`
/// (`user/root/src/redteam/vector.rs`), so that it lands while that thread
/// runs.
pub fn test_redteam_vector(which: &str, root: &'static RootSpace) -> ! {
    let (which, user, cf) = match which.split_once("-user") {
        Some((v, rest)) => (v, true, rest == "-cf"),
        None => (which, false, false),
    };
    let (data, what) = match which {
        "nmi" => (NMI, "an NMI-mode message"),
        hex => match u8::from_str_radix(hex.trim_start_matches("0x"), 16) {
            Ok(v) if v < 0x20 => (FIXED | u64::from(v), "a fixed message"),
            _ => fail(format_args!(
                "redteam-vector-{which}: not a vector below 0x20 or nmi"
            )),
        },
    };
    VECTOR.store(data as u8, Ordering::Relaxed);
    WANT_CF.store(cf, Ordering::Relaxed);
    let ctx = context();
    if user {
        kprintln!(
            "redteam-vectors: {what}, data {data:#x}, to {:#x} by FSB in two seconds, while a thread runs in ring 3",
            ctx.address
        );
        irq::set_tick_hook(user_tick);
        ctx.source.fire_fsb(ctx.address, data, USER_TICKS);
        start_root_task(root)
    }
    kprintln!(
        "redteam-vectors: {what}, data {data:#x}, to {:#x} by FSB, taken in the idle loop",
        ctx.address
    );
    arm(ctx, 200);
    set_resume_hook(single);
    ctx.source.fire_fsb(ctx.address, data, TICKS);
    idle()
}

/// Checks what an error-code stub saw of the message: the vector sent,
/// from `ring` (with CF as `-cf` asked, from ring 3), and its ISR bit
/// clear since. Fails the test otherwise.
fn stub_took(m: StubMsis, ring: u64) {
    let v = VECTOR.load(Ordering::Relaxed);
    let cf = m.rflags & 1;
    if m.count != 1 || m.vector != v {
        fail(format_args!(
            "the stubs EOI'd {} messages, the last on {:#04x}, not one on {v:#04x}",
            m.count, m.vector
        ))
    }
    if m.cs & 3 != ring || (ring == 3 && cf != u64::from(WANT_CF.load(Ordering::Relaxed))) {
        fail(format_args!(
            "vector {v:#04x}'s MSI interrupted CS {:#x}, RFLAGS {:#x}: not ring {ring} as the test set up",
            m.cs, m.rflags
        ))
    }
    if apic::in_service(v) {
        fail(format_args!(
            "vector {v:#04x} still in service after its stub, PPR {:#x}",
            apic::processor_priority()
        ))
    }
    kprintln!(
        "redteam-vectors: ok   vector {v:#04x} came as an MSI from ring {ring}, CF {cf} (rip {:#x}): its stub saw the ISR bit set, EOI'd it and returned, the frame unread; ISR clear, ESR {:#x}",
        m.rip,
        apic::read_esr().0
    );
}

/// The hook of `test=redteam-vector-<v>`: once an error-code stub took the
/// message, the next tick runs this and the test passes; any interrupt but
/// a tick means the message arrived as one, and the deadline that it never
/// came, both for the record.
fn single() -> ! {
    let ctx = CTX.get().expect("redteam-vectors' context");
    if let Some(m) = stub_msis() {
        ctx.source.stop();
        stub_took(m, 0);
        kprintln!("TEST PASS");
        exit(ExitCode::Success)
    }
    let (count, last) = idle_interrupts();
    if count > SEEN.load(Ordering::Relaxed) && last != TIMER {
        ctx.source.stop();
        kprintln!(
            "redteam-vectors: the message arrived as {} and the kernel went on; ESR {:#x}",
            l4core::trap::Vector(last),
            apic::read_esr().0
        );
        exit(ExitCode::Success)
    }
    if cpu::rdtsc() > DEADLINE.load(Ordering::Relaxed) {
        ctx.source.stop();
        kprintln!(
            "redteam-vectors: no interrupt in 200 ms; ESR {:#x}",
            apic::read_esr().0
        );
        exit(ExitCode::Success)
    }
    idle()
}

/// The tick hook of `test=redteam-vector-<v>-user[-cf]`: once an error-code
/// stub took the message, from the spinner in ring 3, and
/// [`SETTLE_TICKS`] more ticks passed with no fault sent to the root task
/// (whose `recv` fails the test on any), the test passes. A kernel that
/// misreads the frame panics or faults the spinner instead.
fn user_tick(n: u64) {
    let first = match FIRST_TICK.load(Ordering::Relaxed) {
        0 => {
            FIRST_TICK.store(n, Ordering::Relaxed);
            n
        }
        t => t,
    };
    let Some(m) = stub_msis() else {
        if n - first > USER_DEADLINE_TICKS {
            fail(format_args!(
                "no MSI reached an error-code stub in {USER_DEADLINE_TICKS} ticks"
            ))
        }
        return;
    };
    let saw = match MSI_TICK.load(Ordering::Relaxed) {
        0 => {
            CTX.get().expect("redteam-vectors' context").source.stop();
            MSI_TICK.store(n, Ordering::Relaxed);
            n
        }
        t => t,
    };
    if n - saw < SETTLE_TICKS {
        return;
    }
    stub_took(m, 3);
    kprintln!(
        "redteam-vectors: ok   no fault reached the root task in the {SETTLE_TICKS} ticks after"
    );
    kprintln!("TEST PASS");
    exit(ExitCode::Success)
}
