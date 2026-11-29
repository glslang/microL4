//! `test=redteam-devices`, the M10 red team's brief 7, attack 5
//! (`docs/redteam/briefs/7-interrupts-ports-dma.md`): floods from the PIT
//! at its highest rate, which `test=redteam-irq` does not drive, on GSI 2
//! (ISA IRQ 0 on q35), and what each costs a thread that runs meanwhile.
//! The root task is both the driver and the thread that pays.
//!
//! - **Edge, no Ack.** Channel 0 as a rate generator with divisor 2,
//!   about 597 kHz of edges. With the handler bound and one Ack, 100 ms
//!   of polling may find at most three signals (`docs/abi.md`,
//!   "IRQHandler"). The polling loop's rate is printed against the same
//!   loop with the PIT stopped and with the PIT running but GSI 2 issued
//!   to no one (masked): under TCG, QEMU's emulation of a 597 kHz PIT
//!   costs the guest far more than the kernel's three interrupts, and
//!   varies too much from run to run to be a bound.
//! - **Edge, Acked in a tight loop.** Each Ack lets at most three
//!   interrupts in, so 100 ms of Ack and poll finds at most three signals
//!   per Ack; the loop's rate against the same loop with the PIT stopped
//!   is printed, QEMU's cost of the PIT included.
//! - **Level, held high.** Channel 0 in mode 0 holds its output high once
//!   its count runs out; GSI 2 issued level-triggered, active high. With
//!   no Ack it signals at most once in 100 ms; Acked in a tight loop, each
//!   Ack re-fires the pin once, so at most three signals per Ack.
//! - **Revoking IRQControl in a storm.** With the edge storm running and
//!   the pin Acked, revoking IRQControl deletes the handler and masks the
//!   pin: no signal in the next 20 ms, and GSI 2 can be issued again.

use libsys::bootinfo::{CAP_IO_PORT_CONTROL, CAP_IRQ_CONTROL};
use libsys::device::{
    ioport_control_issue, ioport_out8, irq_control_get_ioapic, irq_control_get_isa,
    irq_handler_ack, irq_handler_set_notification,
};
use libsys::invoke::{Slot, cnode_delete, cnode_mint, cnode_revoke};
use libsys::notification::poll;
use libsys::{BootInfo, CPtr, Error, Ipc, ObjectAlloc, ObjectType, Rights, println, rdtsc};

use crate::fail;

const PIT_CH0: u16 = 0x40;
const PIT_CMD: u16 = 0x43;
/// The badge the bound capability carries.
const BADGE: u64 = 1 << 41;
/// The highest rate mode 2 allows: a count of 1 is illegal there.
const HIGHEST: u16 = 2;

fn root_slot(n: CPtr) -> Slot {
    Slot::root_cnode(n)
}

fn ok<T>(r: Result<T, Error>, what: &str) -> T {
    r.unwrap_or_else(|e| fail!("redteam: devices: {what}: {e}"))
}

struct Pit(CPtr);

impl Pit {
    fn out(&self, port: u16, v: u8, what: &str) {
        ok(ioport_out8(self.0, port, v), what);
    }

    /// Channel 0, rate generator (mode 2) with `divisor`.
    fn rate(&self, divisor: u16) {
        let [lo, hi] = divisor.to_le_bytes();
        self.out(PIT_CMD, 0x34, "PIT mode 2");
        self.out(PIT_CH0, lo, "PIT divisor");
        self.out(PIT_CH0, hi, "PIT divisor");
    }

    /// Channel 0, mode 0 with `count`: the output goes high when the count
    /// runs out and stays high.
    fn high_after(&self, count: u16) {
        let [lo, hi] = count.to_le_bytes();
        self.out(PIT_CMD, 0x30, "PIT mode 0");
        self.out(PIT_CH0, lo, "PIT count");
        self.out(PIT_CH0, hi, "PIT count");
    }

    /// Mode 0 with no count written: the output stays low.
    fn stop(&self) {
        self.out(PIT_CMD, 0x30, "PIT stop");
    }
}

/// What a loop did in its time: iterations, signals its polls found, and
/// Acks.
#[derive(Clone, Copy, Debug, Default)]
struct Run {
    iterations: u64,
    signals: u64,
    acks: u64,
}

/// For `ms` milliseconds: poll `n` and, with `ack`, Ack `h` before each
/// poll.
fn run_for(n: CPtr, h: Option<CPtr>, ms: u64, tsc_ms: u64) -> Run {
    let mut r = Run::default();
    let start = rdtsc();
    while rdtsc() - start < ms * tsc_ms {
        if let Some(h) = h {
            ok(irq_handler_ack(h), "Ack");
            r.acks += 1;
        }
        match poll(n) {
            0 => {}
            BADGE => r.signals += 1,
            w => fail!("redteam: devices: a poll found {w:#x}, not {BADGE:#x}"),
        }
        r.iterations += 1;
    }
    r
}

/// `a` as a percentage of `b`.
fn percent(a: u64, b: u64) -> u64 {
    a * 100 / b.max(1)
}

pub fn run(bi: &BootInfo) -> ! {
    let ipc = Ipc::root();
    let tsc_ms = bi.tsc_hz / 1000;
    let mut objects = ObjectAlloc::new(bi);
    let n = objects
        .retype(ipc, ObjectType::Notification, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: devices: retyping N: {e}"));
    let first = objects
        .slots
        .alloc(3)
        .unwrap_or_else(|| fail!("redteam: devices: no free slots"));
    let (port, nb, h) = (first, first + 1, first + 2);
    ok(
        cnode_mint(ipc, root_slot(nb), root_slot(n), Rights::WRITE, BADGE),
        "minting N's badged capability",
    );
    ok(
        ioport_control_issue(ipc, CAP_IO_PORT_CONTROL, 0x40, 0x43, root_slot(port)),
        "issuing the PIT's ports",
    );
    let pit = Pit(port);
    pit.stop();
    let bind = |level: bool| {
        if level {
            ok(
                irq_control_get_ioapic(ipc, CAP_IRQ_CONTROL, 2, true, false, root_slot(h)),
                "GetIOAPIC(2), level",
            );
        } else {
            let r = ok(
                irq_control_get_isa(ipc, CAP_IRQ_CONTROL, 0, root_slot(h)),
                "GetISA(0)",
            );
            if r.gsi != 2 || r.level {
                fail!("redteam: devices: GetISA(0) gave {r:?}, not GSI 2, edge");
            }
        }
        ok(irq_handler_set_notification(ipc, h, nb), "SetNotification");
        ok(irq_handler_ack(h), "the first Ack");
        while poll(n) != 0 {}
    };

    // The baselines: the PIT stopped, then running with GSI 2 issued to
    // no one, so masked: what QEMU's emulation of the PIT costs alone.
    let quiet = run_for(n, None, 100, tsc_ms);
    pit.rate(HIGHEST);
    let unissued = run_for(n, None, 100, tsc_ms);
    // Edge at the highest rate, bound, no Ack after the first.
    bind(false);
    let storm = run_for(n, None, 100, tsc_ms);
    // Acked in a tight loop, then the same loop with the PIT stopped.
    let acked = run_for(n, Some(h), 100, tsc_ms);
    pit.stop();
    run_for(n, None, 5, tsc_ms);
    let quiet_acks = run_for(n, Some(h), 100, tsc_ms);
    // Revoking IRQControl in the storm.
    pit.rate(HIGHEST);
    ok(irq_handler_ack(h), "Ack");
    ok(
        cnode_revoke(root_slot(CAP_IRQ_CONTROL)),
        "revoking IRQControl",
    );
    while poll(n) != 0 {}
    let after = run_for(n, None, 20, tsc_ms);
    pit.stop();
    while poll(n) != 0 {}
    if quiet.signals + unissued.signals != 0
        || quiet_acks.signals > 3
        || storm.signals > 3
        || acked.signals > 3 * acked.acks + 3
        || acked.signals == 0
        || after.signals != 0
    {
        fail!(
            "redteam: devices: edge storm: quiet {quiet:?}, unissued {unissued:?}, no Ack {storm:?}, Acked {acked:?} (quiet {quiet_acks:?}), after the revoke {after:?}"
        );
    }
    println!(
        "redteam: devices: polling with the PIT stopped: {} polls in 100 ms; with the PIT at divisor {HIGHEST} and GSI 2 masked, issued to no one: {} ({}%, QEMU's emulation of the PIT alone)",
        quiet.iterations,
        unissued.iterations,
        percent(unissued.iterations, quiet.iterations)
    );
    println!(
        "redteam: devices: the PIT at divisor {HIGHEST} on GSI 2, edge: {} signals in 100 ms with no Ack, the polling loop at {}% of its rate with the pin masked; Acked in a tight loop, {} signals for {} Acks, {}% of the Ack loop's rate with the PIT stopped",
        storm.signals,
        percent(storm.iterations, unissued.iterations),
        acked.signals,
        acked.acks,
        percent(acked.acks, quiet_acks.acks)
    );
    println!(
        "redteam: devices: revoking IRQControl in the storm deleted the handler: {} signals in the next 20 ms",
        after.signals
    );
    ok(
        cnode_delete(root_slot(h)),
        "deleting the handler slot the revoke emptied",
    );

    // Level, held high.
    bind(true);
    pit.high_after(100);
    let held = run_for(n, None, 100, tsc_ms);
    let level_acked = run_for(n, Some(h), 100, tsc_ms);
    pit.stop();
    ok(irq_handler_ack(h), "Ack");
    while poll(n) != 0 {}
    if held.signals == 0
        || held.signals > 1
        || level_acked.signals > 3 * level_acked.acks + 3
        || level_acked.signals == 0
    {
        fail!("redteam: devices: level: no Ack {held:?}, Acked {level_acked:?}");
    }
    println!(
        "redteam: devices: GSI 2 level and held high: {} signal in 100 ms with no Ack; Acked in a tight loop, {} signals for {} Acks, the loop at {}% of its quiet rate",
        held.signals,
        level_acked.signals,
        level_acked.acks,
        percent(level_acked.acks, quiet_acks.acks)
    );
    ok(cnode_delete(root_slot(h)), "deleting the level handler");
    let again = ok(
        irq_control_get_isa(ipc, CAP_IRQ_CONTROL, 0, root_slot(h)),
        "GetISA(0) after it all",
    );
    ok(cnode_delete(root_slot(h)), "deleting it");
    println!(
        "redteam: devices: GSI 2 issued again as IRQ {}; every flood held",
        again.irq
    );
    println!("TEST PASS");
    libsys::debug_halt(0)
}
