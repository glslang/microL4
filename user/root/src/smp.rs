//! M11's root-task tests (PLAN.md, "M11 · Multi-core", done-when;
//! `docs/design.md`, "Multi-core (M11)"). Each needs at least
//! [`MIN_CORES`] cores, so its scenario says `smp: 4`, and fails at once,
//! naming BootInfo's `cores`, on fewer:
//!
//! - `test=smp-parallel` ([`parallel`]): threads pinned to four cores
//!   pass a token round a ring in shared memory, spinning in ring 3,
//!   faster than one core could;
//! - `test=smp-ipc` ([`ipc`]): 1,000 `Call`/`ReplyRecv` round trips of
//!   each length with a server on another core, then three callers on
//!   three cores at once, every reply checked;
//! - `test=smp-shootdown` ([`shootdown`]): a thread on another core
//!   reading a page faults once the unmap returns, never finds a frame
//!   after its unmap returned, and finds the new frame after a remap;
//! - `test=smp-stall` ([`stall`]): a thread spinning on another core
//!   stops once `TCB_Suspend` returns, its registers are read and written
//!   while it runs, `TCB_SetAffinity` moves it while it runs, and the root
//!   task moves itself;
//! - `test=smp-fpu` ([`fpu`]): threads with x87, SSE and FS and GS bases
//!   of their own keep them across hundreds of moves between cores;
//! - `test=smp-fuzz` (`redteam::fuzz`): the M10 system-call fuzzer, one
//!   copy on each of four cores at once.
//!
//! A thread on another core learns which processor it runs on from
//! `cpuid` ([`libsys::cpu::apic_id`]): core numbers map to processors in
//! no fixed way, so the tests check that pinned threads run on processors
//! that differ, and learn the map as they go ([`CoreMap`]). Every wait has
//! a deadline by the TSC, so a core that never runs a thread fails the
//! test with what stopped, not at the scenario's timeout.

mod fpu;
mod ipc;
mod parallel;
mod shootdown;
mod stall;

use core::hint::spin_loop;

use libsys::bootinfo::CAP_INIT_TCB;
use libsys::cpu::apic_id;
use libsys::invoke::{tcb_set_affinity, tcb_suspend};
use libsys::{BootInfo, CPtr, println, rdtsc, yield_now};
pub(crate) use root::check::smp::{CoreMap, MIN_CORES};

use crate::fail;

pub fn run(bi: &'static BootInfo, name: &str) -> ! {
    match name {
        "smp-parallel" => parallel::run(bi),
        "smp-ipc" => ipc::run(bi),
        "smp-shootdown" => shootdown::run(bi),
        "smp-stall" => stall::run(bi),
        "smp-fpu" => fpu::run(bi),
        "smp-fuzz" => crate::redteam::fuzz_smp(bi),
        other => fail!("unknown test {other:?}"),
    }
}

/// What every test here needs: the cores and the TSC's rate.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Machine {
    pub(crate) cores: u32,
    pub(crate) tsc_hz: u64,
    /// The root task's processor, on core 0.
    pub(crate) root_apic: u32,
}

/// Fails test `test` unless BootInfo gives at least [`MIN_CORES`] cores
/// and a TSC rate, and prints the cores.
pub(crate) fn require(bi: &BootInfo, test: &str) -> Machine {
    let cores = bi.cores;
    if cores < MIN_CORES {
        fail!(
            "{test}: BootInfo's cores is {cores}; this test needs at least {MIN_CORES}: a kernel from M11 under a scenario with smp: {MIN_CORES}"
        );
    }
    if bi.tsc_hz == 0 {
        fail!("{test}: BootInfo's tsc_hz is 0: nothing to time the deadlines by");
    }
    let root_apic = apic_id();
    println!("{test}: {cores} cores; the root task runs on core 0, processor {root_apic}");
    Machine {
        cores,
        tsc_hz: bi.tsc_hz,
        root_apic,
    }
}

impl Machine {
    /// TSC ticks in `ms` milliseconds.
    pub(crate) fn ticks(&self, ms: u64) -> u64 {
        self.tsc_hz / 1000 * ms
    }

    /// The TSC `ms` milliseconds from now.
    pub(crate) fn deadline(&self, ms: u64) -> u64 {
        rdtsc().wrapping_add(self.ticks(ms))
    }

    /// Milliseconds in `ticks` TSC ticks.
    pub(crate) fn ms(&self, ticks: u64) -> u64 {
        ticks / (self.tsc_hz / 1000).max(1)
    }

    /// Spins in ring 3 for `ms` milliseconds.
    pub(crate) fn pause(&self, ms: u64) {
        let end = self.deadline(ms);
        while rdtsc() < end {
            spin_loop();
        }
    }
}

/// Spins in ring 3 until `done` holds or the TSC passes `deadline`;
/// whether `done` held.
pub(crate) fn spin_until(deadline: u64, mut done: impl FnMut() -> bool) -> bool {
    loop {
        if done() {
            return true;
        }
        if rdtsc() > deadline {
            return done();
        }
        spin_loop();
    }
}

/// `TCB_SetAffinity`, failing the test on an error.
pub(crate) fn pin(tcb: CPtr, core: u64, what: &str) {
    tcb_set_affinity(tcb, core)
        .unwrap_or_else(|e| fail!("TCB_SetAffinity of {what} to core {core}: {e}"));
}

/// Moves the root task itself to core `core` and checks that it now runs
/// on the processor `map` knows for that core, learning it if `map` does
/// not; returns that processor.
pub(crate) fn move_root(map: &mut CoreMap, core: u64, test: &str) -> u32 {
    pin(CAP_INIT_TCB, core, "the root task");
    let apic = apic_id();
    if let Err(e) = map.learn(core as usize, apic) {
        fail!("{test}: the root task, moved to core {core}: {e}");
    }
    apic
}

/// The end of a thread whose work is done: it suspends itself, `tcb`, so
/// that its core idles; if that fails, it yields for ever.
pub(crate) fn park(tcb: CPtr) -> ! {
    let _ = tcb_suspend(tcb);
    loop {
        yield_now();
    }
}
