//! `test=smp-stall`: M11's done-when, "a thread suspended while it runs on
//! another core stops"; `docs/design.md`, "Stall": before the lock holder
//! reads or changes a thread another core holds, it stalls the thread
//! there, and its registers, FP state and bases come to its TCB.
//!
//! Thread S spins in ring 3 on another core and never enters the kernel:
//! [`smp_stall_spin`] keeps a counter in `r14` and stores it to a shared
//! word on every pass, with a marker in `r12` and the word's address in
//! `rbx`. From core 0 the root task:
//!
//! 1. reads S's registers while it runs on core 1, [`LIVE_READS`] times:
//!    each time `rip` is in the loop, `r12` and `rbx` are S's, `r14` fits
//!    the counter read just before and just after ([`live`]), and S runs
//!    on;
//! 2. reads them with `TCB_ReadRegisters`' suspend flag: the counter stops
//!    once the call returns, and `r14` is the counter, or the counter plus
//!    one where `rip` is at the store ([`stopped`]); then `TCB_Resume`, and
//!    the counter moves on from there;
//! 3. suspends S while it runs, [`SUSPENDS`] times: once `TCB_Suspend`
//!    returns the counter stays still for [`STILL_MS`]; each time
//!    `TCB_Resume` starts it again;
//! 4. writes S's registers while it runs: `rip` to [`spin_apic`], another
//!    loop, which counts in a word of its own and stores its processor's
//!    APIC ID (`cpuid`) on every pass; S's old loop stops at once and the
//!    new one runs;
//! 5. moves S while it runs with `TCB_SetAffinity`, [`MOVES`] times round
//!    cores 2, 3 and 1: after each, S runs on, on the processor that core
//!    is, learnt on its first visit ([`CoreMap`]), all four different;
//! 6. moves itself to cores 1, 2 and 3 and back to 0, checking its
//!    processor each time against the map, and once to core 0 while on it
//!    (a yield); while on core 2 it suspends S, on another core again, and
//!    resumes it;
//! 7. suspends S once more, from core 0, wherever the moves left it, and
//!    checks that its counter stops.

use core::arch::global_asm;
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::{Acquire, Relaxed};

use libsys::bootinfo::CAP_INIT_TCB;
use libsys::cpu::apic_id;
use libsys::invoke::{
    tcb_read_registers, tcb_resume, tcb_set_affinity, tcb_set_priority, tcb_suspend,
    tcb_write_registers,
};
use libsys::{BootInfo, CPtr, Ipc, ObjectAlloc, ObjectType, Registers, UserReg, println};
use root::check::smp::{CoreMap, Spot, live, stopped};

use super::{Machine, move_root, pin, require, spin_until};
use crate::fail;
use crate::spawn::{self, STACKS, Thread};

/// S's priority; it shares a core only with the root task, for a moment.
const PRIORITY: u64 = 100;
/// Live register reads in step 1.
const LIVE_READS: u64 = 50;
/// Suspend and resume rounds in step 3.
const SUSPENDS: u64 = 10;
/// How long a stopped counter must stay still.
const STILL_MS: u64 = 30;
/// Moves in step 5.
const MOVES: u64 = 12;
/// Counter steps that show S runs.
const STEPS: u64 = 1000;
/// How long each wait may take.
const WAIT_MS: u64 = 5_000;
/// `r12` in the first loop.
const MARK: u64 = 0x5_7A11_5EED;

/// The first loop's counter, then the second's, and the second's
/// processor.
static COUNTER: AtomicU64 = AtomicU64::new(0);
static COUNTER_2: AtomicU64 = AtomicU64::new(0);
static APIC_2: AtomicU64 = AtomicU64::new(0);

// S's first loop. `smp_stall_spin(counter: *mut u64)`: `rbx` holds the
// counter's address, `r12` the mark, `r14` the count; it never returns
// and touches no stack.
global_asm!(
    ".pushsection .text.smp_stall, \"ax\", @progbits",
    ".global smp_stall_spin",
    ".global smp_stall_head",
    ".global smp_stall_store",
    ".global smp_stall_jump",
    ".global smp_stall_end",
    "smp_stall_spin:",
    "    mov rbx, rdi",
    "    movabs r12, {mark}",
    "    mov r14, qword ptr [rbx]",
    "smp_stall_head:",
    "    inc r14",
    "smp_stall_store:",
    "    mov qword ptr [rbx], r14",
    "smp_stall_jump:",
    "    jmp smp_stall_head",
    "smp_stall_end:",
    "    ud2",
    ".popsection",
    mark = const MARK,
);

unsafe extern "C" {
    fn smp_stall_spin(counter: *mut u64) -> !;
    fn smp_stall_head();
    fn smp_stall_store();
    fn smp_stall_jump();
    fn smp_stall_end();
}

/// Where in the first loop `rip` is, if it is in it.
fn spot(rip: u64) -> Option<Spot> {
    if rip == smp_stall_store as *const () as u64 {
        Some(Spot::Store)
    } else if rip == smp_stall_head as *const () as u64 || rip == smp_stall_jump as *const () as u64
    {
        Some(Spot::Head)
    } else {
        None
    }
}

/// S's second loop: counts in [`COUNTER_2`] and stores its processor in
/// [`APIC_2`], plus one, on every pass.
extern "C" fn spin_apic(_: u64, _: u64, _: u64, _: u64) -> ! {
    loop {
        APIC_2.store(u64::from(apic_id()) + 1, Relaxed);
        COUNTER_2.fetch_add(1, Relaxed);
    }
}

struct Test {
    m: Machine,
    ipc: Ipc,
    s: CPtr,
    map: CoreMap,
}

pub fn run(bi: &BootInfo) -> ! {
    let m = require(bi, "smp-stall");
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let s = objects
        .retype(ipc, ObjectType::Tcb, 0, 1)
        .unwrap_or_else(|e| fail!("smp-stall: retyping the TCB: {e}"));
    let entry: spawn::Entry = first_loop;
    let t = Thread {
        tcb: s,
        fault_ep: 0,
        stack: STACKS[0],
        entry,
        args: [0; 4],
    };
    spawn::prepare(ipc, &t)
        .and_then(|()| tcb_set_priority(ipc, s, CAP_INIT_TCB, PRIORITY))
        .unwrap_or_else(|e| fail!("smp-stall: setting up S: {e}"));
    pin(s, 1, "S");
    let mut test = Test {
        m,
        ipc,
        s,
        map: CoreMap::new(),
    };
    if let Err(e) = test.map.learn(0, m.root_apic) {
        fail!("smp-stall: {e}");
    }
    tcb_resume(s).unwrap_or_else(|e| fail!("smp-stall: starting S: {e}"));
    test.moving(&COUNTER, "S's first loop on core 1");
    println!(
        "smp-stall: S spins in ring 3 on core 1, counting in r14 and storing it on every pass"
    );

    test.live_reads();
    test.suspended_read();
    test.suspends();
    test.redirect();
    test.moves();
    test.root_moves();
    let at = test.stop(&COUNTER_2, "after the moves");
    println!(
        "smp-stall: ok   TCB_Suspend from core 0 after the moves: S's counter stayed at {at} for {STILL_MS} ms"
    );
    println!("TEST PASS");
    libsys::exit(0)
}

/// S's entry: the first loop, on [`COUNTER`].
extern "C" fn first_loop(_: u64, _: u64, _: u64, _: u64) -> ! {
    // SAFETY: the loop only increments the counter, through the pointer
    // to a static atomic word, which nothing else writes while S runs; it
    // touches no other memory and no stack.
    unsafe { smp_stall_spin(COUNTER.as_ptr()) }
}

impl Test {
    /// Waits until `counter` has moved [`STEPS`] on; fails if it does not.
    fn moving(&self, counter: &AtomicU64, what: &str) {
        let from = counter.load(Acquire);
        if !spin_until(self.m.deadline(WAIT_MS), || {
            counter.load(Acquire).wrapping_sub(from) >= STEPS
        }) {
            fail!(
                "smp-stall: {what}: S's counter moved from {from} to {} in {WAIT_MS} ms: S does not run",
                counter.load(Acquire)
            );
        }
    }

    /// Checks that `counter` stays still for [`STILL_MS`]; returns it.
    fn still(&self, counter: &AtomicU64, what: &str) -> u64 {
        let at = counter.load(Acquire);
        self.m.pause(STILL_MS);
        let now = counter.load(Acquire);
        if now != at {
            fail!(
                "smp-stall: {what}: S's counter went from {at} to {now} in {STILL_MS} ms after the call returned: S still runs"
            );
        }
        at
    }

    /// Suspends S, which must be running, and checks it stops.
    fn stop(&self, counter: &AtomicU64, what: &str) -> u64 {
        tcb_suspend(self.s).unwrap_or_else(|e| fail!("smp-stall: TCB_Suspend {what}: {e}"));
        self.still(counter, what)
    }

    /// Step 1.
    fn live_reads(&self) {
        let head = smp_stall_head as *const () as u64;
        let end = smp_stall_end as *const () as u64;
        for i in 0..LIVE_READS {
            let before = COUNTER.load(Acquire);
            let r = tcb_read_registers(Some(self.ipc), self.s, false, 20)
                .unwrap_or_else(|e| fail!("smp-stall: TCB_ReadRegisters of S running: {e}"));
            let after = COUNTER.load(Acquire);
            let (rip, r14) = (r.get(UserReg::Rip), r.get(UserReg::R14));
            if !(head..end).contains(&rip)
                || r.get(UserReg::R12) != MARK
                || r.get(UserReg::Rbx) != COUNTER.as_ptr() as u64
                || !live(r14, before, after)
            {
                fail!(
                    "smp-stall: read {i} of S's registers while it ran: rip {rip:#x} (the loop is {head:#x} to {end:#x}), r12 {:#x}, rbx {:#x}, r14 {r14} with the counter {before} before and {after} after",
                    r.get(UserReg::R12),
                    r.get(UserReg::Rbx)
                );
            }
            self.moving(&COUNTER, "after a live TCB_ReadRegisters");
        }
        println!(
            "smp-stall: ok   {LIVE_READS} TCB_ReadRegisters of S while it ran on core 1: rip in its loop, r12 and rbx its own, r14 between the counter before and after; S ran on each time"
        );
    }

    /// Step 2.
    fn suspended_read(&self) {
        let r = tcb_read_registers(Some(self.ipc), self.s, true, 20)
            .unwrap_or_else(|e| fail!("smp-stall: TCB_ReadRegisters with suspend: {e}"));
        let at = self.still(&COUNTER, "TCB_ReadRegisters with suspend");
        let (rip, r14) = (r.get(UserReg::Rip), r.get(UserReg::R14));
        let Some(spot) = spot(rip) else {
            fail!("smp-stall: S stopped at rip {rip:#x}, not at one of its loop's instructions");
        };
        if !stopped(spot, r14, at) {
            fail!(
                "smp-stall: S stopped at rip {rip:#x} ({spot:?}) with r14 {r14}, but its counter stays at {at}"
            );
        }
        tcb_resume(self.s).unwrap_or_else(|e| fail!("smp-stall: TCB_Resume: {e}"));
        self.moving(&COUNTER, "after TCB_Resume");
        println!(
            "smp-stall: ok   TCB_ReadRegisters with suspend: the counter stopped at {at}, and r14 {r14} at {spot:?} fits it; TCB_Resume: S counts on"
        );
    }

    /// Step 3.
    fn suspends(&self) {
        let mut stops = [0; SUSPENDS as usize];
        for stop in stops.iter_mut() {
            *stop = self.stop(&COUNTER, "of S running on core 1");
            tcb_resume(self.s).unwrap_or_else(|e| fail!("smp-stall: TCB_Resume: {e}"));
            self.moving(&COUNTER, "after TCB_Resume");
        }
        println!(
            "smp-stall: ok   {SUSPENDS} TCB_Suspend of S running on core 1: each time the counter stopped once the call returned (at {stops:?}), and TCB_Resume started it again"
        );
    }

    /// Step 4.
    fn redirect(&self) {
        let regs = Registers::ZERO
            .with(UserReg::Rip, spin_apic as *const () as u64)
            .with(UserReg::Rsp, STACKS[0].top() - 8)
            .with(UserReg::Rflags, 0x202);
        tcb_write_registers(self.ipc, self.s, false, &regs, 3)
            .unwrap_or_else(|e| fail!("smp-stall: TCB_WriteRegisters of S running: {e}"));
        let at = self.still(&COUNTER, "TCB_WriteRegisters to another loop");
        self.moving(&COUNTER_2, "S's second loop, after TCB_WriteRegisters");
        if COUNTER.load(Acquire) != at {
            fail!(
                "smp-stall: S's first loop ran on after TCB_WriteRegisters moved it to the second"
            );
        }
        println!(
            "smp-stall: ok   TCB_WriteRegisters of S running on core 1: its first loop stopped at {at}, and the second, at the new rip, runs"
        );
    }

    /// Waits until S's second loop runs on core `core`'s processor, learning
    /// it on a first visit.
    fn on_core(&mut self, core: u64, what: &str) -> u32 {
        let deadline = self.m.deadline(WAIT_MS);
        let known = self.map.get(core as usize);
        let mut apic = 0;
        let found = spin_until(deadline, || {
            let Some(a) = APIC_2.load(Acquire).checked_sub(1) else {
                return false;
            };
            apic = a as u32;
            match known {
                Some(k) => apic == k,
                // A processor no other known core is.
                None => (0..8).all(|c| self.map.get(c) != Some(apic)),
            }
        });
        if !found {
            fail!(
                "smp-stall: {what}: S did not run on core {core} ({known:?}) in {WAIT_MS} ms; it last ran on processor {apic}"
            );
        }
        if let Err(e) = self.map.learn(core as usize, apic) {
            fail!("smp-stall: {what}: {e}");
        }
        self.moving(&COUNTER_2, what);
        apic
    }

    /// Step 5.
    fn moves(&mut self) {
        // S's second loop is on core 1, where the first ran.
        self.on_core(1, "S's second loop");
        let mut path = [0u32; MOVES as usize];
        for (k, apic) in path.iter_mut().enumerate() {
            let core = [2, 3, 1][k % 3];
            pin(self.s, core, "S, running");
            *apic = self.on_core(core, "TCB_SetAffinity of S running");
        }
        println!(
            "smp-stall: ok   {MOVES} TCB_SetAffinity of S while it ran, round cores 2, 3 and 1: it ran on processors {path:?}, each move on the core's own"
        );
    }

    /// Step 6.
    fn root_moves(&mut self) {
        let test = "smp-stall";
        let mut seen = [0u32; 4];
        for (i, core) in [1u64, 2, 3, 0].into_iter().enumerate() {
            seen[i] = move_root(&mut self.map, core, test);
            if core == 2 {
                // From core 2, S is on core 1 (the moves ended there).
                let at = self.stop(&COUNTER_2, "from core 2");
                tcb_resume(self.s).unwrap_or_else(|e| fail!("smp-stall: TCB_Resume: {e}"));
                self.moving(&COUNTER_2, "after TCB_Resume from core 2");
                println!(
                    "smp-stall: ok   the root task, on core 2, suspended S on core 1: its counter stopped at {at}; resumed, it counts on"
                );
            }
        }
        // To the core it is on: a yield.
        tcb_set_affinity(CAP_INIT_TCB, 0).unwrap_or_else(|e| {
            fail!("smp-stall: TCB_SetAffinity of the root task to its own core: {e}")
        });
        let apic = apic_id();
        if apic != self.m.root_apic {
            fail!(
                "smp-stall: after a move to its own core 0 the root task runs on processor {apic}"
            );
        }
        println!(
            "smp-stall: ok   the root task moved itself to cores 1, 2, 3 and 0 and ran on processors {seen:?}, then to core 0 while on it"
        );
    }
}
