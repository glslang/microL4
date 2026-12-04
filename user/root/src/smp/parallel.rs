//! `test=smp-parallel`: M11's done-when, "threads pinned to different
//! cores run at once, through a shared-memory handshake one core could not
//! finish before the timeout".
//!
//! Four threads pass a token round a ring ([`root::check::smp::Ring`]):
//! the root task on core 0, and threads P1 to P3, which the root task
//! pins to cores 1 to 3 with `TCB_SetAffinity` before it resumes them. The
//! token is one shared word, the step count: thread `i` waits, spinning
//! in ring 3, until it reads a step that is `i` modulo 4, and writes the
//! next. Nothing enters the kernel while the token goes round. On one
//! core a thread would stop spinning only when a tick preempted it, so
//! each 10 ms tick would let one step happen, and the [`LAPS`] laps'
//! 40,000 steps would take 400 seconds, far past the scenario's
//! 60-second limit. On four cores every thread spins at once and the
//! token moves as fast as each processor sees the last one's store.
//!
//! The root task starts the clock once every thread has run, and checks
//! that every step was taken, each thread its share; that each thread read
//! one processor's APIC ID (`cpuid`) before its first step and after its
//! last, and that the four differ; and that the steps took less than a
//! tenth of one core's 400 seconds. Every thread gives up at a deadline
//! by the TSC, [`DEADLINE_MS`], so a core that never runs its thread
//! fails the test with the step where the token stopped.

use core::hint::spin_loop;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};

use libsys::bootinfo::CAP_INIT_TCB;
use libsys::cpu::apic_id;
use libsys::invoke::{tcb_resume, tcb_set_priority};
use libsys::{BootInfo, CPtr, Ipc, ObjectAlloc, ObjectType, println, rdtsc};
use root::check::smp::{self as verdict, Ring, RingRun};

use super::{Machine, park, pin, require, spin_until};
use crate::fail;
use crate::spawn::{self, STACKS, Thread};

/// The threads in the ring: the root task and three pinned ones.
const THREADS: u64 = 4;
/// Times the token goes round.
const LAPS: u64 = 10_000;
const RING: Ring = Ring {
    threads: THREADS,
    laps: LAPS,
};
/// The pinned threads' priority: each is alone on its core.
const PRIORITY: u64 = 100;
/// How long the threads may take to start, and the steps to finish.
const START_MS: u64 = 5_000;
const DEADLINE_MS: u64 = 30_000;

/// The step count.
static TOKEN: AtomicU64 = AtomicU64::new(0);
/// Set by the first thread past the deadline; the others stop too.
static GAVE_UP: AtomicBool = AtomicBool::new(false);
/// The deadline, by the TSC.
static DEADLINE: AtomicU64 = AtomicU64::new(0);
/// Each thread's processor before its first step and after its last, plus
/// one (0: not yet).
static BEFORE: [AtomicU32; THREADS as usize] = [const { AtomicU32::new(0) }; THREADS as usize];
static AFTER: [AtomicU32; THREADS as usize] = [const { AtomicU32::new(0) }; THREADS as usize];
/// The steps each thread took.
static TAKEN: [AtomicU64; THREADS as usize] = [const { AtomicU64::new(0) }; THREADS as usize];

pub fn run(bi: &BootInfo) -> ! {
    let m = require(bi, "smp-parallel");
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let tcbs = objects
        .retype(ipc, ObjectType::Tcb, 0, THREADS - 1)
        .unwrap_or_else(|e| fail!("smp-parallel: retyping the TCBs: {e}"));
    DEADLINE.store(m.deadline(START_MS + DEADLINE_MS), Relaxed);
    for i in 1..THREADS {
        let tcb = tcbs + i - 1;
        let t = Thread {
            tcb,
            fault_ep: 0,
            stack: STACKS[i as usize],
            entry: pinned,
            args: [i, tcb, 0, 0],
        };
        spawn::prepare(ipc, &t)
            .and_then(|()| tcb_set_priority(ipc, tcb, CAP_INIT_TCB, PRIORITY))
            .unwrap_or_else(|e| fail!("smp-parallel: setting up P{i}: {e}"));
        pin(tcb, i, "a ring thread");
    }
    println!(
        "smp-parallel: a token goes round {LAPS} times through the root task on core 0 and P1 to P3 pinned to cores 1 to 3, {} steps spinning in ring 3; one core would take at least {} s",
        RING.steps(),
        RING.one_core_ms() / 1000
    );
    for i in 1..THREADS {
        tcb_resume(tcbs + i - 1).unwrap_or_else(|e| fail!("smp-parallel: resuming P{i}: {e}"));
    }
    // Every thread has run once it published its processor.
    let started = spin_until(m.deadline(START_MS), || {
        (1..THREADS as usize).all(|i| BEFORE[i].load(Acquire) != 0)
    });
    if !started {
        let missing = (1..THREADS as usize).find(|&i| BEFORE[i].load(Acquire) == 0);
        fail!(
            "smp-parallel: P{} on core {} never ran in {START_MS} ms",
            missing.unwrap_or(0),
            missing.unwrap_or(0)
        );
    }
    let t0 = rdtsc();
    ring(0);
    // The root task's last step is not the last one: wait for P1 to P3.
    spin_until(DEADLINE.load(Relaxed), || {
        TOKEN.load(Acquire) >= RING.steps() || GAVE_UP.load(Relaxed)
    });
    let elapsed = rdtsc().wrapping_sub(t0);
    spin_until(m.deadline(1_000), || {
        (1..THREADS as usize).all(|i| AFTER[i].load(Acquire) != 0)
    });
    report(&m, elapsed)
}

/// The verdict, and what the threads did.
fn report(m: &Machine, elapsed: u64) -> ! {
    let token = TOKEN.load(Acquire);
    let taken: [u64; THREADS as usize] = core::array::from_fn(|i| TAKEN[i].load(Acquire));
    let id = |a: &AtomicU32| a.load(Acquire).wrapping_sub(1);
    let before: [u32; THREADS as usize] = core::array::from_fn(|i| id(&BEFORE[i]));
    let after: [u32; THREADS as usize] = core::array::from_fn(|i| id(&AFTER[i]));
    let elapsed_ms = m.ms(elapsed);
    println!(
        "smp-parallel: {token} of {} steps in {elapsed_ms} ms; steps by thread {taken:?}; processors {before:?} at the start, {after:?} at the end",
        RING.steps()
    );
    let run = RingRun {
        ring: RING,
        token,
        taken: &taken,
        before: &before,
        after: &after,
        elapsed_ms,
    };
    if let Err(e) = verdict::ring(&run) {
        fail!("smp-parallel: {e}");
    }
    let per_second = token * 1000 / elapsed_ms.max(1);
    println!(
        "smp-parallel: the four threads ran at once on four processors: {per_second} steps a second, where one core switching at each 10 ms tick manages at most {}",
        verdict::TICK_HZ
    );
    println!("TEST PASS");
    libsys::exit(0)
}

/// Thread `i`'s steps: every step `s` with `s % 4 == i`. Returns how many
/// it took, and records its processor before and after.
fn ring(i: u64) -> u64 {
    let me = i as usize;
    BEFORE[me].store(apic_id() + 1, Release);
    let deadline = DEADLINE.load(Relaxed);
    let mut taken = 0;
    let mut step = i;
    'steps: while step < RING.steps() {
        let mut spins = 0u32;
        while TOKEN.load(Acquire) != step {
            spins = spins.wrapping_add(1);
            if spins.is_multiple_of(1024) && (GAVE_UP.load(Relaxed) || rdtsc() > deadline) {
                GAVE_UP.store(true, Relaxed);
                break 'steps;
            }
            spin_loop();
        }
        TOKEN.store(step + 1, Release);
        taken += 1;
        step += THREADS;
    }
    TAKEN[me].store(taken, Release);
    AFTER[me].store(apic_id() + 1, Release);
    taken
}

/// P`i`, with its own TCB in `tcb`: its steps, then it suspends itself.
extern "C" fn pinned(i: u64, tcb: CPtr, _: u64, _: u64) -> ! {
    ring(i);
    park(tcb)
}
