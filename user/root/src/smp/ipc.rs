//! `test=smp-ipc`: M11's done-when, "1,000 IPC round trips between cores
//! complete".
//!
//! Server S, pinned to core 1 with `TCB_SetAffinity`, answers on endpoint
//! E as `test=pingpong`'s server does ([`root::check::pingpong`]): every
//! request's label carries its shape and counter, every answer the counter
//! plus one, and S checks each request's badge and, for a full-length one,
//! every buffer word. Two phases:
//!
//! 1. The root task, on core 0, calls S [`ROUND_TRIPS`] times with
//!    one-word messages, then zero-length and 120-word ones, each after
//!    [`WARM_UP`] more, every reply checked, as `test=pingpong` does. Each
//!    `Call` makes S runnable on core 1 and each `ReplyRecv` the root task
//!    on core 0, so every round trip crosses between cores twice, with a
//!    reschedule IPI each way.
//! 2. Three callers at once: the root task on core 0 and threads C2 and C3
//!    pinned to cores 2 and 3, each through a capability with a badge of
//!    its own, make [`ROUND_TRIPS`] one-word round trips each with S, whose
//!    queue holds callers from three cores. S counts the requests of each
//!    badge, and every reply is checked.
//!
//! Every thread reads its processor's APIC ID (`cpuid`), and the four must
//! differ. The root task waits for C2 and C3 with a deadline, so a lost
//! wake-up fails the test with the counts reached.

use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};

use libsys::bootinfo::CAP_INIT_TCB;
use libsys::cpu::apic_id;
use libsys::invoke::{Slot, cnode_mint, tcb_resume, tcb_set_priority};
use libsys::{
    BootInfo, CPtr, Ipc, Message, ObjectAlloc, ObjectType, Rights, call, println, rdtsc, recv,
    reply_recv,
};
use root::check::pingpong::{self as pp, FIRST_BUFFER_MR, LAST, Shape};
use root::check::smp::distinct;

use super::{Machine, park, pin, require, spin_until};
use crate::fail;
use crate::spawn::{self, STACKS, Space, Thread};

/// Round trips each caller makes in each run.
const ROUND_TRIPS: u64 = 1000;
/// Round trips before phase 1's counting starts.
const WARM_UP: u64 = 16;
/// S's priority; the callers' C2 and C3.
const SERVER_PRIORITY: u64 = 200;
const CALLER_PRIORITY: u64 = 100;
/// The badges: the root task's, then C2's and C3's.
const BADGES: [u64; 3] = [0x9090, 0x9092, 0x9093];
/// How long phase 2's callers may take.
const PHASE_2_MS: u64 = 30_000;

/// Requests S answered, by badge.
static ANSWERED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
/// The processors of S, C2 and C3, plus one (0: not yet).
static APIC: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
/// Phase 2 starts.
static GO: AtomicBool = AtomicBool::new(false);
/// Round trips C2 and C3 completed and checked; whether each is done.
static TRIPS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static DONE: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];
/// A caller's failed check: the round trip, 0 for none (plus one).
static BROKE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

pub fn run(bi: &BootInfo) -> ! {
    let m = require(bi, "smp-ipc");
    let ipc = Ipc::root();
    let buffer = spawn::root_frame_buffer(bi, 1).unwrap_or_else(|| {
        fail!(
            "smp-ipc: the root task's IPC buffer {:#x} is not at the start of its frame",
            bi.ipc_buffer
        )
    });
    let mut objects = ObjectAlloc::new(bi);
    let ep = objects
        .retype(ipc, ObjectType::Endpoint, 0, 1)
        .unwrap_or_else(|e| fail!("smp-ipc: retyping the endpoint: {e}"));
    let tcbs = objects
        .retype(ipc, ObjectType::Tcb, 0, 3)
        .unwrap_or_else(|e| fail!("smp-ipc: retyping the TCBs: {e}"));
    let badged = objects
        .slots
        .alloc(3)
        .unwrap_or_else(|| fail!("smp-ipc: no free slots"));
    let rights = Rights(Rights::WRITE.0 | Rights::GRANT.0);
    for (i, &b) in BADGES.iter().enumerate() {
        cnode_mint(
            ipc,
            Slot::root_cnode(badged + i as u64),
            Slot::root_cnode(ep),
            rights,
            b,
        )
        .unwrap_or_else(|e| fail!("smp-ipc: minting badge {b:#x}: {e}"));
    }
    let server = tcbs;
    let s = Thread {
        tcb: server,
        fault_ep: 0,
        stack: STACKS[0],
        entry: serve,
        args: [ep, buffer.addr, 0, 0],
    };
    let space = Space {
        buffer: Some(buffer),
        ..Space::ROOT
    };
    spawn::prepare_with(ipc, &s, space)
        .and_then(|()| tcb_set_priority(ipc, server, CAP_INIT_TCB, SERVER_PRIORITY))
        .unwrap_or_else(|e| fail!("smp-ipc: setting up S: {e}"));
    pin(server, 1, "S");
    for c in 0..2u64 {
        let tcb = tcbs + 1 + c;
        let t = Thread {
            tcb,
            fault_ep: 0,
            stack: STACKS[1 + c as usize],
            entry: caller,
            args: [c, badged + 1 + c, tcb, 0],
        };
        spawn::prepare(ipc, &t)
            .and_then(|()| tcb_set_priority(ipc, tcb, CAP_INIT_TCB, CALLER_PRIORITY))
            .unwrap_or_else(|e| fail!("smp-ipc: setting up C{}: {e}", c + 2));
        pin(tcb, 2 + c, "a caller");
    }
    tcb_resume(server).unwrap_or_else(|e| fail!("smp-ipc: starting S: {e}"));
    println!(
        "smp-ipc: server S pinned to core 1 (priority {SERVER_PRIORITY}, IPC buffer at {:#x}) answers on endpoint slot {ep}; the root task calls it from core 0 through badge {:#x}",
        buffer.addr, BADGES[0]
    );

    // Phase 1: the root task and S, as test=pingpong.
    let mut samples = [0; ROUND_TRIPS as usize];
    for shape in Shape::ALL {
        if shape == Shape::Full {
            for k in FIRST_BUFFER_MR..=LAST {
                ipc.set_mr(k, pp::word(k, pp::request_number(0)));
            }
        }
        let mut checked = 0u64;
        for i in 0..WARM_UP {
            round_trip(ipc, badged, shape, i);
            checked += 1;
        }
        let mut last = rdtsc();
        for (i, sample) in (WARM_UP..).zip(samples.iter_mut()) {
            round_trip(ipc, badged, shape, i);
            let now = rdtsc();
            *sample = now.wrapping_sub(last);
            last = now;
            checked += 1;
        }
        let t = pp::Timing::of(&mut samples);
        println!(
            "smp-ipc: {checked} round trips of {}-word messages between cores 0 and 1, every reply checked, the last {} timed: median {} TSC cycles ({} us), fastest {}",
            shape.words(),
            t.trips,
            t.median,
            t.median * 1_000_000 / m.tsc_hz,
            t.fastest
        );
    }
    let s_apic = APIC[0].load(Acquire).wrapping_sub(1);
    if s_apic == m.root_apic {
        fail!("smp-ipc: S runs on processor {s_apic}, the root task's: it is not on another core");
    }
    let phase_1 = ANSWERED[0].load(Relaxed);
    let want_1 = 3 * (WARM_UP + ROUND_TRIPS);
    if phase_1 != want_1 {
        fail!("smp-ipc: S answered {phase_1} requests with the root task's badge, not {want_1}");
    }

    // Phase 2: three callers on three cores at once.
    for c in 0..2u64 {
        tcb_resume(tcbs + 1 + c).unwrap_or_else(|e| fail!("smp-ipc: starting C{}: {e}", c + 2));
    }
    let ready = spin_until(m.deadline(5_000), || {
        APIC[1].load(Acquire) != 0 && APIC[2].load(Acquire) != 0
    });
    if !ready {
        fail!("smp-ipc: C2 on core 2 or C3 on core 3 never ran in 5 s");
    }
    GO.store(true, Release);
    for i in 0..ROUND_TRIPS {
        let reply = call(badged, &pp::request(Shape::One, i));
        if let Err(e) = pp::check_reply(Shape::One, i, &reply) {
            fail!("smp-ipc: phase 2: the root task's round trip {i}: {e}");
        }
    }
    let finished = spin_until(m.deadline(PHASE_2_MS), || {
        DONE[0].load(Acquire) && DONE[1].load(Acquire)
    });
    report(&m, s_apic, finished)
}

/// Phase 2's verdict.
fn report(m: &Machine, s_apic: u32, finished: bool) -> ! {
    let trips = [TRIPS[0].load(Acquire), TRIPS[1].load(Acquire)];
    for (c, broke) in BROKE.iter().enumerate() {
        if let Some(i) = broke.load(Acquire).checked_sub(1) {
            fail!(
                "smp-ipc: phase 2: C{}'s reply to round trip {i} was wrong",
                c + 2
            );
        }
    }
    if !finished {
        fail!(
            "smp-ipc: phase 2: C2 and C3 completed {trips:?} of {ROUND_TRIPS} round trips each in {PHASE_2_MS} ms"
        );
    }
    let answered: [u64; 3] = core::array::from_fn(|b| ANSWERED[b].load(Relaxed));
    let want = [
        3 * (WARM_UP + ROUND_TRIPS) + ROUND_TRIPS,
        ROUND_TRIPS,
        ROUND_TRIPS,
    ];
    if answered != want || trips != [ROUND_TRIPS; 2] {
        fail!(
            "smp-ipc: phase 2: S answered {answered:?} requests by badge, want {want:?}; C2 and C3 completed {trips:?}"
        );
    }
    let processors = [
        m.root_apic,
        s_apic,
        APIC[1].load(Acquire).wrapping_sub(1),
        APIC[2].load(Acquire).wrapping_sub(1),
    ];
    if let Err((a, b)) = distinct(&processors) {
        fail!(
            "smp-ipc: the root task, S, C2 and C3 ran on processors {processors:?}: two of them ({a} and {b}) share one"
        );
    }
    println!(
        "smp-ipc: {ROUND_TRIPS} one-word round trips from each of three cores at once to S on core 1, every reply checked; S answered {answered:?} requests by badge; processors {processors:?} for the root task, S, C2 and C3"
    );
    println!("TEST PASS");
    libsys::exit(0)
}

/// Round trip `i` of `shape` through `ep`, its reply checked: for a
/// full-length one every buffer word, which then makes request `i + 1`.
fn round_trip(ipc: Ipc, ep: CPtr, shape: Shape, i: u64) {
    let reply = call(ep, &pp::request(shape, i));
    if let Err(e) = pp::check_reply(shape, i, &reply) {
        fail!(
            "smp-ipc: round trip {i} of {}-word messages: {e}",
            shape.words()
        );
    }
    if shape == Shape::Full
        && let Err(e) = pp::advance(pp::reply_number(i), |k| ipc.mr(k), |k, v| ipc.set_mr(k, v))
    {
        fail!("smp-ipc: round trip {i} of 120-word messages: the reply's {e}");
    }
}

/// S: answers every request on `ep`, counting them by badge. `buffer` is
/// its IPC buffer.
extern "C" fn serve(ep: CPtr, buffer: u64, _: u64, _: u64) -> ! {
    APIC[0].store(apic_id() + 1, Release);
    let ipc = spawn::thread_ipc(buffer);
    let mut r = recv(ep);
    loop {
        let Some(b) = BADGES.iter().position(|&b| b == r.badge) else {
            fail!("smp-ipc: S: a message with badge {:#x}", r.badge);
        };
        ANSWERED[b].fetch_add(1, Relaxed);
        let answer: Message = match pp::answer(&r.msg) {
            Ok(answer) => answer,
            Err(e) => fail!("smp-ipc: S: {e}"),
        };
        if let Ok((Shape::Full, i)) = pp::parse_request(&r.msg)
            && let Err(e) = pp::advance(
                pp::request_number(i),
                |k| ipc.mr(k),
                |k, v| ipc.set_mr(k, v),
            )
        {
            fail!("smp-ipc: S: request {i}'s {e}");
        }
        r = reply_recv(ep, &answer);
    }
}

/// C2 (`c` 0) or C3 (`c` 1): once phase 2 starts, its round trips through
/// `ep`, each reply checked; then it suspends itself, `tcb`.
extern "C" fn caller(c: u64, ep: CPtr, tcb: CPtr, _: u64) -> ! {
    let me = c as usize;
    APIC[1 + me].store(apic_id() + 1, Release);
    while !GO.load(Acquire) {
        core::hint::spin_loop();
    }
    for i in 0..ROUND_TRIPS {
        let reply = call(ep, &pp::request(Shape::One, i));
        if pp::check_reply(Shape::One, i, &reply).is_err() {
            BROKE[me].store(i + 1, Release);
            break;
        }
        TRIPS[me].store(i + 1, Release);
    }
    DONE[me].store(true, Release);
    park(tcb)
}
