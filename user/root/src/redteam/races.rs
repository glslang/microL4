//! `test=redteam-races`, the M10 red team's ring-3 revoke race (brief 2,
//! `docs/redteam/briefs/2-revoke-delete.md`, attack 5): a revoker V and
//! copiers at its priority, the timer slicing between them, so the copiers
//! copy descendants of the capability V is revoking, again and again,
//! while V's revoke is preempted. Does the revoke still finish, and how
//! long does it take?
//!
//! The root task mints B, an endpoint badged 1, and fills CNode C (4,096
//! slots) with 4,000 copies of B, all B's children. Each child goes right
//! after B in the derivation list, so the list runs B, C[3999], ...,
//! C[0], and V's revoke of B deletes C[3999] first and C[0] last. Each
//! copier plays its best game: copier `i` of `k` copies C[i], near the end
//! of B's run, and then always its own newest copy, so each copy lands
//! behind the revoke's front; its destinations are C's free slots and then
//! the slots the revoke frees, in the order it frees them (those equal to
//! `i` modulo `k`), a busy slot tried again until it is free. A copier
//! stops when its source has gone (the revoke caught up) or after
//! [`COPY_LIMIT`] copies. Three races run: one copier started after V,
//! one started before, and three started before. The kernel's other revoke
//! and delete races are host tests (`core/src/syscall/redteam/races.rs`).

use core::sync::atomic::{AtomicU64, Ordering};

use libsys::bootinfo::CAP_INIT_TCB;
use libsys::cpu::rdtsc;
use libsys::invoke::{Slot, cnode_copy, cnode_mint, cnode_revoke, tcb_resume, tcb_set_priority};
use libsys::{BootInfo, CPtr, Ipc, ObjectAlloc, ObjectType, Rights, println, recv};

use crate::fail;
use crate::spawn::{self, STACKS, Thread};

/// Every racing thread's priority, below the root task's 255.
const PRIORITY: u64 = 100;
/// C's radix: 4,096 slots.
const C_BITS: u64 = 12;
const C_SLOTS: u64 = 1 << C_BITS;
/// Copies of B the root task puts in C before the race.
const INITIAL: u64 = 4000;
/// A copier stops after this many copies, so a revoke that never finished
/// would still end the test.
const COPY_LIMIT: u64 = 200_000;
/// Failed copies into a busy slot after which a copier gives up.
const BUSY_LIMIT: u64 = 5_000_000;
/// At most this many copiers: one IPC buffer each, KiB 1 to 3 of the root
/// task's buffer frame.
const MAX_COPIERS: usize = 3;

/// V's revoke: its result (0 ok, else the error code plus 1, `u64::MAX`
/// before) and its TSC start and end.
static V_RESULT: AtomicU64 = AtomicU64::new(u64::MAX);
static V_START: AtomicU64 = AtomicU64::new(0);
static V_END: AtomicU64 = AtomicU64::new(0);
/// The copies made while V's revoke was in progress, by every copier.
static DURING: AtomicU64 = AtomicU64::new(0);
/// Each copier's copies, and why it stopped: 1 its source went, 2 the
/// limit, 3 busy slots.
static COPIES: [AtomicU64; MAX_COPIERS] = [const { AtomicU64::new(0) }; MAX_COPIERS];
static STOP: [AtomicU64; MAX_COPIERS] = [const { AtomicU64::new(0) }; MAX_COPIERS];

fn slot_in_c(c: CPtr, j: u64) -> Slot {
    Slot::new(c, j, C_BITS)
}

/// V: revokes B, records the time, blocks on `idle`.
extern "C" fn revoker(b: CPtr, idle: CPtr, _: u64, _: u64) -> ! {
    V_START.store(rdtsc(), Ordering::SeqCst);
    let r = cnode_revoke(Slot::root_cnode(b));
    V_END.store(rdtsc(), Ordering::SeqCst);
    V_RESULT.store(
        match r {
            Ok(()) => 0,
            Err(e) => e.kernel().map_or(u64::MAX - 1, |k| k.code() + 1),
        },
        Ordering::SeqCst,
    );
    loop {
        recv(idle);
    }
}

/// The slot after `dst` in the order a copier takes them: C's free slots
/// `INITIAL` and up, then the slots the revoke frees, `INITIAL - 1` down
/// to 0, then round again.
const fn after(dst: u64) -> u64 {
    match dst {
        0 => INITIAL,
        d if d == C_SLOTS - 1 => INITIAL - 1,
        d if d >= INITIAL => d + 1,
        d => d - 1,
    }
}

/// The next slot after `dst` for copier `i` of `k`.
fn next_dst(dst: u64, i: u64, k: u64) -> u64 {
    let mut d = after(dst);
    while d % k != i {
        d = after(d);
    }
    d
}

/// Copier `i` of `k` (packed as `i | k << 8`): copies C[i], then always
/// its own newest copy, into [`next_dst`]'s slots, trying a busy one again
/// until it is free; stops when its source has gone or at a limit, then
/// blocks on `idle`.
extern "C" fn copier(c: CPtr, idle: CPtr, buffer: u64, which: u64) -> ! {
    let ipc = spawn::thread_ipc(buffer);
    let (i, k) = (which & 0xFF, which >> 8);
    let mut src = i;
    let mut dst = next_dst(INITIAL - 1, i, k);
    let mut copies = 0;
    let mut busy = 0;
    let stop = loop {
        if copies == COPY_LIMIT {
            break 2;
        }
        match cnode_copy(ipc, slot_in_c(c, dst), slot_in_c(c, src), Rights::ALL) {
            Ok(()) => {
                copies += 1;
                if V_START.load(Ordering::SeqCst) != 0 && V_END.load(Ordering::SeqCst) == 0 {
                    DURING.fetch_add(1, Ordering::SeqCst);
                }
                src = dst;
                dst = next_dst(dst, i, k);
            }
            Err(e) => match e.kernel().map(|err| err.code()) {
                // DeleteFirst: the revoke has not freed it yet.
                Some(8) => busy += 1,
                // The source is empty: the revoke reached the newest copy.
                _ => break 1,
            },
        }
        if busy == BUSY_LIMIT {
            break 3;
        }
    };
    COPIES[i as usize].store(copies, Ordering::SeqCst);
    STOP[i as usize].store(stop, Ordering::SeqCst);
    loop {
        recv(idle);
    }
}

/// One race with `k` copiers; `copiers_first` starts them before V.
fn race(bi: &BootInfo, objects: &mut ObjectAlloc<'_>, k: usize, copiers_first: bool) {
    let ipc = Ipc::root();
    V_RESULT.store(u64::MAX, Ordering::SeqCst);
    for s in [&V_START, &V_END, &DURING]
        .into_iter()
        .chain(COPIES.iter())
        .chain(STOP.iter())
    {
        s.store(0, Ordering::SeqCst);
    }
    let mut retype = |ty, bits, n, what| {
        objects
            .retype(ipc, ty, bits, n)
            .unwrap_or_else(|e| fail!("redteam: races: retyping {what}: {e}"))
    };
    let e = retype(ObjectType::Endpoint, 0, 1, "E");
    let idle = retype(ObjectType::Endpoint, 0, 1, "the idle endpoint");
    let c = retype(ObjectType::CNode, C_BITS, 1, "C");
    let tcbs = retype(ObjectType::Tcb, 0, 1 + k as u64, "V and the copiers");
    let b = objects
        .slots
        .alloc(2)
        .unwrap_or_else(|| fail!("redteam: races: no slots for B"));
    let probe = b + 1;
    cnode_mint(
        ipc,
        Slot::root_cnode(b),
        Slot::root_cnode(e),
        Rights::ALL,
        1,
    )
    .unwrap_or_else(|err| fail!("redteam: races: minting B: {err}"));
    let fill = rdtsc();
    for j in 0..INITIAL {
        cnode_copy(ipc, slot_in_c(c, j), Slot::root_cnode(b), Rights::ALL)
            .unwrap_or_else(|err| fail!("redteam: races: copying B into C[{j}]: {err}"));
    }
    let fill_us = (rdtsc() - fill) / (bi.tsc_hz / 1_000_000).max(1);
    // Threads of an earlier race stay blocked for good, so their stacks
    // may be used again.
    let vt = Thread {
        tcb: tcbs,
        fault_ep: 0,
        stack: STACKS[0],
        entry: revoker,
        args: [b, idle, 0, 0],
    };
    spawn::prepare(ipc, &vt).unwrap_or_else(|err| fail!("redteam: races: preparing V: {err}"));
    for i in 0..k {
        let buffer = spawn::root_frame_buffer(bi, 1 + i as u64)
            .unwrap_or_else(|| fail!("redteam: races: no IPC buffer for copier {i}"));
        let pt = Thread {
            tcb: tcbs + 1 + i as u64,
            fault_ep: 0,
            stack: STACKS[1 + i],
            entry: copier,
            args: [c, idle, buffer.addr, i as u64 | (k as u64) << 8],
        };
        let space = spawn::Space {
            buffer: Some(buffer),
            ..spawn::Space::ROOT
        };
        spawn::prepare_with(ipc, &pt, space)
            .unwrap_or_else(|err| fail!("redteam: races: preparing copier {i}: {err}"));
    }
    let start = |t: CPtr| {
        tcb_set_priority(ipc, t, CAP_INIT_TCB, PRIORITY)
            .and_then(|()| tcb_resume(t))
            .unwrap_or_else(|err| fail!("redteam: races: starting a thread: {err}"));
    };
    if !copiers_first {
        start(tcbs);
    }
    for i in 0..k {
        start(tcbs + 1 + i as u64);
    }
    if copiers_first {
        start(tcbs);
    }
    spawn::let_others_run(ipc);
    let result = V_RESULT.load(Ordering::SeqCst);
    let (t0, t1) = (V_START.load(Ordering::SeqCst), V_END.load(Ordering::SeqCst));
    if result != 0 || t1 == 0 {
        fail!("redteam: races: V's revoke ended with {result:#x}");
    }
    let us = (t1 - t0) / (bi.tsc_hz / 1_000_000).max(1);
    let during = DURING.load(Ordering::SeqCst);
    let total: u64 = COPIES
        .iter()
        .take(k)
        .map(|s| s.load(Ordering::SeqCst))
        .sum();
    let first = if copiers_first { "before" } else { "after" };
    println!(
        "redteam: races: {k} copier(s) started {first} V: V's revoke of {INITIAL} copies finished in {us} us, while the copiers made {during} copies ({total} in all); the root task's {INITIAL} copies took {fill_us} us"
    );
    for (i, s) in STOP.iter().enumerate().take(k) {
        if s.load(Ordering::SeqCst) != 1 {
            fail!(
                "redteam: races: copier {i} stopped by {} before the revoke caught up",
                s.load(Ordering::SeqCst)
            );
        }
    }
    // Nothing of B's is left: a copy from any slot of C fails.
    for j in 0..C_SLOTS {
        if cnode_copy(ipc, Slot::root_cnode(probe), slot_in_c(c, j), Rights::ALL).is_ok() {
            fail!("redteam: races: C[{j}] survived the revoke");
        }
    }
}

pub fn run(bi: &BootInfo) -> ! {
    let mut objects = ObjectAlloc::new(bi);
    race(bi, &mut objects, 0, false);
    race(bi, &mut objects, 1, false);
    race(bi, &mut objects, 1, true);
    race(bi, &mut objects, MAX_COPIERS, true);
    println!("redteam: races: the revoke finished against same-priority copiers every time");
    println!("TEST PASS");
    libsys::debug_halt(0)
}
