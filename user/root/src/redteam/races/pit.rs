//! The second half of `test=redteam-races` (brief 2, attacks 1, 2 and 4 on
//! the real kernel): an untyped U is revoked under waiters of every kind
//! while the PIT, at about 18.6 kHz on GSI 2, preempts the revoke, and the
//! root task, at 255 and waiting on the PIT's notification, acts at each
//! interrupt, which lands at the revoke's next preemption point.
//!
//! U holds endpoints E1 and E2, notification N, CNode K (256 slots, 240 of
//! them copies of E1, E2 and N, so their last capabilities may die inside
//! the revoke anywhere) and the TCB of W0, which receives on E2. Threads
//! outside U wait on U's objects: X0 sends on E1, X1 calls E1 behind it,
//! X2 receives on E2 behind W0, and X3, bound to N, waits on N. V, at 100,
//! revokes U. At the first interrupt the root task receives X0's message
//! from E1 (so X0's send completes), at the second it sends on E2 (W0 gets
//! it), and at every later one it copies one of U's descendants into a
//! free slot, so the revoke has more to do. Then the threads left run:
//! X1's `Call` must find E1 gone (`InvalidCapability`), and X2 and X3 must
//! restart, find nothing, and fault to the root task's endpoint with a
//! `CapFault`; and U must have no children: a retype from it succeeds.
//! The kernel's own checks run at every exit (`check_exit`, `check_slot`).
//! A round the PIT preempts fewer than three times, as a loaded host can
//! make it, shows all this but the preemption, so another round runs on
//! fresh objects, up to [`ROUNDS`]; the PIT's ports and handler serve them
//! all. Each waiter blocks before the next starts, so the queues' order is
//! the root task's, not the timer's.

use core::sync::atomic::{AtomicU64, Ordering};

use libsys::bootinfo::{CAP_INIT_TCB, CAP_IO_PORT_CONTROL, CAP_IRQ_CONTROL};
use libsys::device::{
    ioport_control_issue, ioport_out8, irq_control_get_isa, irq_handler_ack,
    irq_handler_set_notification,
};
use libsys::invoke::{
    Slot, cnode_copy, cnode_delete, cnode_mint, cnode_revoke, tcb_bind_notification, tcb_resume,
    tcb_set_priority, tcb_suspend, untyped_retype,
};
use libsys::notification::wait;
use libsys::{
    BootInfo, CPtr, Error, Ipc, Message, MessageInfo, ObjectAlloc, ObjectType, Rights, call,
    nb_recv, nb_send, println, recv, send,
};

use crate::fail;
use crate::spawn::{self, STACKS, Thread};

const PIT_CH0: u16 = 0x40;
const PIT_CMD: u16 = 0x43;
/// The PIT's divisor: 1,193,182 Hz / 64, about 18.6 kHz.
const DIVISOR: u16 = 64;
const V_PRIORITY: u64 = 100;
const X_PRIORITY: u64 = 50;
/// The badges of X2's and X3's fault endpoints, copies of the root task's.
const X2_BADGE: u64 = 0xF2;
const X3_BADGE: u64 = 0xF3;
/// The PIT notification's badge.
const PIT_BADGE: u64 = 1 << 20;
/// Copies of each of E1, E2 and N in K.
const COPIES: u64 = 80;

static V_DONE: AtomicU64 = AtomicU64::new(0);
static V_RESULT: AtomicU64 = AtomicU64::new(u64::MAX);
/// What each X thread's call returned: 0 not yet, else the label plus 1.
static X_OUT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static W0_GOT: AtomicU64 = AtomicU64::new(0);

fn ok<T>(r: Result<T, Error>, what: &str) -> T {
    r.unwrap_or_else(|e| fail!("redteam: races: {what}: {e}"))
}

fn root(n: CPtr) -> Slot {
    Slot::root_cnode(n)
}

/// Whether root slot `n` holds a capability, without changing it (as
/// `test=redteam-ipc` probes): `CNode_Move` of a slot onto itself.
fn occupied(ipc: Ipc, n: CPtr) -> bool {
    match libsys::invoke::cnode_move(ipc, root(n), root(n)) {
        Err(e) => e.kernel() == Some(libsys::SyscallError::DeleteFirst),
        Ok(()) => true,
    }
}

fn msg(label: u64) -> Message {
    Message::new(MessageInfo::new(label, 0, 0, 1), [label, 0, 0, 0])
}

extern "C" fn revoker(u: CPtr, idle: CPtr, _: u64, _: u64) -> ! {
    let r = cnode_revoke(root(u));
    V_RESULT.store(
        match r {
            Ok(()) => 0,
            Err(e) => e.kernel().map_or(u64::MAX - 1, |k| k.code() + 1),
        },
        Ordering::SeqCst,
    );
    V_DONE.store(1, Ordering::SeqCst);
    loop {
        recv(idle);
    }
}

/// X `i`: 0 sends on `obj`, 1 calls it, 2 receives on it, 3 waits on it;
/// records the label it got, then blocks on `idle` for good.
extern "C" fn x(i: u64, obj: CPtr, idle: CPtr, _: u64) -> ! {
    let label = match i {
        0 => {
            send(obj, &msg(0x50));
            0
        }
        1 => call(obj, &msg(0x51)).info.label(),
        2 => recv(obj).msg.info.label(),
        _ => wait(obj),
    };
    X_OUT[i as usize].store(label + 1, Ordering::SeqCst);
    loop {
        recv(idle);
    }
}

/// W0, a thread whose TCB is U's: receives on E2 once, then blocks on
/// `idle`.
extern "C" fn w0(e2: CPtr, idle: CPtr, _: u64, _: u64) -> ! {
    W0_GOT.store(recv(e2).msg.info.label() + 1, Ordering::SeqCst);
    loop {
        recv(idle);
    }
}

/// Rounds tried for one the PIT preempts at least three times: on a loaded
/// host QEMU's PIT can land fewer interrupts inside the revoke (the fresh
/// re-check saw 0 and 1), and such a round shows the rest of the test but
/// not the preemption, so another round runs, on fresh objects.
const ROUNDS: u64 = 4;

/// The PIT's capabilities, issued once for every round.
struct Pit {
    n: CPtr,
    port: CPtr,
    handler: CPtr,
}

pub fn run(_bi: &BootInfo, objects: &mut ObjectAlloc<'_>) {
    let ipc = Ipc::root();
    let mut retype = |ty, bits, n, what| {
        objects
            .retype(ipc, ty, bits, n)
            .unwrap_or_else(|e| fail!("redteam: races: retyping {what}: {e}"))
    };
    let fep = retype(ObjectType::Endpoint, 0, 1, "the fault endpoint");
    let idle = retype(ObjectType::Endpoint, 0, 1, "the idle endpoint");
    let pit_n = retype(ObjectType::Notification, 0, 1, "the PIT's notification");
    let s = objects
        .slots
        .alloc(3)
        .unwrap_or_else(|| fail!("redteam: races: no free slots"));
    let pit = Pit {
        n: pit_n,
        port: s,
        handler: s + 1,
    };
    let pit_badged = s + 2;
    // The PIT on GSI 2, signalling the root task.
    ok(
        ioport_control_issue(ipc, CAP_IO_PORT_CONTROL, PIT_CH0, PIT_CMD, root(pit.port)),
        "issuing the PIT's ports",
    );
    ok(
        irq_control_get_isa(ipc, CAP_IRQ_CONTROL, 0, root(pit.handler)),
        "issuing ISA IRQ 0",
    );
    ok(
        cnode_mint(ipc, root(pit_badged), root(pit.n), Rights::WRITE, PIT_BADGE),
        "minting the PIT's notification",
    );
    ok(
        irq_handler_set_notification(ipc, pit.handler, pit_badged),
        "binding the PIT",
    );
    for r in 1..=ROUNDS {
        let during = round(ipc, objects, fep, idle, &pit);
        if during >= 3 {
            return;
        }
        println!(
            "redteam: races: round {r}: the PIT preempted the revoke only {during} times, too few to show it{}",
            if r < ROUNDS { "; another round" } else { "" }
        );
    }
    fail!("redteam: races: in {ROUNDS} rounds the PIT never preempted the revoke three times");
}

/// One round on fresh objects: every check but the preemption count, which
/// it returns.
fn round(ipc: Ipc, objects: &mut ObjectAlloc<'_>, fep: CPtr, idle: CPtr, pit: &Pit) -> u64 {
    for o in &X_OUT {
        o.store(0, Ordering::SeqCst);
    }
    for a in [&V_DONE, &W0_GOT] {
        a.store(0, Ordering::SeqCst);
    }
    V_RESULT.store(u64::MAX, Ordering::SeqCst);
    let mut retype = |ty, bits, n, what| {
        objects
            .retype(ipc, ty, bits, n)
            .unwrap_or_else(|e| fail!("redteam: races: retyping {what}: {e}"))
    };
    let u = retype(ObjectType::Untyped, 16, 1, "U");
    let xs = retype(ObjectType::Tcb, 0, 5, "V and the X threads");
    let v = xs + 4;
    let s = objects
        .slots
        .alloc(9)
        .unwrap_or_else(|| fail!("redteam: races: no free slots"));
    let (e1, e2, n, k, w0_tcb) = (s, s + 1, s + 2, s + 3, s + 4);
    let (x2_fep, x3_fep) = (s + 5, s + 6);
    let (probe, spare) = (s + 7, s + 8);
    // U's objects, into root slots.
    for (ty, bits, at) in [
        (ObjectType::Endpoint, 0, e1),
        (ObjectType::Endpoint, 0, e2),
        (ObjectType::Notification, 0, n),
        (ObjectType::CNode, 8, k),
        (ObjectType::Tcb, 0, w0_tcb),
    ] {
        ok(
            untyped_retype(
                ipc,
                u,
                ty,
                bits,
                Slot::cnode_itself(libsys::bootinfo::CAP_INIT_CNODE),
                at,
                1,
            ),
            "retyping from U",
        );
    }
    for j in 0..3 * COPIES {
        let from = [e1, e2, n][(j % 3) as usize];
        ok(
            cnode_copy(ipc, Slot::new(k, j, 8), root(from), Rights::ALL),
            "filling K",
        );
    }
    for (at, badge) in [(x2_fep, X2_BADGE), (x3_fep, X3_BADGE)] {
        ok(
            cnode_mint(ipc, root(at), root(fep), Rights::ALL, badge),
            "minting a fault endpoint",
        );
    }
    // The waiters: W0 first on E2, then the X threads.
    let start = |t: CPtr, fault_ep, stack, entry, args, prio| {
        let th = Thread {
            tcb: t,
            fault_ep,
            stack: STACKS[stack],
            entry,
            args,
        };
        ok(spawn::prepare(ipc, &th), "preparing a thread");
        ok(tcb_set_priority(ipc, t, CAP_INIT_TCB, prio), "a priority");
        ok(tcb_resume(t), "resuming a thread");
    };
    // Each waiter blocks before the next starts, so the queues hold them
    // in this order whatever the timer does: X0's Send ahead of X1's Call
    // on E1, W0 ahead of X2 on E2 (with a one-tick slice a tick could run
    // X1 first, and the root task's receive would take X1's Call, which
    // it never answers: the fresh re-check's failure).
    start(w0_tcb, 0, 1, w0, [e2, idle, 0, 0], X_PRIORITY);
    spawn::let_others_run(ipc);
    ok(tcb_bind_notification(ipc, xs + 3, n), "binding X3 to N");
    let objs = [e1, e1, e2, n];
    let feps = [0, 0, x2_fep, x3_fep];
    for i in 0..4 {
        start(
            xs + i,
            feps[i as usize],
            2 + i as usize,
            x,
            [i, objs[i as usize], idle, 0],
            X_PRIORITY,
        );
        spawn::let_others_run(ipc);
    }
    if X_OUT.iter().any(|o| o.load(Ordering::SeqCst) != 0) {
        fail!("redteam: races: a waiter did not block");
    }
    let [lo, hi] = DIVISOR.to_le_bytes();
    for (p, b) in [(PIT_CMD, 0x34), (PIT_CH0, lo), (PIT_CH0, hi)] {
        ok(ioport_out8(pit.port, p, b), "starting the PIT");
    }
    start(v, 0, 0, revoker, [u, idle, 0, 0], V_PRIORITY);
    // Act at each interrupt until V's revoke is done.
    let mut wakes = 0u64;
    let mut during = 0u64;
    while V_DONE.load(Ordering::SeqCst) == 0 {
        let _ = wait(pit.n);
        wakes += 1;
        if V_DONE.load(Ordering::SeqCst) == 0 {
            during += 1;
            match during {
                // A receive on an empty slot would fault the root task;
                // nothing runs between the probe and the receive.
                1 if occupied(ipc, e1) => {
                    let _ = nb_recv(e1);
                }
                2 => nb_send(e2, &msg(0x52)),
                _ => {
                    // A descendant of U's, copied while its revoke runs.
                    let _ = cnode_delete(root(spare));
                    let j = during % (3 * COPIES);
                    let _ = cnode_copy(ipc, root(spare), Slot::new(k, j, 8), Rights::ALL);
                }
            }
        }
        ok(irq_handler_ack(pit.handler), "acking the PIT");
    }
    ok(ioport_out8(pit.port, PIT_CMD, 0x30), "stopping the PIT");
    if V_RESULT.load(Ordering::SeqCst) != 0 {
        fail!(
            "redteam: races: V's revoke of U ended with {:#x}",
            V_RESULT.load(Ordering::SeqCst)
        );
    }
    // The threads left run: X1 finds E1 gone, X2 and X3 fault.
    spawn::let_others_run(ipc);
    let x1 = X_OUT[1].load(Ordering::SeqCst);
    if x1 != libsys::SyscallError::InvalidCapability(0).code() + 1 {
        fail!("redteam: races: X1's Call returned {x1:#x}");
    }
    if X_OUT[0].load(Ordering::SeqCst) != 1 {
        fail!("redteam: races: X0's Send did not complete");
    }
    // X2 got the root task's message, if W0 had gone before it was sent;
    // otherwise it faults, as X3 always does.
    let x2_got = X_OUT[2].load(Ordering::SeqCst) == 0x52 + 1;
    let want: &[u64] = if x2_got {
        &[X3_BADGE]
    } else {
        &[X2_BADGE, X3_BADGE]
    };
    let mut faults = [0; 2];
    for f in faults.iter_mut().take(want.len()) {
        let r = nb_recv(fep);
        if r.msg.info.label() != 1 {
            fail!(
                "redteam: races: a fault with label {:#x}, badge {:#x}, not a CapFault",
                r.msg.info.label(),
                r.badge
            );
        }
        *f = r.badge;
    }
    let got = &mut faults[..want.len()];
    got.sort_unstable();
    if got != want {
        fail!("redteam: races: faults from {got:#x?}, not {want:#x?}");
    }
    // U has no children: a retype from it resets it.
    ok(
        untyped_retype(
            ipc,
            u,
            ObjectType::Endpoint,
            0,
            Slot::cnode_itself(libsys::bootinfo::CAP_INIT_CNODE),
            probe,
            1,
        ),
        "retyping from U after its revoke",
    );
    println!(
        "redteam: races: U revoked under every kind of waiter, the PIT preempting it {during} times ({wakes} wakes); X1's Call found E1 gone, {} faulted, W0 {}",
        if x2_got { "X3" } else { "X2 and X3" },
        if W0_GOT.load(Ordering::SeqCst) != 0 {
            "got the message before it died"
        } else {
            "died waiting"
        }
    );
    // The round's threads never run again, so the next round may reuse
    // their stacks.
    for t in xs..=v {
        ok(tcb_suspend(t), "suspending a thread of the round");
    }
    during
}
