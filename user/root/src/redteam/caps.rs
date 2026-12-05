//! The M10 red team's brief 1, capability confusion
//! (`docs/redteam/briefs/1-capabilities.md`), in ring 3.
//!
//! `test=redteam-caps` ([`run`]), in the root task's CSpace and threads of
//! its own:
//!
//! - **The depth chain** (attack 4): an untyped copied 4,091 times along
//!   a 4,096-slot CNode, all alive, to depth 4093; two untyped retyped from
//!   it at 4094, and from one of them a CNode, an endpoint, a notification,
//!   a frame and a PML4 at 4095, the limit. Copy and Mint of each, Copy of
//!   an untyped at 4095 and a retype from it, `TCB_Configure`,
//!   `TCB_SetSpace` and `TCB_SetIPCBuffer` with them,
//!   `IRQHandler_SetNotification` with the notification, and an IPC
//!   transfer of it must all be refused, while the same paths one level up
//!   work and the helper that received the transfer replies through
//!   `CNode_SaveCaller`. Then one `CNode_Revoke` of the chain's top deletes
//!   the 4,000-odd capabilities under it, timed.
//! - **Rights** (attack 2): `CNode_CancelBadgedSends` with each three of
//!   the four rights; rights words with bits 4 to 63 set; a capability
//!   with no rights; `Call` without Grant or GrantReply; a signal through
//!   a Read-only notification; binding, polling and receiving through a
//!   Write-only notification or endpoint, the last two in a thread whose
//!   cap faults come to the root task.
//! - **Lookups** (attack 3): slot arguments with depth 0, 65 and
//!   `u64::MAX`, and through a guard with too few and too many bits.
//! - **TCB slots** (attack 8): a thread whose CSpace root's guard fails
//!   every lookup, its fault endpoint's included, runs one system call and
//!   stops; an endpoint as CSpace, a PDPT as VSpace, a device frame as IPC
//!   buffer, a misaligned buffer and binding errors are refused.
//! - **Finalisation** (attack 10): copies of an endpoint and of a CNode
//!   interleaved in one CNode by Move and Rotate (which refuses
//!   endpoints, whatever the data), then deleted one by one; a thread
//!   blocked on the endpoint restarts (and cap faults) only when its last
//!   capability goes.
//!
//! - **A Zombie in view** (attacks 3, 5 and 8): a thread deletes a
//!   CNode of 2^18 slots (2^20 if that is too quick), its last capability,
//!   and a second thread of its priority runs when the timer preempts the
//!   deletion: it finds a Zombie in the slot, moves it with Mutate, and
//!   finds that no invocation, Copy, Mint, IPC transfer, lookup root or
//!   `TCB_Configure` takes it; the first
//!   thread's restarted Delete then finds the slot empty, and deleting the
//!   moved Zombie finishes the CNode.
//!
//! `test=redteam-caps-servers` ([`servers`]) starts uart, console, term,
//! tui, virtio-net and net as `test=tui` and `test=net` do, with a probe
//! in [`crate::servers`]'s `fill`: before each server starts, a thread
//! whose CSpace reaches that very CNode through a guard ([`probe`]) tries
//! what each of its 16 slots allows, as the server could (attack 9, I1).
//!
//! Every test ends with `TEST PASS` and `DebugHalt(0)`, or `TEST FAIL`.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use libsys::bootinfo::{
    CAP_INIT_CNODE, CAP_INIT_TCB, CAP_INIT_VSPACE, CAP_IO_PORT_CONTROL, CAP_IRQ_CONTROL,
    MAX_UNTYPED,
};
use libsys::console::Client;
use libsys::device::{
    ioport_in8, irq_control_get_isa, irq_handler_ack, irq_handler_set_notification,
};
use libsys::invoke::{
    Slot, cnode_cancel_badged_sends, cnode_copy, cnode_delete, cnode_mint, cnode_move,
    cnode_mutate, cnode_revoke, cnode_rotate, cnode_save_caller, invoke, tcb_bind_notification,
    tcb_configure, tcb_resume, tcb_set_ipc_buffer, tcb_set_priority, tcb_suspend,
    tcb_write_registers, untyped_retype,
};
use libsys::{
    BootInfo, CPtr, Error, Ipc, IpcBufferFrame, LookupFailure, Message, MessageInfo, ObjectAlloc,
    ObjectType, Registers, Rights, SyscallError, UserReg, call, compose, nb_recv, poll, println,
    recv, send, signal,
};
use root::check::console::ROOT;

use super::{FAULT_BADGE, USER_REGS, mint_fault_ep};
use crate::fail;
use crate::servers::{self, Peer};
use crate::spawn::{self, STACKS, Thread};

/// Labels and codes (`docs/abi.md`, "Invocation label index", "Errors").
const CNODE_COPY: u64 = 0x13;
const CNODE_MOVE: u64 = 0x15;
const TCB_SET_SPACE: u64 = 0x28;
const FRAME_MAP: u64 = 0x50;
const CAP_FAULT: u64 = 1;
const INVALID_ARGUMENT: u64 = 1;
const INVALID_CAPABILITY: u64 = 2;
const ILLEGAL_OPERATION: u64 = 3;
/// `IOPort_In8`'s label (`docs/abi.md`, "IOPort").
const IOPORT_IN8: u64 = 0x71;

/// The helper threads' priority, below the root task's 255.
const HELPER_PRIORITY: u64 = 200;

fn root(n: CPtr) -> Slot {
    Slot::root_cnode(n)
}

/// An `Error` as the kernel's error, failing on a reply that does not
/// decode.
fn kernel<T>(r: Result<T, Error>) -> Result<(), SyscallError> {
    match r {
        Ok(_) => Ok(()),
        Err(e) => Err(e.kernel().unwrap_or_else(|| fail!("redteam: caps: {e:?}"))),
    }
}

fn expect<T>(what: &str, got: Result<T, Error>, want: Result<(), SyscallError>) {
    expect_n(what, "", 0, got, want);
}

/// As [`expect`], with `what`'s object and a number in the message.
fn expect_n<T>(
    what: &str,
    of: &str,
    n: u64,
    got: Result<T, Error>,
    want: Result<(), SyscallError>,
) {
    let got = kernel(got);
    if got != want {
        fail!("redteam: caps: {what} {of} {n:#x}: {got:?}, not {want:?}");
    }
}

fn ok<T>(what: &str, r: Result<T, Error>) -> T {
    r.unwrap_or_else(|e| fail!("redteam: caps: {what}: {e}"))
}

const ILLEGAL: Result<(), SyscallError> = Err(SyscallError::IllegalOperation);
const EMPTY: SyscallError = SyscallError::FailedLookup {
    source: true,
    failure: LookupFailure::MissingCapability { bits_left: 0 },
};

/// Whether the slot `s` names holds a capability, without changing it:
/// `CNode_Move` of the slot onto itself.
fn occupied(ipc: Ipc, s: Slot) -> bool {
    match kernel(cnode_move(ipc, s, s)) {
        Err(SyscallError::DeleteFirst) => true,
        Err(e) if e == EMPTY => false,
        other => fail!("redteam: caps: probing {s:?}: {other:?}"),
    }
}

/// The reply label and MR0 of a `Call` on `cap` with an empty message.
fn call_label(cap: CPtr) -> (u64, u64) {
    call_label_of(cap, &Message::new(MessageInfo::new(0, 0, 0, 0), [0; 4]))
}

/// The label and MR0 of `msg`'s `Call` on `cap`.
fn call_label_of(cap: CPtr, msg: &Message) -> (u64, u64) {
    let r = call(cap, msg);
    (r.info.label(), r.mr[0])
}

struct Alloc<'a, 'b> {
    ipc: Ipc,
    objects: &'a mut ObjectAlloc<'b>,
}

impl Alloc<'_, '_> {
    fn obj(&mut self, ty: ObjectType, bits: u64, what: &str) -> CPtr {
        self.objects
            .retype(self.ipc, ty, bits, 1)
            .unwrap_or_else(|e| fail!("redteam: caps: retyping {what}: {e}"))
    }

    fn slot(&mut self) -> CPtr {
        self.objects
            .slots
            .alloc(1)
            .unwrap_or_else(|| fail!("redteam: caps: no free slot"))
    }

    fn copy(&mut self, src: CPtr, rights: Rights) -> CPtr {
        let d = self.slot();
        ok("copying", cnode_copy(self.ipc, root(d), root(src), rights));
        d
    }

    fn mint(&mut self, src: CPtr, rights: Rights, badge: u64) -> CPtr {
        let d = self.slot();
        ok(
            "minting",
            cnode_mint(self.ipc, root(d), root(src), rights, badge),
        );
        d
    }
}

// ---------------------------------------------------------------------------
// The helper: receives on an endpoint and reports what arrived
// ---------------------------------------------------------------------------

/// The helper's receive slot and the slot it saves its caller into.
static H_RECEIVE: AtomicU64 = AtomicU64::new(0);
static H_SAVE: AtomicU64 = AtomicU64::new(0);

/// Receives on `ep` with the receive slot `H_RECEIVE`, then saves its
/// caller into `H_SAVE` and replies through it with the message's
/// `extra_caps`, whether the receive slot holds a capability, the
/// `CNode_SaveCaller` result and that of a `Frame_Map` of what arrived at
/// [`H_PAGE`] (each 0, or the error code plus 1; the map `u64::MAX` if
/// nothing arrived); empties the receive slot and goes round again.
extern "C" fn helper(ep: u64, buffer: u64, _: u64, _: u64) -> ! {
    let ipc = spawn::thread_ipc(buffer);
    loop {
        let rs = H_RECEIVE.load(Ordering::Relaxed);
        let save = H_SAVE.load(Ordering::Relaxed);
        ipc.set_receive_slot(Some(root(rs)));
        let r = recv(ep);
        let n = r.msg.info.extra_caps();
        let full = occupied(ipc, root(rs));
        let mapped = if full {
            result(invoke(
                Some(ipc),
                rs,
                FRAME_MAP,
                &[H_PAGE, u64::from(Rights::READ.0), 0],
                &[CAP_INIT_VSPACE],
            ))
        } else {
            u64::MAX
        };
        let saved = result(cnode_save_caller(root(save)));
        send(
            save,
            &Message::new(
                MessageInfo::new(0, 0, 0, 4),
                [n, full as u64, saved, mapped],
            ),
        );
        let _ = cnode_delete(root(rs));
    }
}

/// Where the helper maps a frame it received, under the root task's page
/// table, near its top (as `test=captransfer`'s pages).
const H_PAGE: u64 = 0x5F_3000;

/// 0 for success, else the error code plus 1.
fn result<T>(r: Result<T, Error>) -> u64 {
    match kernel(r) {
        Ok(()) => 0,
        Err(e) => e.code() + 1,
    }
}

/// What the helper reports for one `Call` on its endpoint `ep` carrying
/// `cap`: `extra_caps`, whether its receive slot filled, the
/// `CNode_SaveCaller` result and the `Frame_Map` result.
fn transfer(ipc: Ipc, ep: CPtr, cap: CPtr) -> [u64; 4] {
    let r = call(ep, &compose(Some(ipc), 0, &[], &[cap]));
    if r.info.label() != 0 {
        fail!(
            "redteam: caps: the helper's reply has label {}",
            r.info.label()
        );
    }
    r.mr
}

// ---------------------------------------------------------------------------
// A thread that makes one receive or call and faults
// ---------------------------------------------------------------------------

/// What [`one_call`] does with its CPtr.
const DO_POLL: u64 = 0;
const DO_RECV: u64 = 1;
const DO_SEND: u64 = 2;

/// System calls [`one_call`] began.
static CALLS: AtomicU64 = AtomicU64::new(0);

/// Polls, receives on or sends on `cptr`, for ever; counts each attempt.
extern "C" fn one_call(what: u64, cptr: u64, _: u64, _: u64) -> ! {
    loop {
        CALLS.fetch_add(1, Ordering::Relaxed);
        match what {
            DO_POLL => {
                let _ = nb_recv(cptr);
            }
            DO_RECV => {
                let _ = recv(cptr);
            }
            _ => send(cptr, &Message::new(MessageInfo::new(0, 0, 0, 0), [0; 4])),
        }
    }
}

/// Starts `tcb` in [`one_call`] on stack `k` with `what` and `cptr`.
fn start_one(ipc: Ipc, tcb: CPtr, k: usize, what: u64, cptr: u64) {
    let regs = Registers::ZERO
        .with(UserReg::Rip, one_call as *const () as u64)
        .with(UserReg::Rsp, STACKS[k].top() - 8)
        .with(UserReg::Rflags, 0x202)
        .with(UserReg::Rdi, what)
        .with(UserReg::Rsi, cptr);
    ok(
        "starting a thread",
        tcb_write_registers(ipc, tcb, true, &regs, USER_REGS),
    );
}

/// Expects the next message on `fe` to be a receive-phase cap fault at
/// `cptr` from the thread with [`FAULT_BADGE`], and suspends `tcb`.
fn expect_cap_fault(what: &str, fe: CPtr, tcb: CPtr, cptr: u64) {
    let r = recv(fe);
    let m = r.msg.mr;
    if r.badge != FAULT_BADGE || r.msg.info.label() != CAP_FAULT || m[1] != cptr || m[2] != 1 {
        fail!(
            "redteam: caps: {what}: badge {:#x}, label {}, mr {m:x?}; want a receive-phase cap fault at {cptr:#x}",
            r.badge,
            r.msg.info.label()
        );
    }
    ok("suspending", tcb_suspend(tcb));
}

// ---------------------------------------------------------------------------
// test=redteam-caps
// ---------------------------------------------------------------------------

pub fn run(bi: &BootInfo) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let mut a = Alloc {
        ipc,
        objects: &mut objects,
    };
    // The fault endpoint of every helper, badged FAULT_BADGE.
    let fe = a.obj(ObjectType::Endpoint, 0, "the fault endpoint");
    let fe_badged = a.slot();
    mint_fault_ep(ipc, fe, fe_badged);
    let helper_tcb = a.obj(ObjectType::Tcb, 0, "the helper");
    let x = a.obj(ObjectType::Endpoint, 0, "the helper's endpoint");
    let buffer = spawn::root_frame_buffer(bi, 1)
        .unwrap_or_else(|| fail!("redteam: caps: no second KiB of the root task's buffer frame"));
    H_RECEIVE.store(a.slot(), Ordering::Relaxed);
    H_SAVE.store(a.slot(), Ordering::Relaxed);
    let t = Thread {
        tcb: helper_tcb,
        fault_ep: fe_badged,
        stack: STACKS[1],
        entry: helper,
        args: [x, buffer.addr, 0, 0],
    };
    ok(
        "starting the helper",
        spawn::prepare_with(
            ipc,
            &t,
            spawn::Space {
                buffer: Some(buffer),
                ..spawn::Space::ROOT
            },
        )
        .and_then(|()| tcb_set_priority(ipc, helper_tcb, CAP_INIT_TCB, HELPER_PRIORITY))
        .and_then(|()| tcb_resume(helper_tcb)),
    );

    depth_chain(bi, &mut a, x);
    transfers(bi, &mut a, x);
    rights(&mut a, fe, fe_badged);
    lookups(&mut a);
    tcb_slots(bi, &mut a, fe, fe_badged);
    finalisation(&mut a, fe, fe_badged);
    zombie_in_view(bi, &mut a, x);
    println!("TEST PASS");
    libsys::debug_halt(0)
}

/// Attack 4: the depth chain, every install path at the limit, and the
/// revoke of a real chain.
fn depth_chain(bi: &BootInfo, a: &mut Alloc<'_, '_>, x: CPtr) {
    const RADIX: u64 = 12;
    const COPIES: u64 = 4091;
    let ipc = a.ipc;
    // U is at depth 1, a child of a boot untyped; K[i] at depth 2 + i.
    let u = a.obj(ObjectType::Untyped, 16, "the chain's untyped");
    let k = a.obj(ObjectType::CNode, RADIX, "the chain's CNode");
    let ks = |i| Slot::new(k, i, RADIX);
    let t0 = libsys::rdtsc();
    ok("copying U", cnode_copy(ipc, ks(0), root(u), Rights::ALL));
    for i in 0..COPIES {
        cnode_copy(ipc, ks(i + 1), ks(i), Rights::ALL)
            .unwrap_or_else(|e| fail!("redteam: caps: chain copy {}: {e}", i + 1));
    }
    let built = libsys::rdtsc() - t0;
    // R, at depth 4093, then A and B at 4094.
    let r = a.slot();
    ok(
        "moving the chain's end",
        cnode_move(ipc, root(r), ks(COPIES)),
    );
    let retype_into = |ut, ty, bits, at| {
        untyped_retype(ipc, ut, ty, bits, Slot::cnode_itself(CAP_INIT_CNODE), at, 1)
    };
    let ua = a.slot();
    let ub = a.slot();
    ok("A", retype_into(r, ObjectType::Untyped, 15, ua));
    ok("B", retype_into(r, ObjectType::Untyped, 14, ub));
    // From A, at 4095.
    let mut at_limit = [0; 5];
    for (i, (ty, bits)) in [
        (ObjectType::Pml4, 0),
        (ObjectType::Frame4K, 0),
        (ObjectType::CNode, 1),
        (ObjectType::Endpoint, 0),
        (ObjectType::Notification, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let s = a.slot();
        ok("an object at the limit", retype_into(ua, ty, bits, s));
        at_limit[i] = s;
    }
    let [pm, fr, cn, ep, nt] = at_limit;
    let d = a.slot();
    for (what, s) in [
        ("PML4", pm),
        ("frame", fr),
        ("CNode", cn),
        ("endpoint", ep),
        ("notification", nt),
    ] {
        expect_n(
            "Copy at 4095 of the",
            what,
            s,
            cnode_copy(ipc, root(d), root(s), Rights::ALL),
            ILLEGAL,
        );
        expect_n(
            "Mint at 4095 of the",
            what,
            s,
            cnode_mint(ipc, root(d), root(s), Rights::ALL, 0x77),
            ILLEGAL,
        );
    }
    // B' at 4095: one level up works; at the limit, nothing more.
    let bp = a.slot();
    ok(
        "copying B to 4095",
        cnode_copy(ipc, root(bp), root(ub), Rights::ALL),
    );
    expect(
        "Copy of the untyped at 4095",
        cnode_copy(ipc, root(d), root(bp), Rights::ALL),
        ILLEGAL,
    );
    expect(
        "Mint of the untyped at 4095",
        cnode_mint(ipc, root(d), root(bp), Rights::ALL, 1),
        ILLEGAL,
    );
    expect(
        "a retype from the untyped at 4095",
        retype_into(bp, ObjectType::Endpoint, 0, d),
        ILLEGAL,
    );
    // TCB installs.
    let tcb = a.obj(ObjectType::Tcb, 0, "a TCB");
    let buf = |frame| {
        Some(IpcBufferFrame {
            addr: 0x7000_0000,
            frame,
        })
    };
    expect(
        "TCB_Configure with the CNode at 4095",
        tcb_configure(ipc, tcb, 0, cn, 0, CAP_INIT_VSPACE, None),
        ILLEGAL,
    );
    expect(
        "TCB_Configure with the CNode at 4095 and a guard",
        tcb_configure(ipc, tcb, 0, cn, 63, CAP_INIT_VSPACE, None),
        ILLEGAL,
    );
    expect(
        "TCB_Configure with the PML4 at 4095",
        tcb_configure(ipc, tcb, 0, CAP_INIT_CNODE, 0, pm, None),
        ILLEGAL,
    );
    expect(
        "TCB_Configure with the frame at 4095",
        tcb_configure(ipc, tcb, 0, CAP_INIT_CNODE, 0, CAP_INIT_VSPACE, buf(fr)),
        ILLEGAL,
    );
    expect(
        "TCB_SetSpace with the CNode at 4095",
        invoke(
            Some(ipc),
            tcb,
            TCB_SET_SPACE,
            &[0, 0],
            &[cn, CAP_INIT_VSPACE],
        ),
        ILLEGAL,
    );
    expect(
        "TCB_SetSpace with the PML4 at 4095",
        invoke(
            Some(ipc),
            tcb,
            TCB_SET_SPACE,
            &[0, 0],
            &[CAP_INIT_CNODE, pm],
        ),
        ILLEGAL,
    );
    expect(
        "TCB_SetIPCBuffer with the frame at 4095",
        tcb_set_ipc_buffer(ipc, tcb, buf(fr)),
        ILLEGAL,
    );
    // The same one level up.
    let pm1 = a.obj(ObjectType::Pml4, 0, "a PML4");
    let fr1 = a.obj(ObjectType::Frame4K, 0, "a frame");
    ok(
        "TCB_Configure one level up",
        tcb_configure(ipc, tcb, 0, CAP_INIT_CNODE, 0, pm1, buf(fr1)),
    );
    // IRQHandler_SetNotification.
    let h = a.slot();
    ok(
        "IRQControl_GetISA(3)",
        irq_control_get_isa(ipc, CAP_IRQ_CONTROL, 3, root(h)),
    );
    expect(
        "IRQHandler_SetNotification with the notification at 4095",
        irq_handler_set_notification(ipc, h, nt),
        ILLEGAL,
    );
    let n1 = a.obj(ObjectType::Notification, 0, "a notification");
    ok(
        "IRQHandler_SetNotification one level up",
        irq_handler_set_notification(ipc, h, n1),
    );
    ok("deleting the handler", cnode_delete(root(h)));
    // IPC transfer: the copy is refused, so nothing is processed; one
    // level up it arrives. The helper replies through CNode_SaveCaller.
    let got = transfer(ipc, x, nt);
    if got != [0, 0, 0, u64::MAX] {
        fail!("redteam: caps: the transfer of the notification at 4095 gave {got:?}");
    }
    let got = transfer(ipc, x, n1);
    if got[..3] != [1, 1, 0] {
        fail!("redteam: caps: the transfer one level up gave {got:?}");
    }
    // The chain's revoke: K[0..=4090] and R and everything under it.
    let t0 = libsys::rdtsc();
    ok("revoking the chain", cnode_revoke(root(u)));
    let revoked = libsys::rdtsc() - t0;
    for (what, s) in [
        ("K[0]", ks(0)),
        ("K[4090]", ks(COPIES - 1)),
        ("R", root(r)),
        ("A", root(ua)),
        ("B'", root(bp)),
        ("the endpoint at 4095", root(ep)),
    ] {
        if occupied(ipc, s) {
            fail!("redteam: caps: {what} survived the chain's revoke");
        }
    }
    let ms = |t: u64| t / (bi.tsc_hz / 1000).max(1);
    println!(
        "redteam: caps: depth chain: {} live copies to 4093, objects at 4095 refused by Copy, Mint, Retype, TCB_Configure, TCB_SetSpace, TCB_SetIPCBuffer, IRQHandler_SetNotification and IPC transfer; built in {} ms, one revoke in {} ms",
        COPIES + 1,
        ms(built),
        ms(revoked)
    );
}

/// Attacks 5 and 7: what `derive` refuses, through IPC transfer, and a
/// mapped frame arriving unmapped.
fn transfers(bi: &BootInfo, a: &mut Alloc<'_, '_>, x: CPtr) {
    let ipc = a.ipc;
    let ut = a.obj(ObjectType::Untyped, 12, "an untyped");
    let child = a.slot();
    ok(
        "a child of it",
        untyped_retype(
            ipc,
            ut,
            ObjectType::Endpoint,
            0,
            Slot::cnode_itself(CAP_INIT_CNODE),
            child,
            1,
        ),
    );
    // BootInfo's paging structures: the root task's PDPTs, page
    // directories and page tables, never derived.
    let paging = bi.user_image_paging;
    let refused = [
        ("IRQControl", CAP_IRQ_CONTROL),
        ("IOPortControl", CAP_IO_PORT_CONTROL),
        ("an untyped with a child", ut),
    ]
    .into_iter()
    .chain((paging.start..paging.end).map(|s| ("a paging structure", s)));
    for (what, cap) in refused {
        let got = transfer(ipc, x, cap);
        if got != [0, 0, 0, u64::MAX] {
            fail!("redteam: caps: the transfer of {what} in slot {cap} gave {got:?}");
        }
    }
    // The root task's first image frame, mapped at the image's start:
    // its copy arrives unmapped, so the helper maps it.
    let frame = bi.user_image_frames.start;
    let got = transfer(ipc, x, frame);
    if got != [1, 1, 0, 0] {
        fail!("redteam: caps: the transfer of a mapped frame gave {got:?}");
    }
    for (what, cap) in [("the PML4", CAP_INIT_VSPACE), ("the TCB", CAP_INIT_TCB)] {
        let got = transfer(ipc, x, cap);
        if got[..3] != [1, 1, 0] {
            fail!("redteam: caps: the transfer of {what} gave {got:?}");
        }
    }
    println!(
        "redteam: caps: transfer: IRQControl, IOPortControl, a PDPT, a page directory, a page table and an untyped with a child refused; a mapped frame arrives unmapped"
    );
}

/// Attack 2: rights words and the operations each right gates.
fn rights(a: &mut Alloc<'_, '_>, fe: CPtr, fe_badged: CPtr) {
    let ipc = a.ipc;
    let e = a.obj(ObjectType::Endpoint, 0, "E");
    let eb = a.mint(e, Rights::ALL, 0x42);
    for missing in [
        Rights::WRITE,
        Rights::READ,
        Rights::GRANT,
        Rights::GRANT_REPLY,
    ] {
        let three = Rights(Rights::ALL.0 & !missing.0);
        for (what, src) in [("badged", eb), ("unbadged", e)] {
            let c = a.copy(src, three);
            expect_n(
                "CNode_CancelBadgedSends on an endpoint",
                what,
                u64::from(three.0),
                cnode_cancel_badged_sends(root(c)),
                ILLEGAL,
            );
        }
    }
    ok(
        "CNode_CancelBadgedSends with all four rights",
        cnode_cancel_badged_sends(root(eb)),
    );
    // Rights words with bits 4 to 63: only bits 0 to 3 count.
    let none = a.slot();
    let all = a.slot();
    for (word, s) in [(0xFFFF_FFFF_FFFF_FFF0, none), (u64::MAX, all)] {
        ok(
            "a raw CNode_Copy",
            invoke(
                Some(ipc),
                CAP_INIT_CNODE,
                CNODE_COPY,
                &[s, 64, eb, 64, word],
                &[CAP_INIT_CNODE],
            ),
        );
    }
    expect(
        "CNode_CancelBadgedSends on a copy with rights word 0x...FFF0",
        cnode_cancel_badged_sends(root(none)),
        ILLEGAL,
    );
    ok(
        "CNode_CancelBadgedSends on a copy with rights word u64::MAX",
        cnode_cancel_badged_sends(root(all)),
    );
    if call_label(none) != (INVALID_CAPABILITY, 0) {
        fail!("redteam: caps: a Call on an endpoint copy with no rights did not fail");
    }
    // Write alone: no Call. Read alone: a Send returns at once.
    let w = a.copy(e, Rights::WRITE);
    if call_label(w) != (INVALID_CAPABILITY, 0) {
        fail!("redteam: caps: a Call without Grant or GrantReply did not fail");
    }
    send(
        a.copy(e, Rights::READ),
        &Message::new(MessageInfo::new(0, 0, 0, 0), [0; 4]),
    );
    // Notifications.
    let n = a.obj(ObjectType::Notification, 0, "N");
    let nr = a.copy(n, Rights::READ);
    let nwb = a.mint(n, Rights::WRITE, 0x8);
    let nrb = a.mint(n, Rights::READ, 0x10);
    signal(nrb);
    if poll(nr) != 0 {
        fail!("redteam: caps: a signal through a Read-only notification arrived");
    }
    if call_label(nrb) != (INVALID_CAPABILITY, 0) {
        fail!("redteam: caps: a Call on a Read-only notification did not fail");
    }
    signal(nwb);
    if poll(nr) != 0x8 {
        fail!("redteam: caps: a signal through a Write-only notification was lost");
    }
    let tcb = a.obj(ObjectType::Tcb, 0, "a TCB");
    expect(
        "TCB_BindNotification through a Write-only notification",
        tcb_bind_notification(ipc, tcb, nwb),
        ILLEGAL,
    );
    // Polling and receiving without Read: cap faults, to the root task.
    let prober = a.obj(ObjectType::Tcb, 0, "the prober");
    ok(
        "configuring the prober",
        tcb_configure(
            ipc,
            prober,
            fe_badged,
            CAP_INIT_CNODE,
            0,
            CAP_INIT_VSPACE,
            None,
        )
        .and_then(|()| tcb_set_priority(ipc, prober, CAP_INIT_TCB, HELPER_PRIORITY)),
    );
    for (what, how, cptr) in [
        ("a poll of a Write-only notification", DO_POLL, nwb),
        ("a Recv on a Write-only notification", DO_RECV, nwb),
        ("a Recv on a Write-only endpoint", DO_RECV, w),
        ("a poll of an endpoint with no rights", DO_POLL, none),
    ] {
        start_one(ipc, prober, 2, how, cptr);
        expect_cap_fault(what, fe, prober, cptr);
    }
    println!(
        "redteam: caps: rights: CancelBadgedSends needs all four, rights words keep bits 0-3, no Call without Grant or GrantReply, no signal without Write, no bind, poll or Recv without Read"
    );
}

/// Attack 3: slot arguments' depths, and lookups through a guard.
fn lookups(a: &mut Alloc<'_, '_>) {
    const G_GUARD: u64 = 0b101;
    let ipc = a.ipc;
    let e = a.obj(ObjectType::Endpoint, 0, "an endpoint");
    let d = a.slot();
    for depth in [0, 65, u64::MAX] {
        expect_n(
            "a slot argument with depth",
            "",
            depth,
            invoke(
                Some(ipc),
                CAP_INIT_CNODE,
                CNODE_MOVE,
                &[d, depth, e, 64],
                &[CAP_INIT_CNODE],
            ),
            Err(SyscallError::RangeError { min: 1, max: 64 }),
        );
    }
    // A CNode G of 4 slots with a 3-bit guard 0b101, in a root slot: its
    // slots are 5 bits deep from its capability. Through G, G's own
    // capability in its slot 1 with a 59-bit guard names G's slots with
    // 5 + 59 + 2 bits, too many; with 57 bits, exactly 64.
    let g0 = a.obj(ObjectType::CNode, 2, "G");
    let g = a.slot();
    ok(
        "minting G with a guard",
        cnode_mint(ipc, root(g), root(g0), Rights::ALL, 3 | G_GUARD << 6),
    );
    let gs = |i, depth| Slot::new(g, i, depth);
    ok(
        "G's capability in its slot 1, guard 57 bits of 0",
        cnode_mint(ipc, gs(G_GUARD << 2 | 1, 5), root(g0), Rights::ALL, 57),
    );
    ok(
        "e into G's slot 2",
        cnode_copy(ipc, gs(G_GUARD << 2 | 2, 5), root(e), Rights::ALL),
    );
    // The same index with two depths: 5 bits name slot 2 of G; with the
    // depth of G and G again, 64 bits, slot 2 again by another path.
    let via = (G_GUARD << 2 | 1) << 59 | 2;
    if !occupied(ipc, gs(G_GUARD << 2 | 2, 5)) || !occupied(ipc, gs(via, 64)) {
        fail!("redteam: caps: a slot of G is not found through G's guard and its own");
    }
    // A wrong guard bit, too few bits for a level, and leftover bits.
    for (index, depth, want) in [
        (
            0b100 << 2 | 2,
            5,
            SyscallError::FailedLookup {
                source: false,
                failure: LookupFailure::GuardMismatch {
                    bits_left: 5,
                    guard: 0b101,
                    guard_size: 3,
                },
            },
        ),
        (
            G_GUARD << 1 | 1,
            4,
            SyscallError::FailedLookup {
                source: false,
                failure: LookupFailure::DepthMismatch {
                    bits_left: 4,
                    bits_found: 5,
                },
            },
        ),
        (
            (G_GUARD << 2 | 2) << 1,
            6,
            SyscallError::FailedLookup {
                source: false,
                failure: LookupFailure::DepthMismatch {
                    bits_left: 1,
                    bits_found: 0,
                },
            },
        ),
    ] {
        let s = gs(index, depth);
        expect_n(
            "a lookup through G of index",
            "",
            index,
            cnode_move(ipc, s, s),
            Err(want),
        );
    }
    // G's guard Mutated between two lookups: the old name fails, the new
    // one reaches the same slot. Root slot `g2` takes G's capability.
    let g2 = a.slot();
    ok(
        "G's guard Mutated to 0b110",
        cnode_mutate(ipc, root(g2), root(g), 3 | 0b110 << 6),
    );
    expect_n(
        "a lookup through G's old guard, after the Mutate, of index",
        "",
        G_GUARD << 2 | 2,
        cnode_move(
            ipc,
            Slot::new(g2, G_GUARD << 2 | 2, 5),
            Slot::new(g2, G_GUARD << 2 | 2, 5),
        ),
        Err(SyscallError::FailedLookup {
            source: false,
            failure: LookupFailure::GuardMismatch {
                bits_left: 5,
                guard: 0b110,
                guard_size: 3,
            },
        }),
    );
    if !occupied(ipc, Slot::new(g2, 0b110 << 2 | 2, 5)) {
        fail!("redteam: caps: G's slot 2 is not found through the Mutated guard");
    }
    println!(
        "redteam: caps: lookups: depth 0, 65 and u64::MAX refused; guards, depth and leftover bits checked through two levels; a guard Mutated between two lookups"
    );
}

/// Attack 8: TCB slots, and binding.
fn tcb_slots(bi: &BootInfo, a: &mut Alloc<'_, '_>, fe: CPtr, fe_badged: CPtr) {
    let ipc = a.ipc;
    let tcb = a.obj(ObjectType::Tcb, 0, "a TCB");
    let e = a.obj(ObjectType::Endpoint, 0, "an endpoint");
    let pdpt = a.obj(ObjectType::Pdpt, 0, "a PDPT");
    expect(
        "an endpoint as CSpace",
        tcb_configure(ipc, tcb, 0, e, 0, CAP_INIT_VSPACE, None),
        ILLEGAL,
    );
    expect(
        "a PDPT as VSpace",
        tcb_configure(ipc, tcb, 0, CAP_INIT_CNODE, 0, pdpt, None),
        ILLEGAL,
    );
    expect(
        "an endpoint as VSpace in SetSpace",
        invoke(Some(ipc), tcb, TCB_SET_SPACE, &[0, 0], &[CAP_INIT_CNODE, e]),
        ILLEGAL,
    );
    let fr = a.obj(ObjectType::Frame4K, 0, "a frame");
    expect(
        "a misaligned IPC buffer",
        tcb_set_ipc_buffer(
            ipc,
            tcb,
            Some(IpcBufferFrame {
                addr: 0x7000_0200,
                frame: fr,
            }),
        ),
        Err(SyscallError::AlignmentError),
    );
    if let Some((i, _)) = bi.untyped().iter().enumerate().find(|(_, u)| u.device()) {
        let dev = a
            .objects
            .retype_from(ipc, bi.untyped.start + i as u64, ObjectType::Frame4K, 0, 1)
            .unwrap_or_else(|e| fail!("redteam: caps: retyping a device frame: {e}"));
        expect(
            "a device frame as IPC buffer",
            tcb_set_ipc_buffer(
                ipc,
                tcb,
                Some(IpcBufferFrame {
                    addr: 0x7000_0000,
                    frame: dev,
                }),
            ),
            ILLEGAL,
        );
    }
    // A 2 MiB frame is a buffer like any other: the kernel uses the
    // address modulo 2 MiB (host tests: `core/src/tcb/tests.rs`).
    let big = a.obj(ObjectType::Frame2M, 0, "a 2 MiB frame");
    ok(
        "a 2 MiB frame as IPC buffer",
        tcb_set_ipc_buffer(
            ipc,
            tcb,
            Some(IpcBufferFrame {
                addr: 0x7FFF_FC00,
                frame: big,
            }),
        ),
    );
    ok("no IPC buffer", tcb_set_ipc_buffer(ipc, tcb, None));
    // A CSpace whose guard fails every lookup, the fault endpoint's too:
    // the thread's first Send faults, its fault cannot be delivered, and it
    // stops, Inactive, after one attempt.
    let c = a.obj(ObjectType::CNode, 2, "a CNode");
    ok(
        "a fault endpoint in that CNode",
        cnode_copy(ipc, Slot::new(c, 1, 2), root(fe_badged), Rights::ALL),
    );
    ok(
        "configuring the thread with a guard that fails every lookup",
        tcb_configure(ipc, tcb, 1, c, 62 | 0x2A << 6, CAP_INIT_VSPACE, None)
            .and_then(|()| tcb_set_priority(ipc, tcb, CAP_INIT_TCB, HELPER_PRIORITY)),
    );
    CALLS.store(0, Ordering::Relaxed);
    start_one(ipc, tcb, 3, DO_SEND, 1);
    spawn::let_others_run(ipc);
    let r = nb_recv(fe);
    if r.badge != 0 || CALLS.load(Ordering::Relaxed) != 1 {
        fail!(
            "redteam: caps: the thread whose lookups all fail made {} calls and sent badge {:#x}",
            CALLS.load(Ordering::Relaxed),
            r.badge
        );
    }
    // Binding: two threads to one notification, a notification with a
    // waiter, a thread bound twice.
    let n = a.obj(ObjectType::Notification, 0, "N");
    let t2 = a.obj(ObjectType::Tcb, 0, "a second TCB");
    ok("binding", tcb_bind_notification(ipc, tcb, n));
    expect(
        "a second thread bound to one notification",
        tcb_bind_notification(ipc, t2, n),
        ILLEGAL,
    );
    let n2 = a.obj(ObjectType::Notification, 0, "N2");
    expect(
        "a bound thread bound again",
        tcb_bind_notification(ipc, tcb, n2),
        ILLEGAL,
    );
    // t2 waits on N, bound to the other thread: a cap fault, as a
    // receive on a capability it cannot use.
    ok(
        "configuring the second thread",
        tcb_configure(ipc, t2, fe_badged, CAP_INIT_CNODE, 0, CAP_INIT_VSPACE, None)
            .and_then(|()| tcb_set_priority(ipc, t2, CAP_INIT_TCB, HELPER_PRIORITY)),
    );
    start_one(ipc, t2, 4, DO_RECV, n);
    expect_cap_fault(
        "a wait on a notification bound to another thread",
        fe,
        t2,
        n,
    );
    // A notification with a waiter cannot be bound.
    start_one(ipc, t2, 4, DO_RECV, n2);
    spawn::let_others_run(ipc);
    let t3 = a.obj(ObjectType::Tcb, 0, "a third TCB");
    expect(
        "binding a notification with a waiter",
        tcb_bind_notification(ipc, t3, n2),
        ILLEGAL,
    );
    ok("suspending", tcb_suspend(t2));
    println!(
        "redteam: caps: TCB slots: wrong types refused, a CSpace whose guard fails every lookup stops its thread after one call, binding one to one"
    );
}

/// Attack 10: only the last capability to an endpoint finalises it.
fn finalisation(a: &mut Alloc<'_, '_>, fe: CPtr, fe_badged: CPtr) {
    let ipc = a.ipc;
    let e1 = a.obj(ObjectType::Endpoint, 0, "E1");
    let g = a.obj(ObjectType::CNode, 2, "G");
    let w = a.obj(ObjectType::Tcb, 0, "the waiter");
    ok(
        "configuring the waiter",
        tcb_configure(ipc, w, fe_badged, CAP_INIT_CNODE, 0, CAP_INIT_VSPACE, None)
            .and_then(|()| tcb_set_priority(ipc, w, CAP_INIT_TCB, HELPER_PRIORITY)),
    );
    // The waiter receives on a copy of E1 in slot `wc`.
    let wc = a.copy(e1, Rights::ALL);
    start_one(ipc, w, 5, DO_RECV, wc);
    spawn::let_others_run(ipc);
    // A CNode of 8 slots: E1's original, a badged copy and its copy, and
    // the CNode G's original and a copy, interleaved by Move and Rotate.
    let c = a.obj(ObjectType::CNode, 3, "the CNode");
    let cs = |i| Slot::new(c, i, 3);
    ok("E1 in", cnode_move(ipc, cs(0), root(e1)));
    ok("G in", cnode_move(ipc, cs(1), root(g)));
    ok("E1 badged", cnode_mint(ipc, cs(2), cs(0), Rights::ALL, 9));
    ok("its copy", cnode_copy(ipc, cs(3), cs(2), Rights::ALL));
    ok("G's copy", cnode_copy(ipc, cs(4), cs(1), Rights::ALL));
    // Rotate applies Mutate's data to both capabilities it moves, and an
    // endpoint takes none, not even 0 (abi, "Capability data"; seL4's
    // `updateCapData` with `preserve`): endpoints only Move.
    expect(
        "a Rotate of endpoints",
        cnode_rotate(ipc, cs(5), 0, cs(3), 0, cs(0)),
        ILLEGAL,
    );
    // Rotate G's copy to 5 and G to 4; E1's badged copy's copy to 1; swap
    // 4 and 5; move E1's badged copy to 6.
    ok("rotate", cnode_rotate(ipc, cs(5), 0, cs(4), 0, cs(1)));
    ok("move", cnode_move(ipc, cs(1), cs(3)));
    ok("swap", cnode_rotate(ipc, cs(4), 0, cs(5), 0, cs(4)));
    ok("move", cnode_move(ipc, cs(6), cs(2)));
    // E1: slots 0, 1, 6 and the waiter's `wc`; G: 4 and 5.
    let quiet = |what: &str| {
        spawn::let_others_run(ipc);
        let r = nb_recv(fe);
        if r.badge != 0 {
            fail!(
                "redteam: caps: the waiter faulted after deleting {what}, with capabilities to E1 left"
            );
        }
    };
    for (what, s) in [
        ("E1's original", cs(0)),
        ("G's original", cs(4)),
        ("E1's badged copy", cs(6)),
        ("G's copy", cs(5)),
        ("the badged copy's copy", cs(1)),
    ] {
        ok("deleting", cnode_delete(s));
        quiet(what);
    }
    ok("deleting the last", cnode_delete(root(wc)));
    expect_cap_fault("the waiter after E1's last capability", fe, w, wc);
    println!(
        "redteam: caps: finalisation: copies of an endpoint and a CNode interleaved by Move and Rotate; the waiter restarted only when the endpoint's last capability went"
    );
}

// ---------------------------------------------------------------------------
// A Zombie in view
// ---------------------------------------------------------------------------

/// The big CNode's slot, the slot its Zombie moves to, a TCB for
/// `TCB_Configure`, the helper's endpoint and a free slot, for
/// [`zombie_watcher`].
static Z_SLOT: AtomicU64 = AtomicU64::new(0);
static Z_MOVED: AtomicU64 = AtomicU64::new(0);
static Z_TCB: AtomicU64 = AtomicU64::new(0);
static Z_HELPER: AtomicU64 = AtomicU64::new(0);
static Z_FREE: AtomicU64 = AtomicU64::new(0);
/// The watcher's findings: 0 while it looks, then 1 if it never saw the
/// Zombie, else 2 plus a bit per check that went wrong.
static Z_SEEN: AtomicU64 = AtomicU64::new(0);
/// Times the watcher looked, and whether the deleter returned.
static Z_LOOKS: AtomicU64 = AtomicU64::new(0);
static Z_DELETED: AtomicBool = AtomicBool::new(false);

/// Deletes the big CNode's capability, then waits on `ntfn` for ever.
extern "C" fn zombie_deleter(slot: u64, ntfn: u64, _: u64, _: u64) -> ! {
    let r = cnode_delete(root(slot));
    Z_DELETED.store(r.is_ok(), Ordering::Relaxed);
    loop {
        libsys::wait(ntfn);
    }
}

/// Yields until the big CNode's slot holds a Zombie, while the deleter's
/// Delete is preempted; then checks what a Zombie allows and moves it.
extern "C" fn zombie_watcher(buffer: u64, ntfn: u64, _: u64, _: u64) -> ! {
    let ipc = spawn::thread_ipc(buffer);
    let z = Z_SLOT.load(Ordering::Relaxed);
    let seen = loop {
        Z_LOOKS.fetch_add(1, Ordering::Relaxed);
        if !occupied(ipc, root(z)) {
            break 1;
        }
        // A CNode capability takes a reserved label as IllegalOperation;
        // a Zombie is InvalidCapability 0, as an empty slot.
        let r = invoke(Some(ipc), z, 0x19, &[], &[]);
        if kernel(r) == Err(SyscallError::InvalidCapability(0)) {
            break 2 | zombie_checks(ipc, z);
        }
        libsys::yield_now();
    };
    Z_SEEN.store(seen, Ordering::Relaxed);
    loop {
        libsys::wait(ntfn);
    }
}

/// What the watcher tries on the Zombie in root slot `z`: a bit for each
/// that went otherwise than the abi says. It moves the Zombie first, so
/// that the deleter, if the timer lets it run again meanwhile, finds its
/// slot empty and the rest is tried on the moved Zombie alone.
fn zombie_checks(ipc: Ipc, z: CPtr) -> u64 {
    let d = Z_FREE.load(Ordering::Relaxed);
    let tcb = Z_TCB.load(Ordering::Relaxed);
    let x = Z_HELPER.load(Ordering::Relaxed);
    let moved = Z_MOVED.load(Ordering::Relaxed);
    let mut wrong = 0;
    let mut want = |bit: u64, got: Result<(), SyscallError>, want: Result<(), SyscallError>| {
        if got != want {
            wrong |= 1 << bit;
        }
    };
    // Any capability moves; Mutate's data leaves a Zombie alone.
    want(
        8,
        kernel(cnode_mutate(ipc, root(moved), root(z), 0x3F)),
        Ok(()),
    );
    want(
        2,
        kernel(cnode_copy(ipc, root(d), root(moved), Rights::ALL)),
        ILLEGAL,
    );
    want(
        3,
        kernel(cnode_mint(ipc, root(d), root(moved), Rights::ALL, 5)),
        ILLEGAL,
    );
    // As a slot argument's root: InvalidRoot, the source's.
    want(
        4,
        kernel(cnode_copy(
            ipc,
            root(d),
            Slot::new(moved, 0, 18),
            Rights::ALL,
        )),
        Err(SyscallError::FailedLookup {
            source: true,
            failure: LookupFailure::InvalidRoot,
        }),
    );
    want(
        5,
        kernel(tcb_configure(ipc, tcb, 0, moved, 0, CAP_INIT_VSPACE, None)),
        ILLEGAL,
    );
    if occupied(ipc, root(z)) || !occupied(ipc, root(moved)) {
        wrong |= 1 << 9;
    }
    // An IPC transfer of the moved Zombie: nothing processed.
    let got = transfer(ipc, x, moved);
    if got != [0, 0, 0, u64::MAX] {
        wrong |= 1 << 6;
    }
    // A capability lookup stops at it: a Call on it is an invocation of
    // the Zombie.
    if call_label(moved) != (INVALID_CAPABILITY, 0) {
        wrong |= 1 << 7;
    }
    wrong
}

/// Attacks 3, 5 and 8 on a Zombie caught in view: with a CNode of 2^18
/// slots, which TCG takes several slices to clear, or if a faster machine
/// clears it in one, with one of 2^20.
fn zombie_in_view(bi: &BootInfo, a: &mut Alloc<'_, '_>, x: CPtr) {
    for radix in [18, 20] {
        if catch_zombie(bi, a, x, radix) {
            return;
        }
    }
    fail!("redteam: caps: the watcher never saw the Zombie, with 2^20 slots to clear");
}

/// One try of [`zombie_in_view`] with a CNode of `2^radix` slots; false if
/// the deletion finished before the watcher saw its Zombie.
fn catch_zombie(bi: &BootInfo, a: &mut Alloc<'_, '_>, x: CPtr, radix: u64) -> bool {
    Z_SEEN.store(0, Ordering::Relaxed);
    Z_LOOKS.store(0, Ordering::Relaxed);
    Z_DELETED.store(false, Ordering::Relaxed);
    let ipc = a.ipc;
    let big = a.obj(ObjectType::CNode, radix, "a big CNode");
    let moved = a.slot();
    let free = a.slot();
    let tcb = a.obj(ObjectType::Tcb, 0, "a TCB");
    let ntfn = a.obj(ObjectType::Notification, 0, "a notification");
    Z_SLOT.store(big, Ordering::Relaxed);
    Z_MOVED.store(moved, Ordering::Relaxed);
    Z_FREE.store(free, Ordering::Relaxed);
    Z_TCB.store(tcb, Ordering::Relaxed);
    Z_HELPER.store(x, Ordering::Relaxed);
    let deleter = a.obj(ObjectType::Tcb, 0, "the deleter");
    let watcher = a.obj(ObjectType::Tcb, 0, "the watcher");
    let buffer = spawn::root_frame_buffer(bi, 2)
        .unwrap_or_else(|| fail!("redteam: caps: no third KiB of the root task's buffer frame"));
    let threads = [
        (
            Thread {
                tcb: deleter,
                fault_ep: 0,
                stack: STACKS[3],
                entry: zombie_deleter,
                args: [big, ntfn, 0, 0],
            },
            None,
        ),
        (
            Thread {
                tcb: watcher,
                fault_ep: 0,
                stack: STACKS[4],
                entry: zombie_watcher,
                args: [buffer.addr, ntfn, 0, 0],
            },
            Some(buffer),
        ),
    ];
    for (t, buffer) in threads {
        let tcb = t.tcb;
        ok(
            "starting the deleter and the watcher",
            spawn::prepare_with(
                ipc,
                &t,
                spawn::Space {
                    buffer,
                    ..spawn::Space::ROOT
                },
            )
            .and_then(|()| tcb_set_priority(ipc, tcb, CAP_INIT_TCB, PROBE_PRIORITY)),
        );
    }
    ok("resuming the deleter", tcb_resume(deleter));
    ok("resuming the watcher", tcb_resume(watcher));
    // Both run, at one priority below the helper's, until each waits.
    spawn::let_others_run(ipc);
    let seen = Z_SEEN.load(Ordering::Relaxed);
    let looks = Z_LOOKS.load(Ordering::Relaxed);
    match seen {
        2 => {}
        1 => {
            println!(
                "redteam: caps: 2^{radix} slots cleared before the watcher looked again ({looks} looks)"
            );
            for t in [deleter, watcher] {
                ok("suspending", tcb_suspend(t));
            }
            return false;
        }
        0 => fail!("redteam: caps: the watcher did not finish"),
        w => fail!(
            "redteam: caps: the Zombie allowed what it should not: {:#x}",
            w & !2
        ),
    }
    if !Z_DELETED.load(Ordering::Relaxed) || occupied(ipc, root(big)) {
        fail!("redteam: caps: the deleter's restarted Delete did not end with its slot empty");
    }
    // Deleting the moved Zombie finishes the CNode.
    ok("deleting the moved Zombie", cnode_delete(root(moved)));
    if occupied(ipc, root(moved)) {
        fail!("redteam: caps: the moved Zombie survived its Delete");
    }
    for t in [deleter, watcher] {
        ok("suspending", tcb_suspend(t));
    }
    println!(
        "redteam: caps: a Zombie in view after {looks} looks: no invocation, Copy, Mint, transfer, lookup root or CSpace; moved by Mutate, the restarted Delete found its slot empty, and deleting the moved Zombie finished the CNode"
    );
    true
}

// ---------------------------------------------------------------------------
// test=redteam-caps-servers: the probe in `servers::fill`
// ---------------------------------------------------------------------------

/// Whether `fill` probes each server's CNode, and the probe's objects:
/// its TCB, its root CNode P (radix 1), its own CNode Q (radix 4), its
/// endpoint PE, and its IPC buffer's address.
static PROBE_ON: AtomicBool = AtomicBool::new(false);
static P_TCB: AtomicU64 = AtomicU64::new(0);
static P_ROOT: AtomicU64 = AtomicU64::new(0);
static P_OWN: AtomicU64 = AtomicU64::new(0);
static P_EP: AtomicU64 = AtomicU64::new(0);
static P_BUFFER: AtomicU64 = AtomicU64::new(0);
/// Mismatches found by every probe so far.
static P_WRONG: AtomicU64 = AtomicU64::new(0);

/// The server slot the probe uses as scratch; free in every slot table.
const SCRATCH: u64 = 15;
const SERVER_SLOTS: u64 = 16;
/// The probe's CPtrs: server slot `n` is `n`; Q's slot `j` is `Q | j`.
const Q: u64 = 1 << 63;
const Q_FAULT: u64 = Q | 2;
const Q_DONE: u64 = Q | 3;
const DONE_BADGE: u64 = 0xD0;
const PROBE_FAULT_BADGE: u64 = 0xFB;
const PROBE_PRIORITY: u64 = 100;

/// What the probe found in each slot, as bits.
static SEEN: [AtomicU64; SERVER_SLOTS as usize] =
    [const { AtomicU64::new(0) }; SERVER_SLOTS as usize];
/// The slot whose receive the probe is trying, for the root task to blame
/// a cap fault on.
static TRYING: AtomicU64 = AtomicU64::new(0);

const FULL: u64 = 1 << 0;
/// Mutate with data 1 refused: an Endpoint, a Notification or a
/// Hypervisor capability.
const IPC_LIKE: u64 = 1 << 1;
/// A new badge minted from it.
const MINTABLE: u64 = 1 << 2;
/// A `Call` on that badged copy failed with `InvalidCapability`: no
/// Write, or no Grant and no GrantReply.
const NO_CALL: u64 = 1 << 3;
/// A `Call` on it failed with `IllegalOperation`: a kernel object, so a
/// Hypervisor capability.
const KERNEL_OBJECT: u64 = 1 << 4;
/// `NBRecv` on it returned: Read.
const READ: u64 = 1 << 5;
/// `NBRecv` on it cap faulted: no Read.
const NO_READ: u64 = 1 << 6;
/// `CNode_CancelBadgedSends` succeeded: all four rights.
const CANCEL: u64 = 1 << 7;
/// `IOPort_In8` of COM1's scratch register worked.
const IOPORT: u64 = 1 << 8;
/// `IRQHandler_Ack` worked.
const IRQ: u64 = 1 << 9;
/// Something failed in a way no type should.
const ODD: u64 = 1 << 10;
/// A `Call` on that badged copy was answered: a notification with Write
/// (signalled), or an endpoint with Write a running server answered. (An
/// endpoint with Write that nobody receives on leaves the probe blocked,
/// and the scenario fails by its time limit.)
const ANSWERED: u64 = 1 << 11;
/// `IOPort_In8` of port `0x1_0000` failed with `InvalidArgument(0)`: an
/// IOPort, whatever its range, and no port was read (from M12, for ps2's
/// ports 0x60 and 0x64).
const ANY_IOPORT: u64 = 1 << 12;

/// Sets the probe up; `fill` probes from now on.
fn enable_probe(bi: &BootInfo, a: &mut Alloc<'_, '_>) {
    let ipc = a.ipc;
    let tcb = a.obj(ObjectType::Tcb, 0, "the probe");
    let p = a.obj(ObjectType::CNode, 1, "the probe's root CNode");
    let q = a.obj(ObjectType::CNode, 4, "the probe's CNode");
    let pe = a.obj(ObjectType::Endpoint, 0, "the probe's endpoint");
    // P[1] is Q, with a 59-bit guard; Q[1] Q itself, with a 60-bit one.
    ok(
        "P[1]",
        cnode_mint(ipc, Slot::new(p, 1, 1), root(q), Rights::ALL, 59),
    );
    ok(
        "Q[1]",
        cnode_mint(ipc, Slot::new(q, 1, 4), root(q), Rights::ALL, 60),
    );
    let w_gr = Rights(Rights::WRITE.0 | Rights::GRANT_REPLY.0);
    ok(
        "Q's fault endpoint",
        cnode_mint(ipc, Slot::new(q, 2, 4), root(pe), w_gr, PROBE_FAULT_BADGE),
    );
    ok(
        "Q's done endpoint",
        cnode_mint(ipc, Slot::new(q, 3, 4), root(pe), Rights::WRITE, DONE_BADGE),
    );
    let buffer = spawn::root_frame_buffer(bi, 3)
        .unwrap_or_else(|| fail!("redteam: caps: no fourth KiB of the root task's buffer frame"));
    ok(
        "configuring the probe",
        tcb_configure(ipc, tcb, Q_FAULT, p, 0, CAP_INIT_VSPACE, Some(buffer))
            .and_then(|()| tcb_set_priority(ipc, tcb, CAP_INIT_TCB, PROBE_PRIORITY)),
    );
    P_TCB.store(tcb, Ordering::Relaxed);
    P_ROOT.store(p, Ordering::Relaxed);
    P_OWN.store(q, Ordering::Relaxed);
    P_EP.store(pe, Ordering::Relaxed);
    P_BUFFER.store(buffer.addr, Ordering::Relaxed);
    PROBE_ON.store(true, Ordering::Relaxed);
}

/// The probe thread: tries slots `first` to 15 of the server CNode its
/// CSpace reaches as `0 | n`, through that CNode's own capability in its
/// slot 1, as the server would, then reports done.
extern "C" fn probe_main(first: u64, buffer: u64, _: u64, _: u64) -> ! {
    let ipc = spawn::thread_ipc(buffer);
    let own = |n| Slot::new(1, n, 64);
    for n in first..SERVER_SLOTS {
        let mut seen = 0;
        let s = own(n);
        let full = match kernel(cnode_move(ipc, s, s)) {
            Err(SyscallError::DeleteFirst) => true,
            Err(e) if e == EMPTY => false,
            _ => {
                seen |= ODD;
                false
            }
        };
        if full && n != 1 && n != SCRATCH {
            seen |= FULL;
            match kernel(cnode_mutate(ipc, own(SCRATCH), s, 1)) {
                Err(SyscallError::IllegalOperation) => seen |= IPC_LIKE,
                Ok(()) => {
                    if kernel(cnode_mutate(ipc, s, own(SCRATCH), 0)).is_err() {
                        seen |= ODD;
                    }
                }
                Err(_) => seen |= ODD,
            }
            if seen & IPC_LIKE != 0 {
                match kernel(cnode_mint(ipc, own(SCRATCH), s, Rights::ALL, 0x5A)) {
                    Ok(()) => {
                        seen |= MINTABLE;
                        match call_label(SCRATCH) {
                            (INVALID_CAPABILITY, 0) => seen |= NO_CALL,
                            (ILLEGAL_OPERATION, _) => seen |= KERNEL_OBJECT,
                            (0, _) => seen |= ANSWERED,
                            _ => seen |= ODD,
                        }
                        if cnode_delete(own(SCRATCH)).is_err() {
                            seen |= ODD;
                        }
                    }
                    Err(SyscallError::IllegalOperation) => {}
                    Err(_) => seen |= ODD,
                }
                if kernel(cnode_cancel_badged_sends(s)).is_ok() {
                    seen |= CANCEL;
                }
            } else {
                if ioport_in8(n, 0x3FF).is_ok() {
                    seen |= IOPORT;
                }
                let past = Message::new(MessageInfo::new(IOPORT_IN8, 0, 0, 1), [0x1_0000, 0, 0, 0]);
                if call_label_of(n, &past) == (INVALID_ARGUMENT, 0) {
                    seen |= ANY_IOPORT;
                }
                if irq_handler_ack(n).is_ok() {
                    seen |= IRQ;
                }
            }
        } else if full {
            seen |= FULL;
        }
        SEEN[n as usize].store(seen, Ordering::Relaxed);
        if seen & IPC_LIKE != 0 {
            // Last, as it may fault: the root task then records NO_READ
            // and starts this again from slot n + 1.
            TRYING.store(n, Ordering::Relaxed);
            let r = nb_recv(n);
            if r.badge != 0 || r.msg.info.label() != 0 {
                seen |= ODD;
            }
            SEEN[n as usize].store(seen | READ, Ordering::Relaxed);
        }
    }
    send(Q_DONE, &Message::new(MessageInfo::new(0, 0, 0, 0), [0; 4]));
    loop {
        libsys::yield_now();
    }
}

/// One `fill` entry as the probe needs it: its slot and description.
pub struct Listed<'a> {
    pub slot: u64,
    pub what: &'a str,
}

/// Called by `servers::fill` once `server`'s CNode `cnode` is filled, and
/// before the server starts: probes it if `test=redteam-caps-servers`
/// asked, prints what each slot allowed and counts every mismatch with
/// `listed`, the slot table as `fill` filled it.
pub fn probe(ipc: Ipc, cnode: CPtr, server: &str, listed: &[Listed<'_>]) {
    if !PROBE_ON.load(Ordering::Relaxed) {
        return;
    }
    let tcb = P_TCB.load(Ordering::Relaxed);
    let p = P_ROOT.load(Ordering::Relaxed);
    let pe = P_EP.load(Ordering::Relaxed);
    let buffer = P_BUFFER.load(Ordering::Relaxed);
    // P[0]: the server's CNode, with a 59-bit guard of 0.
    ok(
        "the server's CNode in P[0]",
        cnode_mint(ipc, Slot::new(p, 0, 1), root(cnode), Rights::ALL, 59),
    );
    for s in &SEEN {
        s.store(0, Ordering::Relaxed);
    }
    let start = |first: u64| {
        let regs = Registers::ZERO
            .with(UserReg::Rip, probe_main as *const () as u64)
            .with(UserReg::Rsp, STACKS[5].top() - 8)
            .with(UserReg::Rflags, 0x202)
            .with(UserReg::Rdi, first)
            .with(UserReg::Rsi, buffer);
        ok(
            "starting the probe",
            tcb_write_registers(ipc, tcb, true, &regs, USER_REGS),
        );
    };
    start(0);
    loop {
        let r = recv(pe);
        match r.badge {
            DONE_BADGE => break,
            PROBE_FAULT_BADGE if r.msg.info.label() == CAP_FAULT && r.msg.mr[2] == 1 => {
                let n = TRYING.load(Ordering::Relaxed);
                SEEN[n as usize].fetch_or(NO_READ, Ordering::Relaxed);
                ok("suspending the probe", tcb_suspend(tcb));
                start(n + 1);
            }
            b => fail!(
                "redteam: caps: {server}: the probe sent badge {b:#x}, label {}, mr {:x?}",
                r.msg.info.label(),
                r.msg.mr
            ),
        }
    }
    ok("suspending the probe", tcb_suspend(tcb));
    ok("emptying P[0]", cnode_delete(Slot::new(p, 0, 1)));
    let mut wrong = 0;
    for n in 0..SERVER_SLOTS {
        let seen = SEEN[n as usize].load(Ordering::Relaxed);
        let entry = listed.iter().find(|l| l.slot == n);
        let verdict = check_slot(n, seen, entry.map(|l| l.what));
        if let Err(why) = verdict {
            wrong += 1;
            println!("redteam: caps: {server}: slot {n} WRONG ({seen:#x}): {why}");
        } else if seen & FULL != 0 {
            println!("redteam: caps: {server}: slot {n}: {}", describe(seen));
        }
    }
    P_WRONG.fetch_add(wrong, Ordering::Relaxed);
    println!("redteam: caps: {server}: probed 16 slots, {wrong} wrong");
}

/// What a slot's findings say.
fn describe(seen: u64) -> &'static str {
    if seen & IPC_LIKE == 0 {
        if seen & IOPORT != 0 {
            "an IOPort over COM1's scratch register"
        } else if seen & ANY_IOPORT != 0 {
            "an IOPort, not over COM1"
        } else if seen & IRQ != 0 {
            "an IRQHandler"
        } else {
            "a CNode"
        }
    } else if seen & MINTABLE != 0 {
        "unbadged (a badge mints), no Call, Read"
    } else {
        "badged (no badge mints), no Read"
    }
}

/// Whether slot `n`'s findings `seen` match its `fill` entry: listed
/// slots full and unlisted ones empty; a badged entry refuses a new badge
/// and Read; an entry "with Read" is unbadged, with Read, and its badged
/// copy cannot Call, so it has no Write (with GrantReply) to send with;
/// no slot has all four rights; only the drivers' IOPorts and IRQHandlers
/// are neither endpoints nor notifications, and only uart's IOPort covers
/// COM1.
fn check_slot(n: u64, seen: u64, what: Option<&str>) -> Result<(), &'static str> {
    if seen & MINTABLE != 0 && seen & ANSWERED != 0 {
        return Err("an unbadged capability with Write: any badge mints from it");
    }
    if seen & ODD != 0 {
        return Err("an operation failed as no type should");
    }
    if seen & CANCEL != 0 {
        return Err("an endpoint with all four rights");
    }
    let full = seen & FULL != 0;
    let Some(what) = what else {
        return match (n, full) {
            (1, true) => Ok(()),
            (_, true) => Err("a capability fill did not put there"),
            _ => Ok(()),
        };
    };
    if !full {
        return Err("empty, but fill filled it");
    }
    if what.contains("badged") {
        if seen & IPC_LIKE == 0 {
            return Err("not an endpoint or notification");
        }
        if seen & MINTABLE != 0 {
            return Err("a new badge mints from it");
        }
        if seen & NO_READ == 0 {
            return Err("it has Read");
        }
        return Ok(());
    }
    if what.contains("with Read") {
        if seen & IPC_LIKE == 0 || seen & MINTABLE == 0 {
            return Err("not an unbadged endpoint or notification");
        }
        if seen & NO_CALL == 0 {
            return Err("a Call through it did not fail at once");
        }
        if seen & READ == 0 {
            return Err("no Read");
        }
        return Ok(());
    }
    if what.contains("COM1") && what.contains("IOPort") {
        return if seen & IOPORT != 0 {
            Ok(())
        } else {
            Err("not COM1's IOPort")
        };
    }
    if what.contains("IOPort") {
        return match (seen & ANY_IOPORT != 0, seen & IOPORT != 0) {
            (true, false) => Ok(()),
            (true, true) => Err("an IOPort over COM1"),
            (false, _) => Err("not an IOPort"),
        };
    }
    if what.contains("IRQ") {
        return if seen & IRQ != 0 {
            Ok(())
        } else {
            Err("not an IRQHandler")
        };
    }
    Err("an entry the probe does not know")
}

/// `test=redteam-caps-servers`.
pub fn servers(bi: &BootInfo) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    enable_probe(
        bi,
        &mut Alloc {
            ipc,
            objects: &mut objects,
        },
    );
    // From M12 on QEMU, ps2 runs as test=tui starts it, so console takes
    // Type from client 7; on Hyper-V netvsc holds badge 7 and no keyboard
    // runs (hvkbd would need a second vmbus beside test=net's).
    let platform = servers::platform(bi);
    let keyboard = match platform {
        root::network::Platform::Qemu => root::devices::KEYBOARD_CLIENT,
        root::network::Platform::HyperV => 0,
    };
    let s = servers::start(bi, ipc, &mut objects, None, keyboard);
    let me = Client::new(s.client, Some(ipc));
    match me.attach("root") {
        Ok(ROOT) => {}
        other => fail!("redteam: caps: root's Attach gave {other:?}, not client 1"),
    }
    libsys::output::use_console(s.client);
    // term and tui, as test=tui starts them.
    let mut untyped = [fb::Untyped::default(); MAX_UNTYPED];
    let (fields, n) = root::check::tui::framebuffer(bi, &mut untyped);
    let plan = fb::Plan::new(&fields, &untyped[..n])
        .unwrap_or_else(|_| fail!("redteam: caps: no usable framebuffer"));
    let fbo = servers::framebuffer_objects(bi, ipc, &mut objects, &plan);
    let d = objects
        .retype(ipc, ObjectType::Endpoint, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: caps: retyping D: {e}"));
    servers::start_terminal(bi, ipc, &mut objects, &s, &plan, &fbo, d, None);
    if platform == root::network::Platform::Qemu {
        servers::start_ps2(bi, ipc, &mut objects, &s);
    }
    // virtio-net and net, as test=net starts them.
    let config = net::Config::parse(bi.cmdline(), root::network::default_config(platform))
        .unwrap_or_else(|e| fail!("{e}"));
    servers::start_network(bi, ipc, &mut objects, &s, platform, Peer::Net(config));
    let wrong = P_WRONG.load(Ordering::Relaxed);
    if wrong != 0 {
        fail!("redteam: caps: {wrong} server slots hold other than their fill entries");
    }
    println!("redteam: caps: every server's CNode holds exactly its slot table");
    println!("TEST PASS");
    libsys::debug_halt(0)
}
