//! The M10 red team's revoke and delete races (brief 2,
//! `docs/redteam/briefs/2-revoke-delete.md`), on brief 6's world
//! ([`super::World`]): every object a revoke or deletion finalises is
//! made from the 2 MiB arena untyped, threads block on those objects in
//! every way IPC allows, and the revoke or deletion is preempted at every
//! one of its preemption points, where another thread acts: receives,
//! copies a descendant, moves the revoked slot away, retypes from the
//! untyped, rewrites the revoker's arguments with `TCB_WriteRegisters`,
//! raises an interrupt, deletes a CNode or a TCB, suspends a caller,
//! revokes or deletes something else, itself preempted. After every
//! system call the world's checks run ([`super::World::check`]) and this
//! module's ([`dead_names_nothing`]: nothing in the kernel names a
//! finalised object, K13 and M14); after every completed revoke of the
//! arena, no capability names its memory (M17) and every thread restarts,
//! looks its pointers up again and finds nothing there (K12).

use super::*;

use crate::cap::{TCB_BITS, TCB_SLOT_CALLER};
use crate::regs::UserReg;

/// System-call numbers (`docs/abi.md`, "System calls").
const CALL: u64 = 1;
const SEND: u64 = 3;
const RECV: u64 = 5;

/// The extra threads: TCBs in memory no untyped covers, as the fixed ones.
const EXTRA_TCBS: u64 = 0x3_0000;
/// The CPtr of a slot that stays empty, the extra threads' fault endpoint.
const NO_HANDLER: u64 = exact(255);

/// The arena's region.
const ARENA_SIZE: u64 = 1 << 21;

/// A system call as a thread makes it.
fn call(number: u64, rdi: u64, lbl: u64, mrs: &[u64], caps: &[u64], recv: [u64; 3]) -> Call {
    let mut words = mrs.to_vec();
    words.resize(128, 0);
    let mut c = [0; 3];
    c[..caps.len()].copy_from_slice(caps);
    Call {
        number,
        rdi,
        rsi: MessageInfo::new(lbl, 0, caps.len() as u64, mrs.len() as u64).word(),
        mrs: words,
        caps: c,
        recv,
    }
}

/// A receive into root slot `n`.
const fn into(n: u64) -> [u64; 3] {
    [exact(S_SELF), n, 8]
}

/// A CNode invocation on the root CNode (through slot 1, unguarded).
fn cnode(lbl: u64, mrs: &[u64], caps: &[u64]) -> Call {
    call(CALL, exact(S_SELF), lbl, mrs, caps, into(0))
}

/// The slot argument of slot `j` of the radix-2 CNode with a 6-bit guard
/// of 0 in root slot `n`.
const fn in2(n: u64, j: u64) -> (u64, u64) {
    ((n << 8) | j, 16)
}

impl World {
    /// A world whose fixed threads all run at priority 100, so the tests
    /// may pick any runnable one without breaking the scheduler's checks.
    fn level() -> World {
        let mut w = World::new(true);
        for &t in &w.fixed.clone() {
            if w.k.scheduler().current() == Some(t) {
                w.k.set_priority(t, 100);
            } else {
                sched::dequeue(&mut w.k, t);
                w.k.set_priority(t, 100);
                sched::append(&mut w.k, t);
            }
        }
        w.audit("the level world");
        w
    }

    /// Extra thread `i` in memory of its own, its TCB capability in root
    /// slot `slot`: the root CNode its CSpace, an IPC buffer in the third
    /// 4 KiB frame, priority 100, runnable.
    fn spawn(&mut self, i: u64, slot: u64) -> TcbRef {
        let t = TcbRef::new(EXTRA_TCBS + (i << TCB_BITS)).unwrap();
        let k = &mut self.k;
        let cap = Cap::new(CapType::Tcb, t.get(), TCB_BITS, Rights::NONE, false, 0);
        cdt::insert_root(k, rs(slot), cap);
        tcb::init(k, t);
        let root = Cap::cnode(ROOT, ROOT_RADIX, ROOT_GUARD, 0);
        cdt::insert_derived(k, rs(S_ROOT), t.slot(TCB_SLOT_CSPACE), root, false).unwrap();
        let buffer = frame(FRAMES + 0x2000, 12, RW_RIGHTS);
        cdt::insert_derived(
            k,
            rs(S_FRAMES + 2),
            t.slot(TCB_SLOT_IPC_BUFFER),
            buffer,
            false,
        )
        .unwrap();
        k.set_ipc_buffer(t, BUFFER_VADDR + 0x400 * i);
        cdt::insert_root(k, t.slot(TCB_SLOT_REPLY), Cap::reply(t.get(), true, true));
        k.set_priority(t, 100);
        k.set_mcp(t, 200);
        k.set_fault_ep(t, NO_HANDLER);
        let mut regs = Regs::new_thread();
        regs.fault_ip = 0x50_0000 + 0x1000 * i;
        regs.next_ip = regs.fault_ip;
        k.set_regs(t, &regs);
        k.set_state(t, ThreadState::Running);
        sched::append(k, t);
        t
    }

    /// Invokes the capability in root slot `slot` with the root CNode as
    /// the extra capability, as root's set-up would, outside any thread.
    fn setup(&mut self, slot: u64, lbl: u64, mrs: &[u64], extra: &[u64]) {
        let extra: Vec<ExtraCap> = extra
            .iter()
            .map(|&s| ExtraCap::load(&self.k, rs(s)))
            .collect();
        let msg = Message {
            label: lbl,
            mrs,
            extra_caps: &extra,
        };
        if let Err(e) = invoke::invoke(&mut self.k, rs(slot), &msg) {
            panic!("set-up {lbl:#x} on slot {slot}: {e:?}");
        }
        self.exit();
    }

    /// `n` objects of type `ty` from the arena into root slots from `at`.
    fn make(&mut self, ty: ObjectType, bits: u64, at: u64, n: u64) {
        self.setup(
            S_ARENA,
            label::UNTYPED_RETYPE,
            &[ty as u64, bits, 0, 0, at, n],
            &[S_SELF],
        );
    }

    /// Thread `t` makes call `c`, preempted at its preemption point
    /// `preempt` (counting from 0) if it gets that far. Returns the
    /// outcome and, for a `Call` that got its kernel reply, the code.
    fn sys(&mut self, t: TcbRef, c: &Call, preempt: Option<u64>) -> (Outcome, Option<u64>) {
        self.run(t);
        self.write_buffer(t, c);
        let mut regs = self.k.regs(t);
        regs.rdx = c.number;
        regs.rdi = c.rdi;
        regs.rsi = c.rsi;
        for (i, &v) in c.mrs.iter().enumerate().take(4) {
            regs.set_message_register(i, v);
        }
        self.k.set_regs(t, &regs);
        self.syscall(t, preempt)
    }

    /// Thread `t`, `Restart` or `Running`, runs its `syscall` again with
    /// the registers it has now, as the kernel restarts it.
    fn again(&mut self, t: TcbRef, preempt: Option<u64>) -> (Outcome, Option<u64>) {
        self.run(t);
        self.syscall(t, preempt)
    }

    fn syscall(&mut self, t: TcbRef, preempt: Option<u64>) -> (Outcome, Option<u64>) {
        let mut regs = self.k.regs(t);
        regs.fault_ip = regs.next_ip;
        regs.next_ip += 2;
        regs.rcx = regs.next_ip;
        regs.r11 = regs.rflags;
        regs.error = 0;
        regs.set_exit(Exit::Sysret);
        self.k.set_regs(t, &regs);
        self.k.0.preempt_in = preempt;
        let out = syscall::handle_syscall(&mut self.k, self.debug);
        self.k.0.preempt_in = None;
        let code =
            (out == Outcome::Done && regs.rdx == CALL && self.k.state(t) == ThreadState::Running)
                .then(|| MessageInfo::from_word(self.k.regs(t).rsi).label());
        if out == Outcome::Preempted {
            self.interrupts();
        }
        self.exit();
        (out, code)
    }

    /// Thread `t` takes a ring-3 exception, vector 13.
    fn exception(&mut self, t: TcbRef) -> Outcome {
        self.run(t);
        let mut regs = self.k.regs(t);
        regs.fault_ip = regs.next_ip;
        regs.set_exit(Exit::Iret);
        self.k.set_regs(t, &regs);
        let out = syscall::handle_exception(&mut self.k, 13, 0, 0);
        self.exit();
        out
    }

    /// Every check, the world's and this module's, after a step.
    /// Under Miri, which is slow, only every sixteenth audit runs: Miri is
    /// for the code paths, the native runs for the checks.
    fn audit(&self, what: &str) {
        if cfg!(miri) {
            std::thread_local!(static AUDITS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) });
            let n = AUDITS.with(|a| {
                a.set(a.get() + 1);
                a.get()
            });
            if n % 16 != 1 {
                return;
            }
        }
        if let Err(e) = self.check(1).and_then(|()| dead_names_nothing(self)) {
            panic!("{what}: {e}");
        }
    }

    /// The root slot holding the arena untyped (it may have been moved).
    fn arena_slot(&self) -> Option<u64> {
        (0..256).find(|&i| {
            let c = self.cap(rs(i));
            c.cap_type() == CapType::Untyped && c.object() == ARENA && c.size_bits() == 21
        })
    }
}

/// What a TCB capability, a Zombie or the world's fixed list names: the
/// threads that exist.
fn threads_of(w: &World) -> BTreeSet<TcbRef> {
    let l = live(w);
    let mut all: BTreeSet<TcbRef> = l.threads.into_iter().collect();
    for &s in &l.slots {
        let c = w.cap(s);
        if c.cap_type() == CapType::Zombie && c.zombie_is_tcb() {
            all.insert(TcbRef::new(c.object()).unwrap());
        }
    }
    all
}

/// K13 and M14 beyond the world's checks: no queue, binding, reply
/// capability, scheduler queue or `current` names a thread no TCB
/// capability or TCB Zombie names, and no thread is blocked on, or bound
/// to, an endpoint or notification no capability names.
fn dead_names_nothing(w: &World) -> Result<(), String> {
    let l = live(w);
    let alive = threads_of(w);
    let mut eps = BTreeSet::new();
    let mut ntfns = BTreeSet::new();
    for &s in &l.slots {
        let c = w.cap(s);
        match c.cap_type() {
            CapType::Endpoint => {
                eps.insert(c.object());
            }
            CapType::Notification => {
                ntfns.insert(c.object());
            }
            CapType::Reply => {
                let t = TcbRef::new(c.object()).unwrap();
                if !alive.contains(&t) {
                    return Err(format!("a reply capability names dead thread {t:x?}"));
                }
            }
            _ => {}
        }
    }
    let k = &w.k;
    if let Some(c) = k.scheduler().current()
        && !alive.contains(&c)
    {
        return Err(format!("current is dead thread {c:x?}"));
    }
    // Every thread the tests made, live or not.
    let mut every: BTreeSet<TcbRef> = w.fixed.iter().copied().collect();
    every.extend((0..4).map(|i| TcbRef::new(EXTRA_TCBS + (i << TCB_BITS)).unwrap()));
    every.extend(arena_tcbs(w));
    every.extend(alive.iter().copied());
    dead_threads_are_clean(w, &alive, &every, &eps, &ntfns)
}

/// The thread half of [`dead_names_nothing`], over the threads `every`
/// whose memory is still theirs: each one `alive` does not hold is
/// `Inactive`, unqueued, unbound and without a fault; each live one is
/// blocked only on, and bound only to, an object a capability names.
fn dead_threads_are_clean(
    w: &World,
    alive: &BTreeSet<TcbRef>,
    every: &BTreeSet<TcbRef>,
    eps: &BTreeSet<u64>,
    ntfns: &BTreeSet<u64>,
) -> Result<(), String> {
    let k = &w.k;
    for &t in every {
        let state = k.state(t);
        if !alive.contains(&t) {
            if state != ThreadState::Inactive
                || k.queued(t)
                || k.ep_links(t) != (None, None)
                || k.bound_notification(t).is_some()
                || k.fault(t).is_some()
            {
                return Err(format!(
                    "dead thread {t:x?} is {state:?}, queued {}, bound {:?}",
                    k.queued(t),
                    k.bound_notification(t)
                ));
            }
            continue;
        }
        match state {
            ThreadState::BlockedOnSend { ep, .. } | ThreadState::BlockedOnReceive { ep, .. }
                if !eps.contains(&ep.get()) =>
            {
                return Err(format!("{t:x?} is blocked on dead endpoint {ep:x?}"));
            }
            ThreadState::BlockedOnNotification { ntfn } if !ntfns.contains(&ntfn.get()) => {
                return Err(format!("{t:x?} waits on dead notification {ntfn:x?}"));
            }
            _ => {}
        }
        if let Some(n) = k.bound_notification(t)
            && !ntfns.contains(&n.get())
        {
            return Err(format!("{t:x?} is bound to dead notification {n:x?}"));
        }
    }
    Ok(())
}

/// The TCBs the tests made from the arena: a dead one has no capability
/// to find it by.
fn arena_tcbs(_w: &World) -> Vec<TcbRef> {
    ARENA_TCBS
        .iter()
        .map(|&a| TcbRef::new(a).unwrap())
        .collect()
}

/// Where the races world's arena TCBs lie (see [`races_world`]).
const ARENA_TCBS: [u64; 1] = [ARENA + 0x3000];

/// M17 after a completed revoke of the arena: no capability in a live
/// slot names memory in the arena but the arena untyped itself, no IRQ
/// node slot holds one, and the arena untyped has no children.
fn arena_is_clear(w: &World, at: u64) -> Result<(), String> {
    if cdt::has_children(&w.k, rs(at)) {
        return Err(String::from("the arena has children after its revoke"));
    }
    let l = live(w);
    for &s in &l.slots {
        let c = w.cap(s);
        if c.is_null() || s == rs(at) {
            continue;
        }
        let o = c.object();
        let in_arena = (ARENA..ARENA + ARENA_SIZE).contains(&o)
            && !matches!(
                c.cap_type(),
                CapType::IrqControl | CapType::IoPortControl | CapType::Hypervisor
            );
        if in_arena {
            return Err(format!(
                "{c:x?} in {:#x} survives the arena's revoke",
                s.get()
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The races world
// ---------------------------------------------------------------------------

/// Root slots of the races world's objects, all from the arena.
const E1: u64 = 60;
const E2: u64 = 61;
const N1: u64 = 62;
const N2: u64 = 63;
const K: u64 = 64;
const U: u64 = 65;
const F: u64 = 66;
const T6: u64 = 67;
const PML4: u64 = 68;
/// Copies: E1 with all rights, E1 badged 0x21, N1, F, E2 badged 0x31.
const E1_COPY: u64 = 70;
const E1_BADGED: u64 = 71;
const N1_COPY: u64 = 72;
const F_COPY: u64 = 73;
const E2_BADGED: u64 = 74;
/// The extra threads' TCB capabilities: the revoker R and the actor A.
const S_R: u64 = 100;
const S_A: u64 = 101;
/// C2, a caller whose reply capability is in T6's caller slot.
const S_C2: u64 = 102;
/// Where A's actions put what they make.
const A_SLOTS: u64 = 110;

/// The races world: the arena's objects, and its threads blocked on them
/// every way they can be:
///
/// - T6, a TCB from the arena whose CSpace is K (an arena CNode), whose
///   VSpace is an arena PML4 and whose IPC buffer is arena frame F,
///   received C2's `Call` on E2, so it holds a reply capability to C2 in
///   its caller slot, and then sent on E1 through K, where it is queued;
/// - thread 3 received E2's `Call` from thread 1 and saved the reply
///   capability into K's slot 1, so thread 1 waits for a reply that only
///   a capability inside an arena CNode can give; then 3 and thread 4,
///   bound to N2, receive on E2;
/// - thread 0 sends on E1 with three capabilities, two of them badged
///   copies of E1 (unwrapped) and a copy of frame F, and thread 2's fault
///   goes to E1 (its fault endpoint is E1's copy), behind it;
/// - thread 5, bound to N1, waits on N1, whose copy is in GSI 5's IRQ
///   node slot.
///
/// K's slots: 0 a copy of E2, 1 the saved reply capability, 2 N1 badged
/// 5, 3 a copy of E1; K has a 6-bit guard, so T6's `CPtr` `j << 56`
/// names K's slot `j`.
///
/// Returns the world, the revoker R and the actor A.
fn races_world() -> (World, TcbRef, TcbRef) {
    let mut w = World::level();
    let r = w.spawn(0, S_R);
    let a = w.spawn(1, S_A);
    let c2 = w.spawn(2, S_C2);
    w.make(ObjectType::Endpoint, 0, E1, 2);
    w.make(ObjectType::Notification, 0, N1, 2);
    w.make(ObjectType::CNode, 2, K, 1);
    w.make(ObjectType::Untyped, 12, U, 1);
    w.make(ObjectType::Frame4K, 0, F, 1);
    w.make(ObjectType::Tcb, 0, T6, 1);
    w.make(ObjectType::Pml4, 0, PML4, 1);
    assert_eq!(w.cap(rs(T6)).object(), ARENA_TCBS[0], "T6's address");
    let t6 = TcbRef::new(ARENA_TCBS[0]).unwrap();
    // K gets its guard: Mutate it to 69 with a 6-bit guard, and back.
    w.setup(S_SELF, label::CNODE_MUTATE, &[69, 8, K, 8, 6], &[S_SELF]);
    w.setup(S_SELF, label::CNODE_MOVE, &[K, 8, 69, 8], &[S_SELF]);
    let all = Rights::ALL.0 as u64;
    w.setup(
        S_SELF,
        label::CNODE_COPY,
        &[E1_COPY, 8, E1, 8, all],
        &[S_SELF],
    );
    w.setup(
        S_SELF,
        label::CNODE_MINT,
        &[E1_BADGED, 8, E1, 8, all, 0x21],
        &[S_SELF],
    );
    w.setup(
        S_SELF,
        label::CNODE_COPY,
        &[N1_COPY, 8, N1, 8, all],
        &[S_SELF],
    );
    w.setup(
        S_SELF,
        label::CNODE_COPY,
        &[F_COPY, 8, F, 8, all],
        &[S_SELF],
    );
    w.setup(
        S_SELF,
        label::CNODE_MINT,
        &[E2_BADGED, 8, E2, 8, all, 0x31],
        &[S_SELF],
    );
    let (k0, kd) = in2(K, 0);
    w.setup(S_SELF, label::CNODE_COPY, &[k0, kd, E2, 8, all], &[S_SELF]);
    let (k2, _) = in2(K, 2);
    w.setup(
        S_SELF,
        label::CNODE_MINT,
        &[k2, kd, N1, 8, all, 5],
        &[S_SELF],
    );
    let (k3, _) = in2(K, 3);
    w.setup(S_SELF, label::CNODE_COPY, &[k3, kd, E1, 8, all], &[S_SELF]);
    // GSI 5's handler signals N1; N1 is bound to thread 5, N2 to 4.
    w.setup(S_HANDLER, irq::label::SET_NOTIFICATION, &[], &[N1_COPY]);
    w.setup(S_TCB + 4, tcb::label::BIND_NOTIFICATION, &[], &[N2]);
    w.setup(S_TCB + 5, tcb::label::BIND_NOTIFICATION, &[], &[N1]);
    // T6: CSpace K, VSpace the arena PML4, IPC buffer F; priority 100.
    w.setup(
        T6,
        tcb::label::CONFIGURE,
        &[NO_HANDLER, 0, BUFFER_VADDR],
        &[K, PML4, F],
    );
    w.k.set_priority(t6, 100);
    w.k.set_mcp(t6, 100);
    w.setup(T6, tcb::label::RESUME, &[], &[]);
    let f = w.fixed.clone();
    w.k.set_fault_ep(f[2], exact(E1_COPY));
    let none = [0; 3];
    // T6 receives C2's Call on E2 (K[0]); it sends on E1 (K[3]) below.
    w.sys(t6, &call(RECV, 0, 0, &[], &[], none), None);
    w.sys(
        c2,
        &call(CALL, exact(E2_BADGED), 0x98, &[7], &[], none),
        None,
    );
    assert_eq!(w.k.state(c2), ThreadState::BlockedOnReply);
    assert!(!w.cap(t6.slot(TCB_SLOT_CALLER)).is_null());
    // 3 receives 1's Call on E2 and saves the reply capability in K[1].
    w.sys(f[3], &call(RECV, exact(E2), 0, &[], &[], into(80)), None);
    w.sys(
        f[1],
        &call(CALL, exact(E2_BADGED), 0x99, &[1, 2], &[], none),
        None,
    );
    assert_eq!(w.k.state(f[1]), ThreadState::BlockedOnReply);
    let (k1, _) = in2(K, 1);
    let save = cnode(label::CNODE_SAVE_CALLER, &[k1, kd], &[]);
    assert_eq!(w.sys(f[3], &save, None), (Outcome::Done, Some(0)));
    for t in [f[3], f[4]] {
        w.sys(t, &call(RECV, exact(E2), 0, &[], &[], into(81)), None);
    }
    let caps = [exact(E1_BADGED), exact(E1_BADGED), exact(F_COPY)];
    w.sys(f[0], &call(SEND, exact(E1), 0x77, &[3], &caps, none), None);
    w.exception(f[2]);
    w.sys(t6, &call(SEND, 3 << 56, 0x66, &[6], &[], none), None);
    w.sys(f[5], &call(RECV, exact(N1), 0, &[], &[], none), None);
    for (t, want) in [
        (f[0], "send"),
        (f[2], "fault"),
        (t6, "send"),
        (f[3], "recv"),
        (f[4], "recv"),
        (f[5], "wait"),
        (f[1], "reply"),
        (c2, "reply"),
    ] {
        let s = w.k.state(t);
        let ok = match want {
            "send" => matches!(s, ThreadState::BlockedOnSend { is_call: false, .. }),
            "fault" => {
                matches!(s, ThreadState::BlockedOnSend { is_call: true, .. })
                    && w.k.fault(t).is_some()
            }
            "recv" => matches!(s, ThreadState::BlockedOnReceive { .. }),
            "wait" => matches!(s, ThreadState::BlockedOnNotification { .. }),
            _ => s == ThreadState::BlockedOnReply,
        };
        assert!(ok, "{t:x?} should be in {want}, is {s:?}");
    }
    w.audit("the races world");
    (w, r, a)
}

/// The actor's moves at a preemption point of the revoker's call.
#[derive(Clone, Copy, Debug)]
enum Act {
    Nothing,
    /// A receives on E1 into a fresh slot.
    Receive,
    /// A copies N1's copy, a descendant, into a fresh slot.
    CopyDescendant,
    /// A moves the arena untyped out of the revoked slot.
    MoveRevokedSlot,
    /// A retypes an endpoint from the arena.
    RetypeArena,
    /// A copies the arena untyped (it has children: `RevokeFirst`).
    CopyArena,
    /// A rewrites R's MR0 with `TCB_WriteRegisters`, so R's restarted
    /// call names U, the sub-untyped, instead.
    RewriteArgs,
    /// A raises GSI 5, which signals N1 through the IRQ node.
    Interrupt,
    /// A acks GSI 5's handler and raises GSI 5 again: once the first
    /// signal has woken N1's waiter, this one stays pending on N1.
    AckInterrupt,
    /// A deletes K, the arena CNode holding the saved reply capability,
    /// itself preempted at its first point.
    DeleteK,
    /// A suspends and resumes thread 1, whose reply capability is in K.
    SuspendCaller,
    /// A deletes T6, the arena TCB, and thread 4's TCB capability is
    /// unbound from N2 with `TCB_UnbindNotification`.
    DeleteTcbAndUnbind,
    /// A revokes E1, itself preempted at its first point.
    RevokeE1,
    /// A sends on E2's badged copy and is received by thread 3.
    SendE2,
    /// A deletes thread 1, whose saved reply capability is in K.
    DeleteCaller,
    /// A deletes thread 5, bound to N1 and waiting on it.
    DeleteBoundWaiter,
    /// A sends on K's slot 1: the saved reply capability, or what is left.
    SendSavedReply,
    /// A cancels E1's badge-0x21 senders (E1 badged 0x21, all rights).
    CancelBadged,
    /// A deletes the arena PML4's root capability.
    DeletePml4,
    /// A gives T6 another VSpace with `TCB_SetSpace` while T6 is blocked,
    /// so the arena PML4's last capability, if T6's was, is finalised.
    ReplaceT6Space,
    /// A puts other capabilities in thread 0's emptied pointer slots:
    /// E2's badged copy's copy in E1_BADGED, N2's copy in F_COPY.
    Refill,
}

const ACTS: [Act; 21] = [
    Act::Nothing,
    Act::Receive,
    Act::CopyDescendant,
    Act::MoveRevokedSlot,
    Act::RetypeArena,
    Act::CopyArena,
    Act::RewriteArgs,
    Act::Interrupt,
    Act::DeleteK,
    Act::SuspendCaller,
    Act::DeleteTcbAndUnbind,
    Act::RevokeE1,
    Act::SendE2,
    Act::DeleteCaller,
    Act::DeleteBoundWaiter,
    Act::SendSavedReply,
    Act::CancelBadged,
    Act::DeletePml4,
    Act::ReplaceT6Space,
    Act::Refill,
    Act::AckInterrupt,
];

/// Attack 1: A received thread 0's message, whose three pointers name
/// E1_BADGED twice and F_COPY, holding `then` when A received. Two
/// capabilities to E1 are unwrapped to their badge and F's copy is copied
/// into A's slot `at` as a descendant of what F_COPY holds; an empty slot
/// or a capability to another endpoint ends the transfer there.
fn check_transfer(w: &World, a: TcbRef, at: u64, then: [Cap; 2]) {
    let info = MessageInfo::from_word(w.k.regs(a).rsi);
    let e1 = w.cap(rs(E1)).object();
    let got = w.cap(rs(at));
    let [badged, frame] = then;
    if badged.cap_type() == CapType::Endpoint && badged.object() == e1 {
        assert_eq!(info.caps_unwrapped(), 0b11, "{info:?}");
        assert_eq!(
            [1, 2].map(|i| w.buffer_word(a, word::CAPS_OR_BADGES + i - 1)),
            [badged.badge(); 2]
        );
        if frame.is_null() || frame.cap_type() == CapType::Zombie {
            assert_eq!((info.extra_caps(), got), (2, Cap::NULL), "{info:?}");
        } else {
            assert_eq!(info.extra_caps(), 3, "{info:?}");
            assert!(got.same_object(&frame) && got.rights() == frame.rights());
            assert!(
                !cdt::is_final(&w.k, rs(at)),
                "the copy is not beside its source"
            );
            assert_eq!(cdt::parent(&w.k, rs(at)), cdt::parent(&w.k, rs(F_COPY)));
        }
    } else if badged.is_null() || badged.cap_type() == CapType::Zombie {
        // An empty slot, or one no copy can come from: nothing moves.
        assert_eq!(
            (info.extra_caps(), info.caps_unwrapped()),
            (0, 0),
            "{info:?}"
        );
        assert!(got.is_null());
    } else {
        // Another capability, moved there since thread 0 sent: copied as
        // it is now, beside it; the second pointer, the same, ends it.
        assert_eq!(
            (info.extra_caps(), info.caps_unwrapped()),
            (1, 0),
            "{info:?}"
        );
        assert!(got.same_object(&badged) && got.rights() == badged.rights());
        assert_eq!(cdt::parent(&w.k, rs(at)), cdt::parent(&w.k, rs(E1_BADGED)));
    }
}

/// A's buffer word `i`, as the kernel wrote it.
impl World {
    fn buffer_word(&self, t: TcbRef, i: usize) -> u64 {
        self.k.0.mem.read(self.buffer_addr(t, i).unwrap())
    }
}

/// A free root slot for A, from [`A_SLOTS`].
fn a_slot(w: &World) -> u64 {
    (A_SLOTS..255)
        .find(|&i| w.cap(rs(i)).is_null())
        .expect("a free slot for the actor")
}

/// Makes A runnable again if an action stopped it.
fn wake(w: &mut World, a: TcbRef) {
    if !w.k.state(a).is_runnable() {
        let msg = Message {
            label: tcb::label::SUSPEND,
            mrs: &[],
            extra_caps: &[],
        };
        invoke::invoke(&mut w.k, rs(S_A), &msg).unwrap();
        let msg = Message {
            label: tcb::label::RESUME,
            ..msg
        };
        invoke::invoke(&mut w.k, rs(S_A), &msg).unwrap();
        w.exit();
    }
}

/// A acts once, then runs any call it left preempted to its end.
fn act(w: &mut World, a: TcbRef, r: TcbRef, what: Act) {
    wake(w, a);
    let all = Rights::ALL.0 as u64;
    let (out, _) = match what {
        Act::Nothing => return,
        Act::Receive => {
            let at = a_slot(w);
            // What thread 0's three pointers name now: the transfer must
            // move exactly this, as it is now.
            let then = [E1_BADGED, F_COPY].map(|s| w.cap(rs(s)));
            let out = w.sys(a, &call(RECV, exact(E1), 0, &[], &[], into(at)), None);
            let got = MessageInfo::from_word(w.k.regs(a).rsi);
            if w.k.state(a).is_runnable() && got.label() == 0x77 {
                check_transfer(w, a, at, then);
            }
            out
        }
        Act::CopyDescendant => {
            let at = a_slot(w);
            w.sys(
                a,
                &cnode(
                    label::CNODE_COPY,
                    &[at, 8, N1_COPY, 8, all],
                    &[exact(S_SELF)],
                ),
                None,
            )
        }
        Act::MoveRevokedSlot => match w.arena_slot() {
            Some(from) if from == S_ARENA => w.sys(
                a,
                &cnode(label::CNODE_MOVE, &[96, 8, from, 8], &[exact(S_SELF)]),
                None,
            ),
            _ => return,
        },
        Act::RetypeArena => {
            let Some(at) = w.arena_slot() else { return };
            let to = a_slot(w);
            let rt = call(
                CALL,
                exact(at),
                label::UNTYPED_RETYPE,
                &[ObjectType::Endpoint as u64, 0, 0, 0, to, 1],
                &[exact(S_SELF)],
                into(0),
            );
            w.sys(a, &rt, None)
        }
        Act::CopyArena => {
            let Some(at) = w.arena_slot() else { return };
            let to = a_slot(w);
            let c = cnode(label::CNODE_COPY, &[to, 8, at, 8, all], &[exact(S_SELF)]);
            let children = cdt::has_children(&w.k, rs(at));
            let (out, code) = w.sys(a, &c, None);
            if children {
                assert_eq!(code, Some(9), "a copy of the arena: RevokeFirst");
            }
            (out, code)
        }
        Act::RewriteArgs => {
            if !w.k.state(r).is_runnable() {
                return;
            }
            let regs = w.k.regs(r);
            let running = w.k.state(r) == ThreadState::Running;
            let mut words: Vec<u64> = UserReg::ALL
                .iter()
                .map(|&u| regs.user(u, running))
                .collect();
            words[UserReg::R10 as usize] = U;
            let mut mrs = std::vec![0, 20];
            mrs.extend(words);
            let wr = call(
                CALL,
                exact(S_R),
                tcb::label::WRITE_REGISTERS,
                &mrs,
                &[],
                into(0),
            );
            w.sys(a, &wr, None)
        }
        Act::Interrupt => {
            w.k.0.dev.set_line(5, true);
            w.k.0.dev.set_line(5, false);
            w.interrupts();
            w.exit();
            return;
        }
        Act::AckInterrupt => {
            if w.cap(rs(S_HANDLER)).cap_type() == CapType::IrqHandler {
                let ack = call(CALL, exact(S_HANDLER), irq::label::ACK, &[], &[], into(0));
                w.sys(a, &ack, None);
                w.audit("an Ack");
            }
            w.k.0.dev.set_line(5, true);
            w.k.0.dev.set_line(5, false);
            w.interrupts();
            w.exit();
            (Outcome::Done, None)
        }
        Act::DeleteK => {
            if w.cap(rs(K)).is_null() {
                return;
            }
            w.sys(a, &cnode(label::CNODE_DELETE, &[K, 8], &[]), Some(0))
        }
        Act::SuspendCaller => {
            let s = call(
                CALL,
                exact(S_TCB + 1),
                tcb::label::SUSPEND,
                &[],
                &[],
                into(0),
            );
            w.sys(a, &s, None);
            w.audit("after suspending thread 1");
            let s = call(
                CALL,
                exact(S_TCB + 1),
                tcb::label::RESUME,
                &[],
                &[],
                into(0),
            );
            w.sys(a, &s, None)
        }
        Act::DeleteTcbAndUnbind => {
            w.sys(a, &cnode(label::CNODE_DELETE, &[T6, 8], &[]), None);
            w.audit("after deleting T6");
            let u = call(
                CALL,
                exact(S_TCB + 4),
                tcb::label::UNBIND_NOTIFICATION,
                &[],
                &[],
                into(0),
            );
            w.sys(a, &u, None)
        }
        Act::RevokeE1 => w.sys(a, &cnode(label::CNODE_REVOKE, &[E1, 8], &[]), Some(0)),
        Act::SendE2 => w.sys(
            a,
            &call(SEND, exact(E2_BADGED), 0x55, &[9], &[], [0; 3]),
            None,
        ),
        Act::DeleteCaller => w.sys(a, &cnode(label::CNODE_DELETE, &[S_TCB + 1, 8], &[]), None),
        Act::DeleteBoundWaiter => w.sys(a, &cnode(label::CNODE_DELETE, &[S_TCB + 5, 8], &[]), None),
        Act::SendSavedReply => {
            let at = (K << 8) | 1;
            w.sys(a, &call(SEND, at, 0x5E, &[1], &[], [0; 3]), None)
        }
        Act::CancelBadged => {
            let c = cnode(label::CNODE_CANCEL_BADGED_SENDS, &[E1_BADGED, 8], &[]);
            w.sys(a, &c, None)
        }
        Act::DeletePml4 => w.sys(a, &cnode(label::CNODE_DELETE, &[PML4, 8], &[]), None),
        Act::ReplaceT6Space => {
            if w.cap(rs(T6)).cap_type() != CapType::Tcb || w.cap(rs(K)).is_null() {
                return;
            }
            let s = call(
                CALL,
                exact(T6),
                tcb::label::SET_SPACE,
                &[NO_HANDLER, 0],
                &[exact(K), exact(S_PML4_A + 4)],
                into(0),
            );
            w.sys(a, &s, None)
        }
        Act::Refill => {
            let all = Rights::ALL.0 as u64;
            let mut out = (Outcome::Done, None);
            for (to, from) in [(E1_BADGED, E2_BADGED), (F_COPY, N2)] {
                if w.cap(rs(to)).is_null() && !w.cap(rs(from)).is_null() {
                    let c = cnode(label::CNODE_COPY, &[to, 8, from, 8, all], &[exact(S_SELF)]);
                    out = w.sys(a, &c, None);
                    w.audit("a refill");
                }
            }
            out
        }
    };
    w.audit(&format!("after {what:?}"));
    // A finishes what it left preempted.
    let mut out = out;
    while out == Outcome::Preempted && w.k.state(a).is_runnable() {
        out = w.again(a, None).0;
        w.audit(&format!("after {what:?}, restarted"));
    }
}

/// R revokes the arena: preempted at `points` in turn (one each attempt),
/// with A acting by `plan` at each, then unpreempted to the end. Then
/// R revokes the arena again wherever it is now, unpreempted, and the
/// arena must be clear; then every thread blocked or restarted runs its
/// call again.
fn revoke_with(points: &[u64], plan: &dyn Fn(usize) -> Act) -> usize {
    let (mut w, r, a) = races_world();
    let revoke = cnode(label::CNODE_REVOKE, &[S_ARENA, 8], &[]);
    let mut out = w.sys(r, &revoke, points.first().copied());
    let mut n = 0;
    while out.0 == Outcome::Preempted {
        w.audit(&format!("preempted revoke, point {n}"));
        assert!(w.k.state(r).is_runnable(), "a preempted revoker");
        act(&mut w, a, r, plan(n));
        n += 1;
        out = w.again(r, points.get(n).copied());
    }
    assert_eq!(out.0, Outcome::Done);
    w.audit("the revoke's end");
    // The revoke R made last named the arena or, rewritten, U; either way
    // it finished. R revokes the arena wherever it is now.
    if let Some(at) = w.arena_slot() {
        let (o, code) = w.sys(r, &cnode(label::CNODE_REVOKE, &[at, 8], &[]), None);
        assert_eq!((o, code), (Outcome::Done, Some(0)));
        w.audit("the second revoke");
        if let Err(e) = arena_is_clear(&w, at) {
            panic!("points {points:?}: {e}");
        }
    }
    // C2's reply capability went with T6, its holder: C2 waits on, as
    // `docs/abi.md` says of a lost reply, and nothing names T6.
    let c2 = TcbRef::new(EXTRA_TCBS + (2 << TCB_BITS)).unwrap();
    assert_eq!(w.k.state(c2), ThreadState::BlockedOnReply, "C2");
    // Every thread restarted by a cancellation runs again and finds its
    // capabilities gone: a Send does nothing, a Recv faults to EP0, a
    // fault looks its handler up again and finds none.
    let f = w.fixed.clone();
    for _ in 0..3 {
        for &t in &f {
            if w.k.state(t) == ThreadState::Restart {
                if t == f[2] {
                    let o = w.exception(t);
                    assert!(
                        matches!(o, Outcome::Stopped(_)),
                        "thread 2's fault found a handler: {o:?}"
                    );
                } else {
                    w.again(t, None);
                }
                w.audit("a restarted thread's call");
            }
        }
    }
    for &t in &f {
        let s = w.k.state(t);
        assert!(
            !matches!(s, ThreadState::Restart),
            "{t:x?} still restarting"
        );
    }
    n
}

/// Attacks 2, 5 and 8 through a CNode's Zombie: the races world with K
/// holding the last capability to E1 (thread 0's send and thread 2's fault
/// queued on it, K[3]) and to E2 (threads 3 and 4 receiving, K[0]), a badged
/// copy of N1 (K[2]) and GSI 5's handler (K[1]), whose IRQ node slot holds
/// N1's last capability but K[2]; thread 5, bound to N1, waits on it.
/// T6 and the saved reply capability go first, so K's root capability is
/// its last. R deletes K, preempted at `points` with A acting by `plan`;
/// K's Zombie clears K[3] (E1 finalised), K[2], K[1] (the handler, whose
/// finalisation deletes the IRQ node's capability, N1's last, so N1 is
/// finalised inside it) and K[0] (E2). Then every thread restarts and
/// finds nothing, and the arena's revoke finishes the rest.
fn zombie_with(points: &[u64], plan: &dyn Fn(usize) -> Act) {
    let (mut w, r, a) = races_world();
    let f = w.fixed.clone();
    let ex = [S_SELF];
    let (k1, kd) = in2(K, 1);
    w.setup(S_SELF, label::CNODE_DELETE, &[T6, 8], &[]);
    w.setup(S_SELF, label::CNODE_DELETE, &[k1, kd], &[]);
    w.setup(S_SELF, label::CNODE_MOVE, &[k1, kd, S_HANDLER, 8], &ex);
    for s in [E1_COPY, E1_BADGED, E1, E2_BADGED, E2, N1_COPY, N1] {
        w.setup(S_SELF, label::CNODE_DELETE, &[s, 8], &[]);
    }
    for j in [0, 3] {
        assert!(
            cdt::is_final(&w.k, rs(K).with_index(&w, j)),
            "K[{j}] is last"
        );
    }
    assert!(cdt::is_final(&w.k, rs(K)));
    w.audit("the Zombie world");
    let del = cnode(label::CNODE_DELETE, &[K, 8], &[]);
    let mut out = w.sys(r, &del, points.first().copied());
    let mut n = 0;
    while out.0 == Outcome::Preempted {
        w.audit(&format!("preempted delete, point {n}"));
        act(&mut w, a, r, plan(n));
        n += 1;
        out = w.again(r, points.get(n).copied());
    }
    assert_eq!(out.0, Outcome::Done);
    // A rewritten call deleted U instead: K's Zombie stays, and a Delete
    // of K finishes it.
    if !w.cap(rs(K)).is_null() {
        assert_eq!(w.cap(rs(K)).cap_type(), CapType::Zombie);
        assert_eq!(w.sys(r, &del, None), (Outcome::Done, Some(0)));
    }
    assert!(w.cap(rs(K)).is_null());
    w.audit("K deleted");
    // N1 died inside the handler's finalisation: unbound, its IRQ node
    // slot empty.
    assert_eq!(w.k.bound_notification(f[5]), None);
    let node = w.k.irq_node();
    for i in 0..irq::IRQS as u64 {
        assert!(w.cap(node.offset(i)).is_null(), "IRQ node slot {i}");
    }
    for _ in 0..3 {
        for &t in &f {
            if w.k.state(t) == ThreadState::Restart {
                if t == f[2] {
                    let o = w.exception(t);
                    assert!(matches!(o, Outcome::Stopped(_)), "{o:?}");
                } else {
                    w.again(t, None);
                }
                w.audit("a restarted thread's call");
            }
        }
    }
    for &t in &f {
        let s = w.k.state(t);
        assert!(
            !matches!(s, ThreadState::Restart),
            "{t:x?} still restarting"
        );
        if let ThreadState::BlockedOnSend { ep, .. } | ThreadState::BlockedOnReceive { ep, .. } = s
        {
            assert_eq!(ep.get(), w.cap(rs(S_EP)).object(), "{t:x?} on {ep:x?}");
        }
    }
    let rv = cnode(label::CNODE_REVOKE, &[S_ARENA, 8], &[]);
    if w.cap(rs(S_ARENA)).cap_type() == CapType::Untyped {
        assert_eq!(w.sys(r, &rv, None), (Outcome::Done, Some(0)));
        arena_is_clear(&w, S_ARENA).unwrap();
    }
}

impl SlotAddr {
    /// Slot `j` of the CNode whose capability is in `self`.
    fn with_index(self, w: &World, j: u64) -> SlotAddr {
        SlotAddr::new(w.cap(self).object()).unwrap().offset(j)
    }
}

/// The moves A makes while K's deletion is preempted.
const ZOMBIE_ACTS: [Act; 7] = [
    Act::Nothing,
    Act::Interrupt,
    Act::RewriteArgs,
    Act::Receive,
    Act::SuspendCaller,
    Act::DeleteBoundWaiter,
    Act::RetypeArena,
];

/// K's deletion passes fewer than 12 points: each move at each point, at
/// every point, and the moves in turn at every point.
#[test]
#[cfg_attr(miri, ignore = "its first case runs in the Miri form below")]
fn an_endpoint_and_a_notification_die_inside_a_cnodes_zombie() {
    for &what in &ZOMBIE_ACTS {
        for p in 0..12 {
            zombie_with(&[p], &move |_| what);
        }
        zombie_with(&[0; 64], &move |_| what);
    }
    for start in 0..ZOMBIE_ACTS.len() {
        zombie_with(&[0; 64], &move |n: usize| {
            ZOMBIE_ACTS[(start + n) % ZOMBIE_ACTS.len()]
        });
    }
}

#[test]
fn a_cnodes_zombie_under_miri() {
    zombie_with(&[0; 64], &|n: usize| [Act::Interrupt, Act::Receive][n % 2]);
}

/// Attacks 1, 2, 4 and 5: the arena revoked with every kind of waiter on
/// its objects, preempted once at each point in turn, each of A's moves
/// made there.
#[test]
#[cfg_attr(miri, ignore = "covered by its short form under Miri")]
fn a_revoke_preempted_once_anywhere_with_every_move() {
    // The number of points an unpreempted revoke passes.
    let revoke = cnode(label::CNODE_REVOKE, &[S_ARENA, 8], &[]);
    let mut total = 0;
    loop {
        let (mut w, r, _) = races_world();
        if w.sys(r, &revoke, Some(total)).0 != Outcome::Preempted {
            break;
        }
        total += 1;
    }
    assert!(total > 20, "only {total} preemption points");
    for &what in &ACTS {
        for p in 0..total {
            let plan = move |_| what;
            revoke_with(&[p], &plan);
        }
    }
}

/// The same, with R preempted at every point and A acting at each, the
/// moves in turn from each starting move, and in a random order.
#[test]
#[cfg_attr(miri, ignore = "covered by its short form under Miri")]
fn a_revoke_preempted_everywhere_with_moves_between() {
    let every = std::vec![0; 400];
    for start in 0..ACTS.len() {
        let plan = move |n: usize| ACTS[(start + n) % ACTS.len()];
        revoke_with(&every, &plan);
    }
    for seed in 1..=40 {
        let plan = move |n: usize| {
            let mut r = Rng(seed * 1000 + n as u64);
            ACTS[r.below(ACTS.len() as u64) as usize]
        };
        revoke_with(&every, &plan);
    }
}

/// A short form for Miri: the races world, and the revoke preempted at
/// its first points with a few moves.
#[test]
fn a_revoke_preempted_with_moves_under_miri() {
    // Four preemptions, then the revoke runs to its end.
    let every = std::vec![0; 4];
    let plan = |n: usize| {
        [
            Act::Receive,
            Act::DeleteK,
            Act::RewriteArgs,
            Act::SuspendCaller,
        ][n % 4]
    };
    revoke_with(&every, &plan);
}

// ---------------------------------------------------------------------------
// Attack 7: the badge recipe and its wrong orders (R16)
// ---------------------------------------------------------------------------

/// Root slots of the badge world: the endpoint E, B (E badged 0x42 with
/// all four rights) and the clients' copy of B (Write and GrantReply).
const BE: u64 = 76;
const BB: u64 = 77;
const BC: u64 = 75;

/// The badge world: thread 2's `Call` through B's copy was received by
/// thread 3, which holds its reply capability; then thread 0 sends and
/// thread 1 calls through the copy, queued with badge 0x42. With
/// `receivers`, threads 3 and 4 only receive on E instead.
fn badge_world(receivers: bool) -> World {
    let mut w = World::level();
    w.spawn(0, S_R);
    w.spawn(1, S_A);
    w.make(ObjectType::Endpoint, 0, BE, 1);
    let all = Rights::ALL.0 as u64;
    let wgr = (Rights::WRITE.0 | Rights::GRANT_REPLY.0) as u64;
    w.setup(
        S_SELF,
        label::CNODE_MINT,
        &[BB, 8, BE, 8, all, 0x42],
        &[S_SELF],
    );
    w.setup(S_SELF, label::CNODE_COPY, &[BC, 8, BB, 8, wgr], &[S_SELF]);
    let f = w.fixed.clone();
    let none = [0; 3];
    w.sys(f[3], &call(RECV, exact(BE), 0, &[], &[], into(82)), None);
    if receivers {
        w.sys(f[4], &call(RECV, exact(BE), 0, &[], &[], into(83)), None);
        w.audit("badge world, receivers");
        return w;
    }
    w.sys(f[2], &call(CALL, exact(BC), 0x12, &[], &[], none), None);
    assert_eq!(w.k.state(f[2]), ThreadState::BlockedOnReply);
    w.sys(f[0], &call(SEND, exact(BC), 0x10, &[], &[], none), None);
    w.sys(f[1], &call(CALL, exact(BC), 0x11, &[], &[], none), None);
    assert_eq!(queued(&w), std::vec![(f[0], 0x42), (f[1], 0x42)]);
    w.audit("badge world");
    w
}

/// The fixed threads queued to send on the badge world's endpoint, with
/// their badges.
fn queued(w: &World) -> Vec<(TcbRef, u64)> {
    let e = w.cap(rs(BE)).object();
    w.fixed
        .iter()
        .filter_map(|&t| match w.k.state(t) {
            ThreadState::BlockedOnSend { ep, badge, .. } if ep.get() == e => Some((t, badge)),
            _ => None,
        })
        .collect()
}

/// Runs every restarted fixed thread's call again; returns how many ran.
fn restart_all(w: &mut World) -> usize {
    let f = w.fixed.clone();
    let mut n = 0;
    for &t in &f {
        if w.k.state(t) == ThreadState::Restart {
            w.again(t, None);
            w.audit("a released sender's restart");
            n += 1;
        }
    }
    n
}

/// R16: the recipe works, and each wrong order does what the design says.
#[test]
fn the_badge_recipe_and_its_wrong_orders() {
    let cancel = cnode(label::CNODE_CANCEL_BADGED_SENDS, &[BB, 8], &[]);
    let revoke = cnode(label::CNODE_REVOKE, &[BB, 8], &[]);
    let reply = call(6, 0, 0x600D, &[1], &[], [0; 3]);

    // The recipe: revoke B, then cancel. The released senders find their
    // copy gone and cannot queue again; the received caller keeps its
    // reply capability and gets its reply, with badge 0.
    let mut w = badge_world(false);
    let f = w.fixed.clone();
    assert_eq!(w.sys(f[3], &revoke, None), (Outcome::Done, Some(0)));
    assert!(w.cap(rs(BC)).is_null());
    assert_eq!(queued(&w).len(), 2, "a revoke leaves the queue alone");
    assert_eq!(w.sys(f[3], &cancel, None), (Outcome::Done, Some(0)));
    assert!(queued(&w).is_empty());
    assert_eq!(restart_all(&mut w), 2);
    assert!(queued(&w).is_empty(), "a released sender queued again");
    assert_eq!(w.k.state(f[2]), ThreadState::BlockedOnReply);
    w.sys(f[3], &reply, None);
    assert!(w.k.state(f[2]).is_runnable());
    assert_eq!(MessageInfo::from_word(w.k.regs(f[2]).rsi).label(), 0x600D);
    assert_eq!(w.k.regs(f[2]).rdi, 0, "a reply's badge is 0");
    w.audit("the recipe");

    // Under Miri the recipe is enough: the rest repeat its paths.
    if cfg!(miri) {
        return;
    }

    // Cancel without revoke: the released senders queue again with the
    // old badge (R16, accepted).
    let mut w = badge_world(false);
    assert_eq!(w.sys(f[3], &cancel, None), (Outcome::Done, Some(0)));
    assert!(queued(&w).is_empty());
    assert_eq!(restart_all(&mut w), 2);
    assert_eq!(queued(&w), std::vec![(f[0], 0x42), (f[1], 0x42)]);

    // Badge 0 (E's unbadged original) does nothing; nor does the clients'
    // copy, without all four rights (IllegalOperation).
    let mut w = badge_world(false);
    let zero = cnode(label::CNODE_CANCEL_BADGED_SENDS, &[BE, 8], &[]);
    assert_eq!(w.sys(f[3], &zero, None), (Outcome::Done, Some(0)));
    let weak = cnode(label::CNODE_CANCEL_BADGED_SENDS, &[BC, 8], &[]);
    assert_eq!(w.sys(f[3], &weak, None), (Outcome::Done, Some(3)));
    assert_eq!(queued(&w).len(), 2);

    // A receive queue: the cancel leaves both receivers waiting.
    let mut w = badge_world(true);
    let actor = TcbRef::new(EXTRA_TCBS + (1 << TCB_BITS)).unwrap();
    assert_eq!(w.sys(actor, &cancel, None), (Outcome::Done, Some(0)));
    for t in [f[3], f[4]] {
        assert!(matches!(w.k.state(t), ThreadState::BlockedOnReceive { .. }));
    }
    w.audit("a cancel on a receive queue");
}

// ---------------------------------------------------------------------------
// Attack 6: Zombies left behind (M15)
// ---------------------------------------------------------------------------

/// A Delete of K (a CNode) or T6 (a TCB, with its caller holding a reply)
/// cut short at each point leaves a Zombie; every slot operation on it
/// and every lookup through it fails or moves it whole, and Delete, a
/// revoke of the arena, or the arena's own deletion and then Delete,
/// finish it.
#[test]
#[cfg_attr(
    miri,
    ignore = "a long search; its first case runs in the races world's Miri test"
)]
fn zombies_left_behind_refuse_everything_but_moves_and_finish() {
    let all = Rights::ALL.0 as u64;
    let mut seen = 0;
    for target in [K, T6] {
        for p in 0.. {
            let (mut w, r, a) = races_world();
            if target == K {
                // T6's CSpace holds K's other capability: T6 goes first.
                let d = cnode(label::CNODE_DELETE, &[T6, 8], &[]);
                assert_eq!(w.sys(a, &d, None), (Outcome::Done, Some(0)));
                assert!(cdt::is_final(&w.k, rs(K)));
            }
            let (o, _) = w.sys(a, &cnode(label::CNODE_DELETE, &[target, 8], &[]), Some(p));
            if o != Outcome::Preempted {
                break;
            }
            w.audit("a Zombie left");
            let z = w.cap(rs(target));
            assert_eq!(z.cap_type(), CapType::Zombie, "{target} at point {p}");
            seen += 1;
            let ex = [exact(S_SELF)];
            let ops: [(Call, u64); 8] = [
                (cnode(label::CNODE_COPY, &[90, 8, target, 8, all], &ex), 3),
                (
                    cnode(label::CNODE_MINT, &[90, 8, target, 8, all, 7], &ex),
                    3,
                ),
                (
                    cnode(label::CNODE_CANCEL_BADGED_SENDS, &[target, 8], &[]),
                    3,
                ),
                (cnode(label::CNODE_SAVE_CALLER, &[target, 8], &[]), 8),
                (
                    call(CALL, exact(target), tcb::label::RESUME, &[], &[], into(0)),
                    2,
                ),
                (
                    call(
                        CALL,
                        exact(target),
                        label::CNODE_REVOKE,
                        &[0, 2],
                        &[],
                        into(0),
                    ),
                    2,
                ),
                // Through it: the lookup stops at the Zombie, which cannot
                // be invoked.
                (
                    call(
                        CALL,
                        target << 8,
                        label::CNODE_REVOKE,
                        &[0, 0],
                        &[],
                        into(0),
                    ),
                    2,
                ),
                (cnode(label::CNODE_REVOKE, &[target, 8], &[]), 0),
            ];
            for (c, want) in &ops {
                let (_, code) = w.sys(r, c, None);
                assert_eq!(code, Some(*want), "{target} at point {p}: {c:x?}");
                w.audit("an operation on a Zombie");
                assert_eq!(w.cap(rs(target)), z, "the Zombie changed");
            }
            // Moves: a Mutate to 90 (a move: the data word applies only to
            // a CNode), a Move to 97, then a Rotate swapping it with F's
            // copy.
            let mt = cnode(label::CNODE_MUTATE, &[90, 8, target, 8, 6], &ex);
            assert_eq!(w.sys(r, &mt, None).1, Some(0));
            assert_eq!(w.cap(rs(90)), z, "a Mutate changed the Zombie");
            let mv = cnode(label::CNODE_MOVE, &[97, 8, 90, 8], &ex);
            assert_eq!(w.sys(r, &mv, None).1, Some(0));
            let rot = cnode(
                label::CNODE_ROTATE,
                &[97, 8, 0, F_COPY, 8, 0, 97, 8],
                &[exact(S_SELF), exact(S_SELF)],
            );
            assert_eq!(w.sys(r, &rot, None).1, Some(0));
            assert_eq!(w.cap(rs(F_COPY)), z);
            w.audit("a moved Zombie");
            // Finish it three ways.
            let at = F_COPY;
            match p % 3 {
                0 => {
                    let d = cnode(label::CNODE_DELETE, &[at, 8], &[]);
                    assert_eq!(w.sys(r, &d, None), (Outcome::Done, Some(0)));
                    assert!(w.cap(rs(at)).is_null());
                }
                1 => {
                    let rv = cnode(label::CNODE_REVOKE, &[S_ARENA, 8], &[]);
                    assert_eq!(w.sys(r, &rv, None), (Outcome::Done, Some(0)));
                    arena_is_clear(&w, S_ARENA).unwrap();
                }
                _ => {
                    // The arena itself goes: its region can never be
                    // retyped again, and the Zombie still finishes.
                    let d = cnode(label::CNODE_DELETE, &[S_ARENA, 8], &[]);
                    assert_eq!(w.sys(r, &d, None), (Outcome::Done, Some(0)));
                    let d = cnode(label::CNODE_DELETE, &[at, 8], &[]);
                    assert_eq!(w.sys(r, &d, None), (Outcome::Done, Some(0)));
                    assert!(w.cap(rs(at)).is_null());
                    let covering = live(&w).slots.into_iter().any(|s| {
                        let c = w.cap(s);
                        c.cap_type() == CapType::Untyped
                            && c.object() <= ARENA
                            && c.object() + (1 << c.size_bits()) > ARENA
                    });
                    assert!(!covering, "an untyped still covers the arena's start");
                }
            }
            w.audit("a Zombie finished");
            let _ = &a;
        }
    }
    assert!(seen > 4, "only {seen} Zombies");
}

// ---------------------------------------------------------------------------
// Attack 5: who can make another thread's revoke partial (R15)
// ---------------------------------------------------------------------------

/// P, a CNode from the small untyped: root slot 98 holds its original
/// (6-bit guard), P[0] the arena untyped, P[1] a copy of P. R's CSpace
/// root is P with a 62-bit guard, so R's `CPtr` `j` names P[j], and R
/// revokes the arena as P[0] through P[1]. Only R's root and P[1] lie on
/// R's lookup path; both are children of slot 98.
const P_ORIG: u64 = 98;
const P_COPY: u64 = 99;

fn partial_world() -> (World, TcbRef, TcbRef) {
    let (mut w, r, a) = races_world();
    let ex = [S_SELF];
    let cnode2 = [ObjectType::CNode as u64, 2, 0, 0, P_COPY, 1];
    w.setup(S_UT_SMALL, label::UNTYPED_RETYPE, &cnode2, &ex);
    w.setup(S_SELF, label::CNODE_MUTATE, &[P_ORIG, 8, P_COPY, 8, 6], &ex);
    let all = Rights::ALL.0 as u64;
    w.setup(
        S_SELF,
        label::CNODE_MOVE,
        &[P_ORIG << 8, 16, S_ARENA, 8],
        &ex,
    );
    w.setup(
        S_SELF,
        label::CNODE_COPY,
        &[(P_ORIG << 8) | 1, 16, P_ORIG, 8, all],
        &ex,
    );
    // A holds a plain copy of P too, in 99.
    w.setup(S_SELF, label::CNODE_COPY, &[P_COPY, 8, P_ORIG, 8, all], &ex);
    w.setup(
        S_R,
        tcb::label::SET_SPACE,
        &[NO_HANDLER, 62],
        &[P_ORIG, S_PML4_A + 4],
    );
    w.audit("the partial world");
    (w, r, a)
}

/// The arena's slot in the partial world, P[0].
fn p0(w: &World) -> SlotAddr {
    SlotAddr::new(w.cap(rs(P_ORIG)).object()).unwrap()
}

/// R15: with plain copies of P, or no capability to it, A cannot cut R's
/// revoke short, wherever R is preempted; with P's original, the parent
/// of every capability on R's path, it can, and the revoke is left part
/// way, safely, for A to finish through its own path.
#[test]
#[cfg_attr(miri, ignore = "many worlds; the Miri forms run the same paths")]
fn only_an_ancestor_of_the_revokers_path_cuts_its_revoke_short() {
    let revoke = call(CALL, 1, label::CNODE_REVOKE, &[0, 8], &[], into(0));
    let mut cut = 0;
    for what in 0..5 {
        for p in 0.. {
            let (mut w, r, a) = partial_world();
            let (o, _) = w.sys(r, &revoke, Some(p));
            if o != Outcome::Preempted {
                assert_eq!(o, Outcome::Done);
                break;
            }
            let c = match what {
                0 => cnode(label::CNODE_DELETE, &[P_COPY, 8], &[]),
                1 => cnode(label::CNODE_REVOKE, &[P_COPY, 8], &[]),
                2 => cnode(label::CNODE_DELETE, &[P_ORIG, 8], &[]),
                // SetSpace on R: the restarted call is a fresh one.
                3 => call(
                    CALL,
                    exact(S_R),
                    tcb::label::SET_SPACE,
                    &[NO_HANDLER, 0],
                    &[exact(S_SELF), exact(S_PML4_A + 4)],
                    into(0),
                ),
                _ => cnode(label::CNODE_REVOKE, &[P_ORIG, 8], &[]),
            };
            let arena = p0(&w);
            assert_eq!(w.sys(a, &c, None).1, Some(0), "A's move {what}");
            w.audit("A's move");
            let mut out = (Outcome::Preempted, None);
            while out.0 == Outcome::Preempted && w.k.state(r).is_runnable() {
                out = w.again(r, None);
                w.audit("R's restart");
            }
            match what {
                0..=2 => {
                    assert_eq!(out, (Outcome::Done, Some(0)), "move {what}, point {p}");
                    assert!(!cdt::has_children(&w.k, arena), "move {what}, point {p}");
                }
                3 => {
                    // R's root is now the unguarded root CNode, where its
                    // CPtr 1 resolves to an empty slot: the restarted call
                    // is a fresh one and fails (InvalidCapability). The
                    // arena's revoke stays part done; A finishes it below.
                    assert_eq!(out, (Outcome::Done, Some(2)));
                }
                _ => {
                    // R's root went with the original's revoke: R's call
                    // faults and finds no handler, leaving the work not
                    // done, unless its last point fell after the last
                    // deletion.
                    assert!(matches!(out.0, Outcome::Stopped(_)), "{out:?}");
                    if cdt::has_children(&w.k, arena) {
                        cut += 1;
                    }
                }
            }
            // A finishes through its own path: P[0] from P's original.
            if !w.cap(rs(P_ORIG)).is_null() {
                let fin = call(
                    CALL,
                    exact(P_ORIG),
                    label::CNODE_REVOKE,
                    &[0, 8],
                    &[],
                    into(0),
                );
                assert_eq!(w.sys(a, &fin, None), (Outcome::Done, Some(0)));
            } else {
                // P went with 98 (move 2 left R's root and P[1]); R's
                // revoke finished above.
            }
            assert!(!cdt::has_children(&w.k, arena));
            w.audit("the end");
        }
    }
    assert!(
        cut > 10,
        "the original cut R's revoke short only {cut} times"
    );
}

// ---------------------------------------------------------------------------
// Attack 8: finalisation inside finalisation (M14, M15, M16)
// ---------------------------------------------------------------------------

/// T6 deletes the last capability to its own TCB, which lies in K, its
/// own CSpace root, while T6's slot 0 holds K's last capability but one
/// (a copy of K in K itself): T6's Zombie clears T6's slots, its arena
/// PML4 (loaded, as T6 runs) and its IPC buffer among them, and K is left
/// holding only itself. Preempted anywhere, then the arena's revoke
/// finishes everything.
#[test]
#[cfg_attr(miri, ignore = "many worlds; the Miri forms run the same paths")]
fn a_thread_deletes_its_own_last_tcb_capability_from_its_own_cspace() {
    for p in (0..).map(Some).chain([None]) {
        let (mut w, r, a) = races_world();
        let t6 = TcbRef::new(ARENA_TCBS[0]).unwrap();
        let ex = [S_SELF];
        let all = Rights::ALL.0 as u64;
        // T6 has received C2's call and is queued on E1; take it off.
        w.setup(T6, tcb::label::SUSPEND, &[], &[]);
        w.setup(T6, tcb::label::RESUME, &[], &[]);
        // K[1] holds the saved reply: delete it; then K[1] gets T6's TCB
        // capability, K[0] a copy of K, and root's K goes.
        let (k0, kd) = in2(K, 0);
        let (k1, _) = in2(K, 1);
        w.setup(S_SELF, label::CNODE_DELETE, &[k1, kd], &[]);
        w.setup(S_SELF, label::CNODE_DELETE, &[k0, kd], &[]);
        w.setup(S_SELF, label::CNODE_MOVE, &[k1, kd, T6, 8], &ex);
        w.setup(S_SELF, label::CNODE_COPY, &[k0, kd, K, 8, all], &ex);
        w.setup(S_SELF, label::CNODE_DELETE, &[K, 8], &[]);
        w.audit("T6's cycle");
        // T6, through K[0] (CPtr 0), deletes K[1] (index 1, depth 8).
        let del = call(CALL, 0, label::CNODE_DELETE, &[1, 8], &[], [0; 3]);
        let (o, _) = w.sys(t6, &del, p);
        w.audit("T6's self-deletion");
        assert_eq!(w.k.state(t6), ThreadState::Inactive, "point {p:?}: {o:?}");
        assert!(w.k.scheduler().current() != Some(t6));
        let rv = cnode(label::CNODE_REVOKE, &[S_ARENA, 8], &[]);
        assert_eq!(w.sys(r, &rv, None), (Outcome::Done, Some(0)));
        w.audit("the arena's revoke");
        arena_is_clear(&w, S_ARENA).unwrap();
        let _ = a;
        if o != Outcome::Preempted {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// K13 and M14 under brief 6's random calls
// ---------------------------------------------------------------------------

/// Whether a live capability other than an untyped, a reply capability or
/// a Zombie names memory at `addr`: a dead TCB's memory reused.
fn reused(w: &World, l: &Live, addr: u64) -> bool {
    l.slots.iter().any(|&s| {
        let c = w.cap(s);
        !matches!(
            c.cap_type(),
            CapType::Null
                | CapType::Untyped
                | CapType::Reply
                | CapType::Zombie
                | CapType::IrqControl
                | CapType::IoPortControl
                | CapType::IrqHandler
                | CapType::IoPort
                | CapType::Hypervisor
        ) && c.object() <= addr
            && addr < c.object() + (1 << c.size_bits())
    })
}

/// Brief 6's random system calls, with [`dead_names_nothing`]'s checks
/// after every step over every TCB the run has seen, until its memory is
/// used again: no queue, binding, reply capability, scheduler queue or
/// `current` names a finalised thread, and no thread waits on or is bound
/// to an object no capability names. The default run is short; with
/// `REDTEAM_SEEDS=<n>`, `n` seeds of 100,000 steps.
#[test]
#[cfg_attr(miri, ignore = "a long random search")]
fn random_calls_leave_nothing_naming_the_dead() {
    let seeds: Option<u64> = std::env::var("REDTEAM_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok());
    let (n, steps) = seeds.map_or((3, 6000), |n| (n, 100_000));
    // Steps that ended with a dead thread to check.
    let mut with_dead = 0;
    for seed in 101..101 + n {
        let mut r = Rng(seed);
        let mut done = 0;
        while done < steps {
            let mut w = World::new(seed % 2 == 0);
            let mut seen: BTreeSet<TcbRef> = w.fixed.iter().copied().collect();
            for i in 0..EPOCH.min(steps - done) {
                let step = done + i;
                if let Err(e) = w.step(&mut r).and_then(|()| w.check(step)) {
                    panic!("seed {seed}, step {step}: {e}");
                }
                let l = live(&w);
                let alive = threads_of(&w);
                seen.extend(alive.iter().copied());
                seen.retain(|t| alive.contains(t) || !reused(&w, &l, t.get()));
                if seen.len() > alive.len() {
                    with_dead += 1;
                }
                let caps = |ty| {
                    l.slots
                        .iter()
                        .map(|&s| w.cap(s))
                        .filter(|c| c.cap_type() == ty)
                        .map(|c| c.object())
                        .collect::<BTreeSet<u64>>()
                };
                let (eps, ntfns) = (caps(CapType::Endpoint), caps(CapType::Notification));
                let current = w.k.scheduler().current();
                let res = dead_threads_are_clean(&w, &alive, &seen, &eps, &ntfns).and_then(|()| {
                    match current {
                        Some(c) if !alive.contains(&c) => Err(format!("current {c:x?} is dead")),
                        _ => Ok(()),
                    }
                });
                if let Err(e) = res {
                    panic!("seed {seed}, step {step}: {e}");
                }
                if w.dead {
                    break;
                }
            }
            done += EPOCH;
        }
    }
    std::println!("{n} seeds of {steps}: {with_dead} steps ended with a dead thread to check");
}
