//! M10 red team, brief 9 (`docs/redteam/briefs/9-scheduler.md`): the
//! priority rules attacked on the host.
//!
//! - [`the_mcp_ceiling_at_its_edges`] and
//!   [`no_setter_sequence_passes_the_attacker_s_ceiling`] (A14, K14, T1,
//!   attack 1): `TCB_SetPriority`, `TCB_SetMCPriority` and
//!   `TCB_SetSchedParams` through [`invoke`], with every authority the
//!   attacker holds and values at MCP, MCP + 1, 255, 256 and `u64::MAX`;
//!   then random sequences of setters, Resume, Suspend, ticks and yields
//!   by threads that hold TCB capabilities only to each other, against an
//!   oracle written from `docs/abi.md`: each setter succeeds exactly when
//!   every value is at most the authority's MCP before the call, no value
//!   above the attacker's highest MCP is ever set, and after every kernel
//!   exit every runnable thread but the current one is queued and none
//!   outranks the current one.
//! - [`fairness`] (T2, T3, R6, attacks 2 and 3): threads on one priority
//!   run in time units with a tick every [`TICK`] units, through the IPC
//!   tests' world and [`crate::syscall::handle_syscall`] as the kernel
//!   calls it. A `Call` and `ReplyRecv` pair, a `Yield` loop and a
//!   notification ping-pong each leave a spinning peer its slice in every
//!   round (T2's bound); a thread that yields just before each tick takes
//!   all but one unit a tick (R6), and one that calls a higher-priority
//!   server just before each tick, which runs across it, takes all of it,
//!   since the server's reply runs it at once by the tie rule (R6 at its
//!   strongest, as in seL4).

use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::*;
use crate::cap::{Cap, CapType, Rights, TCB_BITS, TCB_SLOT_REPLY};
use crate::cdt;
use crate::error::SyscallError;
use crate::invoke::{ExtraCap, InvokeError, Message, Reply, invoke};
use crate::slot::SlotAddr;
use crate::tcb::label;
use crate::tcb::{self, TcbRef, Tcbs};
use crate::testing::TestKernel;

// ---------------------------------------------------------------------------
// A14: the MCP ceiling
// ---------------------------------------------------------------------------

/// The attacker's threads, and one more, the outsider, whose capability it
/// does not hold: a root task at priority and MCP 255.
const THREADS: usize = 6;
const OUTSIDER: usize = THREADS - 1;
const TCB_BASE: u64 = 0x1_0000;
/// The slots of the attacker's TCB capabilities.
const SLOTS: u64 = 0x8000;
const MEM_END: u64 = TCB_BASE + ((THREADS as u64) << TCB_BITS);

fn t(i: usize) -> TcbRef {
    TcbRef::new(TCB_BASE + ((i as u64) << TCB_BITS)).unwrap()
}

fn index(t: TcbRef) -> usize {
    ((t.get() - TCB_BASE) >> TCB_BITS) as usize
}

fn slot(i: usize) -> SlotAddr {
    SlotAddr::new(SLOTS + 32 * i as u64).unwrap()
}

/// Threads with the given priorities and MCPs, `Inactive`, each with its
/// TCB capability in [`slot`]`(i)` and its reply master; the outsider
/// (the last) at 255 and 255; idle current.
fn world(params: &[(u8, u8)]) -> TestKernel {
    let mut k = TestKernel::new(SLOTS, MEM_END - SLOTS);
    let all = params[..OUTSIDER].iter().copied().chain([(255, 255)]);
    for (i, (p, m)) in all.enumerate() {
        tcb::init(&mut k, t(i));
        let cap = Cap::new(CapType::Tcb, t(i).get(), TCB_BITS, Rights::NONE, false, 0);
        cdt::insert_root(&mut k, slot(i), cap);
        cdt::insert_root(
            &mut k,
            t(i).slot(TCB_SLOT_REPLY),
            Cap::reply(t(i).get(), true, true),
        );
        k.set_priority(t(i), p);
        k.set_mcp(t(i), m);
    }
    k
}

/// Invokes `lab` on thread `target`'s TCB capability with `mrs` and, as
/// extra capability 0, thread `authority`'s.
fn set(
    k: &mut TestKernel,
    lab: u64,
    target: usize,
    authority: usize,
    mrs: &[u64],
) -> Result<Reply, InvokeError> {
    let caps = [ExtraCap::load(k, slot(authority))];
    let msg = Message {
        label: lab,
        mrs,
        extra_caps: &caps,
    };
    invoke(k, slot(target), &msg)
}

fn range(max: u8) -> InvokeError {
    InvokeError::Error(SyscallError::RangeError {
        min: 0,
        max: u64::from(max),
    })
}

/// The kernel exit: schedule and activate.
fn exit(k: &mut TestKernel) {
    if let Some(n) = schedule(k) {
        tcb::activate(k, n);
    }
}

/// What holds at every kernel exit: `check_exit`, every runnable thread
/// but the current one queued and no stopped one, and none runnable above
/// the current one (T1).
fn check_exit_state(k: &TestKernel) -> Result<(), String> {
    check_exit(k, THREADS).map_err(String::from)?;
    check_exit_current(k).map_err(String::from)?;
    let cur = k.scheduler().current();
    for i in 0..THREADS {
        let runnable = k.state(t(i)).is_runnable();
        if runnable && cur != Some(t(i)) && !k.queued(t(i)) {
            return Err(format!("thread {i} runnable but in no queue"));
        }
        if runnable {
            match cur {
                None => return Err(format!("idle while thread {i} is runnable")),
                Some(c) if k.priority(t(i)) > k.priority(c) => {
                    return Err(format!(
                        "thread {i} at {} runnable while {} at {} runs",
                        k.priority(t(i)),
                        index(c),
                        k.priority(c)
                    ));
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

/// Every setter with each attacker thread as its own authority and as
/// another's, at the values attack 1 names: MCP, MCP + 1, 255, 256 and
/// `u64::MAX`; an MCP lowered cannot be raised back with the same
/// authority; a new TCB (0 and 0) is an authority for nothing but 0.
#[test]
fn the_mcp_ceiling_at_its_edges() {
    // Thread 0 at 100 with MCP 100; thread 1 a new TCB; 2 at 50, MCP 80.
    let params = [(100, 100), (0, 0), (50, 80), (0, 0), (0, 0)];
    for lab in [label::SET_PRIORITY, label::SET_MC_PRIORITY] {
        for (auth, mcp) in [(0usize, 100u8), (1, 0), (2, 80)] {
            for target in [0usize, 1, 2] {
                let m = u64::from(mcp);
                for v in [m, m + 1, 255, 256, u64::MAX] {
                    let mut k = world(&params);
                    let before = (k.priority(t(target)), k.mcp(t(target)));
                    let r = set(&mut k, lab, target, auth, &[v]);
                    if v <= m {
                        assert_eq!(r, Ok(Reply::EMPTY), "{lab:#x} {v} by {auth}");
                        let now = if lab == label::SET_PRIORITY {
                            k.priority(t(target))
                        } else {
                            k.mcp(t(target))
                        };
                        assert_eq!(u64::from(now), v);
                    } else {
                        assert_eq!(r, Err(range(mcp)), "{lab:#x} {v} by {auth}");
                        assert_eq!((k.priority(t(target)), k.mcp(t(target))), before);
                    }
                }
            }
        }
    }
    // SetSchedParams: both values against the authority's MCP before the
    // call, so raising the MCP and using the new one at once fails.
    let mut k = world(&params);
    for (mcp, prio) in [(101, 0), (0, 101), (101, 101), (256, 0), (0, 256)] {
        assert_eq!(
            set(&mut k, label::SET_SCHED_PARAMS, 0, 0, &[mcp, prio]),
            Err(range(100))
        );
    }
    assert_eq!(
        set(&mut k, label::SET_SCHED_PARAMS, 0, 0, &[100, 100]),
        Ok(Reply::EMPTY)
    );
    // Lowered, an MCP stays lowered for every authority the attacker has.
    assert_eq!(
        set(&mut k, label::SET_MC_PRIORITY, 0, 0, &[60]),
        Ok(Reply::EMPTY)
    );
    assert_eq!(k.priority(t(0)), 100, "lowering the MCP keeps the priority");
    for auth in [0, 1, 2] {
        assert!(set(&mut k, label::SET_MC_PRIORITY, 0, auth, &[100]).is_err());
        assert!(set(&mut k, label::SET_PRIORITY, 0, auth, &[100]).is_err());
    }
    // A new TCB configured up to its creator's MCP and no further.
    assert_eq!(
        set(&mut k, label::SET_SCHED_PARAMS, 1, 2, &[80, 80]),
        Ok(Reply::EMPTY)
    );
    assert_eq!((k.priority(t(1)), k.mcp(t(1))), (80, 80));
    assert_eq!(
        set(&mut k, label::SET_SCHED_PARAMS, 3, 1, &[81, 0]),
        Err(range(80))
    );
}

/// The release kernel's constant-time exit check
/// (`docs/redteam/m10-exit-check-walk.md`) refuses what `check_exit`
/// refuses of the current thread: a pending action, a queued or stopped
/// current thread, a queued thread above it, and idling with one queued.
#[test]
fn the_constant_time_exit_check_catches_the_current_thread_s_faults() {
    let params = [(10, 0), (20, 0), (0, 0), (0, 0), (0, 0)];
    let mut k = world(&params);
    assert_eq!(check_exit_current(&k), Ok(()));
    k.set_state(t(0), crate::tcb::ThreadState::Running);
    append(&mut k, t(0));
    assert!(check_exit_current(&k).is_err(), "idle with a thread queued");
    dequeue(&mut k, t(0));
    make_runnable(&mut k, t(0));
    exit(&mut k);
    assert_eq!(check_exit_current(&k), Ok(()));
    k.set_state(t(1), crate::tcb::ThreadState::Running);
    append(&mut k, t(1));
    assert!(check_exit_current(&k).is_err(), "a queued thread above");
    dequeue(&mut k, t(1));
    make_runnable(&mut k, t(1));
    assert!(check_exit_current(&k).is_err(), "a pending switch");
    exit(&mut k);
    assert_eq!(k.scheduler().current(), Some(t(1)));
    assert_eq!(check_exit_current(&k), Ok(()));
    append(&mut k, t(1));
    assert!(check_exit_current(&k).is_err(), "the current thread queued");
    dequeue(&mut k, t(1));
    k.set_state(t(1), crate::tcb::ThreadState::Inactive);
    assert!(check_exit_current(&k).is_err(), "a stopped current thread");
}

/// A value an attacker's setter passes.
#[derive(Clone, Copy, Debug)]
enum Val {
    Lit(u64),
    /// The authority's MCP plus this, at the time of the call.
    Mcp(i8),
}

impl Val {
    fn get(self, mcp: u8) -> u64 {
        match self {
            Val::Lit(v) => v,
            Val::Mcp(d) => (i64::from(mcp) + i64::from(d)).max(0) as u64,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Set {
        which: u8,
        target: usize,
        authority: usize,
        a: Val,
        b: Val,
    },
    Resume(usize),
    Suspend(usize),
    Tick,
    Yield,
}

fn val() -> impl Strategy<Value = Val> {
    prop_oneof![
        3 => (-1i8..=1).prop_map(Val::Mcp),
        2 => prop::sample::select(vec![0u64, 1, 99, 100, 101, 199, 200, 201, 254, 255, 256,
            1 << 32, u64::MAX])
            .prop_map(Val::Lit),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    let attacker = 0..OUTSIDER;
    prop_oneof![
        6 => (0u8..3, attacker.clone(), attacker.clone(), val(), val()).prop_map(
            |(which, target, authority, a, b)| Op::Set { which, target, authority, a, b }
        ),
        2 => attacker.clone().prop_map(Op::Resume),
        1 => attacker.prop_map(Op::Suspend),
        2 => Just(Op::Tick),
        1 => Just(Op::Yield),
    ]
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: if cfg!(miri) { 4 } else { 512 },
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// Threads that hold TCB capabilities only to each other, with MCPs
    /// at most `ceiling`, run random setters, Resumes, Suspends, ticks
    /// and yields. Every setter's result is the oracle's; priorities and
    /// MCPs follow the model exactly, so none passes `ceiling` unless the
    /// thread started above it; the outsider is never touched; and every
    /// exit keeps the scheduler's state (K14) and T1.
    #[test]
    fn no_setter_sequence_passes_the_attacker_s_ceiling(
        params in prop::collection::vec((0u8..=200, 0u8..=200), OUTSIDER),
        ops in prop::collection::vec(op(), 1..if cfg!(miri) { 40 } else { 200 }),
    ) {
        let mut k = world(&params);
        let ceiling = params.iter().map(|p| p.1).max().unwrap();
        let mut model: Vec<(u8, u8)> = (0..THREADS)
            .map(|i| (k.priority(t(i)), k.mcp(t(i))))
            .collect();
        for op in ops {
            match op {
                Op::Set { which, target, authority, a, b } => {
                    let mcp = model[authority].1;
                    let (lab, mrs) = match which {
                        0 => (label::SET_PRIORITY, vec![a.get(mcp)]),
                        1 => (label::SET_MC_PRIORITY, vec![a.get(mcp)]),
                        _ => (label::SET_SCHED_PARAMS, vec![a.get(mcp), b.get(mcp)]),
                    };
                    let r = set(&mut k, lab, target, authority, &mrs);
                    let fits = mrs.iter().all(|&v| v <= u64::from(mcp));
                    if fits {
                        prop_assert_eq!(r, Ok(Reply::EMPTY));
                        prop_assert!(mrs.iter().all(|&v| v <= u64::from(ceiling)));
                        match which {
                            0 => model[target].0 = mrs[0] as u8,
                            1 => model[target].1 = mrs[0] as u8,
                            _ => model[target] = (mrs[1] as u8, mrs[0] as u8),
                        }
                    } else {
                        prop_assert_eq!(r, Err(range(mcp)));
                    }
                }
                Op::Resume(i) => {
                    let caps = [];
                    let msg = Message { label: label::RESUME, mrs: &[], extra_caps: &caps };
                    prop_assert_eq!(invoke(&mut k, slot(i), &msg), Ok(Reply::EMPTY));
                }
                Op::Suspend(i) => {
                    let caps = [];
                    let msg = Message { label: label::SUSPEND, mrs: &[], extra_caps: &caps };
                    prop_assert_eq!(invoke(&mut k, slot(i), &msg), Ok(Reply::EMPTY));
                }
                Op::Tick => tick(&mut k),
                Op::Yield => yield_now(&mut k),
            }
            exit(&mut k);
            for (i, &(p, m)) in model.iter().enumerate() {
                prop_assert_eq!((k.priority(t(i)), k.mcp(t(i))), (p, m), "thread {}", i);
            }
            prop_assert_eq!(model[OUTSIDER], (255, 255));
            prop_assert!(!k.state(t(OUTSIDER)).is_runnable());
            if let Err(e) = check_exit_state(&k) {
                prop_assert!(false, "after {:?}: {}", op, e);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// T2, T3 and R6: shares of time at one priority
// ---------------------------------------------------------------------------

mod fairness {
    use super::*;
    use crate::ipc::tests::{self as ipct, A, B, C, D, E, F, RW, S_EP0, S_FREE, World};

    /// Time units in a tick; a slice is one tick.
    const TICK: u64 = 10;
    /// Ticks before the counts start, and ticks counted (fewer under
    /// Miri, which takes about 185 s over a call pair's 200).
    const WARM: u64 = 3;
    const ROUNDS: u64 = if cfg!(miri) { 20 } else { 200 };

    const NTFN0: u64 = S_FREE;
    const NTFN1: u64 = S_FREE + 1;

    /// What a thread does with each unit of time it runs.
    #[derive(Clone, Copy, Debug)]
    enum Prog {
        /// Computes, with no system call.
        Spin,
        /// `Call`s `ep` every unit.
        Client(u64),
        /// `Recv`s on `ep`, then for each message computes `work` units
        /// and `ReplyRecv`s; `left` counts down the work.
        Server {
            ep: u64,
            work: u64,
            left: u64,
            started: bool,
        },
        /// `Yield`s every unit.
        Yielder,
        /// Signals `tx` then waits on `rx`, in turn.
        Ping { tx: u64, rx: u64, sent: bool },
        /// Computes, and `Yield`s `before` units ahead of each tick.
        Dodger { before: u64 },
        /// Computes, and `Call`s `ep` `before` units ahead of each tick.
        CallDodger { ep: u64, before: u64 },
        /// Stopped.
        Off,
    }

    struct Sim {
        w: World,
        progs: [Prog; 6],
        now: u64,
        ran: [u64; 6],
        last: [Option<u64>; 6],
        max_wait: [u64; 6],
    }

    impl Sim {
        fn new(progs: [Prog; 6]) -> Sim {
            let mut w = World::new();
            cdt::insert_root(&mut w.k, ipct::rs(NTFN0), ipct::ntfn_cap(0, RW, 0));
            cdt::insert_root(&mut w.k, ipct::rs(NTFN1), ipct::ntfn_cap(1, RW, 0));
            for (i, p) in progs.iter().enumerate() {
                if matches!(p, Prog::Off) {
                    tcb::suspend(&mut w.k, ipct::tcb(i));
                }
            }
            w.exit();
            Sim {
                w,
                progs,
                now: 0,
                ran: [0; 6],
                last: [None; 6],
                max_wait: [0; 6],
            }
        }

        fn counting(&self) -> bool {
            self.now >= WARM * TICK
        }

        /// One unit: the current thread acts, then perhaps the tick.
        fn step(&mut self) {
            if let Some(cur) = self.w.k.sched.current() {
                let i = ((cur.get() - ipct::TCB_BASE) >> TCB_BITS) as usize;
                if self.counting() {
                    self.ran[i] += 1;
                    if let Some(l) = self.last[i] {
                        self.max_wait[i] = self.max_wait[i].max(self.now - l - 1);
                    }
                    self.last[i] = Some(self.now);
                }
                self.act(i);
            }
            self.now += 1;
            if self.now.is_multiple_of(TICK) {
                tick(&mut self.w.k);
                self.w.exit();
            }
        }

        /// Thread `i`'s system call, with T3's check: no IPC changes a
        /// time slice (the world checks priorities at every exit).
        fn syscall(&mut self, f: impl FnOnce(&mut World)) {
            let slices: Vec<u64> = (0..6).map(|j| self.w.k.time_slice(ipct::tcb(j))).collect();
            f(&mut self.w);
            for (j, &s) in slices.iter().enumerate() {
                assert_eq!(self.w.k.time_slice(ipct::tcb(j)), s, "IPC changed a slice");
            }
        }

        fn act(&mut self, i: usize) {
            let phase = self.now % TICK;
            match self.progs[i] {
                Prog::Spin | Prog::Off => {}
                Prog::Client(ep) => self.syscall(|w| {
                    w.call(i, ep, 1, 0, [0; 4]);
                }),
                Prog::Server {
                    ep,
                    work,
                    left,
                    started,
                } => {
                    if !started {
                        self.syscall(|w| {
                            w.recv(i, ep);
                        });
                        self.progs[i] = Prog::Server {
                            ep,
                            work,
                            left: work,
                            started: true,
                        };
                    } else if left > 0 {
                        self.progs[i] = Prog::Server {
                            ep,
                            work,
                            left: left - 1,
                            started,
                        };
                    } else {
                        self.syscall(|w| {
                            w.reply_recv(i, ep, 0, 0, [0; 4]);
                        });
                        self.progs[i] = Prog::Server {
                            ep,
                            work,
                            left: work,
                            started,
                        };
                    }
                }
                Prog::Yielder => self.syscall(|w| {
                    w.syscall(i, 7, 0, 0, None);
                }),
                Prog::Ping { tx, rx, sent } => {
                    if sent {
                        self.syscall(|w| {
                            w.recv(i, rx);
                        });
                    } else {
                        self.syscall(|w| {
                            w.send(i, tx, 0, 0, [0; 4]);
                        });
                    }
                    self.progs[i] = Prog::Ping {
                        tx,
                        rx,
                        sent: !sent,
                    };
                }
                Prog::Dodger { before } => {
                    if phase == TICK - 1 - before {
                        self.syscall(|w| {
                            w.syscall(i, 7, 0, 0, None);
                        });
                    }
                }
                Prog::CallDodger { ep, before } => {
                    if phase == TICK - 1 - before {
                        self.syscall(|w| {
                            w.call(i, ep, 1, 0, [0; 4]);
                        });
                    }
                }
            }
        }

        fn run(progs: [Prog; 6]) -> Sim {
            let mut s = Sim::new(progs);
            while s.now < (WARM + ROUNDS) * TICK {
                s.step();
            }
            s
        }
    }

    const OFF: Prog = Prog::Off;

    fn server(work: u64) -> Prog {
        Prog::Server {
            ep: S_EP0,
            work,
            left: 0,
            started: false,
        }
    }

    /// T2 for the spinner at index `c` beside `others` runnable threads at
    /// its priority: it waits at most a slice each, plus a tick.
    fn t2(s: &Sim, c: usize, others: u64) {
        let bound = (others + 1) * TICK;
        assert!(
            s.max_wait[c] <= bound,
            "the spinner waited {} units, over {bound}: {:?}",
            s.max_wait[c],
            s.ran
        );
        assert!(s.ran[c] > 0);
    }

    /// Attack 3: a client and a server at one priority `Call` and
    /// `ReplyRecv` each other, so the tie rule runs each partner at once;
    /// C, spinning at the same priority, still gets a slice in every
    /// round, and half the time.
    #[test]
    fn a_call_pair_leaves_its_peer_a_slice_each_round() {
        for work in [0, 3, 25] {
            let s = Sim::run([Prog::Client(S_EP0), server(work), Prog::Spin, OFF, OFF, OFF]);
            t2(&s, C, 2);
            let total: u64 = s.ran.iter().sum();
            assert!(
                s.ran[C] * 3 >= total,
                "work {work}: the spinner ran {} of {total}",
                s.ran[C]
            );
        }
    }

    /// Attack 3: a `Yield` loop and a notification ping-pong beside a
    /// spinner at the same priority.
    #[test]
    fn yields_and_signals_leave_the_peer_its_slice() {
        let s = Sim::run([Prog::Yielder, OFF, Prog::Spin, OFF, OFF, OFF]);
        t2(&s, C, 1);
        let ping = |tx, rx| Prog::Ping {
            tx,
            rx,
            sent: false,
        };
        let s = Sim::run([
            ping(NTFN0, NTFN1),
            Prog::Ping {
                tx: NTFN1,
                rx: NTFN0,
                sent: true,
            },
            Prog::Spin,
            OFF,
            OFF,
            OFF,
        ]);
        t2(&s, C, 2);
        assert!(s.ran[A] > 0 && s.ran[B] > 0);
    }

    /// R6, accepted (attack 2's host side): A yields one unit before each
    /// tick, so B, spinning beside it, is the thread the tick charges, and
    /// runs one unit a tick: 1/[`TICK`] of the time, where a fair share is
    /// a half.
    #[test]
    fn r6_a_thread_that_yields_before_each_tick_takes_nearly_all() {
        let s = Sim::run([Prog::Dodger { before: 1 }, Prog::Spin, OFF, OFF, OFF, OFF]);
        assert_eq!(s.ran[B], ROUNDS, "{:?}", s.ran);
        assert_eq!(s.ran[A], ROUNDS * (TICK - 1));
    }

    /// R6 at its strongest, accepted: A calls a server one priority up one
    /// unit before each tick; the server works across the tick, which
    /// charges it, then replies, and the tie rule runs A at once, ahead of
    /// C, queued at A's priority (seL4's `schedule` does the same). C never
    /// runs: T2's bound does not hold for a thread that a higher one's
    /// reply wakes, and the brief's attacker needs only a server above it
    /// that works for it, as `console` does for its clients.
    #[test]
    fn r6_a_thread_woken_by_a_higher_server_s_reply_takes_all() {
        let mut progs = [
            Prog::CallDodger {
                ep: S_EP0,
                before: 1,
            },
            server(2),
            Prog::Spin,
            OFF,
            OFF,
            OFF,
        ];
        let mut s = Sim::new(progs);
        s.w.set_prio(B, 101);
        progs[B] = server(2);
        s.progs = progs;
        while s.now < (WARM + ROUNDS) * TICK {
            s.step();
        }
        assert_eq!(s.ran[C], 0, "{:?}", s.ran);
        assert_eq!(s.ran[A] + s.ran[B], ROUNDS * TICK);
        let _ = (D, E, F);
    }
}
