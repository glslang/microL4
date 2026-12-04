//! Host tests of the per-core scheduler (M11; `docs/design.md`, "Per-core
//! scheduling and affinity"): the rules for another core one by one, and a
//! proptest of random operations from random cores against a model of
//! per-core `VecDeque`s, checking the invariants of `sched`'s module note
//! after every step and [`check_cores`] at every entry's end.

use std::collections::VecDeque;
use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::*;
use crate::cap::TCB_BITS;
use crate::testing::FakeMemory;

/// Threads in a test world.
const N: usize = 8;
/// Cores in a test world.
const CORES: usize = 3;
/// The first TCB; thread `i` is at `BASE + i * 2 KiB`.
const BASE: u64 = 0x10000;

/// Fake TCBs, one scheduler per core, the core in a kernel entry and the
/// cores marked for a reschedule IPI.
#[derive(Clone, Debug)]
struct World {
    mem: FakeMemory,
    scheds: [Scheduler; CORES],
    here: usize,
    kicked: u8,
}

impl Tcbs for World {
    fn tcb_word(&self, t: TcbRef, offset: u64) -> u64 {
        self.mem.tcb_word(t, offset)
    }

    fn set_tcb_word(&mut self, t: TcbRef, offset: u64, value: u64) {
        self.mem.set_tcb_word(t, offset, value);
    }
}

impl Scheduling for World {
    fn scheduler(&self) -> &Scheduler {
        &self.scheds[self.here]
    }

    fn scheduler_mut(&mut self) -> &mut Scheduler {
        &mut self.scheds[self.here]
    }

    fn core(&self) -> usize {
        self.here
    }

    fn cores(&self) -> usize {
        CORES
    }

    fn scheduler_of(&self, core: usize) -> &Scheduler {
        &self.scheds[core]
    }

    fn scheduler_of_mut(&mut self, core: usize) -> &mut Scheduler {
        &mut self.scheds[core]
    }

    fn request_reschedule(&mut self, core: usize) {
        assert_ne!(core, self.here, "a reschedule IPI to this core");
        self.kicked |= 1 << core;
    }
}

fn tcb(i: usize) -> TcbRef {
    TcbRef::new(BASE + ((i as u64) << TCB_BITS)).unwrap()
}

fn index(t: TcbRef) -> usize {
    ((t.get() - BASE) >> TCB_BITS) as usize
}

impl World {
    /// `N` new threads, `Inactive`, at the given priorities and affinities,
    /// with a full slice; every core idle, core 0 in the kernel.
    fn new(prios: &[u8; N], affs: &[usize; N]) -> World {
        let mut w = World {
            mem: FakeMemory::new(BASE, (N as u64) << TCB_BITS),
            scheds: core::array::from_fn(|_| Scheduler::new()),
            here: 0,
            kicked: 0,
        };
        for i in 0..N {
            // Each thread is retyped on its own core.
            w.here = affs[i];
            crate::tcb::init(&mut w, tcb(i));
            w.set_priority(tcb(i), prios[i]);
        }
        w.here = 0;
        w
    }

    /// Thread `i` becomes runnable, as a Resume or an IPC wake-up does it.
    fn wake(&mut self, i: usize) {
        set_thread_state(self, tcb(i), ThreadState::Restart);
        make_runnable(self, tcb(i));
    }

    /// The thread indices of core `k`'s queue `p`, head first.
    fn queue(&self, k: usize, p: u8) -> Vec<usize> {
        let mut v = Vec::new();
        let mut cur = self.scheds[k].head(p);
        while let Some(t) = cur {
            v.push(index(t));
            assert!(v.len() <= N, "cycle in queue {p} of core {k}");
            cur = self.sched_links(t).1;
        }
        v
    }

    fn current(&self, k: usize) -> Option<usize> {
        self.scheds[k].current().map(index)
    }

    /// Ends this core's entry: schedules, activates the thread picked and
    /// checks every core; then the kernel sends the reschedule IPIs.
    fn exit(&mut self) -> Option<usize> {
        let t = schedule(self);
        if let Some(t) = t {
            crate::tcb::activate(self, t);
        }
        check_cores(self, N).unwrap();
        self.kicked = 0;
        t.map(index)
    }

    /// Core `k` enters the kernel.
    fn enter(&mut self, k: usize) {
        self.here = k;
    }

    /// What the kernel's stall does to the scheduler for `t`, if another
    /// core runs it: [`stall_current`] on that core.
    fn stall(&mut self, t: usize, restart: bool) {
        let k = self.affinity(tcb(t));
        if k != self.here && self.scheds[k].current() == Some(tcb(t)) {
            assert_eq!(stall_current(self, k, restart), Some(tcb(t)));
        }
    }
}

#[test]
fn a_new_thread_takes_the_affinity_of_the_core_that_retypes_it() {
    let w = World::new(&[1; N], &[0, 1, 2, 0, 1, 2, 0, 1]);
    for (i, k) in [0, 1, 2, 0, 1, 2, 0, 1].into_iter().enumerate() {
        assert_eq!(w.affinity(tcb(i)), k);
    }
}

#[test]
fn a_thread_woken_for_an_idle_core_marks_it() {
    let mut w = World::new(&[5; N], &[0, 1, 1, 2, 0, 0, 0, 0]);
    w.wake(1);
    // It joins core 1's queue at once; core 0's action is untouched.
    assert_eq!(w.queue(1, 5), vec![1]);
    assert_eq!(w.scheds[1].action(), Action::ChooseNew);
    assert_eq!(w.scheds[0].action(), Action::ResumeCurrent);
    assert_eq!(w.kicked, 0b10);
    assert_eq!(w.exit(), None);
    // Core 1 takes the IPI and runs it.
    w.enter(1);
    assert_eq!(w.exit(), Some(1));
    assert_eq!(w.queue(1, 5), vec![]);
}

#[test]
fn a_remote_wake_marks_the_core_only_if_it_outranks_its_current_thread() {
    let mut w = World::new(&[5, 5, 4, 6, 5, 0, 0, 0], &[1, 1, 1, 1, 1, 0, 0, 0]);
    w.enter(1);
    w.wake(0);
    assert_eq!(w.exit(), Some(0));
    w.enter(0);
    // Lower and equal priorities wait in the tail; no IPI.
    w.wake(2);
    w.wake(1);
    assert_eq!(w.kicked, 0);
    assert_eq!(w.scheds[1].action(), Action::ResumeCurrent);
    assert_eq!((w.queue(1, 4), w.queue(1, 5)), (vec![2], vec![1]));
    assert_eq!(w.exit(), None);
    // A higher one marks core 1, which then runs it.
    w.wake(3);
    assert_eq!(w.kicked, 0b10);
    assert_eq!(w.scheds[1].action(), Action::ChooseNew);
    assert_eq!(w.exit(), None);
    w.enter(1);
    assert_eq!(w.exit(), Some(3));
    // The preempted thread kept its turn at the head.
    assert_eq!(w.queue(1, 5), vec![0, 1]);
}

#[test]
fn a_remote_wake_appends_even_with_a_pending_switch_here() {
    let mut w = World::new(&[5, 5, 5, 0, 0, 0, 0, 0], &[0, 1, 1, 0, 0, 0, 0, 0]);
    w.enter(1);
    w.wake(1);
    assert_eq!(w.exit(), Some(1));
    w.enter(0);
    // Core 0's own wake-up takes the direct switch; core 1's thread does
    // not touch core 0's action.
    w.wake(0);
    assert_eq!(w.scheds[0].action(), Action::SwitchTo(tcb(0)));
    w.wake(2);
    assert_eq!(w.scheds[0].action(), Action::SwitchTo(tcb(0)));
    assert_eq!(w.queue(1, 5), vec![2]);
    assert_eq!(w.kicked, 0);
    assert_eq!(w.exit(), Some(0));
}

#[test]
fn waking_a_thread_current_on_its_core_does_nothing() {
    let mut w = World::new(&[5; N], &[1, 0, 0, 0, 0, 0, 0, 0]);
    w.enter(1);
    w.wake(0);
    assert_eq!(w.exit(), Some(0));
    w.enter(0);
    make_runnable(&mut w, tcb(0));
    assert_eq!((w.queue(1, 5), w.kicked), (vec![], 0));
    assert_eq!(w.scheds[1].action(), Action::ResumeCurrent);
}

#[test]
fn a_stall_queues_the_thread_at_the_head_and_its_core_chooses_anew() {
    let mut w = World::new(&[5, 5, 0, 0, 0, 0, 0, 0], &[1, 1, 0, 0, 0, 0, 0, 0]);
    w.enter(1);
    w.wake(0);
    w.wake(1);
    assert_eq!(w.exit(), Some(0));
    assert_eq!(w.queue(1, 5), vec![1]);
    // Core 0 stalls thread 0 for an interrupt entry: it stays Running.
    w.enter(0);
    assert_eq!(stall_current(&mut w, 1, false), Some(tcb(0)));
    assert_eq!(w.state(tcb(0)), ThreadState::Running);
    assert_eq!(w.queue(1, 5), vec![0, 1]);
    assert_eq!(
        (w.current(1), w.scheds[1].action()),
        (None, Action::ChooseNew)
    );
    // Stalling an idle core gives nothing.
    assert_eq!(stall_current(&mut w, 1, false), None);
    assert_eq!(w.exit(), None);
    // Core 1, once it has the lock, runs it again; no IPI was needed.
    assert_eq!(w.kicked, 0);
    w.enter(1);
    assert_eq!(w.exit(), Some(0));
}

#[test]
fn a_stall_of_a_system_call_entry_restarts_a_running_thread() {
    let mut w = World::new(&[5, 0, 0, 0, 0, 0, 0, 0], &[1, 0, 0, 0, 0, 0, 0, 0]);
    w.enter(1);
    w.wake(0);
    assert_eq!(w.exit(), Some(0));
    assert_eq!(w.state(tcb(0)), ThreadState::Running);
    w.enter(0);
    stall_current(&mut w, 1, true);
    assert_eq!(w.state(tcb(0)), ThreadState::Restart);
    // The holder may now stop it: it leaves the queue.
    set_thread_state(&mut w, tcb(0), ThreadState::Inactive);
    assert_eq!(w.queue(1, 5), vec![]);
    assert_eq!(w.exit(), None);
    w.enter(1);
    assert_eq!(w.exit(), None);
}

#[test]
fn moving_a_queued_thread_takes_it_to_the_other_cores_tail() {
    let mut w = World::new(&[5, 5, 5, 5, 0, 0, 0, 0], &[1, 1, 2, 2, 0, 0, 0, 0]);
    w.enter(2);
    w.wake(2);
    w.wake(3);
    assert_eq!(w.exit(), Some(2));
    w.enter(1);
    w.wake(0);
    w.wake(1);
    assert_eq!(w.exit(), Some(0));
    w.enter(0);
    set_affinity(&mut w, tcb(1), 2);
    assert_eq!((w.queue(1, 5), w.queue(2, 5)), (vec![], vec![3, 1]));
    assert_eq!(w.affinity(tcb(1)), 2);
    // Equal to core 2's current thread: no IPI.
    assert_eq!(w.kicked, 0);
    assert_eq!(w.exit(), None);
}

#[test]
fn moving_a_blocked_thread_changes_only_its_affinity() {
    let mut w = World::new(&[5; N], &[1, 0, 0, 0, 0, 0, 0, 0]);
    set_affinity(&mut w, tcb(0), 2);
    assert_eq!(w.affinity(tcb(0)), 2);
    assert_eq!((w.kicked, w.queue(2, 5)), (0, vec![]));
    w.wake(0);
    assert_eq!((w.kicked, w.queue(2, 5)), (0b100, vec![0]));
}

#[test]
fn a_thread_moved_to_this_core_is_woken_by_the_local_rule() {
    let mut w = World::new(&[5, 9, 0, 0, 0, 0, 0, 0], &[0, 1, 0, 0, 0, 0, 0, 0]);
    w.wake(0);
    assert_eq!(w.exit(), Some(0));
    w.enter(1);
    w.wake(1);
    assert_eq!(w.exit(), Some(1));
    // Core 0 stalls thread 1 and moves it here: it outranks thread 0, so
    // it takes the direct switch.
    w.enter(0);
    w.stall(1, false);
    set_affinity(&mut w, tcb(1), 0);
    assert_eq!(w.scheds[0].action(), Action::SwitchTo(tcb(1)));
    assert_eq!(w.queue(1, 9), vec![]);
    assert_eq!(w.exit(), Some(1));
    assert_eq!(w.queue(0, 5), vec![0]);
    w.enter(1);
    assert_eq!(w.exit(), None);
}

#[test]
fn a_caller_that_moves_itself_leaves_its_core_at_once() {
    let mut w = World::new(&[5, 5, 3, 0, 0, 0, 0, 0], &[0, 0, 1, 0, 0, 0, 0, 0]);
    w.wake(0);
    w.wake(1);
    assert_eq!(w.exit(), Some(0));
    w.enter(1);
    w.wake(2);
    assert_eq!(w.exit(), Some(2));
    // Thread 0 moves itself to core 1, where it outranks thread 2.
    w.enter(0);
    set_affinity(&mut w, tcb(0), 1);
    assert_eq!(w.queue(1, 5), vec![0]);
    assert_eq!(w.scheds[0].action(), Action::ChooseNew);
    assert_eq!((w.kicked, w.scheds[1].action()), (0b10, Action::ChooseNew));
    // Core 0 chooses anew and does not keep or queue thread 0.
    assert_eq!(w.exit(), Some(1));
    assert_eq!(w.queue(0, 5), vec![]);
    w.enter(1);
    assert_eq!(w.exit(), Some(0));
    assert_eq!(w.queue(1, 3), vec![2]);
}

#[test]
fn a_caller_that_moves_itself_to_its_own_core_yields() {
    let mut w = World::new(&[5, 5, 0, 0, 0, 0, 0, 0], &[0; N]);
    w.wake(0);
    w.wake(1);
    assert_eq!(w.exit(), Some(0));
    set_affinity(&mut w, tcb(0), 0);
    assert_eq!(w.exit(), Some(1));
    assert_eq!(w.queue(0, 5), vec![0]);
}

#[test]
fn ticks_and_yields_act_on_this_core() {
    let mut w = World::new(&[5, 5, 5, 5, 0, 0, 0, 0], &[0, 0, 1, 1, 0, 0, 0, 0]);
    w.wake(0);
    w.wake(1);
    assert_eq!(w.exit(), Some(0));
    w.enter(1);
    w.wake(2);
    w.wake(3);
    assert_eq!(w.exit(), Some(2));
    tick(&mut w);
    assert_eq!(w.exit(), Some(3));
    assert_eq!((w.current(0), w.queue(0, 5)), (Some(0), vec![1]));
    w.enter(0);
    yield_now(&mut w);
    assert_eq!(w.exit(), Some(1));
    assert_eq!((w.current(1), w.queue(1, 5)), (Some(3), vec![2]));
}

#[test]
fn raising_a_queued_threads_priority_on_another_core_marks_it() {
    let mut w = World::new(&[5, 3, 0, 0, 0, 0, 0, 0], &[1, 1, 0, 0, 0, 0, 0, 0]);
    w.enter(1);
    w.wake(0);
    w.wake(1);
    assert_eq!(w.exit(), Some(0));
    w.enter(0);
    set_priority(&mut w, tcb(1), 4);
    assert_eq!(
        (w.queue(1, 3), w.queue(1, 4), w.kicked),
        (vec![], vec![1], 0)
    );
    set_priority(&mut w, tcb(1), 6);
    assert_eq!((w.queue(1, 6), w.kicked), (vec![1], 0b10));
    assert_eq!(w.exit(), None);
    w.enter(1);
    assert_eq!(w.exit(), Some(1));
}

/// A world whose core 1 runs thread 0 at priority 5, with thread 1 queued
/// behind it at 5 and thread 2 at 3, all on core 1; core 0 idle.
fn broken_world() -> World {
    let mut w = World::new(&[5, 5, 3, 0, 0, 0, 0, 0], &[1, 1, 1, 0, 0, 0, 0, 0]);
    w.enter(1);
    w.wake(0);
    w.wake(1);
    w.wake(2);
    assert_eq!(w.exit(), Some(0));
    w.enter(0);
    check_cores(&w, N).unwrap();
    w
}

#[test]
fn check_cores_finds_threads_on_the_wrong_core() {
    // A queued thread whose affinity says another core.
    let mut w = broken_world();
    w.set_affinity(tcb(1), 2);
    assert_eq!(
        check_cores(&w, N),
        Err("thread in the queues of another core")
    );
    // A current thread whose affinity says another core.
    let mut w = broken_world();
    w.set_affinity(tcb(0), 2);
    assert_eq!(
        check_cores(&w, N),
        Err("current thread on a core not its own")
    );
    // The same thread current on two cores.
    let mut w = broken_world();
    w.scheds[0].set_current(Some(tcb(0)));
    assert!(check_cores(&w, N).is_err());
}

#[test]
fn check_cores_finds_a_resting_core_that_should_reschedule() {
    // A queued thread outranks core 1's current thread with ResumeCurrent.
    let mut w = broken_world();
    w.set_priority(tcb(2), 9);
    w.scheds[1].unmark(3);
    w.scheds[1].heads[3] = None;
    w.scheds[1].tails[3] = None;
    w.set_queued(tcb(2), false);
    w.enter(1);
    append(&mut w, tcb(2));
    w.enter(0);
    assert_eq!(
        check_cores(&w, N),
        Err("a queued thread has a higher priority than the current one")
    );
    // With ChooseNew it is a core with an IPI on its way.
    w.scheds[1].action = Action::ChooseNew;
    check_cores(&w, N).unwrap();
    // Another core never has SwitchTo.
    w.scheds[1].action = Action::SwitchTo(tcb(1));
    assert!(check_cores(&w, N).is_err());
    // A stopped current thread on another core.
    let mut w = broken_world();
    w.set_state(tcb(0), ThreadState::Inactive);
    assert_eq!(
        check_cores(&w, N),
        Err("current thread not runnable at kernel exit")
    );
}

/// The model's scheduler action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelAction {
    Resume,
    Choose,
    Switch(usize),
}

/// One core of the model.
#[derive(Clone, Debug)]
struct ModelCore {
    queues: Vec<VecDeque<usize>>,
    current: Option<usize>,
    action: ModelAction,
}

/// The rules of `docs/design.md`, "Scheduling" and "Per-core scheduling and
/// affinity", over `VecDeque`s.
#[derive(Clone, Debug)]
struct Model {
    cores: Vec<ModelCore>,
    here: usize,
    kicked: u8,
    runnable: [bool; N],
    prio: [u8; N],
    aff: [usize; N],
    slice: [u64; N],
}

/// An operation. `Enter` ends this core's entry and starts one on another;
/// the rest happen within an entry. The operations on a thread stall it
/// first, as the kernel does.
#[derive(Clone, Copy, Debug)]
enum Op {
    Wake(usize),
    BlockCurrent,
    Stop(usize),
    SetPriority(usize, u8),
    SetAffinity(usize, usize),
    Stall(usize, bool),
    Tick,
    Yield,
    Enter(usize),
}

impl Model {
    fn new(prios: &[u8; N], affs: &[usize; N]) -> Model {
        let core = ModelCore {
            queues: vec![VecDeque::new(); PRIORITIES],
            current: None,
            action: ModelAction::Resume,
        };
        Model {
            cores: vec![core; CORES],
            here: 0,
            kicked: 0,
            runnable: [false; N],
            prio: *prios,
            aff: *affs,
            slice: [TIME_SLICE_TICKS; N],
        }
    }

    fn queue_of(&mut self, t: usize) -> &mut VecDeque<usize> {
        &mut self.cores[self.aff[t]].queues[self.prio[t] as usize]
    }

    fn queued(&self, t: usize) -> bool {
        self.cores[self.aff[t]].queues[self.prio[t] as usize].contains(&t)
    }

    fn push_head(&mut self, t: usize) {
        if !self.queued(t) {
            self.queue_of(t).push_front(t);
        }
    }

    fn push_tail(&mut self, t: usize) {
        if !self.queued(t) {
            self.queue_of(t).push_back(t);
        }
    }

    fn remove(&mut self, t: usize) {
        self.queue_of(t).retain(|x| *x != t);
    }

    fn highest(&self, k: usize) -> Option<usize> {
        (0..PRIORITIES)
            .rev()
            .find(|p| !self.cores[k].queues[*p].is_empty())
    }

    fn reschedule(&mut self) {
        if let ModelAction::Switch(t) = self.cores[self.here].action {
            self.push_tail(t);
        }
        self.cores[self.here].action = ModelAction::Choose;
    }

    fn wake_remote(&mut self, k: usize, p: u8) {
        let outranks = self.cores[k].current.is_none_or(|c| p > self.prio[c]);
        if outranks {
            self.cores[k].action = ModelAction::Choose;
            self.kicked |= 1 << k;
        }
    }

    fn make_runnable(&mut self, t: usize) {
        let k = self.aff[t];
        if k != self.here {
            if self.cores[k].current == Some(t) || self.queued(t) {
                return;
            }
            self.push_tail(t);
            self.wake_remote(k, self.prio[t]);
            return;
        }
        let c = &self.cores[k];
        if c.current == Some(t) || c.action == ModelAction::Switch(t) || self.queued(t) {
            return;
        }
        if c.action == ModelAction::Resume {
            self.cores[k].action = ModelAction::Switch(t);
        } else {
            self.reschedule();
            self.push_tail(t);
        }
    }

    fn stop(&mut self, t: usize) {
        self.runnable[t] = false;
        self.remove(t);
        let c = &mut self.cores[self.here];
        if c.action == ModelAction::Switch(t)
            || (c.current == Some(t) && c.action == ModelAction::Resume)
        {
            c.action = ModelAction::Choose;
        }
    }

    /// The kernel's stall of `t` before an operation on it: if another core
    /// runs it, that core queues it at the head and chooses anew.
    fn stall(&mut self, t: usize) {
        let k = self.aff[t];
        if k != self.here && self.cores[k].current == Some(t) {
            if self.runnable[t] {
                self.push_head(t);
            }
            self.cores[k].current = None;
            self.cores[k].action = ModelAction::Choose;
        }
    }

    fn schedule(&mut self) {
        let here = self.here;
        let current = self.cores[here].current;
        let moved = current.is_some_and(|c| self.aff[c] != here);
        let cur_runnable = !moved && current.is_some_and(|c| self.runnable[c]);
        let action = self.cores[here].action;
        if action == ModelAction::Resume && (current.is_none() || cur_runnable) {
            return;
        }
        if let Some(c) = current {
            if cur_runnable {
                self.push_head(c);
            } else if moved && self.runnable[c] {
                self.cores[here].current = None;
                self.make_runnable(c);
            }
        }
        let mut next = None;
        if let ModelAction::Switch(c) = action {
            let p = self.prio[c] as usize;
            let wins = match self.highest(here) {
                None => true,
                Some(h) => p > h || (p == h && !cur_runnable),
            };
            if wins {
                next = Some(c);
            } else {
                self.push_tail(c);
            }
        }
        if next.is_none() {
            next = self.highest(here).map(|p| self.cores[here].queues[p][0]);
        }
        if let Some(n) = next {
            self.remove(n);
        }
        self.cores[here].current = next;
        self.cores[here].action = ModelAction::Resume;
    }

    /// Applies `op`; false if it does not apply in this state.
    fn apply(&mut self, op: Op) -> bool {
        let here = self.here;
        match op {
            Op::Wake(t) => {
                if self.runnable[t] {
                    return false;
                }
                self.runnable[t] = true;
                self.make_runnable(t);
            }
            Op::BlockCurrent => match self.cores[here].current {
                Some(c) if self.runnable[c] && self.aff[c] == here => self.stop(c),
                _ => return false,
            },
            Op::Stop(t) => {
                self.stall(t);
                self.stop(t);
            }
            Op::SetPriority(t, p) => {
                self.stall(t);
                self.remove(t);
                self.prio[t] = p;
                if self.runnable[t] {
                    if self.cores[here].current == Some(t) {
                        self.reschedule();
                    } else {
                        self.make_runnable(t);
                    }
                }
            }
            Op::SetAffinity(t, k) => {
                self.stall(t);
                self.remove(t);
                if self.cores[here].action == ModelAction::Switch(t) {
                    self.cores[here].action = ModelAction::Choose;
                }
                self.aff[t] = k;
                if self.runnable[t] {
                    if self.cores[here].current == Some(t) {
                        self.push_tail(t);
                        if k != here {
                            self.wake_remote(k, self.prio[t]);
                        }
                        self.reschedule();
                    } else {
                        self.make_runnable(t);
                    }
                }
            }
            Op::Stall(t, _) => self.stall(t),
            Op::Tick => {
                if let Some(c) = self.cores[here].current
                    && self.runnable[c]
                    && self.aff[c] == here
                {
                    if self.slice[c] > 1 {
                        self.slice[c] -= 1;
                    } else {
                        self.slice[c] = TIME_SLICE_TICKS;
                        self.push_tail(c);
                        self.reschedule();
                    }
                }
            }
            Op::Yield => match self.cores[here].current {
                Some(c) if self.runnable[c] && self.aff[c] == here => {
                    self.remove(c);
                    self.push_tail(c);
                    self.reschedule();
                }
                _ => return false,
            },
            Op::Enter(k) => {
                self.schedule();
                self.kicked = 0;
                self.here = k;
            }
        }
        true
    }
}

/// Applies `op` to the world, as the kernel would.
fn apply(w: &mut World, op: Op) {
    match op {
        Op::Wake(t) => w.wake(t),
        Op::BlockCurrent => {
            let c = w.scheduler().current().unwrap();
            set_thread_state(w, c, ThreadState::BlockedOnReply);
        }
        Op::Stop(t) => {
            w.stall(t, false);
            set_thread_state(w, tcb(t), ThreadState::Inactive);
        }
        Op::SetPriority(t, p) => {
            w.stall(t, false);
            set_priority(w, tcb(t), p);
        }
        Op::SetAffinity(t, k) => {
            w.stall(t, false);
            set_affinity(w, tcb(t), k);
        }
        Op::Stall(t, restart) => w.stall(t, restart),
        Op::Tick => tick(w),
        Op::Yield => yield_now(w),
        Op::Enter(k) => {
            w.exit();
            w.enter(k);
        }
    }
}

/// The world and the model agree, and the invariants hold.
fn compare(w: &World, m: &Model) -> Result<(), TestCaseError> {
    let mut total = 0;
    for k in 0..CORES {
        total += check_core(w, k, N).map_err(TestCaseError::fail)?;
        for (p, mq) in m.cores[k].queues.iter().enumerate() {
            if mq.is_empty() && w.scheds[k].head(p as u8).is_none() {
                continue;
            }
            let q: Vec<usize> = mq.iter().copied().collect();
            prop_assert_eq!(w.queue(k, p as u8), q, "queue {} of core {}", p, k);
        }
        prop_assert_eq!(w.current(k), m.cores[k].current, "core {}", k);
        let action = match w.scheds[k].action() {
            Action::ResumeCurrent => ModelAction::Resume,
            Action::ChooseNew => ModelAction::Choose,
            Action::SwitchTo(t) => ModelAction::Switch(index(t)),
        };
        prop_assert_eq!(action, m.cores[k].action, "core {}", k);
    }
    let queued: usize = m
        .cores
        .iter()
        .map(|c| c.queues.iter().map(VecDeque::len).sum::<usize>())
        .sum();
    prop_assert_eq!(total, queued);
    prop_assert_eq!(w.kicked, m.kicked);
    prop_assert_eq!(w.here, m.here);
    for i in 0..N {
        let t = tcb(i);
        prop_assert_eq!(w.state(t).is_runnable(), m.runnable[i], "thread {}", i);
        prop_assert_eq!(w.priority(t), m.prio[i]);
        prop_assert_eq!(w.affinity(t), m.aff[i]);
        prop_assert_eq!(w.time_slice(t), m.slice[i]);
        prop_assert_eq!(w.queued(t), m.queued(i));
    }
    Ok(())
}

/// Between entries ([`World::exit`] ran [`check_cores`]): every runnable
/// thread but the current ones is queued.
fn compare_rest(w: &World, m: &Model) -> Result<(), TestCaseError> {
    for i in 0..N {
        let current = m.cores.iter().any(|c| c.current == Some(i));
        let expect = m.runnable[i] && !current;
        prop_assert_eq!(w.queued(tcb(i)), expect, "thread {}", i);
    }
    Ok(())
}

fn priority() -> impl Strategy<Value = u8> {
    prop::sample::select(vec![0u8, 1, 127, 128, 255, 7, 7, 7])
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..N).prop_map(Op::Wake),
        1 => Just(Op::BlockCurrent),
        1 => (0..N).prop_map(Op::Stop),
        1 => (0..N, priority()).prop_map(|(t, p)| Op::SetPriority(t, p)),
        2 => (0..N, 0..CORES).prop_map(|(t, k)| Op::SetAffinity(t, k)),
        1 => (0..N, any::<bool>()).prop_map(|(t, r)| Op::Stall(t, r)),
        2 => Just(Op::Tick),
        1 => Just(Op::Yield),
        4 => (0..CORES).prop_map(Op::Enter),
    ]
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: if cfg!(miri) { 2 } else { 512 },
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// Random wake-ups, blocks, stops, priority and affinity changes,
    /// stalls, ticks, yields and entries on random cores against the
    /// model: after every step every core's queues, current thread and
    /// action, the marked cores, and each thread's state, priority,
    /// affinity, slice and queued flag agree with it and `check_core`
    /// passes for every core; after every entry's end `check_cores`
    /// passes, and the runnable threads but the current ones are exactly
    /// the queued ones.
    #[test]
    fn random_operations_on_random_cores_match_the_model(
        prios in prop::array::uniform8(priority()),
        affs in prop::array::uniform8(0..CORES),
        ops in prop::collection::vec(op(), 1..if cfg!(miri) { 30 } else { 300 }),
    ) {
        let mut w = World::new(&prios, &affs);
        let mut m = Model::new(&prios, &affs);
        compare(&w, &m)?;
        for op in ops {
            if !m.apply(op) {
                continue;
            }
            apply(&mut w, op);
            compare(&w, &m)?;
            if matches!(op, Op::Enter(_)) {
                compare_rest(&w, &m)?;
            }
        }
        // Every core ends an entry in turn.
        for k in 0..CORES {
            m.apply(Op::Enter(k));
            apply(&mut w, Op::Enter(k));
            compare(&w, &m)?;
        }
        m.apply(Op::Enter(0));
        apply(&mut w, Op::Enter(0));
        compare(&w, &m)?;
        compare_rest(&w, &m)?;
    }
}
