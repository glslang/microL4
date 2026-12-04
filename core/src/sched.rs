//! The scheduler (`docs/design.md`, "Scheduling"; ADR 0013): seL4's classic
//! fixed-priority round-robin with 256 priorities, a one-tick slice, and a
//! woken thread that does not run at once appended to its queue.
//!
//! [`Scheduler`] holds the 256 ready queues, intrusive lists through the
//! TCBs' `sched_prev` and `sched_next`, a two-level bitmap of the non-empty
//! ones, the scheduler action and the current thread (`None` for the idle
//! thread, which is the kernel's and never queued). The functions here are
//! generic over [`Scheduling`], a [`Tcbs`] that also holds the scheduler.
//!
//! From M11 every core has its own [`Scheduler`] (`docs/design.md`,
//! "Per-core scheduling and affinity"; ADR 0030), and every TCB an
//! affinity, the core it runs on. The queue operations act on the queues of
//! the thread's affinity; [`schedule`], [`tick`] and [`yield_now`] on this
//! core's, the core holding the kernel lock. A thread made runnable for
//! another core joins the tail of that core's queue, and that core is
//! marked for a reschedule IPI if the thread outranks its current thread.
//!
//! Between kernel entries, these hold for every core `k` (checked by
//! [`check_cores`] and the proptests in `sched/tests.rs`):
//!
//! - the current thread is runnable with affinity `k`, or there is none
//!   (idle);
//! - every queued thread is runnable, has affinity `k`, is in exactly the
//!   queue of its priority, and is not the current one; bit `p` of the
//!   bitmap is set exactly when queue `p` is non-empty;
//! - the action is `ResumeCurrent` or, on a core marked for a reschedule
//!   IPI or stalled, `ChooseNew`;
//! - with `ResumeCurrent`, no queued thread has a higher priority than the
//!   current one, and an idle core has no queued thread.
//!
//! The core that leaves the kernel has the action `ResumeCurrent`
//! ([`check_exit`]). The kernel adds the rule that every runnable thread
//! but the current ones is queued: a thread becomes runnable only through
//! [`make_runnable`].

use crate::error::SyscallError;
use crate::tcb::{TcbRef, Tcbs, ThreadState};

/// Priorities: 0 (lowest) to 255.
pub const PRIORITIES: usize = 256;
/// The lowest priority.
pub const MIN_PRIO: u8 = 0;
/// The highest priority.
pub const MAX_PRIO: u8 = 255;
/// Ticks in a time slice: one 10 ms tick of the 100 Hz timer.
pub const TIME_SLICE_TICKS: u64 = 1;

/// What [`schedule`] does at the end of the kernel entry (seL4
/// `ksSchedulerAction`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// The current thread goes on.
    ResumeCurrent,
    /// Choose the highest-priority runnable thread.
    ChooseNew,
    /// A thread woken while the action was `ResumeCurrent`: it runs if
    /// [`schedule`]'s rule lets it, else it joins its queue. It is
    /// runnable, not queued and not the current thread.
    SwitchTo(TcbRef),
}

/// The ready queues, their bitmap, the action and the current thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheduler {
    heads: [Option<TcbRef>; PRIORITIES],
    tails: [Option<TcbRef>; PRIORITIES],
    /// Bit `i` is set when `l2[i]` is non-zero.
    l1: u64,
    /// Bit `p % 64` of `l2[p / 64]` is set when queue `p` is non-empty.
    l2: [u64; PRIORITIES / 64],
    action: Action,
    current: Option<TcbRef>,
}

impl Default for Scheduler {
    fn default() -> Scheduler {
        Scheduler::new()
    }
}

impl Scheduler {
    /// Empty queues, the idle thread current, `ResumeCurrent`.
    pub const fn new() -> Scheduler {
        Scheduler {
            heads: [None; PRIORITIES],
            tails: [None; PRIORITIES],
            l1: 0,
            l2: [0; PRIORITIES / 64],
            action: Action::ResumeCurrent,
            current: None,
        }
    }

    /// The current thread; `None` while the idle thread runs.
    pub const fn current(&self) -> Option<TcbRef> {
        self.current
    }

    /// Makes `t` the current thread without touching the queues: for host
    /// tests that start from a running thread. `t` must be runnable and not
    /// queued; the kernel's threads become current only through
    /// [`schedule`].
    pub fn set_current(&mut self, t: Option<TcbRef>) {
        self.current = t;
    }

    /// The pending action.
    pub const fn action(&self) -> Action {
        self.action
    }

    /// The first thread of queue `prio`.
    pub const fn head(&self, prio: u8) -> Option<TcbRef> {
        self.heads[prio as usize]
    }

    /// The last thread of queue `prio`.
    pub const fn tail(&self, prio: u8) -> Option<TcbRef> {
        self.tails[prio as usize]
    }

    /// Whether bit `prio` of the bitmap is set.
    pub const fn bit(&self, prio: u8) -> bool {
        self.l2[prio as usize / 64] >> (prio % 64) & 1 == 1
    }

    /// The highest priority with a queued thread: `64 i + 63 − lzcnt(l2[i])`
    /// with `i = 63 − lzcnt(l1)`. `None` if every queue is empty.
    pub const fn highest(&self) -> Option<u8> {
        if self.l1 == 0 {
            return None;
        }
        let i = 63 - self.l1.leading_zeros() as usize;
        let j = 63 - self.l2[i].leading_zeros() as usize;
        Some((64 * i + j) as u8)
    }

    fn mark(&mut self, prio: u8) {
        let i = prio as usize / 64;
        self.l2[i] |= 1 << (prio % 64);
        self.l1 |= 1 << i;
    }

    fn unmark(&mut self, prio: u8) {
        let i = prio as usize / 64;
        self.l2[i] &= !(1 << (prio % 64));
        if self.l2[i] == 0 {
            self.l1 &= !(1 << i);
        }
    }
}

/// [`Tcbs`] plus the schedulers. The kernel implements it on `arch::Objects`
/// over one [`Scheduler`] for each core; host tests over fake memory. An
/// implementation with one core supplies only [`Scheduling::scheduler`] and
/// [`Scheduling::scheduler_mut`].
pub trait Scheduling: Tcbs {
    /// This core's scheduler: the core holding the kernel lock.
    fn scheduler(&self) -> &Scheduler;
    /// This core's scheduler, to change it.
    fn scheduler_mut(&mut self) -> &mut Scheduler;

    /// This core's number, below [`Scheduling::cores`] (M11).
    fn core(&self) -> usize {
        0
    }

    /// The number of cores the kernel runs on (M11).
    fn cores(&self) -> usize {
        1
    }

    /// Core `core`'s scheduler. `core` is below [`Scheduling::cores`].
    fn scheduler_of(&self, core: usize) -> &Scheduler {
        assert_eq!(core, self.core(), "one core");
        self.scheduler()
    }

    /// Core `core`'s scheduler, to change it.
    fn scheduler_of_mut(&mut self, core: usize) -> &mut Scheduler {
        assert_eq!(core, self.core(), "one core");
        self.scheduler_mut()
    }

    /// Marks core `core`, another core, for a reschedule IPI, which the
    /// kernel sends before it releases the lock (seL4's
    /// `ipiReschedulePending`). Only the rules for another core call it.
    fn request_reschedule(&mut self, core: usize) {
        let _ = core;
        unreachable!("a reschedule IPI with one core");
    }
}

/// Puts `t` at the head of its priority's queue on its affinity's core
/// (seL4 `tcbSchedEnqueue`). Nothing happens if it is queued already.
pub fn enqueue<E: Scheduling + ?Sized>(e: &mut E, t: TcbRef) {
    if e.queued(t) {
        return;
    }
    let k = e.affinity(t);
    let p = e.priority(t);
    let head = e.scheduler_of(k).head(p);
    e.set_sched_prev(t, None);
    e.set_sched_next(t, head);
    match head {
        Some(h) => e.set_sched_prev(h, Some(t)),
        None => {
            let s = e.scheduler_of_mut(k);
            s.tails[p as usize] = Some(t);
            s.mark(p);
        }
    }
    e.scheduler_of_mut(k).heads[p as usize] = Some(t);
    e.set_queued(t, true);
}

/// Puts `t` at the tail of its priority's queue on its affinity's core
/// (seL4 `tcbSchedAppend`). Nothing happens if it is queued already.
pub fn append<E: Scheduling + ?Sized>(e: &mut E, t: TcbRef) {
    if e.queued(t) {
        return;
    }
    let k = e.affinity(t);
    let p = e.priority(t);
    let tail = e.scheduler_of(k).tail(p);
    e.set_sched_prev(t, tail);
    e.set_sched_next(t, None);
    match tail {
        Some(x) => e.set_sched_next(x, Some(t)),
        None => {
            let s = e.scheduler_of_mut(k);
            s.heads[p as usize] = Some(t);
            s.mark(p);
        }
    }
    e.scheduler_of_mut(k).tails[p as usize] = Some(t);
    e.set_queued(t, true);
}

/// Takes `t` out of its ready queue (seL4 `tcbSchedDequeue`). Nothing
/// happens if it is not queued. Its priority and affinity must be the ones
/// it was queued with: [`set_priority`] and [`set_affinity`] dequeue before
/// they change them.
pub fn dequeue<E: Scheduling + ?Sized>(e: &mut E, t: TcbRef) {
    if !e.queued(t) {
        return;
    }
    let k = e.affinity(t);
    let p = e.priority(t);
    let (prev, next) = e.sched_links(t);
    match prev {
        Some(x) => e.set_sched_next(x, next),
        None => e.scheduler_of_mut(k).heads[p as usize] = next,
    }
    match next {
        Some(x) => e.set_sched_prev(x, prev),
        None => e.scheduler_of_mut(k).tails[p as usize] = prev,
    }
    if e.scheduler_of(k).head(p).is_none() {
        e.scheduler_of_mut(k).unmark(p);
    }
    e.set_sched_prev(t, None);
    e.set_sched_next(t, None);
    e.set_queued(t, false);
}

/// seL4 `rescheduleRequired`: a pending `SwitchTo` target joins the tail of
/// its queue, and the action becomes `ChooseNew`.
pub fn reschedule<E: Scheduling + ?Sized>(e: &mut E) {
    if let Action::SwitchTo(t) = e.scheduler().action() {
        append(e, t);
    }
    e.scheduler_mut().action = Action::ChooseNew;
}

/// A thread of priority `prio` joined the queue of core `k`, another core
/// (seL4 `remoteQueueUpdate`): if it outranks that core's current thread,
/// or that core is idle, that core's action becomes `ChooseNew` and the
/// core is marked for a reschedule IPI. Another core's action is never
/// `SwitchTo`: only the core in a kernel entry has one.
fn wake_remote<E: Scheduling + ?Sized>(e: &mut E, k: usize, prio: u8) {
    let outranks = match e.scheduler_of(k).current() {
        None => true,
        Some(c) => prio > e.priority(c),
    };
    if outranks {
        debug_assert!(!matches!(e.scheduler_of(k).action(), Action::SwitchTo(_)));
        e.scheduler_of_mut(k).action = Action::ChooseNew;
        e.request_reschedule(k);
    }
}

/// A thread became runnable (seL4 `possibleSwitchTo`). For this core: with
/// the action `ResumeCurrent` it becomes `SwitchTo(t)`; otherwise
/// [`reschedule`] runs and `t` joins the tail of its queue. For another
/// core (M11): `t` joins the tail of that core's queue, which may mark that
/// core for a reschedule IPI. Nothing happens for a current thread, which
/// [`schedule`] puts back itself, or for a thread already queued or
/// pending. `t` must be runnable.
pub fn make_runnable<E: Scheduling + ?Sized>(e: &mut E, t: TcbRef) {
    debug_assert!(e.state(t).is_runnable(), "making a stopped thread runnable");
    let k = e.affinity(t);
    if k != e.core() {
        if e.scheduler_of(k).current() == Some(t) || e.queued(t) {
            return;
        }
        append(e, t);
        let p = e.priority(t);
        wake_remote(e, k, p);
        return;
    }
    let s = e.scheduler();
    if s.current() == Some(t) || s.action() == Action::SwitchTo(t) || e.queued(t) {
        return;
    }
    if s.action() == Action::ResumeCurrent {
        e.scheduler_mut().action = Action::SwitchTo(t);
    } else {
        reschedule(e);
        append(e, t);
    }
}

/// Sets `t`'s state and keeps the scheduler right (seL4 `setThreadState`
/// with `scheduleTCB`, and the dequeue of `suspend`). A thread that stops
/// being runnable leaves its ready queue, a `SwitchTo` naming it becomes
/// `ChooseNew`, and if it is the current thread with the action
/// `ResumeCurrent`, the action becomes `ChooseNew`. A thread made runnable
/// is not queued here: call [`make_runnable`]. A thread current on another
/// core must have been stalled first ([`stall_current`]), so it is current
/// at most here.
pub fn set_thread_state<E: Scheduling + ?Sized>(e: &mut E, t: TcbRef, state: ThreadState) {
    e.set_state(t, state);
    if state.is_runnable() {
        return;
    }
    debug_assert!(
        e.affinity(t) == e.core() || e.scheduler_of(e.affinity(t)).current() != Some(t),
        "stopping a thread another core runs"
    );
    dequeue(e, t);
    let s = e.scheduler_mut();
    if s.action == Action::SwitchTo(t)
        || (s.current == Some(t) && s.action == Action::ResumeCurrent)
    {
        s.action = Action::ChooseNew;
    }
}

/// Picks the thread that runs when the kernel entry ends (seL4 `schedule`
/// and `chooseThread`, with ADR 0013's tail rule), makes it current and
/// returns it; `None` means the idle thread. Unless the action is
/// `ResumeCurrent`:
///
/// 1. A runnable, unqueued current thread goes to the head of its queue, so
///    a preempted thread keeps its turn.
/// 2. For `SwitchTo(c)`, with `h` the highest queued priority: `c` runs if
///    its priority is above `h`, or equal to it and the current thread is no
///    longer runnable (the idle thread counts as not runnable). Otherwise
///    `c` joins the tail of its queue.
/// 3. If nothing was picked, the head of the highest non-empty queue runs,
///    or the idle thread.
///
/// The thread picked leaves its queue: the running thread is not queued.
/// `ResumeCurrent` with a current thread that is no longer runnable is
/// treated as `ChooseNew`. The caller switches address space, FS and GS
/// base and FP state if the thread changed, then [`crate::tcb::activate`]s
/// it.
///
/// This is this core's scheduler. A current thread that moved itself to
/// another core ([`set_affinity`]) counts as no longer runnable here; it is
/// already queued on its new core, or joins that queue now.
pub fn schedule<E: Scheduling + ?Sized>(e: &mut E) -> Option<TcbRef> {
    let here = e.core();
    let action = e.scheduler().action();
    let current = e.scheduler().current();
    let moved = current.is_some_and(|c| e.affinity(c) != here);
    let current_runnable = !moved && current.is_some_and(|c| e.state(c).is_runnable());
    if action == Action::ResumeCurrent && (current.is_none() || current_runnable) {
        return current;
    }
    if let Some(c) = current {
        if current_runnable {
            enqueue(e, c);
        } else if moved && e.state(c).is_runnable() {
            e.scheduler_mut().current = None;
            make_runnable(e, c);
        }
    }
    let mut next = None;
    if let Action::SwitchTo(c) = action {
        debug_assert!(e.state(c).is_runnable() && !e.queued(c) && Some(c) != current);
        let p = e.priority(c);
        let wins = match e.scheduler().highest() {
            None => true,
            Some(h) => p > h || (p == h && !current_runnable),
        };
        if wins {
            next = Some(c);
        } else {
            append(e, c);
        }
    }
    if next.is_none() {
        next = e.scheduler().highest().and_then(|p| e.scheduler().head(p));
    }
    if let Some(n) = next {
        dequeue(e, n);
    }
    let s = e.scheduler_mut();
    s.current = next;
    s.action = Action::ResumeCurrent;
    next
}

/// A timer tick (seL4 `timerTick`): the current thread's slice shrinks by
/// one tick; at its end the slice is refilled, the thread joins the tail of
/// its queue and [`reschedule`] runs. Only a runnable current thread is
/// charged: the idle thread has no slice, and a thread that stopped in
/// this entry before the tick (it suspended or deleted itself) must not be
/// queued.
pub fn tick<E: Scheduling + ?Sized>(e: &mut E) {
    let Some(c) = e.scheduler().current() else {
        return;
    };
    if !e.state(c).is_runnable() || e.affinity(c) != e.core() {
        return;
    }
    let slice = e.time_slice(c);
    if slice > 1 {
        e.set_time_slice(c, slice - 1);
    } else {
        e.set_time_slice(c, TIME_SLICE_TICKS);
        append(e, c);
        reschedule(e);
    }
}

/// `Yield` (system call 7, seL4 `handleYield`): the current thread joins
/// the tail of its queue with the slice it has left, and [`reschedule`]
/// runs, so the highest-priority runnable thread runs next, perhaps the
/// caller again.
pub fn yield_now<E: Scheduling + ?Sized>(e: &mut E) {
    let Some(c) = e.scheduler().current() else {
        return;
    };
    if !e.state(c).is_runnable() || e.affinity(c) != e.core() {
        return;
    }
    dequeue(e, c);
    append(e, c);
    reschedule(e);
}

/// Changes `t`'s priority (seL4 `setPriority`, non-MCS). A queued thread
/// leaves its queue first. Then a runnable `t` is the current thread, which
/// [`reschedule`]s so that it goes to the head of its new queue and a
/// higher ready thread runs, or another thread, made runnable again as a
/// wake-up is, on its own core. A blocked thread only changes priority:
/// endpoint queues are FIFO. A thread current on another core must have
/// been stalled first.
pub fn set_priority<E: Scheduling + ?Sized>(e: &mut E, t: TcbRef, priority: u8) {
    debug_assert!(
        e.affinity(t) == e.core() || e.scheduler_of(e.affinity(t)).current() != Some(t),
        "changing the priority of a thread another core runs"
    );
    dequeue(e, t);
    e.set_priority(t, priority);
    if e.state(t).is_runnable() {
        if e.scheduler().current() == Some(t) {
            reschedule(e);
        } else {
            make_runnable(e, t);
        }
    }
}

/// Moves `t` to core `core` (`TCB_SetAffinity`, seL4
/// `invokeTCB_SetAffinity`): it leaves its queue, takes the new affinity
/// and, if it is runnable, is made runnable there, as a wake-up is. If it
/// is this core's current thread, it joins the tail of its new core's
/// queue and this core chooses anew. A thread current on another core must
/// have been stalled first. `core` is below [`Scheduling::cores`].
pub fn set_affinity<E: Scheduling + ?Sized>(e: &mut E, t: TcbRef, core: usize) {
    debug_assert!(core < e.cores(), "affinity out of range");
    debug_assert!(
        e.affinity(t) == e.core() || e.scheduler_of(e.affinity(t)).current() != Some(t),
        "moving a thread another core runs"
    );
    dequeue(e, t);
    if e.scheduler().action() == Action::SwitchTo(t) {
        e.scheduler_mut().action = Action::ChooseNew;
    }
    e.set_affinity(t, core);
    if !e.state(t).is_runnable() {
        return;
    }
    if e.scheduler().current() == Some(t) {
        append(e, t);
        if core != e.core() {
            let p = e.priority(t);
            wake_remote(e, core, p);
        }
        reschedule(e);
    } else {
        make_runnable(e, t);
    }
}

/// Core `k`, another core, gave up its current thread for a stall
/// (`docs/design.md`, "Stall"; seL4 `ipiStallCoreCallback`), and the
/// thread's registers are in its TCB. If `restart`, the core was waiting
/// for the lock in the thread's system call or exception entry, which is
/// given up: a `Running` thread becomes `Restart`, so that it runs the
/// instruction at `fault_ip` again. The thread goes to the head of its
/// queue if it is runnable (seL4 `SCHED_ENQUEUE_CURRENT_TCB`); core `k`
/// has no current thread, and its action is `ChooseNew`, so that once it
/// holds the lock it chooses anew. Nothing happens if core `k` is idle.
/// Returns the thread.
pub fn stall_current<E: Scheduling + ?Sized>(e: &mut E, k: usize, restart: bool) -> Option<TcbRef> {
    debug_assert!(k != e.core(), "stalling this core");
    let t = e.scheduler_of(k).current()?;
    debug_assert_eq!(e.affinity(t), k, "current on a core not its own");
    if restart && e.state(t) == ThreadState::Running {
        e.set_state(t, ThreadState::Restart);
    }
    if e.state(t).is_runnable() {
        enqueue(e, t);
    }
    let s = e.scheduler_of_mut(k);
    s.current = None;
    s.action = Action::ChooseNew;
    Some(t)
}

/// seL4 `checkPrio`: a new priority or MCP must be at most the authority's
/// MCP. The whole word is compared before it is narrowed, so any value from
/// 256 up fails. Returns it as a `u8`, or `RangeError` 0 to that MCP.
pub fn check_prio<T: Tcbs + ?Sized>(
    e: &T,
    value: u64,
    authority: TcbRef,
) -> Result<u8, SyscallError> {
    let mcp = e.mcp(authority);
    if value > mcp as u64 {
        return Err(SyscallError::RangeError {
            min: MIN_PRIO as u64,
            max: mcp as u64,
        });
    }
    Ok(value as u8)
}

/// Checks this core's queues against the bitmap and the threads in them, as
/// they hold at any point of a kernel entry: [`check_core`] for this core.
pub fn check<E: Scheduling + ?Sized>(e: &E, limit: usize) -> Result<usize, &'static str> {
    check_core(e, e.core(), limit)
}

/// Checks core `k`'s queues against the bitmap and the threads in them, as
/// they hold at any point of a kernel entry: each queue's links run both
/// ways from head to tail; every thread in queue `p` is marked queued, has
/// priority `p`, has affinity `k` and is runnable; bit `p` is set exactly
/// when queue `p` is non-empty, and `l1` matches `l2`; a `SwitchTo` target
/// is runnable, unqueued and not current. (A tick or a yield queues the
/// current thread until [`schedule`] runs.) Visits each queued thread once,
/// so a cycle shows up as a queue longer than `limit`. Returns the number
/// of queued threads.
pub fn check_core<E: Scheduling + ?Sized>(
    e: &E,
    k: usize,
    limit: usize,
) -> Result<usize, &'static str> {
    let s = e.scheduler_of(k);
    // The bitmap the queues call for, then the walk of the non-empty ones.
    let mut l2 = [0u64; PRIORITIES / 64];
    let mut l1 = 0;
    for p in 0..PRIORITIES {
        if s.heads[p].is_some() != s.tails[p].is_some() {
            return Err("queue with a head but no tail");
        }
        if s.heads[p].is_some() {
            l2[p / 64] |= 1 << (p % 64);
            l1 |= 1 << (p / 64);
        }
    }
    if l2 != s.l2 {
        return Err("bitmap bit does not match its queue");
    }
    if l1 != s.l1 {
        return Err("l1 does not match l2");
    }
    let mut total = 0;
    for p in 0..PRIORITIES {
        if l2[p / 64] >> (p % 64) & 1 == 0 {
            continue;
        }
        let p8 = p as u8;
        let mut prev = None;
        let mut cur = s.heads[p];
        while let Some(t) = cur {
            total += 1;
            if total > limit {
                return Err("more queued threads than exist: a cycle");
            }
            let (back, next) = e.sched_links(t);
            if back != prev {
                return Err("queue link does not point back");
            }
            if !e.queued(t) {
                return Err("thread in a queue but not marked queued");
            }
            if e.priority(t) != p8 {
                return Err("thread in the queue of another priority");
            }
            if e.affinity(t) != k {
                return Err("thread in the queues of another core");
            }
            if !e.state(t).is_runnable() {
                return Err("stopped thread in a ready queue");
            }
            prev = Some(t);
            cur = next;
        }
        if s.tails[p] != prev {
            return Err("tail is not the last thread");
        }
    }
    if let Action::SwitchTo(t) = s.action
        && (!e.state(t).is_runnable() || e.queued(t) || s.current == Some(t))
    {
        return Err("SwitchTo names a stopped, queued or current thread");
    }
    Ok(total)
}

/// What core `k`'s current thread and bitmap must be when that core is not
/// in a kernel entry, or leaves one, in constant time: the current thread
/// is runnable, has affinity `k` and is not queued, or the core is idle;
/// and with the action `ResumeCurrent`, no queued priority is above the
/// current thread's, and an idle core has an empty bitmap. `exiting` asks
/// for the action `ResumeCurrent`, which the core leaving the kernel has;
/// another core may have `ChooseNew`, after a wake-up that marked it for a
/// reschedule IPI or a stall, but never `SwitchTo`.
fn check_resting<E: Scheduling + ?Sized>(
    e: &E,
    k: usize,
    exiting: bool,
) -> Result<(), &'static str> {
    let s = e.scheduler_of(k);
    match s.action {
        Action::ResumeCurrent => {}
        Action::ChooseNew if !exiting => {}
        _ => return Err("kernel exit with a pending action"),
    }
    if (s.l1 == 0) != (s.l2 == [0; PRIORITIES / 64]) {
        return Err("l1 does not match l2");
    }
    let resume = s.action == Action::ResumeCurrent;
    match s.current {
        Some(c) => {
            if !e.state(c).is_runnable() {
                return Err("current thread not runnable at kernel exit");
            }
            if e.queued(c) {
                return Err("current thread queued at kernel exit");
            }
            if e.affinity(c) != k {
                return Err("current thread on a core not its own");
            }
            if resume && s.highest().is_some_and(|h| h > e.priority(c)) {
                return Err("a queued thread has a higher priority than the current one");
            }
        }
        None if resume && s.highest().is_some() => return Err("idle while a thread is queued"),
        None => {}
    }
    Ok(())
}

/// What [`check_exit`] checks of this core's current thread and bitmap, in
/// constant time, so that every kernel can run it at every exit: the action
/// is `ResumeCurrent`, the current thread is runnable, has this core's
/// affinity and is not queued, or idle with the bitmap empty, and no queued
/// priority is above the current thread's. [`check_exit`] walks every
/// queued thread, which a task that keeps many runnable would make as long
/// as it likes (`docs/redteam/m10-exit-check-walk.md`), so only debug
/// kernels run it.
pub fn check_exit_current<E: Scheduling + ?Sized>(e: &E) -> Result<(), &'static str> {
    check_resting(e, e.core(), true)
}

/// [`check`], plus what holds when a kernel entry ends:
/// [`check_exit_current`]'s rules.
pub fn check_exit<E: Scheduling + ?Sized>(e: &E, limit: usize) -> Result<usize, &'static str> {
    let n = check(e, limit)?;
    check_exit_current(e)?;
    Ok(n)
}

/// [`check_exit`] for this core and, for every other core, [`check_core`]
/// with the rules of a core outside the kernel (`docs/design.md`,
/// "Per-core scheduling and affinity", the checks): its current thread is
/// its own and runnable, and with `ResumeCurrent` nothing queued outranks
/// it. `limit` bounds the queued threads of all cores together. Returns
/// their number.
pub fn check_cores<E: Scheduling + ?Sized>(e: &E, limit: usize) -> Result<usize, &'static str> {
    let here = e.core();
    let mut total = check_exit(e, limit)?;
    for k in (0..e.cores()).filter(|&k| k != here) {
        total += check_core(e, k, limit.saturating_sub(total))?;
        check_resting(e, k, false)?;
        let c = e.scheduler_of(k).current();
        if c.is_some() && c == e.scheduler().current() {
            return Err("a thread current on two cores");
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests;

// M11: the rules for more than one core.
#[cfg(test)]
mod smp_tests;

// M10's brief 9: the priority rules attacked.
#[cfg(test)]
mod redteam;
