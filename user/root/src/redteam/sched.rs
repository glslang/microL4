//! `test=redteam-sched`, the M10 red team's brief 9
//! (`docs/redteam/briefs/9-scheduler.md`): the scheduler's rules attacked
//! from ring 3, with the measurements the brief owes. Every thread shares
//! the root task's CSpace and VSpace. Times are TSC ticks at BootInfo's
//! `tsc_hz`; under TCG they mean little, their shape is what counts.
//!
//! - **The MCP ceiling (attack 1, A14).** A thread at priority 100 with
//!   MCP 100 tries `TCB_SetPriority`, `TCB_SetMCPriority` and
//!   `TCB_SetSchedParams` with its own TCB as authority at MCP, MCP + 1,
//!   255, 256 and `u64::MAX`, lowers its MCP and tries to raise it back,
//!   and configures a new TCB up to its MCP and no further.
//! - **Shares at one priority (attacks 2 and 3, T2, R6).** Threads at 50
//!   for [`SHARE_MS`] each, every one adding up the TSC time it ran (each
//!   step of its `rdtsc` loop under [`GAP_US`]): two spinners (the
//!   baseline); a thread that finds the tick from where it resumes and
//!   yields [`MARGIN_US`] before each, beside a spinner (R6); one that
//!   calls a server one priority up just before each tick, the server
//!   working until it has seen the tick, beside a spinner (R6 through the
//!   tie rule); a `Call` and `ReplyRecv` pair, a `Yield` loop and a
//!   notification ping-pong, each beside a spinner (T2). Each line gives
//!   every thread's share and the spinner's longest wait.
//! - **The cancel loops (attack 4, R2, T4).** As many TCBs as the largest
//!   RAM untyped holds, each running [`rts_waiter`], a stack-free loop
//!   around one `syscall` whose number and `CPtr` it reads from root's
//!   data, block on one object; then one invocation releases them all
//!   with interrupts off: `CNode_CancelBadgedSends` with a badge none
//!   sent (a walk that releases nothing), with theirs, the deletion of the
//!   endpoint's last capability (`cancel_all_ipc`) and of a
//!   notification's (`cancel_all_signals`). Thread H, at 250, waits on the
//!   PIT at about 1 kHz and records the longest gap between two of its
//!   wake-ups: how late an interrupt is taken across each call. A `Yield`
//!   right after gives the debug kernel's exit check alone, which walks
//!   every queued thread.
//! - **Other long stretches (attack 5, T4, K10).** H's longest gap and
//!   the call's time across a revoke of the untyped with every TCB
//!   blocked, its 64 MiB reset, the deletion of a PT with 512 frames
//!   mapped, of a PD with 512 PTs and of a PML4 with 256 PDPTs, and
//!   `Call`s of 120 words and three capabilities.
//! - **No livelock (attack 5's converse).** With the PIT at its highest
//!   useful rate and H acknowledging every interrupt, a 64 MiB reset and
//!   a revoke of 256 TCBs still finish: each restart does work before
//!   it polls (the host's `invoke::redteam::livelock` proves it for every
//!   path).
//!
//! Command line: `sched.tcbs=<n>` caps the TCBs of attack 4 (default:
//! all the largest untyped holds, 2^15 on QEMU).

use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use libsys::bootinfo::{
    CAP_INIT_CNODE, CAP_INIT_TCB, CAP_INIT_VSPACE, CAP_IO_PORT_CONTROL, CAP_IRQ_CONTROL,
};
use libsys::device::{
    ioport_control_issue, ioport_out8, irq_control_get_isa, irq_handler_ack,
    irq_handler_set_notification,
};
use libsys::invoke::{
    cnode_cancel_badged_sends, cnode_copy, cnode_delete, cnode_mint, cnode_move, cnode_revoke,
    invoke, tcb_configure, tcb_resume, tcb_set_priority, tcb_set_sched_params, tcb_suspend,
    tcb_write_registers, untyped_retype,
};
use libsys::syscall::number;
use libsys::vspace::{READ_WRITE, Table, WRITE_BACK, frame_map, map_table};
use libsys::{
    BootInfo, CPtr, Error, Ipc, Message, MessageInfo, ObjectAlloc, ObjectType, Registers, Rights,
    Slot, SyscallError, UserReg, call, cmdline, compose, println, rdtsc, recv, reply_recv, send,
    signal, wait, yield_now,
};

use crate::fail;
use crate::spawn::{self, STACKS, Thread};

/// The root task's priority while it measures: below H, above the
/// waiters at 0.
const ROOT_PRIO: u64 = 100;
const H_PRIO: u64 = 250;
/// The priority of the share tests, and the server one above it.
const P: u64 = 50;

/// How long each share test runs, and the TSC step that counts as not
/// running, and how early the dodger yields.
const SHARE_MS: u64 = 1000;
const GAP_US: u64 = 10;
const MARGIN_US: u64 = 2000;

/// The PIT's ports and divisors: about 1 kHz, and its fastest useful
/// rate: 12, about 100 kHz, a period shorter than any kernel round trip
/// under TCG (2, the least mode 2 takes, stalls TCG itself).
const PIT_CH0: u16 = 0x40;
const PIT_CMD: u16 = 0x43;
const PIT_1KHZ: u16 = 1193;
const PIT_FAST: u16 = 12;

/// Labels of the share threads' reports.
const DONE: u64 = 0x5D;

fn ok<T>(r: Result<T, Error>, what: &str) -> T {
    r.unwrap_or_else(|e| fail!("redteam: sched: {what}: {e}"))
}

fn root(n: CPtr) -> Slot {
    Slot::root_cnode(n)
}

fn here() -> Slot {
    Slot::cnode_itself(CAP_INIT_CNODE)
}

/// TSC ticks per microsecond and per millisecond.
static TSC_US: AtomicU64 = AtomicU64::new(0);

fn us(tsc: u64) -> u64 {
    tsc / TSC_US.load(Relaxed).max(1)
}

// ---------------------------------------------------------------------------
// The waiters: a stack-free loop around one system call
// ---------------------------------------------------------------------------

/// How many times a waiter has entered its loop, the system call it makes
/// (`rdx`) and the `CPtr` it makes it on (`rdi`).
static WAIT_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static WAIT_MODE: AtomicU64 = AtomicU64::new(0);
static WAIT_TARGET: AtomicU64 = AtomicU64::new(0);

global_asm!(
    ".pushsection .text.rts_waiter, \"ax\", @progbits",
    ".global rts_waiter",
    "rts_waiter:",
    "    lock inc qword ptr [rip + {attempts}]",
    "    mov rdx, qword ptr [rip + {mode}]",
    "    mov rdi, qword ptr [rip + {target}]",
    "    xor esi, esi",
    "    syscall",
    "    jmp rts_waiter",
    ".popsection",
    attempts = sym WAIT_ATTEMPTS,
    mode = sym WAIT_MODE,
    target = sym WAIT_TARGET,
);

unsafe extern "C" {
    fn rts_waiter();
}

// ---------------------------------------------------------------------------
// H: the PIT's waiter
// ---------------------------------------------------------------------------

static H_LAST: AtomicU64 = AtomicU64::new(0);
static H_MAX_GAP: AtomicU64 = AtomicU64::new(0);
static H_WAKES: AtomicU64 = AtomicU64::new(0);

extern "C" fn h_thread(ntfn: u64, handler: u64, _: u64, _: u64) -> ! {
    loop {
        wait(ntfn);
        let now = rdtsc();
        let last = H_LAST.swap(now, Relaxed);
        if last != 0 {
            H_MAX_GAP.fetch_max(now.wrapping_sub(last), Relaxed);
        }
        H_WAKES.fetch_add(1, Relaxed);
        let _ = irq_handler_ack(handler);
    }
}

struct Pit {
    port: CPtr,
    handler: CPtr,
}

impl Pit {
    fn periodic(&self, divisor: u16) {
        let [lo, hi] = divisor.to_le_bytes();
        ok(ioport_out8(self.port, PIT_CMD, 0x34), "PIT mode");
        ok(ioport_out8(self.port, PIT_CH0, lo), "PIT divisor");
        ok(ioport_out8(self.port, PIT_CH0, hi), "PIT divisor");
    }

    fn stop(&self) {
        ok(ioport_out8(self.port, PIT_CMD, 0x30), "PIT stop");
    }
}

/// Runs `f` with H's longest gap reset; returns its result, the TSC time
/// it took and H's longest gap meanwhile, which a wake-up after `f` ends.
fn timed<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    H_MAX_GAP.store(0, Relaxed);
    let t0 = rdtsc();
    let r = f();
    let t = rdtsc() - t0;
    // Let H take the interrupt that waited, if any, and the next.
    let w = H_WAKES.load(Relaxed);
    let until = rdtsc() + 5_000 * TSC_US.load(Relaxed);
    while H_WAKES.load(Relaxed) < w + 2 && rdtsc() < until {
        core::hint::spin_loop();
    }
    (r, t, H_MAX_GAP.load(Relaxed))
}

fn report(what: &str, t: u64, gap: u64) {
    println!(
        "redteam: sched: {what}: {} us in the call; H's longest gap {} us (period 1000 us)",
        us(t),
        us(gap)
    );
}

// ---------------------------------------------------------------------------
// The share tests
// ---------------------------------------------------------------------------

/// What a share thread does; its argument words follow.
const SPIN: u64 = 0;
const DODGE_YIELD: u64 = 1;
const DODGE_CALL: u64 = 2;
const SERVE_TICK: u64 = 3;
const CLIENT: u64 = 4;
const SERVE: u64 = 5;
const YIELDER: u64 = 6;
const PING: u64 = 7;

/// The dodgers' early calls or yields, and those that came back after
/// another thread ran.
static DODGES: AtomicU64 = AtomicU64::new(0);
static DODGED: AtomicU64 = AtomicU64::new(0);

/// When the share test ends, the tick period and the gap threshold.
static END: AtomicU64 = AtomicU64::new(0);
static PERIOD: AtomicU64 = AtomicU64::new(0);
static GAP: AtomicU64 = AtomicU64::new(0);
/// The done endpoint, and a notification nothing signals.
static DONE_EP: AtomicU64 = AtomicU64::new(0);
static SLEEP: AtomicU64 = AtomicU64::new(0);

/// A thread's account of the time it ran: the sum of its `rdtsc` steps
/// under [`GAP`], the longest step over it (its longest wait), and when
/// it last read the TSC.
struct Account {
    ran: u64,
    longest_wait: u64,
    last: u64,
}

impl Account {
    fn new() -> Account {
        Account {
            ran: 0,
            longest_wait: 0,
            last: rdtsc(),
        }
    }

    /// Reads the TSC, counts the step, and returns the time and the step.
    fn step(&mut self) -> (u64, u64) {
        let now = rdtsc();
        let d = now.wrapping_sub(self.last);
        self.last = now;
        if d < GAP.load(Relaxed) {
            self.ran += d;
        } else {
            self.longest_wait = self.longest_wait.max(d);
        }
        (now, d)
    }

    fn done(self, index: u64) -> ! {
        let msg = Message {
            info: MessageInfo::new(DONE, 0, 0, 3),
            mr: [index, self.ran, self.longest_wait, 0],
        };
        send(DONE_EP.load(Relaxed), &msg);
        // Nothing signals it: the thread stops here until suspended.
        loop {
            wait(SLEEP.load(Relaxed));
        }
    }
}

extern "C" fn share_thread(kind: u64, index: u64, a: u64, b: u64) -> ! {
    let end = END.load(Relaxed);
    let period = PERIOD.load(Relaxed);
    let margin = MARGIN_US * TSC_US.load(Relaxed);
    let mut acc = Account::new();
    match kind {
        SPIN => while acc.step().0 < end {},
        DODGE_YIELD => {
            // A tick is just before a step over half a slice ends (the
            // peer ran a slice), or a yield comes back after the peer ran:
            // TCG's own pauses are shorter.
            let mut next = 0;
            loop {
                let (now, d) = acc.step();
                if now >= end {
                    break;
                }
                if d >= period / 2 {
                    next = now + period;
                }
                if next != 0 && now + margin >= next {
                    let before = rdtsc();
                    yield_now();
                    let (back, _) = acc.step();
                    DODGES.fetch_add(1, Relaxed);
                    if back - before >= margin / 2 {
                        DODGED.fetch_add(1, Relaxed);
                        next = back + period;
                    }
                }
            }
        }
        DODGE_CALL => {
            // `a` is the server's endpoint. It works until the tick T0
            // expects, in MR0, is `margin` past, so the tick lands on it.
            let mut next = 0;
            loop {
                let (now, d) = acc.step();
                if now >= end {
                    break;
                }
                if d >= period / 2 {
                    next = now + period;
                }
                if next != 0 && now + margin >= next {
                    let msg = Message {
                        info: MessageInfo::new(0, 0, 0, 1),
                        mr: [next, 0, 0, 0],
                    };
                    call(a, &msg);
                    acc.step();
                    DODGES.fetch_add(1, Relaxed);
                    next += period;
                }
            }
        }
        SERVE_TICK => {
            let mut r = recv(a);
            loop {
                let until = r.msg.mr[0] + margin;
                while rdtsc() < until {
                    core::hint::spin_loop();
                }
                r = reply_recv(a, &Message::EMPTY);
            }
        }
        CLIENT => loop {
            call(a, &Message::EMPTY);
        },
        SERVE => {
            recv(a);
            loop {
                reply_recv(a, &Message::EMPTY);
            }
        }
        YIELDER => loop {
            yield_now();
        },
        PING => {
            // Signal `a`, wait on `b`, for ever; or wait first if `index`
            // is odd. The root task stops them.
            if index % 2 == 1 {
                wait(b);
            }
            loop {
                signal(a);
                wait(b);
            }
        }
        _ => fail!("redteam: sched: share thread kind {kind}"),
    }
    acc.done(index)
}

/// One share test: threads `(kind, priority, a, b, reports)`; those that
/// report end on their own, the rest are suspended once they have. Returns
/// each reporter's (ran, longest wait) by index.
fn shares(
    ipc: Ipc,
    tcbs: CPtr,
    name: &str,
    threads: &[(u64, u64, u64, u64, bool)],
) -> [(u64, u64); 4] {
    let tsc_ms = TSC_US.load(Relaxed) * 1000;
    END.store(rdtsc() + 20 * tsc_ms + SHARE_MS * tsc_ms, Relaxed);
    for (i, &(kind, prio, a, b, _)) in threads.iter().enumerate() {
        let t = Thread {
            tcb: tcbs + i as u64,
            fault_ep: 0,
            stack: STACKS[1 + i],
            entry: share_thread,
            args: [kind, i as u64, a, b],
        };
        ok(spawn::prepare(ipc, &t), "preparing a share thread");
        ok(
            tcb_set_priority(ipc, t.tcb, CAP_INIT_TCB, prio),
            "a share thread's priority",
        );
    }
    for i in 0..threads.len() {
        ok(tcb_resume(tcbs + i as u64), "starting a share thread");
    }
    let mut out = [(0, 0); 4];
    let reporters = threads.iter().filter(|t| t.4).count();
    for _ in 0..reporters {
        let r = recv(DONE_EP.load(Relaxed));
        if r.msg.info.label() != DONE {
            fail!(
                "redteam: sched: {name}: a message {:x?} on the done endpoint",
                r.msg
            );
        }
        let [i, ran, wait, _] = r.msg.mr;
        out[i as usize] = (ran, wait);
    }
    for i in 0..threads.len() {
        ok(tcb_suspend(tcbs + i as u64), "stopping a share thread");
    }
    let total = SHARE_MS * tsc_ms;
    let mut line = [0u8; 160];
    let mut n = 0;
    for (i, t) in threads.iter().enumerate() {
        if t.4 {
            let pct = out[i].0 * 1000 / total;
            n += fmt_into(
                &mut line[n..],
                format_args!(
                    " T{i} {}.{}% (longest wait {} ms)",
                    pct / 10,
                    pct % 10,
                    us(out[i].1) / 1000
                ),
            );
        }
    }
    println!(
        "redteam: sched: shares: {name}:{}",
        core::str::from_utf8(&line[..n]).unwrap_or("?")
    );
    out
}

/// Formats into `buf`; returns the bytes written (truncated to fit).
fn fmt_into(buf: &mut [u8], args: core::fmt::Arguments<'_>) -> usize {
    struct W<'a>(&'a mut [u8], usize);
    impl core::fmt::Write for W<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let room = self.0.len() - self.1;
            let n = s.len().min(room);
            self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
            self.1 += n;
            Ok(())
        }
    }
    let mut w = W(buf, 0);
    let _ = core::fmt::write(&mut w, args);
    w.1
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

pub fn run(bi: &'static BootInfo) -> ! {
    let ipc = Ipc::root();
    if bi.tsc_hz < 1_000_000 {
        fail!(
            "redteam: sched: BootInfo's tsc_hz {} is too low to time by",
            bi.tsc_hz
        );
    }
    TSC_US.store(bi.tsc_hz / 1_000_000, Relaxed);
    PERIOD.store(bi.tsc_hz / 100, Relaxed);
    GAP.store(GAP_US * (bi.tsc_hz / 1_000_000), Relaxed);
    let mut objects = ObjectAlloc::new(bi);
    if cmdline::value(bi.cmdline(), "sched.release") == Some("1") {
        release(bi, ipc, &mut objects);
    }
    let retype = |objects: &mut ObjectAlloc<'_>, ty, bits, n| {
        objects
            .retype(ipc, ty, bits, n)
            .unwrap_or_else(|e| fail!("redteam: sched: retyping {n} {ty:?}: {e}"))
    };

    mcp_ceiling(ipc, &mut objects);

    // Attacks 2 and 3: shares at one priority, before the PIT runs.
    let done = retype(&mut objects, ObjectType::Endpoint, 0, 1);
    DONE_EP.store(done, Relaxed);
    let ep = retype(&mut objects, ObjectType::Endpoint, 0, 1);
    let ntfns = retype(&mut objects, ObjectType::Notification, 0, 3);
    SLEEP.store(ntfns + 2, Relaxed);
    let tcbs = retype(&mut objects, ObjectType::Tcb, 0, 4);
    let sp = |k| (k, P, 0, 0, true);
    let base = shares(ipc, tcbs, "two spinners", &[sp(SPIN), sp(SPIN)]);
    DODGES.store(0, Relaxed);
    DODGED.store(0, Relaxed);
    let r6 = shares(
        ipc,
        tcbs,
        "T0 yields before each tick (R6)",
        &[sp(DODGE_YIELD), sp(SPIN)],
    );
    let r6_dodges = (DODGES.swap(0, Relaxed), DODGED.load(Relaxed));
    let tie = shares(
        ipc,
        tcbs,
        "T0 calls a server one up before each tick (R6, tie rule)",
        &[
            (DODGE_CALL, P, ep, 0, true),
            sp(SPIN),
            (SERVE_TICK, P + 1, ep, 0, false),
        ],
    );
    let pair = shares(
        ipc,
        tcbs,
        "a Call pair beside spinner T2",
        &[
            (CLIENT, P, ep, 0, false),
            (SERVE, P, ep, 0, false),
            sp(SPIN),
        ],
    );
    let yields = shares(
        ipc,
        tcbs,
        "a Yield loop beside spinner T1",
        &[(YIELDER, P, 0, 0, false), sp(SPIN)],
    );
    let ping = shares(
        ipc,
        tcbs,
        "a notification ping-pong beside spinner T2",
        &[
            (PING, P, ntfns, ntfns + 1, false),
            (PING, P, ntfns + 1, ntfns, false),
            sp(SPIN),
        ],
    );
    // T2: the spinner beside a pair, a yielder or a ping-pong waits at
    // most a slice per peer and a tick; TCG's host can add its own pauses,
    // so the bound checked is 100 ms. The baseline shares alike.
    let tsc_ms = TSC_US.load(Relaxed) * 1000;
    for (name, (ran, wait)) in [("pair", pair[2]), ("yield", yields[1]), ("ping", ping[2])] {
        if ran == 0 || wait > 100 * tsc_ms {
            fail!(
                "redteam: sched: T2: the spinner beside the {name} ran {} us and waited up to {} us",
                us(ran),
                us(wait)
            );
        }
    }
    if base[0].0 == 0 || base[1].0 == 0 {
        fail!("redteam: sched: a baseline spinner never ran: {base:?}");
    }
    let total = SHARE_MS * tsc_ms;
    println!(
        "redteam: sched: R6: the yielding thread took {}% and its peer {}% ({} yields, {} let the peer run); through the tie rule {}% and {}% ({} calls); a fair share is 50%",
        r6[0].0 * 100 / total,
        r6[1].0 * 100 / total,
        r6_dodges.0,
        r6_dodges.1,
        tie[0].0 * 100 / total,
        tie[1].0 * 100 / total,
        DODGES.load(Relaxed)
    );
    if cmdline::value(bi.cmdline(), "sched.only") == Some("shares") {
        println!("TEST PASS");
        libsys::debug_halt(0)
    }

    // H and the PIT, for attack 5.
    let pit = start_h(ipc, &mut objects);
    let paging = Paging::make(ipc, &mut objects);
    ipc_stretch(bi, ipc, &mut objects);
    paging.measure(ipc);
    // The cancel loops run on the release kernel (`sched.release=1`): with
    // thousands of threads runnable, the selftest kernel's exit check
    // walks them all at every exit, which drowns the loops' own time.
    pit.stop();
    println!("redteam: sched: every scheduler attack ran to its end");
    println!("TEST PASS");
    libsys::debug_halt(0)
}

/// Starts H at [`H_PRIO`] on the PIT's interrupt, runs the PIT at about
/// 1 kHz and drops the root task to [`ROOT_PRIO`].
fn start_h(ipc: Ipc, objects: &mut ObjectAlloc<'_>) -> Pit {
    let first = objects
        .slots
        .alloc(3)
        .unwrap_or_else(|| fail!("redteam: sched: no slots"));
    let (pit_port, handler) = (first, first + 1);
    ok(
        ioport_control_issue(ipc, CAP_IO_PORT_CONTROL, 0x40, 0x43, root(pit_port)),
        "issuing the PIT's ports",
    );
    ok(
        irq_control_get_isa(ipc, CAP_IRQ_CONTROL, 0, root(handler)).map(|_| ()),
        "the PIT's handler",
    );
    let mut retype = |ty| {
        objects
            .retype(ipc, ty, 0, 1)
            .unwrap_or_else(|e| fail!("redteam: sched: retyping {ty:?}: {e}"))
    };
    let pit_ntfn = retype(ObjectType::Notification);
    ok(
        irq_handler_set_notification(ipc, handler, pit_ntfn),
        "binding the PIT's handler",
    );
    let h = retype(ObjectType::Tcb);
    let t = Thread {
        tcb: h,
        fault_ep: 0,
        stack: STACKS[0],
        entry: h_thread,
        args: [pit_ntfn, handler, 0, 0],
    };
    ok(spawn::prepare(ipc, &t), "preparing H");
    ok(
        tcb_set_priority(ipc, h, CAP_INIT_TCB, H_PRIO),
        "H's priority",
    );
    ok(tcb_resume(h), "starting H");
    let pit = Pit {
        port: pit_port,
        handler,
    };
    pit.periodic(PIT_1KHZ);
    ok(irq_handler_ack(handler), "the first Ack");
    ok(
        tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, ROOT_PRIO),
        "the root task's priority",
    );
    pit
}

// ---------------------------------------------------------------------------
// Attack 1 on the real kernel
// ---------------------------------------------------------------------------

/// `TCB_SetMCPriority` (`docs/abi.md`), which libsys does not wrap.
const SET_MC_PRIORITY: u64 = 0x25;

/// `TCB_SetMCPriority`, bounded by the MCP of the TCB `authority`.
fn tcb_set_mc_priority(ipc: Ipc, tcb: CPtr, authority: CPtr, mcp: u64) -> Result<(), Error> {
    invoke(Some(ipc), tcb, SET_MC_PRIORITY, &[mcp], &[authority]).map(|_| ())
}

fn refused(r: Result<(), Error>, max: u64, what: &str) {
    match r {
        Err(e) if e.kernel() == Some(SyscallError::RangeError { min: 0, max }) => {}
        other => fail!("redteam: sched: {what}: {other:?}, want RangeError 0 to {max}"),
    }
}

/// A thread T at 100 with MCP 100, acting through the root task's calls
/// with T's TCB as the authority, as T itself would.
fn mcp_ceiling(ipc: Ipc, objects: &mut ObjectAlloc<'_>) {
    let tcbs = objects
        .retype(ipc, ObjectType::Tcb, 0, 2)
        .unwrap_or_else(|e| fail!("redteam: sched: retyping two TCBs: {e}"));
    let (t, new) = (tcbs, tcbs + 1);
    ok(
        tcb_set_sched_params(ipc, t, CAP_INIT_TCB, 100, 100),
        "T's priority and MCP",
    );
    for v in [101, 255, 256, u64::MAX] {
        refused(
            tcb_set_priority(ipc, t, t, v),
            100,
            "SetPriority above the MCP",
        );
        refused(
            tcb_set_mc_priority(ipc, t, t, v),
            100,
            "SetMCPriority above the MCP",
        );
        refused(
            tcb_set_sched_params(ipc, t, t, v, 0),
            100,
            "SetSchedParams' MCP",
        );
        refused(
            tcb_set_sched_params(ipc, t, t, 0, v),
            100,
            "SetSchedParams' priority",
        );
    }
    ok(tcb_set_priority(ipc, t, t, 100), "SetPriority at the MCP");
    ok(
        tcb_set_sched_params(ipc, t, t, 100, 100),
        "SetSchedParams at the MCP",
    );
    ok(tcb_set_mc_priority(ipc, t, t, 60), "lowering the MCP");
    refused(
        tcb_set_mc_priority(ipc, t, t, 100),
        60,
        "raising the MCP back",
    );
    refused(
        tcb_set_priority(ipc, t, t, 61),
        60,
        "SetPriority past the lowered MCP",
    );
    // A new TCB, at 0 and 0, configured by T up to T's MCP, and the new
    // TCB as an authority for nothing above 0.
    ok(
        tcb_set_sched_params(ipc, new, t, 60, 60),
        "the new TCB up to 60",
    );
    refused(
        tcb_set_sched_params(ipc, new, t, 61, 0),
        60,
        "the new TCB past 60",
    );
    ok(
        tcb_set_mc_priority(ipc, new, t, 0),
        "the new TCB's MCP to 0",
    );
    refused(tcb_set_priority(ipc, t, new, 1), 0, "an MCP-0 authority");
    println!(
        "redteam: sched: MCP ceiling: SetPriority, SetMCPriority and SetSchedParams refuse MCP + 1, 255, 256 and 2^64 - 1, a lowered MCP stays lowered, and a new TCB goes up to its creator's MCP and no further"
    );
}

// ---------------------------------------------------------------------------
// Attack 4: the cancel loops
// ---------------------------------------------------------------------------

/// TCBs retyped and started at a time, so the debug kernel's exit check
/// never walks more than this many runnable threads while they start.
const BATCH: u64 = 64;

struct Waiters {
    /// The untyped they come from, the CNode their capabilities move to
    /// and its radix, the root slots they are retyped into first.
    u: CPtr,
    n: CPtr,
    radix: u64,
    scratch: CPtr,
    count: u64,
}

impl Waiters {
    /// Makes `count` waiters, each making system call `mode` on `target`
    /// at once, and returns when every one has entered its loop and had
    /// a turn since.
    fn build(&self, ipc: Ipc, mode: u64, target: CPtr) {
        WAIT_MODE.store(mode, Relaxed);
        WAIT_TARGET.store(target, Relaxed);
        WAIT_ATTEMPTS.store(0, Relaxed);
        let regs = Registers::ZERO
            .with(UserReg::Rip, rts_waiter as *const () as u64)
            .with(UserReg::Rflags, 0x202);
        let mut made = 0;
        while made < self.count {
            let k = BATCH.min(self.count - made);
            ok(
                untyped_retype(ipc, self.u, ObjectType::Tcb, 0, here(), self.scratch, k),
                "retyping waiters",
            );
            for j in 0..k {
                let w = self.scratch + j;
                ok(
                    tcb_configure(ipc, w, 0, CAP_INIT_CNODE, 0, CAP_INIT_VSPACE, None),
                    "configuring a waiter",
                );
                ok(
                    tcb_write_registers(ipc, w, true, &regs, 3),
                    "starting a waiter",
                );
            }
            let_run();
            for j in 0..k {
                ok(
                    cnode_move(
                        ipc,
                        Slot::new(self.n, made + j, self.radix),
                        root(self.scratch + j),
                    ),
                    "moving a waiter's capability",
                );
            }
            made += k;
        }
        while WAIT_ATTEMPTS.load(Relaxed) < self.count {
            let_run();
        }
        let_run();
        if WAIT_ATTEMPTS.load(Relaxed) != self.count {
            fail!(
                "redteam: sched: {} waiter loops for {} waiters: one did not block",
                WAIT_ATTEMPTS.load(Relaxed),
                self.count
            );
        }
    }

    /// Revokes the untyped, deleting every waiter.
    fn revoke(&self) -> (u64, u64) {
        let ((), t, gap) = timed(|| ok(cnode_revoke(root(self.u)), "revoking the waiters"));
        (t, gap)
    }
}

/// Lets every thread at priority 0 run until it blocks or has had a turn:
/// the root task drops to 0, yields, and comes back to [`ROOT_PRIO`].
fn let_run() {
    let ipc = Ipc::root();
    ok(
        tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, 0),
        "dropping to 0",
    );
    yield_now();
    ok(
        tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, ROOT_PRIO),
        "back from 0",
    );
}

/// The exit check's walk of `count` queued threads: a `Yield` alone at
/// [`ROOT_PRIO`].
fn exit_walk() -> u64 {
    let ((), t, _) = timed(yield_now);
    t
}

/// The shortest of 50 `Yield`s alone at [`ROOT_PRIO`]: a kernel entry and
/// exit with nothing to switch to.
fn null_call() -> u64 {
    (0..50)
        .map(|_| {
            let t0 = rdtsc();
            yield_now();
            rdtsc() - t0
        })
        .min()
        .unwrap_or(0)
}

/// U, the largest RAM untyped nothing has used, kept from the allocator,
/// a CNode for the capabilities of as many TCBs as it holds (at most
/// `sched.tcbs`), and the scratch slots: the waiters.
fn waiters(bi: &BootInfo, ipc: Ipc, objects: &mut ObjectAlloc<'_>) -> (Waiters, u64) {
    let list = bi.untyped();
    let (ui, ud) = list
        .iter()
        .enumerate()
        .filter(|(i, d)| {
            !d.device()
                && objects
                    .untyped
                    .used(bi.untyped.start + *i as u64)
                    .is_none_or(|u| u == 0)
        })
        .max_by_key(|(_, d)| d.size_bits)
        .unwrap_or_else(|| fail!("redteam: sched: no unused RAM untyped"));
    let u = bi.untyped.start + ui as u64;
    let u_bits = u64::from(ud.size_bits);
    objects.untyped.record(
        libsys::objects::Placement {
            untyped: u,
            offset: 0,
        },
        ud.size_bits.into(),
        1,
    );
    let all = 1u64 << (u_bits - 11);
    let count = match cmdline::value(bi.cmdline(), "sched.tcbs") {
        None => all,
        Some(v) => v
            .parse::<u64>()
            .unwrap_or_else(|_| fail!("redteam: sched: sched.tcbs={v}"))
            .clamp(BATCH, all),
    };
    let radix = 64 - (count - 1).leading_zeros() as u64;
    let n = objects
        .retype(ipc, ObjectType::CNode, radix, 1)
        .unwrap_or_else(|e| fail!("redteam: sched: a CNode of radix {radix}: {e}"));
    let scratch = objects
        .slots
        .alloc(BATCH)
        .unwrap_or_else(|| fail!("redteam: sched: no scratch slots"));
    let w = Waiters {
        u,
        n,
        radix,
        scratch,
        count,
    };
    (w, u_bits)
}

/// The exit's cost with `count` threads runnable: they block as senders,
/// the endpoint's deletion releases them all, and they stay runnable at
/// priority 0, spinning on an empty slot, below the root task. Returns the
/// shortest `Yield` before and after.
fn exit_cost(ipc: Ipc, objects: &mut ObjectAlloc<'_>, w: &Waiters) -> (u64, u64) {
    let e = objects
        .retype(ipc, ObjectType::Endpoint, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: sched: an endpoint: {e}"));
    let before = null_call();
    w.build(ipc, number::SEND, e);
    ok(cnode_delete(root(e)), "releasing the waiters");
    let after = null_call();
    println!(
        "redteam: sched: exit cost: the shortest Yield takes {} us with no thread queued and {} us with {} runnable below the caller",
        us(before),
        us(after),
        w.count
    );
    (before, after)
}

/// `sched.release=1`, for the release kernel: the root task starts its
/// servers and prints through console, then measures [`exit_cost`]. A
/// kernel exit must not grow with the threads runnable below the caller:
/// the shortest `Yield` with them queued may take at most 20 times the
/// shortest without, plus 50 us.
fn release(bi: &'static BootInfo, ipc: Ipc, objects: &mut ObjectAlloc<'static>) -> ! {
    let exit = crate::servers::exit_port(ipc, objects, bi);
    libsys::output::set_exit_port(exit);
    let s = crate::servers::start(bi, ipc, objects, exit, 0);
    let me = libsys::console::Client::new(s.client, Some(ipc));
    if me.attach("root").is_err() {
        fail!("redteam: sched: root's Attach failed");
    }
    libsys::output::use_console(s.client);
    crate::summary(bi);
    ok(
        tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, ROOT_PRIO),
        "the root task's priority",
    );
    let (w, u_bits) = waiters(bi, ipc, objects);
    let (before, after) = exit_cost(ipc, objects, &w);
    if after > 20 * before + 50 * TSC_US.load(Relaxed) {
        fail!(
            "redteam: sched: a kernel exit walks the threads runnable below the caller: {} us with {} queued, {} us with none",
            us(after),
            w.count,
            us(before)
        );
    }
    println!("redteam: sched: the release kernel's exit does not grow with the runnable threads");
    w.revoke();
    // Attacks 4 and 5 on the kernel that makes the timing claims.
    let pit = start_h(ipc, objects);
    cancel_loops(ipc, objects, &pit, &w, u_bits);
    pit.stop();
    println!("redteam: sched: every cancel-loop attack ran to its end");
    println!("TEST PASS");
    libsys::exit(0)
}

fn cancel_loops(ipc: Ipc, objects: &mut ObjectAlloc<'_>, pit: &Pit, w: &Waiters, u_bits: u64) {
    let (u, n, scratch, count) = (w.u, w.n, w.scratch, w.count);
    let radix = w.radix;
    let x = objects
        .slots
        .alloc(2)
        .unwrap_or_else(|| fail!("redteam: sched: no slots"));
    let (xs, ys) = (x, x + 1);
    report("a Yield alone, with no thread queued", null_call(), 0);
    println!(
        "redteam: sched: cancel loops: {count} waiters, TCBs from a 2^{u_bits} untyped, their capabilities in a CNode of radix {radix}"
    );
    let ep = |objects: &mut ObjectAlloc<'_>| {
        objects
            .retype(ipc, ObjectType::Endpoint, 0, 1)
            .unwrap_or_else(|e| fail!("redteam: sched: an endpoint: {e}"))
    };
    let mint = |dest, src, badge| {
        ok(
            cnode_mint(ipc, root(dest), root(src), Rights::ALL, badge),
            "minting a badged endpoint",
        )
    };

    // 1: senders badged 1; a cancel of badge 2 walks them all and releases
    // none; then theirs releases them all.
    let t0 = rdtsc();
    let e1 = ep(objects);
    mint(xs, e1, 1);
    mint(ys, e1, 2);
    w.build(ipc, number::SEND, xs);
    println!(
        "redteam: sched: cancel loops: {count} senders queued in {} ms",
        us(rdtsc() - t0) / 1000
    );
    let ((), t, gap) = timed(|| ok(cnode_cancel_badged_sends(root(ys)), "cancel badge 2"));
    report(
        "CancelBadgedSends of a badge none sent, a walk of every sender",
        t,
        gap,
    );
    let ((), t, gap) = timed(|| ok(cnode_cancel_badged_sends(root(xs)), "cancel badge 1"));
    report(
        "CancelBadgedSends releasing every sender (cancel_badged_sends)",
        t,
        gap,
    );
    report(
        "a Yield with them all queued (the exit's check walks them)",
        exit_walk(),
        0,
    );
    pit.stop();
    let (t, _) = w.revoke();
    report("revoking the released waiters (PIT off)", t, 0);
    for s in [xs, ys, e1] {
        ok(cnode_delete(root(s)), "deleting the endpoint");
    }
    pit.periodic(PIT_1KHZ);

    // 2: the endpoint's last capability deleted under its senders.
    let e2 = ep(objects);
    w.build(ipc, number::SEND, e2);
    let ((), t, gap) = timed(|| ok(cnode_delete(root(e2)), "deleting the endpoint"));
    report(
        "deleting an endpoint's last capability (cancel_all_ipc)",
        t,
        gap,
    );
    pit.stop();
    w.revoke();
    pit.periodic(PIT_1KHZ);

    // 3: a notification's last capability under its waiters.
    let nt = objects
        .retype(ipc, ObjectType::Notification, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: sched: a notification: {e}"));
    ok(
        cnode_copy(ipc, root(xs), root(nt), Rights::READ),
        "copying the notification",
    );
    w.build(ipc, number::RECV, xs);
    ok(cnode_delete(root(xs)), "deleting the copy");
    let ((), t, gap) = timed(|| ok(cnode_delete(root(nt)), "deleting the notification"));
    report(
        "deleting a notification's last capability (cancel_all_signals)",
        t,
        gap,
    );
    pit.stop();
    w.revoke();
    pit.periodic(PIT_1KHZ);

    // Attack 5: a revoke of every waiter, blocked, and the reset after.
    let e4 = ep(objects);
    w.build(ipc, number::SEND, e4);
    let (t, gap) = w.revoke();
    report(
        "revoking the untyped of every blocked waiter (preemptible)",
        t,
        gap,
    );
    let ((), t, gap) = timed(|| {
        ok(
            untyped_retype(ipc, u, ObjectType::Tcb, 0, here(), scratch, 1),
            "the retype that resets U",
        )
    });
    report(
        "a retype that resets the whole untyped (preemptible)",
        t,
        gap,
    );
    ok(cnode_delete(root(scratch)), "deleting the TCB");
    ok(cnode_delete(root(e4)), "deleting the endpoint");

    // Attack 5's converse: the PIT as fast as it goes, H acknowledging
    // every interrupt, and 16 MiB of U dirtied, so its next retype resets
    // them in 4,096 chunks: under TCG each restart costs milliseconds.
    let frames = (1u64 << (u_bits - 21)).min(8);
    let fslots = objects
        .slots
        .alloc(frames)
        .unwrap_or_else(|| fail!("redteam: sched: no slots for frames"));
    ok(
        untyped_retype(ipc, u, ObjectType::Frame2M, 0, here(), fslots, frames),
        "U as 2 MiB frames",
    );
    ok(cnode_revoke(root(u)), "freeing U");
    pit.periodic(PIT_FAST);
    ok(irq_handler_ack(pit.handler), "acknowledging");
    let wakes = H_WAKES.load(Relaxed);
    let ((), t, _) = timed(|| {
        ok(
            untyped_retype(ipc, u, ObjectType::Tcb, 0, here(), scratch, 1),
            "the reset under a fast PIT",
        )
    });
    let reset_wakes = H_WAKES.load(Relaxed) - wakes;
    ok(cnode_delete(root(scratch)), "deleting the TCB");
    // 256 TCBs (fewer if U is smaller), never started, revoked.
    let k = count.min(256);
    let mut made = 0;
    while made < k {
        let b = BATCH.min(k - made);
        ok(
            untyped_retype(ipc, u, ObjectType::Tcb, 0, root(n), made, b),
            "TCBs for the revoke",
        );
        made += b;
    }
    let wakes = H_WAKES.load(Relaxed);
    let ((), t2, _) = timed(|| ok(cnode_revoke(root(u)), "the revoke under a fast PIT"));
    let revoke_wakes = H_WAKES.load(Relaxed) - wakes;
    pit.periodic(PIT_1KHZ);
    println!(
        "redteam: sched: no livelock: with the PIT at divisor {PIT_FAST}, a reset of {} MiB took {} us across {reset_wakes} interrupts, and a revoke of {k} TCBs {} us across {revoke_wakes}",
        frames * 2,
        us(t),
        us(t2)
    );
}

// ---------------------------------------------------------------------------
// Attack 5: paging structures and long IPC
// ---------------------------------------------------------------------------

struct Paging {
    pml4: CPtr,
    pd: CPtr,
    pt: CPtr,
}

impl Paging {
    /// A PML4 of its own with 256 PDPTs mapped, a PD under the first with
    /// 512 PTs mapped, and 512 frames mapped in the first PT.
    fn make(ipc: Ipc, objects: &mut ObjectAlloc<'_>) -> Paging {
        let mut get = |ty, n| {
            objects
                .retype(ipc, ty, 0, n)
                .unwrap_or_else(|e| fail!("redteam: sched: {n} {ty:?}: {e}"))
        };
        // Untyped_Retype makes at most 256 at once; the slots run on.
        let pts = get(ObjectType::PageTable, 256);
        let frames = get(ObjectType::Frame4K, 256);
        if get(ObjectType::PageTable, 256) != frames + 256 {
            fail!("redteam: sched: the slots do not run on");
        }
        let frames2 = get(ObjectType::Frame4K, 256);
        let pml4 = get(ObjectType::Pml4, 1);
        let pdpts = get(ObjectType::Pdpt, 256);
        let pd = get(ObjectType::PageDirectory, 1);
        let pt = |i: u64| {
            if i < 256 {
                pts + i
            } else {
                frames + 256 + (i - 256)
            }
        };
        let frame = |i: u64| {
            if i < 256 {
                frames + i
            } else {
                frames2 + (i - 256)
            }
        };
        for i in 0..256 {
            ok(
                map_table(ipc, pdpts + i, Table::Pdpt, i << 39, pml4),
                "mapping a PDPT",
            );
        }
        ok(
            map_table(ipc, pd, Table::PageDirectory, 0, pml4),
            "mapping the PD",
        );
        for i in 0..512 {
            ok(
                map_table(ipc, pt(i), Table::PageTable, i << 21, pml4),
                "mapping a PT",
            );
        }
        // The frames fill the second PT, from 2 MiB: page 0 is refused.
        for i in 0..512 {
            ok(
                frame_map(
                    ipc,
                    frame(i),
                    (1 << 21) + (i << 12),
                    READ_WRITE,
                    WRITE_BACK,
                    pml4,
                ),
                "mapping a frame",
            );
        }
        Paging {
            pml4,
            pd,
            pt: pt(1),
        }
    }

    fn measure(&self, _ipc: Ipc) {
        let ((), t, gap) = timed(|| ok(cnode_delete(root(self.pt)), "deleting the PT"));
        report("deleting a PT with 512 frames mapped", t, gap);
        let ((), t, gap) = timed(|| ok(cnode_delete(root(self.pd)), "deleting the PD"));
        report("deleting a PD with 511 PTs mapped", t, gap);
        let ((), t, gap) = timed(|| ok(cnode_delete(root(self.pml4)), "deleting the PML4"));
        report("deleting a PML4 with 256 PDPTs mapped", t, gap);
    }
}

/// The 120-word server's endpoint.
static BIG_EP: AtomicU64 = AtomicU64::new(0);

extern "C" fn big_server(buffer: u64, _: u64, _: u64, _: u64) -> ! {
    let ipc = spawn::thread_ipc(buffer);
    let ep = BIG_EP.load(Relaxed);
    let words = [0x5A5A_u64; 120];
    recv(ep);
    loop {
        reply_recv(ep, &compose(Some(ipc), 0, &words, &[]));
    }
}

fn ipc_stretch(bi: &BootInfo, ipc: Ipc, objects: &mut ObjectAlloc<'_>) {
    let ep = objects
        .retype(ipc, ObjectType::Endpoint, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: sched: an endpoint: {e}"));
    BIG_EP.store(ep, Relaxed);
    let badged = objects
        .slots
        .alloc(3)
        .unwrap_or_else(|| fail!("redteam: sched: no slots"));
    for i in 0..3 {
        ok(
            cnode_mint(ipc, root(badged + i), root(ep), Rights::ALL, 0x100 + i),
            "minting",
        );
    }
    let s = objects
        .retype(ipc, ObjectType::Tcb, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: sched: a TCB: {e}"));
    let buffer = spawn::root_frame_buffer(bi, 1)
        .unwrap_or_else(|| fail!("redteam: sched: no IPC buffer for the server"));
    let t = Thread {
        tcb: s,
        fault_ep: 0,
        stack: STACKS[5],
        entry: big_server,
        args: [buffer.addr, 0, 0, 0],
    };
    ok(
        spawn::prepare_with(
            ipc,
            &t,
            spawn::Space {
                buffer: Some(buffer),
                ..spawn::Space::ROOT
            },
        ),
        "preparing the server",
    );
    ok(
        tcb_set_priority(ipc, s, CAP_INIT_TCB, ROOT_PRIO + 1),
        "its priority",
    );
    ok(tcb_resume(s), "starting the server");
    let words = [0xA5A5_u64; 120];
    let caps = [badged, badged + 1, badged + 2];
    let mut longest = 0;
    let rounds = 2000;
    let (_, total, gap) = timed(|| {
        for _ in 0..rounds {
            let t0 = rdtsc();
            let r = call(ep, &compose(Some(ipc), 1, &words, &caps));
            longest = longest.max(rdtsc() - t0);
            if r.info.length() != 120 {
                fail!(
                    "redteam: sched: the 120-word reply came back as {:?}",
                    r.info
                );
            }
        }
    });
    println!(
        "redteam: sched: {rounds} Calls of 120 words and 3 capabilities with 120-word replies: {} us each on average, the longest {} us; H's longest gap {} us",
        us(total) / rounds,
        us(longest),
        us(gap)
    );
    ok(tcb_suspend(s), "stopping the server");
}
