//! M11's root-task tests (`test=smp-*`, `docs/design.md`, "Multi-core
//! (M11)"): the arithmetic and verdicts that need no kernel.
//!
//! - [`Ring`] and [`ring`]: `test=smp-parallel`'s token ring, and why one
//!   core cannot finish it before the scenario's timeout;
//! - [`CoreMap`]: which processor (local APIC ID, from `cpuid`) each core
//!   number turned out to be, learnt from threads pinned there;
//! - [`unmapped`] and [`remapped`]: `test=smp-shootdown`'s rule that no
//!   read started after an unmap returned reaches the old frame;
//! - [`Spot`], [`live`] and [`stopped`]: `test=smp-stall`'s registers of
//!   a thread read while it runs and once it is stopped;
//! - [`fpu_core`]: `test=smp-fpu`'s moves.

use core::fmt;

/// The rate of every core's timer: a time slice is one tick (`docs/abi.md`,
/// "Priorities and time").
pub const TICK_HZ: u64 = 100;

/// The tests need at least this many cores (`smp: 4`).
pub const MIN_CORES: u32 = 4;

// ---------------------------------------------------------------------------
// smp-parallel
// ---------------------------------------------------------------------------

/// A token passed round `threads` threads `laps` times. Step `s` is thread
/// `s % threads`'s: it waits until the shared word reads `s`, then writes
/// `s + 1`, and nothing enters the kernel meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ring {
    pub threads: u64,
    pub laps: u64,
}

impl Ring {
    /// Steps in all.
    pub const fn steps(&self) -> u64 {
        self.threads * self.laps
    }

    /// Whose step `s` is.
    pub const fn turn(&self, s: u64) -> u64 {
        s % self.threads
    }

    /// The least time one core needs for every step, in milliseconds. With
    /// no system call, a thread there stops spinning only when a tick
    /// preempts it, and the next step is another thread's, so each tick
    /// lets at most one step happen.
    pub const fn one_core_ms(&self) -> u64 {
        self.steps() * 1000 / TICK_HZ
    }

    /// The longest a run may take and still show the threads ran at once:
    /// a tenth of [`Ring::one_core_ms`].
    pub const fn limit_ms(&self) -> u64 {
        self.one_core_ms() / 10
    }
}

/// What a run of the ring left.
#[derive(Clone, Copy, Debug)]
pub struct RingRun<'a> {
    pub ring: Ring,
    /// The shared word at the end: the steps taken.
    pub token: u64,
    /// The steps each thread took.
    pub taken: &'a [u64],
    /// Each thread's processor before its first step and after its last.
    pub before: &'a [u32],
    pub after: &'a [u32],
    pub elapsed_ms: u64,
}

/// Why the ring fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingFailure {
    /// The token stopped at `step`, waiting for `thread`.
    Stopped { step: u64, thread: u64 },
    /// A thread took `taken` steps, not `want`.
    Taken {
        thread: usize,
        taken: u64,
        want: u64,
    },
    /// A thread ran on processor `before` first and `after` last.
    Moved {
        thread: usize,
        before: u32,
        after: u32,
    },
    /// Threads `a` and `b` ran on one processor.
    Shared { a: usize, b: usize, apic: u32 },
    /// The steps took `elapsed_ms`, more than `limit_ms`.
    Slow { elapsed_ms: u64, limit_ms: u64 },
}

impl fmt::Display for RingFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            RingFailure::Stopped { step, thread } => write!(
                f,
                "the token stopped at step {step}, thread {thread}'s turn: that thread did not run"
            ),
            RingFailure::Taken {
                thread,
                taken,
                want,
            } => write!(f, "thread {thread} took {taken} steps, not {want}"),
            RingFailure::Moved {
                thread,
                before,
                after,
            } => write!(
                f,
                "thread {thread} started on processor {before} and ended on {after}"
            ),
            RingFailure::Shared { a, b, apic } => {
                write!(f, "threads {a} and {b} both ran on processor {apic}")
            }
            RingFailure::Slow {
                elapsed_ms,
                limit_ms,
            } => write!(
                f,
                "the steps took {elapsed_ms} ms, more than the {limit_ms} ms that shows the threads ran at once"
            ),
        }
    }
}

/// The ring's verdict: every step taken, each thread its share, each on a
/// processor of its own that it never left, and faster than a tenth of
/// what one core could do.
pub fn ring(run: &RingRun<'_>) -> Result<(), RingFailure> {
    let r = run.ring;
    if run.token < r.steps() {
        return Err(RingFailure::Stopped {
            step: run.token,
            thread: r.turn(run.token),
        });
    }
    for (thread, &taken) in run.taken.iter().enumerate() {
        if taken != r.laps {
            return Err(RingFailure::Taken {
                thread,
                taken,
                want: r.laps,
            });
        }
    }
    for (thread, (&before, &after)) in run.before.iter().zip(run.after).enumerate() {
        if before != after {
            return Err(RingFailure::Moved {
                thread,
                before,
                after,
            });
        }
    }
    if let Err((a, b)) = distinct(run.before) {
        return Err(RingFailure::Shared {
            a,
            b,
            apic: run.before[a],
        });
    }
    if run.elapsed_ms > r.limit_ms() {
        return Err(RingFailure::Slow {
            elapsed_ms: run.elapsed_ms,
            limit_ms: r.limit_ms(),
        });
    }
    Ok(())
}

/// The first two entries of `ids` that are equal, if any.
pub fn distinct(ids: &[u32]) -> Result<(), (usize, usize)> {
    for (a, x) in ids.iter().enumerate() {
        if let Some(b) = ids[a + 1..].iter().position(|y| y == x) {
            return Err((a, a + 1 + b));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cores and processors
// ---------------------------------------------------------------------------

/// The most cores a map holds: the kernel's `MAX_CORES`.
pub const MAX_CORES: usize = 8;

/// Which processor each core number is, as threads pinned there saw it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoreMap {
    ids: [Option<u32>; MAX_CORES],
}

/// A processor seen where the map says it cannot be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapFailure {
    /// Core `core` was processor `was`, and now reads `now`.
    Changed { core: usize, was: u32, now: u32 },
    /// Processor `apic`, seen on core `core`, is already core `other`.
    Taken {
        core: usize,
        other: usize,
        apic: u32,
    },
    /// No such core.
    Range { core: usize },
}

impl fmt::Display for MapFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            MapFailure::Changed { core, was, now } => write!(
                f,
                "core {core} was processor {was}, but a thread pinned there now runs on processor {now}"
            ),
            MapFailure::Taken { core, other, apic } => write!(
                f,
                "a thread pinned to core {core} runs on processor {apic}, which is core {other}'s"
            ),
            MapFailure::Range { core } => write!(f, "core {core} is past the map"),
        }
    }
}

impl CoreMap {
    pub const fn new() -> CoreMap {
        CoreMap {
            ids: [None; MAX_CORES],
        }
    }

    /// The processor core `core` is, if known.
    pub fn get(&self, core: usize) -> Option<u32> {
        self.ids.get(core).copied().flatten()
    }

    /// Records that a thread on core `core` ran on processor `apic`: the
    /// first time, if no other core is that processor; after that, only
    /// if it is the same processor.
    pub fn learn(&mut self, core: usize, apic: u32) -> Result<(), MapFailure> {
        let Some(&known) = self.ids.get(core) else {
            return Err(MapFailure::Range { core });
        };
        match known {
            Some(was) if was != apic => Err(MapFailure::Changed {
                core,
                was,
                now: apic,
            }),
            Some(_) => Ok(()),
            None => {
                if let Some(other) = self.ids.iter().position(|&id| id == Some(apic)) {
                    return Err(MapFailure::Taken { core, other, apic });
                }
                self.ids[core] = Some(apic);
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// smp-shootdown
// ---------------------------------------------------------------------------

/// What a frame holds in round `round` while it is mapped at the page.
pub const fn value(round: u64) -> u64 {
    0x5EED_0000_0000_0000 | (round & 0xFFFF_FFFF)
}

/// What the root task writes into a frame once its unmap in round `round`
/// has returned: no read may ever find it.
pub const fn poison(round: u64) -> u64 {
    0xDEAD_0000_0000_0000 | (round & 0xFFFF_FFFF)
}

/// What a read found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// [`value`]`(round)`.
    Value(u64),
    /// [`poison`]`(round)`.
    Poison(u64),
    /// Anything else.
    Other(u64),
}

/// Tells what a read found.
pub const fn seen(word: u64) -> Seen {
    let round = word & 0xFFFF_FFFF;
    match word >> 32 {
        0x5EED_0000 => Seen::Value(round),
        0xDEAD_0000 => Seen::Poison(round),
        _ => Seen::Other(word),
    }
}

/// The reader numbers its reads from 0 and publishes, after each, how many
/// it has made. `snapshot` is that count, read once the unmap returned:
/// reads up to number `snapshot - 1` were done, number `snapshot` may have
/// been under way, and every later one started after the unmap returned,
/// so it must fault rather than finish. `reads` is the count once the
/// reader's fault arrived. Whether no read finished that should have
/// faulted.
pub const fn unmapped(snapshot: u64, reads: u64) -> bool {
    reads <= snapshot + 1
}

/// After an unmap returned with the reader's count at `snapshot`, the
/// last read that found the old frame's value is number `last_old`.
/// Whether it may have: only reads up to number `snapshot` may.
pub const fn remapped(snapshot: u64, last_old: u64) -> bool {
    last_old <= snapshot
}

// ---------------------------------------------------------------------------
// smp-stall
// ---------------------------------------------------------------------------

/// Where in its loop `test=smp-stall`'s spinner was stopped: the loop is
/// `inc r14` at its head, `mov [counter], r14` at the store, and a jump
/// back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spot {
    /// At the `inc` or the jump: `r14` is the counter.
    Head,
    /// At the store: `r14` is the counter plus one.
    Store,
}

/// Whether `r14`, read from a spinner that went on running, fits the
/// counter read before (`before`) and after (`after`) the read: the
/// registers were saved somewhere between the two.
pub const fn live(r14: u64, before: u64, after: u64) -> bool {
    before <= r14 && r14 <= after + 1
}

/// Whether `r14`, read from a spinner stopped at `spot`, fits the counter
/// that no longer moves.
pub const fn stopped(spot: Spot, r14: u64, counter: u64) -> bool {
    match spot {
        Spot::Head => r14 == counter,
        Spot::Store => r14 == counter.wrapping_add(1),
    }
}

// ---------------------------------------------------------------------------
// smp-fpu
// ---------------------------------------------------------------------------

/// The core worker `worker` runs on after its `k`th move (`k` 0 is where
/// it starts): cores 1 to `cores - 1` in turn, so every move changes its
/// core and none takes it to core 0, where the root task spins. Needs at
/// least 3 cores.
pub const fn fpu_core(worker: u64, k: u64, cores: u64) -> u64 {
    1 + (worker + k) % (cores - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RING: Ring = Ring {
        threads: 4,
        laps: 10_000,
    };

    #[test]
    fn one_core_could_not_finish_the_ring_in_a_minute() {
        assert_eq!(RING.steps(), 40_000);
        assert_eq!(RING.one_core_ms(), 400_000);
        assert!(RING.one_core_ms() > 60_000);
        assert_eq!(RING.limit_ms(), 40_000);
        assert_eq!((RING.turn(0), RING.turn(5), RING.turn(39_999)), (0, 1, 3));
    }

    fn run<'a>(token: u64, taken: &'a [u64], before: &'a [u32], after: &'a [u32]) -> RingRun<'a> {
        RingRun {
            ring: RING,
            token,
            taken,
            before,
            after,
            elapsed_ms: 900,
        }
    }

    #[test]
    fn the_ring_verdicts() {
        let taken = [10_000; 4];
        let ids = [0, 1, 2, 3];
        assert_eq!(ring(&run(40_000, &taken, &ids, &ids)), Ok(()));
        assert_eq!(
            ring(&run(17, &taken, &ids, &ids)),
            Err(RingFailure::Stopped {
                step: 17,
                thread: 1
            })
        );
        assert_eq!(
            ring(&run(40_000, &[10_000, 9_999, 10_000, 10_001], &ids, &ids)),
            Err(RingFailure::Taken {
                thread: 1,
                taken: 9_999,
                want: 10_000
            })
        );
        assert_eq!(
            ring(&run(40_000, &taken, &ids, &[0, 1, 5, 3])),
            Err(RingFailure::Moved {
                thread: 2,
                before: 2,
                after: 5
            })
        );
        assert_eq!(
            ring(&run(40_000, &taken, &[0, 1, 1, 3], &[0, 1, 1, 3])),
            Err(RingFailure::Shared {
                a: 1,
                b: 2,
                apic: 1
            })
        );
        let mut slow = run(40_000, &taken, &ids, &ids);
        slow.elapsed_ms = 40_001;
        assert_eq!(
            ring(&slow),
            Err(RingFailure::Slow {
                elapsed_ms: 40_001,
                limit_ms: 40_000
            })
        );
    }

    #[test]
    fn distinct_finds_the_first_pair() {
        assert_eq!(distinct(&[]), Ok(()));
        assert_eq!(distinct(&[3, 1, 2]), Ok(()));
        assert_eq!(distinct(&[3, 1, 2, 1, 3]), Err((0, 4)));
        assert_eq!(distinct(&[4, 1, 2, 2]), Err((2, 3)));
    }

    #[test]
    fn the_core_map_learns_each_core_once() {
        let mut m = CoreMap::new();
        assert_eq!(m.get(0), None);
        assert_eq!(m.learn(0, 0), Ok(()));
        assert_eq!(m.learn(2, 7), Ok(()));
        assert_eq!(m.learn(2, 7), Ok(()));
        assert_eq!(m.get(2), Some(7));
        assert_eq!(
            m.learn(2, 1),
            Err(MapFailure::Changed {
                core: 2,
                was: 7,
                now: 1
            })
        );
        assert_eq!(
            m.learn(1, 7),
            Err(MapFailure::Taken {
                core: 1,
                other: 2,
                apic: 7
            })
        );
        assert_eq!(m.learn(8, 9), Err(MapFailure::Range { core: 8 }));
        assert_eq!(m.get(8), None);
    }

    #[test]
    fn values_and_poison_are_told_apart() {
        assert_eq!(seen(value(0)), Seen::Value(0));
        assert_eq!(seen(value(201)), Seen::Value(201));
        assert_eq!(seen(poison(3)), Seen::Poison(3));
        assert_eq!(seen(0), Seen::Other(0));
        assert_eq!(
            seen(0x5EED_0001_0000_0000),
            Seen::Other(0x5EED_0001_0000_0000)
        );
        assert_ne!(value(5), poison(5));
    }

    #[test]
    fn reads_after_the_unmap_returned_must_fault() {
        // Count 10 when the unmap returned: read 10 may have been under
        // way, so a count of 11 at the fault is fine, 12 is not.
        assert!(unmapped(10, 10));
        assert!(unmapped(10, 11));
        assert!(!unmapped(10, 12));
        // Read 10 may have found the old frame; read 11 may not.
        assert!(remapped(10, 9));
        assert!(remapped(10, 10));
        assert!(!remapped(10, 11));
    }

    #[test]
    fn registers_fit_the_counter() {
        assert!(live(5, 5, 9));
        assert!(live(10, 5, 9));
        assert!(!live(4, 5, 9));
        assert!(!live(11, 5, 9));
        assert!(stopped(Spot::Head, 7, 7));
        assert!(!stopped(Spot::Head, 8, 7));
        assert!(stopped(Spot::Store, 8, 7));
        assert!(!stopped(Spot::Store, 7, 7));
    }

    #[test]
    fn every_fpu_move_changes_core_and_avoids_core_0() {
        for cores in [4, 5, 8] {
            for w in 0..4 {
                let mut seen = [false; 8];
                for k in 0..30 {
                    let (a, b) = (fpu_core(w, k, cores), fpu_core(w, k + 1, cores));
                    assert_ne!(a, b, "worker {w} move {k} on {cores} cores");
                    assert!((1..cores).contains(&a));
                    seen[a as usize] = true;
                }
                assert!(seen[1..cores as usize].iter().all(|&s| s));
            }
        }
        // Four workers start on cores 1, 2, 3 and 1.
        let start: [u64; 4] = core::array::from_fn(|w| fpu_core(w as u64, 0, 4));
        assert_eq!(start, [1, 2, 3, 1]);
    }
}
