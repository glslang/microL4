# M10 brief 9: the scheduler

Break the priority rules: run a lower-priority thread while a higher one
is runnable, raise a priority past the ceiling an MCP sets, take more than
a fair share of time at one priority, or keep the kernel busy with
interrupts off long enough to matter. Measure what the design accepted
and promised to measure. Prove each break with a test. This brief is a
session of its own.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` ([Severity and
outcomes](../../threat-model.md#severity-and-outcomes), [How a finding is
proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept)),
ADRs 0013 and 0018, and in `docs/design.md` Scheduling (all of it, above
all "Priorities and MCP" and "Timer tick"), IPC ("Deletion and
cancellation", "Priorities"), the server priorities of User-level
drivers and console, Framebuffer, terminal and TUI, and Networking, and
the Open questions rows for brief 9; in `docs/abi.md`, Priorities and
time and the TCB priority invocations. Record `git log --oneline -1`.

## The guarantees

| ID | Guarantee, in short |
| --- | --- |
| A14 | No invocation sets a priority or MCP above the authority's MCP |
| K10 | Every lengthening operation has a preemption point but the cancel loops; every IPC call finishes in one entry |
| K14 | The scheduler's state is consistent at every exit |
| T1 | A lower-priority thread never runs while a higher-priority one is runnable |
| T2 | A thread at the highest runnable priority waits at most one slice per other thread at that priority, plus one tick |
| T3 | IPC never changes a priority or timeslice |
| T4 | The longest stretch with interrupts off is bounded by the preemption points, except the cancel loops, which the TCBs in existence bound |
| T5 | Every server's priority is at least its clients', and its MCP equals its priority |

Accepted, so not findings, but re-tested or measured here: R2 (the
cancel loops are not preemptible), R6 (whole-tick charging), R7 (no
priority inheritance; root's configuration must hold the ceiling), R21
(`vmbus`'s setup retries spin at priority 145).

## The attacker

Test threads holding TCB capabilities only to threads of their own, at
priorities and MCPs the test picks; an untyped to make more TCBs (a new
TCB starts at priority 0 with MCP 0, abi: Priorities and time); for
interrupt-driven attacks, the PIT through root as in `test=redteam-irq`.
A thread's authority over priorities is the highest MCP among the TCBs
it holds capabilities to (design, "Priorities and MCP"), so a thread
that receives another's TCB capability is the case to look for.

## What earlier passes did

- `core/src/sched/tests.rs`: the scheduler's proptest against a model,
  `equal_priorities_take_turns_one_tick_each`,
  `check_prio_bounds_by_the_authority_mcp`; `core/src/tcb/tests.rs`:
  `priority_setters_errors_in_order`.
- Every IPC host test checks after each step that no priority changed.
- `test=threads`: two threads at priority 100 interleave under
  preemption; the M5 Hyper-V check showed 16 preemptions each.
- `test=tui` prints the servers' priorities and their MCPs read back from
  a refused `TCB_SetPriority`'s `RangeError`; `test=net`'s `servers:` line
  the network's.
- No red-team pass has attacked the scheduler. STATUS.md: the two M6
  invariant rows that rest on the code's structure (the cancel loops have
  no preemption point; every IPC call finishes in one entry) are left to
  briefs 6 and 9; the scheduler state is a static that kernel code must
  reach through one `arch::Objects` at a time, which only review checks.

## Attacks to try first

1. **The MCP ceiling** (A14): `TCB_SetPriority`, `SetMCPriority` and
   `SetSchedParams` with the caller's own TCB as authority and values of
   MCP, MCP + 1, 255, 256 and `u64::MAX`; lower an MCP, then try to raise
   it back with the same authority; configure a new TCB up to the
   caller's MCP and no further; then look in the built system (`servers.rs`,
   `network.rs`, the slot tables) for any thread that holds, or could be
   sent, a TCB capability, which would make it an authority (brief 1's
   I1 probes answer the second).
2. **Whole-tick charging** (R6, T2): thread A, at priority p, finds the
   tick's phase from the TSC (a tight `rdtsc` loop shows the interrupt as
   a gap, and BootInfo's `tsc_hz` gives 10 ms) and yields, or blocks on a
   partner, just before each tick; thread B at p spins. Measure each
   one's share over two seconds on QEMU and on Hyper-V (the TCG numbers
   mean little; the shape does). R6 expects A to take nearly all; the
   report gives the numbers.
3. **Fairness with IPC partners** (T2, T3): a client and server at p
   that `Call` and `ReplyRecv` each other (the tie rule runs the partner
   at once), and a third thread C at p: C must get a slice in each round;
   then the same with `Yield` in a loop, and with a notification ping-pong.
4. **The cancel loops' worst case** (R2, T4): fill an endpoint's queue
   and delete its last capability, which cancels every waiter in one
   kernel entry with interrupts off. A thread needs no stack to block: set
   its registers with `TCB_WriteRegisters` to `rip` at a `syscall`
   instruction in root's text, `rdx` = `Send`, `rdi` = the endpoint, and
   resume it. QEMU's largest untyped, 64 MiB, holds 32,768 TCBs of 2 KiB
   (fewer once a radix-15 CNode for their capabilities is taken from
   RAM); Hyper-V's 512 MiB VM bounds it at 2^18. Time the deletion with
   the TSC, and how late a PIT
   interrupt is taken by a high-priority thread waiting on it; repeat for
   `CNode_CancelBadgedSends` and for a notification's waiters
   (`cancel_all_signals`). The design (IPC, "Deletion and cancellation")
   says this brief measures it and adds a dying-marker loop only if it
   matters: compare with the 10 ms slice and say whether it does.
5. **Other long stretches** (T4, K10): the longest gap between
   preemption points in a reset (4 KiB chunks; STATUS.md asks whether
   4 KiB is right on Hyper-V), in a revoke of a large tree, in deleting a
   PML4 with every lower entry mapped, and in IPC of 120 words and three
   capabilities; measure the PIT's latency under each. Brief 6's fuzzer
   prints the longest invocation per label; use it. The selftest kernel
   already times, at the calibrated TSC rate, the longest stretch between
   two polls of one operation and from its start to its first poll
   (`arch::poll_stats`, `reset_stretches`; `test=retype` prints them), so
   a kernel self-test can give these numbers without ring 3's entry and
   exit in them. Then the converse: with the PIT at its highest rate, or a
   level pin held high, show that each restart of a preemptible call does
   at least one unit of work before it polls, so no interrupt rate
   livelocks a reset, a revoke or a deletion that a thread above the
   interrupt's waiter keeps restarting.
6. **Priority inversion in the built system** (R7, T5): for every
   client and server pair, check root's constants (`servers.rs`:
   `UART_PRIORITY` 200, `CONSOLE_PRIORITY` 150, `TERM_PRIORITY` 125,
   `TUI_PRIORITY` 100, `CLIENT_PRIORITY` 100; `network.rs`:
   `VMBUS_PRIORITY` 145, `DRIVER_PRIORITY` 140, `NET_PRIORITY` 130) keep
   every server at or above its clients, including notifications a lower
   thread signals to a higher one and replies a higher one waits for.
7. **Availability within the rules** (T1): a hostile peer's flood keeps
   `virtio-net` (140) and `net` (130) busy, above `term` (125) and `tui`
   (100); `vmbus`'s setup retries spin up to about 20 s at 145 (R21).
   Neither breaks a rule; measure what they cost the threads below and
   record it, so the lead can decide whether root's priorities are right.
8. **The static scheduler** (K14): review that no kernel path holds two
   `arch::Objects` while it calls the scheduler, as STATUS.md asks to keep
   true.

## Where to attack from

- **Host first:** `core/src/sched/tests.rs` and its model for A14, T1 to
  T3; the IPC tests' priority check for T3.
- **Ring 3:** `test=redteam-sched`, `user/root/src/redteam/sched.rs`,
  `tests/qemu/redteam-sched.scenario` with `forbid: KERNEL PANIC`, for
  attacks 2 to 5, printing their measurements; a VHDX of it for the
  owner's Hyper-V run, since TCG's timings mean little (PLAN.md, Risks).

## Done when

- Every attack above has been tried, with the test that shows it held or
  the finding that broke it.
- Attacks 2, 4 and 5 have numbers on QEMU, and the report says whether
  the owner's Hyper-V run has given them there; for R2 it says whether a
  dying-marker loop is needed, with the reason.
- Each finding has its write-up `docs/redteam/m10-<name>.md` and its
  proof of concept.
- The report `docs/redteam/m10-brief-9.md` names the commit, the
  guarantees attacked, what held and by which test, the findings, the
  measurements, and what was left untried and why.

## After the run

Brief 9 ran at `13aac47` and found one medium finding, fixed; its report
is [`m10-brief-9.md`](../m10-brief-9.md). Its images wait for the owner's
Hyper-V run. Its notes on this brief:

- **Attack 2's "R6 expects A to take nearly all"**: yielding before each
  tick alone took 77 to 79% under TCG, against its peer's 18%. Nearly
  all comes with a higher thread's help: a thread that calls a server
  one priority up before each tick took 56 to 58%, and its peer 0.9 to
  1.5%, waiting up to a second, since the server's reply runs the caller
  ahead of its peer by the tie rule. T2's bound does not hold for that
  peer. The threat model's R6 and T2 now say so.
- **Attacks 4 and 5** look for long stretches in single operations. The
  one found was in every exit: every xtask kernel, the release kernel
  included, has debug assertions, and each exit's `sched::check_exit`
  walked every queued thread (T4, medium; fixed in `01537bc`,
  [`m10-exit-check-walk.md`](../m10-exit-check-walk.md)).
