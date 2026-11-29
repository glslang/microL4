# M10 red team, brief 9: the scheduler

Brief: [`briefs/9-scheduler.md`](briefs/9-scheduler.md). Run against
`13aac47` (briefs 1, 3, 4, 5 and 6 landed), on QEMU 8.2 TCG and the host.
Commits: `f160f3f` (host tests), `2868dc2` (the ring-3 test and the
failing proof of concept), `11afb92` (the fix), and this report.

## Guarantees attacked

A14, K10, K14, T1 to T5; accepted risks R2, R6, R7 and R21 re-tested or
measured.

## Findings

| Finding | Severity | Proof | Fix | Regression test |
| --- | --- | --- | --- | --- |
| [Every kernel exit walked every runnable thread](m10-exit-check-walk.md) (T4, K14's check) | medium (high at 2^18 threads, by the fresh reviewer) | `redteam-sched-release`: a null `Yield` 15 us, then 19,015 us with 8,192 TCBs runnable at priority 0 (any thread with 16 MiB of untyped) | `11afb92`: the full `check_exit` walk only in debug kernels; every kernel runs `sched::check_exit_current`, constant time | the same scenario (12 to 18 us with 8,192 runnable); `sched::redteam::the_constant_time_exit_check_catches_the_current_thread_s_faults` |

## What held, and by which test

- **A14, the MCP ceiling (attack 1).** Host:
  `sched::redteam::the_mcp_ceiling_at_its_edges` (every setter, own and
  other authority, MCP, MCP + 1, 255, 256, `u64::MAX`; a lowered MCP
  stays lowered; SetSchedParams checks both values against the MCP before
  the call) and `no_setter_sequence_passes_the_attacker_s_ceiling` (512
  random sequences of setters, Resume, Suspend, ticks and yields by
  threads holding only each other's TCBs, against an ABI oracle; a
  mutant `value > mcp + 1` fails both). Ring 3: `redteam-sched`'s `MCP
  ceiling` line. In the built system no server holds a TCB capability or
  could be sent one: only `vmbus` receives with Grant, from `netvsc`,
  which holds none (brief 1's I1 probes, `redteam-caps-servers`).
- **K14 and T1.** The same proptest checks after every exit that every
  runnable thread but the current one is queued and none outranks it
  (stronger than `check_exit`, which cannot see an unqueued runnable
  thread). Review of attack 8: every `Objects::begin()` (`entry.rs`'s
  three seams, `irq.rs`'s two temporaries, `thread.rs`, boot and the
  self-tests) lives in a block that ends before the next begins, and no
  `Objects` method creates another; the scheduler is never reached
  through two at once.
- **T2 and T3 (attack 3).** Host (`sched::redteam::fairness`, a
  tick every 10 units through `handle_syscall`): a Call pair, a Yield loop
  and a notification ping-pong each leave a spinning peer a slice every
  round, within T2's bound; no IPC changed a slice or a priority. Ring 3
  (`redteam-sched`, 1 s each): the spinner beside the Call pair 48%,
  beside the Yield loop 97%, beside the ping-pong 93 to 97%, longest wait
  10 ms.
- **K10's converse (attack 5).** Host:
  `invoke::redteam::livelock::every_restart_makes_progress_when_every_poll_preempts`:
  with every poll preempting, each restart of a reset, a revoke and a
  CNode deletion changes memory first (a mutant polling before the
  revoke's delete fails it). Ring 3 (`redteam-sched-release`): with the
  PIT at about 100 kHz and H acknowledging each interrupt, a 16 MiB reset
  finished in 4.4 s across 11,571 interrupts and a revoke of 256 TCBs in
  2.6 s across 5,243.
- **T5 and R7 (attack 6), by review.** `uart` 200 > `console` 150 >
  `vmbus` 145 > `netvsc`/`virtio-net` 140 > `net` 130 > `term` 125 >
  `tui` and clients 100: every server is above each client it serves, and
  each MCP equals its priority (`the_priorities_and_clients`,
  `the_priorities_line`). Notifications run upward only from interrupts
  (uart's IRQ 4, the NIC's MSI, SINT 2) or from a driver to `net` (140 to
  130, below its signaller) and back (`net` signals its driver, above it:
  the driver runs at once); replies a higher thread waits for come from a
  server above it, but root at 255 waits for console's (the inversion the
  design accepts) and `watch` at 255 waits on F only.

## Measurements (QEMU 8.2 TCG; Hyper-V pending)

- **R6 (attack 2), 1 s at priority 50.** Two spinners: 48% and 49%. A
  thread that finds the tick from where its yields return and yields 2 ms
  before each: 77 to 79% against its peer's 18% (100 yields, every one
  let the peer run). One that calls a server at 51 2 ms before each tick,
  the server working until 2 ms past it: 56 to 58% to the caller, the
  peer **0.9 to 1.5%, waiting up to the whole second**: the server's reply
  runs the caller ahead of its peer by the tie rule, as in seL4. T2's bound
  does not hold for a thread a higher server keeps waking, which is R6 at
  its strongest; the threat model's "nearly all" should read "all, with a
  higher thread's help". Host twins: `r6_*` in `sched::redteam::fairness`.
- **R2, the cancel loops (attack 4), release kernel, 8,192 waiters**
  (`sched.tcbs=8192` keeps the scenario under 60 s; 32,768 on the selftest
  kernel took 12 s to queue): CancelBadgedSends of a badge none sent, a
  walk releasing none, 5.2 to 8.4 ms in the call (8.4 ms with 8,192 and
  25.7 ms with 32,768 on the selftest kernel); releasing all, 36 to 48 ms;
  deleting the endpoint's last capability, 25 to 30 ms; the
  notification's, 26 to 27 ms. H's longest gap equals the call each time:
  an interrupt waits the whole loop. That is 3 to 6 us a thread under
  TCG, so 2^18 threads would be about a second; on hardware an estimated
  20 to 100 ns a thread (a cache miss or two, from memory) gives 5 to
  25 ms for 2^18, one to three slices.
- **Other stretches (attack 5).** A revoke of the untyped under 8,192
  blocked TCBs: 0.45 to 0.52 s in all, H's longest gap 2.0 to 4.1 ms; the
  64 MiB reset 19 to 21 ms, gap 1.06 to 1.10 ms (4 KiB chunks hold under
  TCG); deleting a PT with 512 frames mapped 1.4 to 1.7 ms (gap 1.6 to
  2.2 ms), a PD with 511 PTs 0.5 to 0.8 ms, a PML4 with 256 PDPTs 0.3 to
  0.6 ms; 2,000 Calls of 120 words and three capabilities with 120-word
  replies 460 us on average, the longest 1.6 to 6.7 ms with H's gap 2.2 to
  6.9 ms (TCG's own pauses: the call is one kernel entry each way).
  Brief 6's fuzzer gives an upper bound per label (`m10-brief-6.md`).

## Is a dying-marker loop needed (R2)?

Not yet. Only a thread that holds the endpoint or notification, its
badged original with all four rights, or one whose last capability it
deletes, can start a loop, and only over the TCBs that untyped bought:
the loop's length is bought with memory, as seL4's is. On TCG 8,192
threads cost 25 to 48 ms, a few slices; on hardware the estimate for
2^18 is one to three slices. The owner's `redteam-sched-release` run on
Hyper-V, with every TCB the largest untyped holds, settles it: if a
release of all of them takes more than a slice there, the lead should
add the loop. A repeatable form remains: CancelBadgedSends of an unused
badge walks the whole queue and releases nobody, so a holder can repeat
the stretch at will (as in seL4); it is bounded the same way.

## Left untried, and why

- **Hyper-V numbers:** the images are in `microl4-vhdx-m10-check`
  (`redteam-sched` and, on the release kernel, `redteam-sched-release`
  with every TCB the largest untyped holds), with rows in
  `tools/hyperv/README.md`. They settle R6 on a real tick, R2's worst case
  and the dying-marker question, and the 4 KiB reset chunk on Hyper-V
  (STATUS.md). If Hyper-V's Generation 2 VM has no PIT, H never wakes
  and only the call times count.
- **Attack 7 (`virtio-net` and `net` under a flood, `vmbus`'s 20 s of
  retries, R21):** not measured; they are within the rules (T1), and
  R21's spin runs at 145 during setup only, so nothing below it runs for
  up to 20 s, as STATUS.md records.
- **A kernel self-test of the stretches** (`poll_stats` without ring 3's
  entry and exit): not built; H's gap gives the same shape from ring 3.
- **Revoke of a deep tree and level pins held high:** the revoke measured
  is wide (8,192 children); deep trees and a level pin under storm are
  covered by the host's livelock test only.
- **Full `cargo xtask test`:** run were the host tests touched
  (`sched::`, `invoke::redteam::livelock`, Miri on `sched::redteam`),
  `cargo xtask clippy` on 1.97 and 1.100, `cargo fmt`, and the two new
  scenarios; the other scenarios were not rerun.
