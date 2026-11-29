# M10 red team: a kernel exit takes time bounded by the preemption points, whatever threads are runnable

**Guarantee:** T4, attacked by brief 9 (also K14's run-time check).

**Severity:** high. A ring-3 task with only an untyped of its own can
make every kernel exit, for every thread at every priority, as long as it
likes, so interrupts wait and every server slows; it gains no authority,
reads nothing and crashes nothing. The red team rated it medium, from its
8,192 threads; the fresh reviewer rated it high, since with 2^18 threads
an exit would take tens of milliseconds on hardware, longer than a 10 ms
tick, which comes close to the threat model's "hang it". Fixed either
way.

**Where:** `kernel/src/arch/x86_64/thread.rs`, `exit_to_scheduled`, which
ran `debug_assert_eq!(sched::check_exit(&k, QUEUE_LIMIT).err(), None)` at
every exit; `l4core::sched::check_exit`, which walks every queued thread.
`docs/design.md`, "Kernel execution model" (every operation a task can
lengthen has a preemption point, but the cancel loops) and "Scheduling"
(the invariants table); `docs/threat-model.md`, T4 and K14.

**Status:** fixed in commit `01537bc` on the M10 branch (`11afb92` on
brief 9's). Found by brief 9 at `13aac47`.

## What breaks

T4 bounds the longest stretch with interrupts off by the preemption
points, with the queue-cancel loops (R2) the only exception. Every xtask
kernel, the release kernel included, is a dev-profile build with debug
assertions on (`docs/threat-model.md`, "The fuzzer campaign"), and at
every kernel exit `exit_to_scheduled` ran `sched::check_exit`, which
follows every ready queue from head to tail to check its links, flags,
priorities and states. That is a stretch with interrupts off as long as
the number of runnable threads, at every exit, with no preemption point.

The attack needs no priority and no capability but an untyped: a new TCB
starts at priority 0 with MCP 0 (abi, "Priorities and time"), which is
all it needs. The task retypes N TCBs, configures each with its own
CSpace and VSpace, and resumes them on a loop that never blocks. At
priority 0 they almost never run, so they stay queued for ever; from then
on every system call, fault and interrupt of every thread ends with a walk
of N TCBs, 2 KiB apart, so roughly a cache miss each on hardware. With
2^18 TCBs (Hyper-V's 512 MiB) every exit, `uart`'s interrupt and `vmbus`'s
included, would take tens of milliseconds (from memory: a cache miss costs
about 100 ns).

## The test

`tests/qemu/redteam-sched-release.scenario` (`kernel: release`,
`test=redteam-sched sched.release=1 sched.tcbs=8192`,
`user/root/src/redteam/sched.rs`, `exit_cost`): 8,192 TCBs block as
senders on an endpoint in batches of 64, the endpoint's deletion releases
them all, and they spin below the root task at priority 0. The shortest
of 50 `Yield`s by the root task, alone at its priority, must stay within
20 times its time with none queued, plus 50 us. Before the fix, on QEMU
8.2 TCG:

```
redteam: sched: exit cost: the shortest Yield takes 15 us with no thread queued and 19015 us with 8192 runnable below the caller
TEST FAIL: redteam: sched: a kernel exit walks the threads runnable below the caller: 19015 us with 8192 queued, 15 us with none
```

The selftest kernel showed the same walk at its worst: once 8,192 threads
were runnable, the PIT-woken thread at 250 took three exits per interrupt
at 1 kHz, about 57 ms, and the root task at 100 never ran again before
the scenario's 60 seconds ran out.

**How sure:** certain for the mechanism and the QEMU numbers; the
hardware cost per TCB is an estimate from memory.

## Proposed fix

Keep the whole walk for debug kernels, which make no timing claim (ADR
0021, R11), and give every kernel a check of the same exit invariants
that takes constant time.

## The fix

`l4core::sched::check_exit_current` checks, in constant time, what
`check_exit` checks of the current thread and the bitmap: the action is
`ResumeCurrent`, the current thread is runnable and not queued, or idle
with the bitmap empty, `l1` agrees with `l2` being empty, and no queued
priority is above the current thread's. `exit_to_scheduled` runs it at
every exit under debug assertions, and the full `check_exit` only with
the `debug` feature (the selftest kernel). The host tests
`sched::redteam::the_constant_time_exit_check_catches_the_current_thread_s_faults`
and the setter proptest, which runs it after every exit, cover it. After
the fix the scenario passes:

```
redteam: sched: exit cost: the shortest Yield takes 20 us with no thread queued and 12 us with 8192 runnable below the caller
redteam: sched: the release kernel's exit does not grow with the runnable threads
```

K14's enforcement on the release kernel is now the constant-time part; the
queues' full check stays in the selftest kernel, the host proptests and
the fuzzers.
