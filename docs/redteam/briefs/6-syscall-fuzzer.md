# M10 brief 6: system-call arguments and the fuzzer

Build the fuzzer PLAN.md asks for, a ring-3 task that issues random
system calls and invocations with random registers, run it until the
kernel has taken a million invocations without a panic, and fix or
record everything it finds. A host-side fuzzer of the same surface comes
first, because it runs a million calls in seconds. This brief is a
session of its own; its design is below and binding unless the session
finds a reason, which its report gives.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` ([Severity and
outcomes](../../threat-model.md#severity-and-outcomes), [How a finding is
proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept),
above all "The fuzzer campaign needs one xtask command"), and in
`docs/design.md` Kernel entry and exit ("System-call dispatch"), Faults,
IPC ("Decoding a system call") and Debug ("Debug system calls"); in
`docs/abi.md`, System calls, Messages, Errors, Fault messages and the
Invocation label index. Read `core/src/invoke/redteam.rs` and
`core/src/ipc/redteam.rs`, the M4 and M6 red teams' host fuzzers, whose
generators this one grows from. Record `git log --oneline -1`.

## The guarantees

| ID | Guarantee, in short |
| --- | --- |
| K1 | No user action makes the kernel take an exception in ring 0 |
| K8 | Every ring-3 exception and failed lookup ends in a fault message or the thread `Inactive` |
| K9 | An unknown number raises `UnknownSyscall`; a preempted call restarts with its caller's arguments |
| K10 | Every lengthening operation has a preemption point but the cancel loops; every IPC call finishes in one entry; no argument blocks or panics the kernel |
| K14 | The scheduler's state is consistent at every exit |
| A4 | A lookup ends within 64 levels and never overflows or panics, for any `CPtr`, depth and guard |
| A9 | Send, Call and receive need their rights |
| A15 | A fault reply sets only its type's registers |
| A21 | Without `debug`, numbers 16 to 31 raise `UnknownSyscall` (the release seed issues 16, 17 and 18) |
| A22 | Debug system calls read no user memory (review of `dispatch::debug_call`; the fuzzer issues only 18 on a debug kernel) |
| M16 | Every slot address the kernel uses is a live slot |
| M18 | The kernel touches an IPC buffer only through its frame, with the right rights, 128 words at most |
| M19 | A receiver gets only the delivered words |

PLAN.md's done-when for M10: "the syscall fuzzer runs a million
invocations without a kernel panic".

## What earlier passes did

- `core/src/invoke/redteam.rs` (M4): random Untyped and CNode
  invocations through `l4core::invoke`, with boundary words, audited over
  all of fake memory after every attempt; `REDTEAM_SEEDS` runs more than
  the default 40 sequences. Found nothing.
- `core/src/ipc/redteam.rs` (M6): random IPC, CNode and TCB operations
  by six threads through the dispatch, with every IPC, notification,
  scheduler and slot invariant checked after every step. Found nothing.
- `model/tests/ipc_random.rs`: random system calls, exceptions and
  failed lookups against the IPC model.
- `test=redteam-exceptions` (M5): 80 hand-made ring-3 probes, unknown
  numbers among them.
- No fuzzer has driven the paging, IRQ, I/O port or Hypervisor
  invocations, random registers, or the real kernel's entry, exit,
  `arch::Objects` and preemption. Both fuzzers are skipped under Miri.

## The design

### Two fuzzers

1. **Host:** `core/src/syscall/redteam.rs`. Grow the M6 fuzzer's world
   (`crate::ipc::tests::World`, which `core/src/syscall/tests.rs` also
   drives through `l4core::syscall::handle_syscall`; its kernel,
   `l4core::testing::IpcTestKernel`, implements every trait
   `handle_syscall` takes) to every object type: paging structures and
   frames (the `vspace` testkit's `Space` has the paging model to borrow),
   IRQControl and handlers, IOPortControl and ports, a Hypervisor
   capability. Generate
   as below, with random registers, and after every step run the checks
   the M4 and M6 fuzzers run (`ipc::check`, `check_notifications`, the
   scheduler's `check_exit`, `cdt::check_slot` over every slot, the
   `vspace` link checks). Any panic in `l4core` is a kernel panic. A
   million steps should take minutes; `REDTEAM_SEEDS` scales it.
2. **Ring 3:** `test=redteam-fuzz`, `user/root/src/redteam/fuzz.rs`, on
   the real kernel: entry and exit, `arch::Objects`, paging's application
   and flushes, real preemption by the timer, and the hooks the host
   world fakes. Its generator lives in root's library (`root::fuzz`,
   `user/root/src/fuzz.rs` or a directory) so `cargo test -p root --lib`
   tests its distributions and its model of the CSpace. The two
   generators stay separate: two independent ones find different things.

### The ring-3 fuzzer's threads

| Thread | Priority | Where | Does |
| --- | --- | --- | --- |
| W, the watcher | 250 (root lowers itself from 255; its MCP stays 255) | root's own thread, CSpace and VSpace | sets up, receives F's faults on endpoint E with notification N bound to it, restarts F, ends epochs, prints progress, ends the run |
| F, the fuzzer | 200, MCP 150 | a VSpace of its own built from root's image as a server's is (`root::process::Plan`, `servers.rs`), at a fuzz entry; CSpace C, a radix-8 CNode with a 48-bit guard of 0, so `CPtr` `n << 8` is slot `n`, and the low 8 bits go on into a CNode that slot holds | issues the invocations |
| L, the idle detector | 1 | root's VSpace and CSpace, on one of `spawn::STACKS` | loops signalling N with badge 2; it runs only when nothing above it is runnable, which means F is blocked or has lowered itself |
| Arena threads | at most 150, F's MCP | VSpaces and CSpaces F builds from the arena | whatever F makes them do; they may run, fault and block |

- F's TCB, C, its VSpace and its pages come from root's own memory, not
  the arena, so nothing F does can destroy them; F's priority is above
  every arena thread's, W's above F's.
- **Recovery.** Every message W receives with F's badge (a fault, or a
  forged one: F holds a copy of its fault endpoint and can copy it to
  arena threads) is answered, and F goes on as cheaply as the fault type
  allows: an `UnknownSyscall` by a label-0 reply whose 18 words set `rip`
  past the `syscall` and one register F reads as "faulted"; a
  `UserException` by one that sets `rip`, `rsp` and `rflags`; a
  `CapFault` or `VMFault`, whose reply sets no register, by a reply that
  stops it (a non-zero label) and one `TCB_WriteRegisters` to the fuzz
  entry with a fresh stack and resume. About a quarter of the calls
  fault (the unknown numbers, most raw `CPtr`s, receives on capabilities
  that are not endpoints or notifications), so this path sets the rate.
  The full restart, `TCB_Suspend`, then `TCB_Configure` and
  `TCB_SetSchedParams` with F's own CSpace, VSpace, IPC buffer, fault
  endpoint, priority and MCP, the fixed slots of C put back, then
  `TCB_WriteRegisters` and resume, follows L's signal (F is not
  runnable), the watchdog below, and every fault in a self epoch, where F
  may have changed its own TCB. A forged message costs only time: its
  reply goes to the forger. F's own state (the generator's state, its
  counter, its model of C, and the call it is about to make, so that a
  restart marks that call's effect unknown) is in its data pages, so it
  continues the stream where it stopped.
- **A spinning arena thread** at F's MCP would starve L. Root runs the PIT
  at 100 Hz on GSI 2, as `test=redteam-irq` does
  (`user/root/src/redteam/irq.rs`); at each tick W compares F's counter,
  which it reads through a read-only mapping of F's state page, with the
  last; after 20 ticks without progress it ends the epoch early.
- **Epochs.** An epoch is 5,000 invocations (`fuzz.epoch=`). At each,
  W suspends F; revokes the epoch's untyped (every arena object dies, and
  every capability to one) and its own originals of everything else it
  put in C (C itself, F's fault endpoint and TCB, the IRQHandlers, the
  IOPort, the framebuffer untyped), so nothing F copied or moved
  survives into the next epoch; then checks what no panic would show:
  every slot of C is empty (a Move of a slot onto itself is
  `FailedLookup` for an empty one, as `test=captransfer` asks), the arena
  untyped retypes whole into one untyped of its own size (so no object
  of the epoch is left inside it), and the canary frames hold their
  pattern. A failed check is `TEST FAIL`. Then W rebuilds the starting
  set and restarts F. The revoke itself is part of the test.
- **Canaries.** W retypes a few frames from the arena's parent just
  before and just after the arena, fills them with a pattern and maps
  them in its own VSpace alone. A kernel write to memory F was not given
  (a stray clear, a write through a stale translation, a retype in the
  wrong place) breaks no assertion; only a check like this sees it.

### What F holds

At each epoch W puts in C, at fixed slots that F's model knows:

- C itself (slot 1) and F's fault endpoint copy;
- the arena: a 16 MiB child untyped of root's largest RAM untyped, split
  into the part W retypes the starting objects from and the rest, moved
  into C for F to retype;
- from the arena: two endpoints and two notifications, each with badged
  copies of reduced rights; a CNode of radix 4 with a 4-bit guard in a
  slot of C, so the low 8 bits of a `CPtr` reach its slots, holding
  copies; a CNode of radix 4 with a 60-bit guard, holding more; two TCBs
  configured with that last CNode as their CSpace, an arena PML4 with
  a PDPT, page directory and page table mapping two frames, an IPC buffer
  frame, priority 100 and a fault endpoint in their CSpace; an unmapped
  PML4, PDPT, page directory and page table; four 4 KiB frames and a
  2 MiB frame; a 64 KiB child untyped;
- from root, as copies W keeps the originals of: an IRQHandler from
  `GetMSI` (it programs nothing) and one from `GetIOAPIC` on GSI 5, an
  ISA line nothing on q35 drives (`redteam-irq`'s churn uses it); an IOPort over a
  range nothing decodes or harms (to choose and confirm: COM2's
  `0x2F8`-`0x2FF` if q35 under xtask has no second serial port); a child
  of the framebuffer's device untyped, if there is one, whose frames only
  draw pixels;
- in every fourth epoch, a copy of F's own TCB capability, so F can
  suspend, reconfigure, re-prioritise and rewrite itself. Those epochs
  may corrupt F's state page; W checks a magic word and a counter that
  only rises, and resets F's state from the seed if they are broken.

Never in C: IRQControl, IOPortControl, the Hypervisor capability, the
PIT's ports or handler, the exit port, ECAM or any device untyped but the
framebuffer's. With them F could end the run, kill W's timer, or move a
device's DMA, which would be a false failure, not a kernel bug.

### What F issues

Each invocation, from a SplitMix64 stream seeded by `fuzz.seed=<n>`:

1. **The number:** `Call` 55%, `Send` 8%, `NBSend` 8%, `NBRecv` 8%,
   `Recv` 4%, `ReplyRecv` 4%, `Reply` 4%, `Yield` 2%, and 7% a number
   that is no system call (0, 9 to 15, 19 to 31, 32, 2^63, `u64::MAX`).
   Never 16 (`DebugPutChar`) or 17 (`DebugHalt`), which a debug kernel
   would obey; 18 (`DebugDumpScheduler`) at most once an epoch. On the
   release kernel, 16, 17 and 18 join the numbers that are no system call
   (A21).
2. **The target:** 80% a slot F's model says holds a capability, 10% one
   it says is empty, 10% a raw `CPtr` from the boundary words (the M4
   fuzzer's `BOUNDARY`, plus 255, 256, guard patterns and `u64::MAX`).
3. **The label:** 85% from the target type's labels (abi, Invocation
   label index), 10% any label from `0x00` to `0x8F`, 5% a random label
   field.
4. **The words:** each argument 70% from its natural range (a slot index
   and depth F's model says name something; an object type and size for
   retype; rights words; per-type data words: badges, guards, Hypervisor
   narrowings; aligned and unaligned addresses in and around the user
   range; attributes; ports in and out of range; priorities around the
   MCP), 20% a boundary word, 10% random. Extra capabilities 0 to 3,
   named the same way; the `MessageInfo` length the label needs, give or
   take two, or 0, 120, 121 or 127. MR4 and up, and the IPC buffer's
   `caps_or_badges` and receive words, are written before the call.
5. **Mutation:** 25% of the time, instead, one of the last 64 invocations
   that returned `NoError`, with one word changed.
6. **The other registers:** `rax`, `rbx`, `rbp` and `r12` to `r14`
   random; 1% of calls with RSP set to a boundary word (saved and put back
   after), 1% with TF, AC, DF or NT set before the `syscall`.
7. **After it:** F checks what the ABI says the call left alone. After a
   kernel reply, the registers past its `length` keep the values F wrote,
   and its words are the error's detail words or the invocation's results
   in their ranges (anything else there, a kernel address above all,
   would be a leak no assertion catches); after `Send`, `NBSend` and `Reply`,
   `rdi`, `rsi` and MR0 to MR3 are as F left them (abi, "Registers for
   each system call"). A broken check is `TEST FAIL` with the invocation.
   Then F updates its model of C from what succeeded (retype and
   Copy fill slots, Move moves them, Delete and Revoke empty them, what it
   cannot know it marks unknown), counts the outcome by object type, label
   and error, and stores its counter and state.

### How it keeps finding new paths

The weights put most calls on valid capabilities with valid labels and
mostly valid words, so they get past decoding; the mutation of recent
successes walks out from calls that worked; the epochs change the shape
of the world (every fourth with F's own TCB; one where F holds the
original capability of C's second-level CNode, so it may Mutate its guard
under its own lookups; one where W builds a 4,090-deep chain of
copies, so installs meet the depth limit; one with the untyped nearly
full; one with arena threads queued on the endpoints, so deletions cancel
queues). W prints the outcome table at the end, and the run fails
(`TEST FAIL`) if any object type in the starting set never reached
`NoError`, or if fewer calls did than a floor the session sets from its
first runs: a generator that only produces `InvalidCapability` must not
pass as a clean run.

### Rate, counts and the million

From CI run 46247838269 (2026-11-29): a boot that does almost nothing
takes 1.4 to 1.5 s (`hello` 1.5 s); `pingpong` adds 3,048 timed round
trips, a third of them 120-word messages both sides check, and takes
1.9 s, so a round trip, two system calls and two switches, costs about
150 µs, and the design records 80 to 90 µs for the fastest one-word one
under TCG. Most fuzz calls are one system call that fails in decoding,
with no switch, perhaps 30 to 40 µs; faults add a round trip through W
and a resume, and retypes clear memory. **Estimate: 10,000 to 20,000
invocations a second, so a million takes 50 to 100 s**, more than one
60-second boot, whatever `timeout:` says. With a quarter of the calls
faulting (Recovery, above), each costing two or three times a round
trip, the lower end, or 5,000 a second, is likelier. So:

- `tests/qemu/redteam-fuzz.scenario`: `fuzz.seed=1 fuzz.count=20000`, a
  few seconds, in every `cargo xtask test`;
- `cargo xtask fuzz`, the one xtask change M10 needs (threat model, "The
  fuzzer campaign needs one xtask command"): seeds 1 to 10 at 100,000
  each by default, every boot well inside 60 s even at 5,000 a second;
- one seed on the release kernel (`cargo xtask fuzz --kernel release
  --seeds 11-11`), where W prints through `libsys::output::Polled` on its
  COM1 IOPort, as `watch` does, and ends through the exit port: that
  kernel has no debug calls and prints nothing. Like every kernel xtask
  builds, it is built in the dev profile, so its debug assertions
  (`check_exit`, `check_slot`) and overflow checks are still on;
- one seed in cargo's release profile (optimised, no debug assertions,
  wrapping arithmetic) on the release kernel, `cargo xtask fuzz --release
  --kernel release --seeds 12-12`: no scenario or CI image boots that
  build today, and code that
  is wrong only when optimised (an inline `asm!` with a clobber missing,
  undefined behaviour in `arch`) shows only there. If xtask's `--release`
  does not build a bootable image, the report says so.

Measure the real rate first: W prints invocations a second from the TSC
in every progress line. If it is far from the estimate, change the split,
not the limit.

### How "no kernel panic" is checked

- Every fuzz scenario has `forbid: KERNEL PANIC` and `forbid: TEST FAIL`,
  `exit: success`, and `expect:` lines for the start and the end line
  `redteam: fuzz: seed <s>: <n> invocations, ... no kernel panic` and
  `TEST PASS`. A debug kernel's panic prints `KERNEL PANIC` and exits with
  failure; a release kernel's prints nothing and exits with failure
  (`kernel/src/main.rs`'s `panic`); both fail the scenario.
- A hang (no interrupt, no progress) runs into the scenario's timeout;
  W's progress lines say where it stopped. A triple fault resets the
  machine, and xtask runs QEMU with `-no-reboot`, so QEMU exits with
  status 0 (from memory), not `isa-debug-exit`'s success, and the
  scenario fails rather than boot the test again.
- The scenarios run in the dev profile, so the kernel's `debug_assert!`s
  are on in both kernels: `sched::check_exit` at every exit
  (`kernel/src/arch/x86_64/thread.rs`), and `Objects::check_slot` on
  every slot address and `Objects::check` on every range it zeroes
  (`kernel/src/arch/x86_64/objects.rs`; debug assertions, not the
  `debug` feature); arithmetic overflow panics too. An assertion is a
  panic.
- What no panic shows: a kernel that writes memory it should not, leaks
  a word, or leaves a capability behind. The epoch-end checks, the
  canaries and F's after-call checks above look for those; `ipc::check`
  and `cdt::check_slot` over every slot run only in the host fuzzer,
  which is why it comes first.

### Replaying a failure

- W prints a checkpoint every 10,000 invocations: the count and the
  generator's state, so a log shows how far a run got.
- A checkpoint's generator state alone cannot resume a run: the next
  invocations also depend on F's model of its CSpace and the last 64
  successes it mutates, and the kernel's arena holds the objects,
  mappings and queues the earlier calls made, none of which a fresh boot
  has. So a replay reruns the whole prefix: `fuzz.seed=<s>
  fuzz.trace_from=<n>` boots with the failing run's seed, issues the
  first `n` invocations exactly as before with no tracing, and from the
  `n`th has F print each invocation's number and registers before it
  issues it (slow; take `n` a few thousand before the failure). At about
  5,000 a second, the prefix of a 100,000-invocation seed reruns in
  under 30 s. (Codex found the checkpoint-resume plan wrong on PR #11.)
- The stream of invocations is a function of the seed, but preemption,
  the PIT and the arena threads follow the clock, so a failure that
  depends on timing may take a few boots to come back; the panic line
  names the kernel's location either way.

### Also measured

W keeps, per label, the longest invocation by the TSC (one entry, with
interrupts off unless preempted), and prints the top ten at the end: the
input brief 9 needs for the longest unpreemptible stretch (T4).

### Optional: preemption on demand

The selftest kernel can already make the n-th preemption point from now
preempt with no interrupt pending (`arch::inject_preemption`, which the
kernel's own `test=retype` uses). A selftest-only command-line key, read
by kernel test code, that re-arms it at random (say `fuzz.kpreempt=<n>`)
would restart calls at points the 100 Hz timer seldom reaches (K9). It
is test code under `selftest` and changes no ABI; the session decides
whether it is worth building and says why in the report.

## Attacks this enables

- Every invocation of every object type with words around each check in
  the abi's error tables, in random order.
- Random registers into `syscall`, the rarely set flags among them.
- Self-invocations in the self epochs: a thread suspending, rewriting and
  re-prioritising itself mid-stream.
- Arena threads faulting into endpoints F receives on, so F handles their
  faults with random replies.
- An epoch-end revoke over whatever state the epoch left.

## Done when

- The host fuzzer covers every object type and runs a million steps in
  `cargo test` time with `REDTEAM_SEEDS`; its default run is short enough
  for CI.
- `test=redteam-fuzz`, its scenario and `cargo xtask fuzz` exist, with
  the epoch-end checks, the canaries and the after-call checks;
  `cargo xtask fuzz` has run its million, with the release seed and the
  release-profile seed, and no `KERNEL PANIC` or `TEST FAIL`, on the
  commit the report names; the rate is measured.
- Every crash, hang or broken guarantee either fuzzer found is a finding
  with a write-up and a minimal proof of concept (a host test where the
  logic allows), fixed or accepted.
- The report `docs/redteam/m10-brief-6.md` gives the commit, the
  campaign's numbers (invocations, rate, outcome table, longest calls),
  the findings, and what the fuzzers cannot reach (the Hypervisor
  invocations on QEMU, IRQControl and IOPortControl issues, which only
  the host fuzzer covers).

## After the run

Brief 6 ran at `f9cd8ab` and found nothing; its report is
[`m10-brief-6.md`](../m10-brief-6.md). Its notes on this brief:

- **The estimate of 10,000 to 20,000 invocations a second** holds only
  for cargo's release profile (22,893). The scenarios boot dev-profile
  builds, whose debug assertions and unoptimised user code gave 3,273 to
  4,032 a second on either kernel, two QEMUs at once. 100,000 a seed
  still fits a boot (about 30 s).
- **"`CPtr` `n << 8` is slot `n`"** holds only for a slot without a
  CNode: a CNode there takes the low 8 bits on. So C in slot 1 is
  reachable only as `0x101` through a guard-0 copy, which both fuzzers
  use.

Since then, brief 9's fix (`01537bc`) changed one statement of "How 'no
kernel panic' is checked": the whole `sched::check_exit` runs at every
exit in the selftest kernel only, and every kernel built with debug
assertions runs the constant-time `sched::check_exit_current`
([`m10-exit-check-walk.md`](../m10-exit-check-walk.md)).
