# M10 red team, brief 6: system-call arguments and the fuzzer

**Brief:** [`briefs/6-syscall-fuzzer.md`](briefs/6-syscall-fuzzer.md), with
the lead's change of ced9a69 (replay by `fuzz.seed=<s>
fuzz.trace_from=<n>`, no `fuzz.from=`).

**Ran against:** `f9cd8ab` (threat model, briefs: the lead's decisions at
the start of M10). The campaign ran on this brief's commit before its
last edits, which clippy asked for and change no behaviour (a rename of
the generator's `Rng::next` and the forms of four loops); the full
`cargo xtask test`, `redteam-fuzz` included, ran on the commit itself.

**Result:** no finding, so no write-up, no fix and no ADR (`docs/abi.md`
is unchanged). Neither fuzzer made the kernel panic, assert,
hang, leak a word into a reply, leave a capability behind an epoch's
revokes, or write a canary, in a million host steps and a million ring-3
invocations on the selftest kernel, plus a seed on the release kernel and
one in cargo's release profile.

## What was built

### The host fuzzer: `core/src/syscall/redteam.rs`

A world that holds every object type (a 256-slot root CNode with a 48-bit
guard and a guard-0 copy of itself in slot 1, CNodes with 4- and 60-bit
guards, four endpoints and four notifications with badged and reduced
copies, six threads, one without an IPC buffer and one with a read-only
one, a mapped and an unmapped VSpace, 4 KiB and 2 MiB frames, a 64 KiB and
a 2 MiB untyped, IRQControl with q35's routes and a SynIC, an issued
IRQHandler, IOPortControl, an issued IOPort and a Hypervisor capability),
driven through `l4core::syscall::handle_syscall` as the kernel calls it,
with the scheduler run at every exit. Its kernel, `Fuzz`, is
`IpcTestKernel` with `arch::Objects`'s paging hooks (`paging::finalise`,
`paging::moved`, `init_pml4`) and zeroed new objects, since
`TestKernel::init_object`'s dirt would have broken retyped endpoints and
paging structures.

Each step is one system call by the brief's weights (Call 55%, Send,
NBSend and NBRecv 8% each, Recv, ReplyRecv and Reply 4% each, Yield 2%,
a number that is none 7%, with 16 to 18 among them on a kernel without
`debug`), or a ring-3 exception 3% of the time; 80% on a capability, the
target type's labels 85% of the time, each word 70% from its natural
range; a quarter of the calls replay one of the last 64 `NoError` calls
with one word changed; random `rax`, `rbx`, `rbp`, `r12` to `r14`, 1% a
boundary RSP and 1% TF, AC, DF or NT. Interrupt lines pulse, SINTs are
raised, preemption points fire at random (`preempt_in`), and a preempted
call is run again at once. A world lives 2,000 steps (the ring-3 epochs'
role).

After every step: `sched::check_exit`, `ipc::check`, `check_notifications`
and `irq::check` over every live thread, endpoint and notification;
`cdt::check_slot` on every slot reachable from the root (every CNode, TCB
and Zombie a capability names, the IRQ node, and slots found through
derivation links), and no link to an empty slot (M16); the paging links
L1 to L3, each structure mapped once, the leaf format and every PML4's
kernel half; the M6 fuzzer's reply-capability rules and, every 64 steps,
`is_final`; after a kernel's reply to a `Call`, an error code with its
detail count, words in range, MR0 to MR3 past the length and `rax`,
`rbx`, `rbp`, `r12` to `r14` and `rdx` untouched; after `Send`, `NBSend`
and `Reply`, `rdi`, `rsi` and MR0 to MR3 untouched; a preempted call's
registers unchanged when it restarts (K9); a fault reply setting only its
type's registers (A15); `UnknownSyscall` for 16 to 18 without `debug`
(A21). The default run is three seeds of 6,000 steps (about 2 s);
`REDTEAM_SEEDS=10` is the million (about 4 minutes). A world whose
threads are all gone ends its epoch early, and only the steps that ran
count toward a seed's budget; the run prints how many worlds ended so.
`a_short_random_run_under_miri` runs under Miri: six steps, which pass,
but take about 4 minutes there, most of it the world's 6 MiB of fake
memory; the lead may prefer to skip it under Miri in CI.

### The ring-3 fuzzer: `test=redteam-fuzz`

`user/root/src/redteam/fuzz.rs`, with its generator and CSpace model in
root's library (`root::fuzz`, `user/root/src/fuzz.rs`, host-tested:
weights, labels, determinism, the model, the reply check). Threads as the
brief has them: W (250) the watcher, F (200, MCP 150) in a VSpace built
from root's image as a server's (`servers::vspace`, now `pub(crate)`), L
(1) the idle detector, and two arena threads (100) in an arena VSpace
whose code pages are not executable, so they fault into an endpoint F
holds. F issues each call through a `global_asm!` stub that loads every
register, optionally RSP or RFLAGS bits (set by the instruction right
before `syscall`), and stores every register after. F's state (generator,
model, call in flight, the last 32 successes) is in its own data pages;
its counter, outcome table and longest calls on a page W maps read-only.
The PIT at 100 Hz on GSI 2 is W's watchdog.

Recovery is the brief's: an `UnknownSyscall` is answered with its 18
registers echoed and `rdi` set to a "faulted" word F checks for (which also
checks the fault message: F then requires `rsi`, MR0 to MR3, `rax`, `rbx`,
`rbp`, `r12` to `r14` and `rdx` back as it wrote them); a `UserException`
with `rip`, `rsp` and `rflags` (TF, AC, DF, NT cleared); anything else by
a label-1 reply and a restart at F's entry; L's signal and the watchdog
also restart F.

Epochs of 5,000 invocations: W suspends F, revokes the arena and its own
originals of C, F's fault endpoint, F's TCB, both IRQHandlers and the
IOPort; then checks that every slot of C is empty (a Move of each slot
onto itself must be `FailedLookup`), that the 16 MiB arena retypes whole
into one untyped of its size, that the canary frames (the last page before
the arena, carved by halving its neighbour twelve times, and the first
after it, both checked adjacent through `Frame_GetAddress`) hold their
pattern, and that F's state page keeps its magic word outside self
epochs. Every fourth epoch C holds F's own TCB. F checks after each call
that `rax`, `rbx`, `rbp`, `r12` to `r14` and `rdx` survived, that a user
RSP came back, that a kernel reply to a `Call` on what its model calls a
kernel object has an error code, the detail count and ranges that code
has and MR0 to MR3 past its length untouched, and that `Send`, `NBSend`
and `Reply` left `rdi`, `rsi` and MR0 to MR3 alone; a broken check is
`TEST FAIL` with the invocation. The run fails if any kind of the
starting set never reached `NoError` or fewer than a tenth of the
kernel's replies were `NoError` (the floor; the first runs gave about
three quarters).

Replay is the lead's: `fuzz.seed=<s> fuzz.trace_from=<n>` reruns the
first `n` invocations and has W print each later one before F issues it;
W's checkpoint lines every 10,000 invocations are progress markers only.

`tests/qemu/redteam-fuzz.scenario` (seed 1, 20,000 invocations, about 8 s)
runs in every `cargo xtask test`.

### `cargo xtask fuzz`

`cargo xtask fuzz [--seeds <a>-<b>] [--count <n>] [--kernel release]
[--release]` builds one scenario a seed from one template (`cmdline:
test=redteam-fuzz fuzz.seed=<s> fuzz.count=<n>`, plus `fuzz.release=1`
and `kernel: release` for the release kernel; the start and end lines;
`forbid: KERNEL PANIC`; `forbid: TEST FAIL`; `exit: success`), runs them
through `scenario::run_all` two at a time with logs in
`target/xtask/scenarios/fuzz-<seed>/`, and skips the host tests. Defaults:
seeds 1 to 10 at 100,000. `the_fuzz_scenarios_parse_with_their_checks`
tests the template.

## The campaign

All on QEMU 8.2.2 TCG, two boots at a time, on a 4-CPU machine shared
with two other briefs' builds.

| Run | Invocations | Kernel replies | `NoError` | Rate (a second) | Result |
| --- | --- | --- | --- | --- | --- |
| `cargo xtask fuzz` (seeds 1 to 10, selftest kernel, dev profile) | 1,000,000 | 303,359 | 225,353 | 3,273 to 4,032 | 10 passed, about 30 s each; no epoch ended by the watchdog |
| `cargo xtask fuzz --kernel release --seeds 11-11` (`fuzz.release=1`) | 100,000 | 31,226 | 23,274 | 3,719 | passed |
| `cargo xtask fuzz --release --kernel release --seeds 12-12` (cargo's release profile: bootable) | 100,000 | 30,684 | 23,124 | 22,893 | passed, 7 s |
| host, `REDTEAM_SEEDS=10` (`syscall::redteam`) | 1,000,000 steps | 316,907 | 213,056 | (4 minutes) | passed; no world ended early, so every step counted is one that ran |

Seed 1's outcome table, by the target's kind in F's model (columns:
`NoError`, error codes 1 to 10, faulted, no kernel reply):

```
          empty: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2238, 6051]
        unknown: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15598, 29728]
        Untyped: [118, 157, 0, 165, 174, 0, 32, 48, 58, 0, 22, 356, 326]
            TCB: [1316, 37, 22, 357, 96, 24, 0, 41, 0, 0, 0, 493, 376]
       Endpoint: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2030, 1391]
   Notification: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 555, 2262]
          CNode: [793, 0, 0, 434, 250, 0, 398, 70, 56, 0, 0, 540, 504]
          Frame: [7254, 152, 114, 1436, 0, 146, 1, 95, 0, 0, 0, 1459, 1360]
      PageTable: [3018, 45, 69, 340, 0, 0, 109, 34, 1, 0, 0, 502, 426]
  PageDirectory: [2627, 55, 61, 309, 0, 0, 94, 18, 4, 0, 0, 469, 372]
           PDPT: [2350, 33, 148, 281, 0, 0, 0, 22, 10, 0, 0, 444, 357]
           PML4: [6, 0, 8, 650, 0, 0, 0, 0, 0, 0, 0, 338, 287]
     IRQHandler: [4622, 0, 81, 437, 0, 0, 0, 9, 0, 0, 0, 528, 485]
         IOPort: [524, 86, 18, 220, 0, 0, 0, 18, 0, 0, 0, 185, 167]
```

(The PML4 row's 6 `NoError` are slots F's model still called PML4s after
an unseen Move or retype; a PML4 has no invocation.) About a quarter of
the calls fault, as the brief predicted.

Seed 1's longest `NoError` calls by label, F's TSC around the `syscall`
(so with any PIT tick and W's work inside): `Frame_Unmap` 8.96 ms,
`CNode_Revoke` 8.92 ms, `IRQHandler_Ack` 8.35 ms, `PageDirectory_Unmap`
6.71 ms, `PDPT_Unmap` 5.99 ms, `IRQHandler_SetNotification` 5.84 ms,
`PDPT_Map` 4.30 ms, `PageTable_Unmap` 3.86 ms, `IOPort_In32` 3.75 ms,
`Frame_GetAddress` 2.46 ms. Calls that do almost nothing (`Ack`,
`GetAddress`, `In32`) reach milliseconds, so these are preemptions, not
kernel work: an upper bound for brief 9's T4, which needs the kernel's
own measure.

## The guarantees attacked

| ID | Held | By |
| --- | --- | --- |
| K1 | yes | the campaign: no `KERNEL PANIC`, no triple fault (which would end the boot with QEMU's 0, not `isa-debug-exit`'s success), on both kernels and both profiles |
| K8 | yes | ring 3: every fault F raised came to W (an `UnknownSyscall`'s 19 words checked against F's registers); host: `ipc::check` after every exception and failed lookup |
| K9 | yes | host: every preempted call restarts with its `rdx`, `rdi`, `rsi` and MR0 to MR3; 16 to 18 raise `UnknownSyscall` without `debug`; ring 3: the release seed issues 16, 17 and 18 |
| K10 | yes | no hang in the campaign (the watchdog never had to end an epoch on seeds 1 to 12); host: no panic with every argument from boundary words |
| K14 | yes | host: `sched::check_exit` after every step; both kernels: `check_exit` at every exit (a debug assertion, on in every xtask build but `--release`) |
| A4 | yes | host and ring 3: random and boundary `CPtr`s, depths and guards (48- and 60-bit guards, a guard-0 self copy) |
| A9 | yes | host: `ipc::check` and the reply-capability rules over badged and reduced endpoint copies |
| A15 | yes | host: a reply to a waiting fault never set a register outside its type's |
| A21 | yes | host: 16 to 18 with `debug` off; ring 3: the release seed |
| A22 | review | `dispatch::debug_call` reads no user memory (`Outcome::Debug` carries only `rdi`'s byte or word); the fuzzer issues 18 at most once an epoch, never 16 or 17, on a debug kernel |
| M16 | yes | host: every link of every live slot names a live, non-empty slot; both kernels: `Objects::check_slot` on every slot address (a debug assertion) |
| M18 | yes | host: fake memory panics on any access outside it; ring 3: canaries, and no reply word outside its code's ranges |
| M19 | yes | ring 3: registers past a kernel reply's length are F's own; host: the same for every `Call` on a kernel object |

## What the fuzzers cannot reach, and what was left untried

- **The Hypervisor invocations on QEMU** (no capability), **IRQControl
  and IOPortControl issues** (never in C, by the brief's rule): only the
  host fuzzer covers them; it reached `NoError` on all three.
- **The framebuffer's child untyped** in C: not added (time); the host
  fuzzer's device-less world does not cover device untyped either; brief
  3 attacks retype from device untyped.
- **The epochs of shape the brief lists beyond the self epoch**: the one
  where F holds C's second-level CNode's original (F holds minted copies
  only), the 4,090-deep copy chain, the nearly full untyped and the one
  with arena threads queued on the endpoints were not built. Arena
  threads do fault into F's endpoints in every epoch, so deletions cancel
  queued senders there.
- **The optional preemption on demand** (`fuzz.kpreempt=`) was not built;
  the host fuzzer injects preemption at random points instead
  (`preempt_in`), which is where K9 is checked.
- **The longest calls** are F's view, TSC around its `syscall`, so they
  include any preemption by the PIT and W; they bound brief 9's T4 from
  above, they do not measure it.
- F's model loses track after faults and revokes (it marks slots unknown),
  so nearly half the calls (45% on seed 1) go to slots it cannot name; the mutations
  and the host fuzzer cover the valid paths those miss.

## What the brief or threat model gets wrong

- The brief estimated 10,000 to 20,000 invocations a second. The
  optimised build gives that (22,893), but every scenario boots
  dev-profile builds, whose debug assertions (`check_exit` and
  `check_slot` at every exit and slot) and unoptimised user code bring it
  to 3,300 to 4,000 on either kernel, two QEMUs at once. 100,000 a seed
  still fits a boot (about 30 s).
- "`CPtr` `n << 8` is slot `n`" holds only for a slot without a CNode: a
  CNode there takes the low 8 bits on, and C in slot 1 is reachable only
  as `0x101` with a guard-0 copy, which both fuzzers use.
