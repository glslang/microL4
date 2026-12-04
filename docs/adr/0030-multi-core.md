# 0030: Multi-core under one big kernel lock, threads pinned to cores, every interrupt on core 0

Status: accepted, M11 (2026-12-04). Amends ADRs 0007, 0008, 0013, 0014,
0015, 0020 and 0025 where they say "one core".

## Context

Until M11, microL4 ran on the boot processor only. On QEMU with `-smp`, and
on a Hyper-V VM with more than one virtual processor, the other processors
stayed where the firmware parked them. Every design note and ADR justified
its unsynchronised state with "one core, interrupts off". The owner chose
multi-core, the first stretch goal, as M11: INIT-SIPI-SIPI start-up and one
big kernel lock, as seL4's SMP configuration has.

seL4 shows the pattern (`src/smp/lock.c`, `src/smp/ipi.c`,
`src/arch/x86/smp/ipi.c`, `src/arch/x86/kernel/smp_sys.c`). A CLH lock is
taken on every kernel entry. Each core has its own scheduler state, and
each TCB names its core (`tcbAffinity`). The lock holder sends remote calls
that another core serves while the holder waits: stall a thread, shoot
down translations, release the FPU, mask an IRQ. A reschedule IPI wakes a
core when its queue gets a thread that should run.

The rest of microL4 constrains the choice:

- Every root-task test, and the servers' ordering, uses priority as
  exclusion on one core (`spawn::let_others_run` and others).
- `vmbus` must run where the SynIC is set up.
- The ABI has no way to name a core.

## Decision

- **Cores.** The kernel starts the BSP and up to seven other enabled MADT
  processors whose xAPIC ID is below `0xFF`, one per APIC ID, so at most
  `MAX_CORES` = 8. It numbers them 0 (the BSP) to `cores - 1` and stays in
  xAPIC mode.
- **Start-up.** A new boot step 11 runs between steps 8 and 10. It uses a
  four-page trampoline in free memory below 1 MiB, with its own identity
  map and a copy of the kernel half. It first sends INIT to every other
  processor, which parks all of them in wait-for-SIPI, then two STARTUP
  IPIs to each AP it starts, one AP at a time. An AP that does not answer,
  or fails the CPU check, gets INIT again and no number. The trampoline is
  zeroed afterwards.
- **One ticket lock.** Every entry from ring 3 or the idle loop takes it
  before touching shared state, and the exit releases it after the last
  such access, just before the exit stub or `sti; hlt`. Preemption points
  also preempt when another core waits for it.
- **Remote calls**, issued only by the lock holder, one at a time, on IPI
  vector `0xF0`, and served by the target while it spins for the lock, or
  by the `0xF0` entry, which takes no lock unless its call stalled its own
  current thread:
  - `Flush`, a translation flush;
  - `Unload`, of a dying PML4;
  - `Stall(t)`, which leaves all of `t`'s state in its TCB: registers, FP
    state and FS/GS bases. It makes a `Running` thread whose system call or
    exception entry is waiting for the lock `Restart`, as seL4's
    `ipiStallCoreCallback` does, and sets that core's action to
    `ChooseNew`;
  - `Sint(action)`, to core 0 alone: a SINT write that `IRQControl_GetSint`
    or a SINT's last handler's deletion makes on another core.

  Every TCB invocation stalls each TCB it names first, as do suspend and
  finalisation. The holder saves `t`'s FP state and bases from its own
  registers too, when they hold them.
- **Per-core schedulers and affinity.** Each TCB has an affinity, the core
  that retyped it unless `TCB_SetAffinity` (label `0x2E`) moves it. There is
  no migration otherwise.
  - A thread woken for another core joins the tail of that core's queue.
  - If it outranks that core's current thread, or that core is idle, the
    holder sets that core's action to `ChooseNew` and sends it a reschedule
    IPI on vector `0xF1` before it releases the lock.
  - `TCB_SetAffinity` moves a thread onto another core by that rule, and
    onto the holder's own core by the local wake-up rule; the caller moved
    anywhere joins the tail and its core chooses anew.
  - `TCB_SetAffinity` out of range is `RangeError` 0 to `cores - 1`.
- **Translations.** Every flush goes to every other core with a user PML4
  loaded, and the holder waits for each to finish. A PML4's finalisation
  unloads it from every core that has it in CR3. PCID stays off.
- **Interrupts.** Every I/O APIC pin, MSI, the HPET's FSB route and the
  SynIC stay on core 0. `Hypervisor_Eom` and `Hypervisor_VpIndex` are
  `IllegalOperation` on any other core; SINT writes go to core 0 by
  remote call. Every AP masks LINT0 and LINT1, as the BSP does.
- **BootInfo.** The 32-bit field `cores` sits at offset 464, taken from
  `reserved0`, which shrinks to 44 bytes. The version stays 1: a kernel
  before M11 wrote 0 there, and every M11 kernel writes at least 1.
- **Panics and output.** A panic NMIs each other started core by its APIC
  ID, and they halt; a second panic halts at once. Kernel output lines take
  a lock of their own.

## Consequences

- With one core nothing changes in behaviour. The root task and everything
  it makes stay on core 0 unless moved, so the earlier tests and servers
  keep their one-core assumptions. Only threads moved with
  `TCB_SetAffinity` run in parallel.
- The IPC queue-cancel loops (R2) now make every other core that enters the
  kernel wait as well as delaying interrupts.
- Over-flushing every core with a user PML4 loaded costs refills. Naming
  the VSpace in `Flush` would avoid it later.
- Kernel memory grows by 116 KiB of stacks per possible core, a kernel
  stack and four IST stacks, each below a guard page (`kernel/linker.ld`
  asserts it): 928 KiB for eight.
- The threat model's "Out of scope: more than one core" becomes in scope.
  Briefs 2, 4 and 5 need a pass over the new code: stalls against revoke
  and delete, shootdown against retype, and the per-core stacks, GS and
  IST.
- New ABI: `TCB_SetAffinity`, BootInfo's `cores`, vectors `0xF0` and
  `0xF1`, and the two Hypervisor invocations refused off core 0.
