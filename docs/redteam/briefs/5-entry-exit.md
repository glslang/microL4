# M10 brief 5: entry and exit

Break the boundary between ring 3 and ring 0: make `sysretq` or `iretq`
fault in ring 0 on a stack the user chose, enter the kernel with the
user's GS, push an NMI, `#DF` or `#DB` onto the wrong stack, run the
kernel with a flag the user set, or get past SMEP or SMAP. Prove each
break with a test. This brief is a session of its own; much of it is
settled only on a real CPU, so it ends with images for the owner's
Hyper-V machine.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` ([Severity and
outcomes](../../threat-model.md#severity-and-outcomes), [How a finding is
proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept)),
`docs/redteam/m5-movss-db.md` (the M5 finding, its fix and its Hyper-V
result), ADRs 0004, 0008 and 0015, and in `docs/design.md` Kernel
execution model, Privilege levels ("Rings and segments", "CPU features"),
Kernel entry and exit (all of it, above all "The non-canonical RCX
problem" and "NMI, double fault, machine check and debug"), Threads and
TCBs ("User register set and sanitising", "FS and GS base") and FP and
SIMD; in `docs/abi.md`, System-call entry and exit, User register set and
Fault replies. Record `git log --oneline -1`.

## The guarantees

| ID | Guarantee, in short |
| --- | --- |
| A15 | A fault reply sets only the registers its type names, through `sanitise` |
| A18 | Ring 3 cannot execute `in` or `out` |
| A23 | User threads cannot set debug registers; DR7 stays `0x400` |
| M1 | The kernel never dereferences a user virtual address; SMAP is on; no `stac` |
| M2 | User code runs only in ring 3, 64-bit, on the user selectors |
| M3 | WP, NXE, SMEP, SMAP and PGE are set before the first user instruction and never cleared |
| M20 | No thread observes another's x87 or SSE state |
| M22 | User FS and GS bases stay below 2^47; CR4.FSGSBASE is 0 |
| K1 | No user action makes the kernel take an exception in ring 0 |
| K2 | `sysretq` never runs with RCX at or above 2^47; no exit faults in ring 0; every installed register passes `sanitise` |
| K3 | User code runs with IF = 1, IOPL = 0, NT = 0; kernel code with IF = 0 outside `idle_loop` and DF = AC = TF = NT = 0; `sysenter`, compatibility mode and far transfers cannot enter ring 0 |
| K4 | `int n` from ring 3 reaches only #BP; vectors that cannot occur panic without misreading a frame |
| K5 | NMI, #DF, #MC and #DB run on their IST stacks and never read GS; GS is `PerCpu` wherever else ring 0 reads it; a ring-0 #DB returns only at `syscall_entry` or the #BP stub |
| K6 | A stack overflow ends in a #DF report; the kernel stack holds no state across entries |
| K7 | XRSTOR never faults in the kernel; the kernel executes no FP or SIMD instruction but the four |
| K8 | Every ring-3 exception ends in a fault message or the thread `Inactive` |

Accepted, so not findings: R1 (Meltdown; record the Hyper-V boot's line,
`cpu: meltdown: not vulnerable` at the M3 check), R8 (selector values
cross a switch; re-test that only the values do), R10 (a #DF stack
overflow's report may be cut short), R22 (no Spectre v2 mitigation).

## The attacker

A ring-3 thread with its own VSpace (so it can map a page anywhere in
the user range), a TCB capability to a second thread of its own (for
`TCB_WriteRegisters`, `CopyRegisters` and `SetTLSBase`), and a fault
handler that resumes it past each probe, as `test=redteam-exceptions`
does (`user/root/src/redteam.rs`, `redteam/probes.rs`).

## What earlier passes did

| Pass | What | Found |
| --- | --- | --- |
| M3 | `trap_*` scenarios, `df_stack`, `stack_overflow`, `nmi_stack`, `cpu_refuse` | |
| M5 | `test=ring3` (kernel self-test): RFLAGS and `IA32_GS_BASE` at every entry from ring 3, each entry's frame at its stack's top, exits by `sysretq` and `iretq` (one to RIP 0, one returning to 2^47), a `syscall` with TF set, #BP, #MF, #DB, #PF, #UD, #GP into its own hook; host tests of `exit_frame`, `sanitise` and `classify` with proptests | |
| M5 red team | `test=redteam-exceptions`: 80 probes (`int n` on every class of vector, `int1`, `sysenter`, `sysexitq`, `sysretq` in ring 3, privileged instructions, MSR, CR and DR access, `swapgs`, far returns and `iretq` to every GDT selector, IOPL by `popfq` and `iretq`, NT, kernel and non-canonical addresses, TF and AC across `syscall`, an x87 #MF pending across a switch, bad XSAVE headers, a non-canonical or kernel RSP at `syscall`, unknown numbers) | nothing |
| M5 red team | `test=redteam-movss`: `mov ss` with TF before `syscall`, `int3`, `int 0x80`, `int1` and `ud2` | one high finding, fixed: `docs/redteam/m5-movss-db.md` |
| M5 | `test=isolation`: two threads keep XMM0 to XMM15, ST0, ST1, MXCSR, FCW, FS and GS bases, twelve general registers, DF and AC across 160 ms of switches | |
| M5 Hyper-V check | `ring3`, `isolation`, `redteam-movss` on a real CPU: no ring-0 #DB at `syscall_entry`, the deferred step at the #BP stub returned from, `int 0x80` dropping the step, `int1` folding it | |

Left open by name (`STATUS.md`, `docs/design.md`):

- The design's K2 row names "M10 brief 5 scenario: `syscall` in the last
  mappable page, and WriteRegisters with a non-canonical RIP"; no test
  does the first.
- `int1` in ring 0 raises #UD on QEMU 8.2 TCG, not #DB; the design's
  `int1` claims need a real CPU.
- 11 of `redteam-exceptions`' `retfq` and `iretq` probes stop at a SMAP
  #PF (error code 1) on QEMU before the selector check; booting it on
  Hyper-V settles them. It has never run there.
- "No `sti` outside the idle loop" and the GS and IST rows rest partly on
  review.

## Attacks to try first

1. **`syscall` in the last mappable page** (K2): map a frame at
   `USER_TOP - 0x1000` = `0x7FFF_FFFF_E000` and put `syscall` in its last
   two bytes, so the return address is `USER_TOP`, canonical and
   unmapped. For `Yield`, a `Call` that fails, a `Recv` that returns at
   once and an unknown number, with TF set and clear: each must end in a
   VMFault in ring 3 at `0x7FFF_FFFF_F000` (or the fault of the call),
   never a ring-0 #GP. Also `int3` in the last byte, and an instruction
   that runs off the page end.
2. **Registers the kernel installs** (A15, K2, M22): `TCB_WriteRegisters`,
   `TCB_CopyRegisters`, `TCB_SetTLSBase` and each fault reply that sets
   registers (UnknownSyscall's 18 words, UserException's `rip`, `rsp`,
   `rflags`), with RIP, RSP and the bases at 2^47 - 1, 2^47, 2^48,
   `0xFFFF_8000_0000_0000` and `u64::MAX`, and RFLAGS with each bit set;
   read them back with `TCB_ReadRegisters` and resume. Every value must
   read back sanitised and leave by `iretq` without a ring-0 fault. Also
   A23: no invocation writes a debug register (read the TCB invocations'
   decoder); `mov` to and from DR6 and DR7 from ring 3 after a single
   step (the `mov dr7` probe exists) must fault.
3. **Deferred single steps before every entry** (K5): `redteam-movss`
   covers `mov ss` before five entries. Add `pop ss`, and `mov ss` before
   a faulting load (#PF), `int 0x30` (a device vector, #GP), `syscall` in
   the last page of attack 1, and `syscall` with a non-canonical RSP.
4. **The Hyper-V run** (K1, K4, K5): give the owner a VHDX of
   `redteam-exceptions` (and of your new probes), with a
   `tools/hyperv/README.md` row of the lines to record: it settles the 11
   SMAP probes, `int1` from ring 3 (#DB, by the SDM, from memory), and
   whether non-canonical accesses give #GP or #SS where QEMU gives #PF.
   Each probe's `Expect` already allows both outcomes where QEMU differs.
5. **GS and the IST stacks** (K5): a thread sets its GS base to a kernel
   address through every writer (sanitised to 0 at 2^47 and above); then
   takes, from ring 3, each exception class and a timer interrupt at
   every instruction of a loop that toggles TF, AC, DF and NT; a #DB from
   ring 3 whose frame stays on IST4 while the handler runs on the kernel
   stack (`test=ring3` checks one). Read the entry stubs
   (`kernel/src/arch/x86_64/entry.rs`, `trap.rs`) for every path that
   reads GS, and check each is keyed on the saved CS. Then the two
   windows: list every instruction that runs in ring 0 with the user's
   RSP or GS (`syscall_entry` up to its stack switch; `exit_sysret` from
   its RSP load, and both exits from their `swapgs`, to `sysretq` or
   `iretq`) and show that only an NMI, #MC or #DB can arrive there, each
   on its own IST stack. For each pair of NMI, #MC, #DB and #DF, say
   whether the second can arrive while the first's frame is live on its
   IST stack, the nested-NMI and IST-reuse bugs of other kernels, and
   what then (the design's answer: NMI and #MC never return, and a #DB
   from ring 3 leaves IST4 for the kernel stack).
6. **Flags in ring 0** (K3): the kernel has two `sti`, both in the
   `.text.idle` section (`trap.rs`'s `idle_loop` and, with `selftest`,
   `idle_loop_int`). Propose a source check like `stac`'s
   (`xtask/src/source.rs`) for any `sti` or `popf` elsewhere, and look for
   paths that restore a saved RFLAGS into ring 0 (`return_to_kernel`).
7. **SMEP and SMAP** (M1): find any kernel path that takes a pointer from
   a user register or a user-written word and dereferences it; the
   entry stubs save the frame into the TCB, `copy_into_frame` and the IPC
   buffer go through the direct map. Probes 74 to 76 give `syscall` a
   non-canonical and a kernel RSP and `int3` a kernel RSP; add an
   unmapped and an NX page as RSP, and a #PF taken with each. And M3's
   "never cleared": list every write of CR0, CR4 and EFER in
   `kernel/src/` and show none after boot clears WP, SMEP, SMAP, PGE or
   NXE (the PGE toggle of boot step 8 sets it again at once).
8. **FP state** (M20, K7): every XSAVE header a thread can leave with
   `xrstor` (probes 70 to 72 try a bad header and reserved MXCSR bits);
   AVX with XCR0 = `0x3`
   (#UD); `xgetbv` from ring 3 (reads XCR0, allowed); a fault reply or
   `WriteRegisters` never touching FP state; FP state across a thread
   deleted mid-switch (`redteam-selfdelete` checks XMM0 of the next TCB at
   that address).
9. **Selectors** (R8): thread A loads DS, ES, FS and GS with each
   user-loadable selector, thread B reads its own after a switch: only
   the values may cross, the bases stay B's. Loading a kernel or TSS
   selector faults (probes exist). Then the descriptor tricks: `lar`,
   `lsl`, `verr` and `verw` on every selector up to the GDT limit `0x37`
   and past it, and on LDT selectors (TI = 1; there is no LDT); the TSS
   descriptor's upper half (selector `0x30`) loaded as a data segment and
   as a far-return target. espfix (Linux's fix for an `iretq` to a 16-bit
   stack segment, which leaks RSP bits 16 to 31) needs a 16-bit SS and a
   32-bit or 16-bit code segment, and the ABI's GDT has neither: confirm
   that from the descriptors' bits. From memory, on AMD `sysretq` leaves
   SS's hidden attributes as ring 0 had them, which a 64-bit thread does
   not notice; record the owner's host's CPU vendor from the Hyper-V
   run.
10. **Recursion and the kernel stack** (K6): find any kernel path whose
    stack depth a user controls (the Zombie recursion is two levels; the
    derivation list is walked in loops). A depth-4095 chain (brief 1's)
    and a nested CNode deletion are the inputs to try.

## Where to attack from

- **Ring 3**, mostly: new probes in `user/root/src/redteam/probes.rs`
  (each a name and an `Expect`), or `test=redteam-entry` with
  `tests/qemu/redteam-entry.scenario` for attack 1's mapped last page.
  Every scenario `forbid: KERNEL PANIC`.
- **Host:** `l4core::entry` and `l4core::regs` hold `exit_frame`,
  `sanitise`, `classify` and the single-step rules, with proptests; add
  any case a probe finds there first.
- **Hyper-V:** CI images and README rows, as M5 built for
  `redteam-movss` (`.github/workflows/ci.yml`, "Build the M5 check
  images").

## Done when

- Every attack above has been tried, with the test that shows it held or
  the finding that broke it.
- The Hyper-V images exist in CI with their README rows; the report says
  which the owner has run and what they showed. The 11 SMAP probes and
  `int1` stay open in STATUS.md until then.
- Each finding has its write-up `docs/redteam/m10-<name>.md` and its
  proof of concept.
- The report `docs/redteam/m10-brief-5.md` names the commit, the
  guarantees attacked, what held and by which test, the findings, the R8
  re-test, and what was left untried and why.

## After the run

Brief 5 ran at `3fbe07d` and found nothing on QEMU; its report is
[`m10-brief-5.md`](../m10-brief-5.md). Its images wait for the owner's
Hyper-V run. Its notes on this brief:

- **Attack 1's "a `Call` that fails"** ends in a reply, not a fault: a
  `Call` of an empty slot returns `InvalidCapability` by `sysretq`, as
  `docs/abi.md` says. Only a `CPtr` that does not resolve gives a
  CapFault. The test has both.
- **Attack 3**: `pop ss` is invalid in 64-bit mode (`#UD`), so it defers
  nothing. A `syscall` with a non-canonical RSP after `mov ss` with TF is
  reachable only through an `iretq` in ring 3, which QEMU 8.2 stops at
  SMAP.
- **"The 11 SMAP probes"**: 12 of `redteam-exceptions`' probes stop at
  QEMU's SMAP `#PF`; the twelfth, 53 (`iretq` to kernel text), allows
  that outcome.
- **K2's "an RSP at or above 2^47 reads back as 0"** is what a thread sees
  after an exit and what every writer leaves. `TCB_ReadRegisters` of a
  thread blocked in a fault, and its fault message, give the raw RSP, as
  the abi's "reads return the stored values" says.
- **K3's "kernel code with DF = AC = 0"** holds from each stub's `clac;
  cld` on: a gate clears neither, so a stub's one or two pushes before
  them run with the thread's AC and DF, onto the kernel stack, with no
  effect. Its "user code runs with NT = 0" means after each exit: a
  thread can set NT with `popfq`. The threat model's K2 and K3 now say so.
- **Attack 6** asks for a source check of `sti` and `popf`; the run made
  them rules of the release kernel's disassembly check instead.
