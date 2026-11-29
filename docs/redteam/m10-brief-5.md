# M10 red team, brief 5: entry and exit

**Brief:** [`briefs/5-entry-exit.md`](briefs/5-entry-exit.md). Run against
`3fbe07d` ("docs: M10 brief 3's report; the threat model names its
tests"), on QEMU 8.2.2 TCG and the host. The owner's Hyper-V runs are not
made yet ([Attack 4](#attack-4-the-hyper-v-run-k1-k4-k5)).

**Guarantees attacked:** A15, A18, A23, M1, M2, M3, M20, M22 and K1 to K8
([threat model](../threat-model.md#assets-and-guarantees)); R1, R8, R10
and R22 re-tested or recorded.

**Findings:** none on QEMU. Every attack the brief lists held, and the
tests below stay in the default run as regression tests. What only a CPU
can show is in CI's `microl4-vhdx-m10-check` for the owner; a panic there
would be a finding, handled then.

**Scope:** `kernel/src/arch/x86_64/entry.rs` (the syscall MSRs,
`syscall_entry`, `compat_entry`, `exit_sysret`, `exit_iret`,
`kernel_trap_return`, `load_user_bases`, `set_fs_base`),
`kernel/src/arch/x86_64/trap.rs` (the stubs, `trap_common_entry`,
`trap_fatal_entry`, `trap_from_kernel`, `trap_from_user`,
`debug_from_user`, the idle loop), `gdt.rs` (GDT, TSS, IST stacks, DR7),
`fpu.rs`, the CR0, CR4 and EFER writes in `paging.rs` and `cpu.rs`;
`core/src/entry.rs` and `core/src/regs.rs` (`exit_frame`, `sanitise`,
`classify`, the single-step rules, the fault replies), and the TCB
register invocations in `core/src/tcb/invocation.rs`.

**New tests:**

- `test=redteam-entry` (`user/root/src/redteam/entry.rs`,
  `tests/qemu/redteam-entry.scenario`, 8.7 s): six parts, below. The
  scenario forbids `KERNEL PANIC`, `TEST FAIL` and `WRONG`.
- The release kernel's disassembly check (`xtask/src/disasm.rs`) now fails
  on an `sti` outside `idle_loop`..`idle_loop_end`, and on any `popf` or
  `stac`; host test `sti_only_in_the_idle_loop_and_never_popf_or_stac`.
  The release kernel today: one `sti`, in the idle loop, no `popf`, no
  `stac`.
- `user/root/src/redteam.rs`: `run_probes`' loop is now `probe_loop`, with
  a check per probe set, so `redteam-entry`'s 24 probes reuse it;
  `redteam-exceptions` and `redteam-movss` pass unchanged.

## What held

### Attack 1: `syscall` in the last mappable page (K2)

The root task maps a frame, read-write and executable, at
`0x7FFF_FFFF_E000` in its own VSpace and puts each snippet at the page's
end, so a `syscall` in the last two bytes returns to `USER_TOP` =
`0x7FFF_FFFF_F000`, canonical and never mappable. 21 cases, each ending in
the prober's own fault in ring 3:

| Case | TF clear | TF set |
| --- | --- | --- |
| `Yield` | VMFault, fetch at `USER_TOP` | UserException 1 at `USER_TOP` (QEMU traps right after `sysretq`), then, restarted, VMFault at `USER_TOP` |
| `Call` that fails (CNode label `0x1F`, an error reply) | VMFault at `USER_TOP` | the same as `Yield` |
| `Call` of an empty slot (`InvalidCapability`, a reply, as `docs/abi.md`'s error table says) | VMFault at `USER_TOP` | the same |
| `Call` of a CPtr that does not resolve (`u64::MAX`) | CapFault at `0x7FFF_FFFF_EFFE` | the same |
| `Recv` of a signalled notification | VMFault at `USER_TOP` | the same as `Yield` |
| `NBRecv` of an idle endpoint | VMFault at `USER_TOP` | the same as `Yield` |
| number 99 | UnknownSyscall at `0x7FFF_FFFF_EFFE`, RCX `USER_TOP`; the 18-word reply with `rip` = `USER_TOP` gives VMFault at `USER_TOP` by `iretq` | the same; the reply's RFLAGS `0x302` loses TF |

And: `mov ss; syscall` with TF (QEMU: UserException 1 on the `syscall`,
in ring 3); `int3` in the last byte (UserException 3 with `ip` `USER_TOP`,
then VMFault there when restarted), with TF and after `mov ss` (QEMU:
UserException 1 on the `int3`); a REX.W prefix, half a `syscall`, and
half a `syscall` with TF in the last byte (VMFault at `USER_TOP`, `ip`
`0x7FFF_FFFF_EFFF`). Every return to `USER_TOP` is below 2^47, so
`exit_frame` may take `sysretq` for it (a `Yield` does: nothing writes its
registers), and the fault replies leave by `iretq`; no ring-0 `#GP`.

### Attack 2: registers the kernel installs (A15, K2, M22, A23)

At each of 2^47 - 1, 2^47, 2^48, `0xFFFF_8000_0000_0000`,
`0xFFFF_FFFF_8000_0000` and `u64::MAX`:

- `TCB_WriteRegisters` of all 20 words with RIP, RSP, FS and GS base at
  the value and RFLAGS all ones read back exactly the sanitised set (the
  value below 2^47, else 0; RFLAGS `0xED7`; the other 15 words as
  written), and resumed, the thread left by `iretq` to a fetch VMFault at
  the sanitised RIP (`0x7FFF_FFFF_FFFF` or 0) with RSP, both bases and
  RFLAGS sanitised. So the kernel wrote `IA32_FS_BASE` and
  `IA32_KERNEL_GS_BASE` with each and `iretq`ed with each, in ring 0,
  without a fault.
- The UnknownSyscall reply's 18 words and the UserException reply's three
  at the same values: the same outcome, every general register exactly as
  replied, RCX and R11 included.
- `TCB_SetTLSBase` on another thread reads back sanitised; on the caller
  (root), where the kernel writes `IA32_FS_BASE` at once (`set_fs_base`),
  none faulted.
- `TCB_CopyRegisters` from a thread blocked in an UnknownSyscall with RSP
  2^47, `0xFFFF_8000_0000_0000` or `0xFFFF_FFFF_FFFF_FFF8`: the copy reads
  RSP 0 and the source's RIP, and resumed, makes the same call with RSP 0.
  `TCB_ReadRegisters` of the source gives the raw RSP (the ABI's "reads
  return the stored values"); the fault message carries it too.
- RFLAGS with each of its 64 bits alone, written and resumed to a `ud2`:
  the thread ran with `(v & 0xCD5) | 0x202` every time, never IOPL, NT,
  TF, AC, RF or VM.

A23 by review: `Regs` has no debug-register field and no invocation names
one; the kernel's one debug-register write is `mov dr7, 0x400` in
`gdt::init`, boot step 3. From ring 3, `mov rax, dr6` right after a single
step, `mov rax, dr7` and `mov dr6, rax` are `#GP(0)` (probes 19 to 22).

### Attack 3: deferred single steps before every entry (K5)

Added to `redteam-movss`'s five, as `redteam-entry` probes: `pop ss` with
TF (`#UD`: `pop ss` is invalid in 64-bit mode, so it defers nothing); `mov
ss` with TF before a faulting load, `int 0x30` and `sysenter`; an `iretq`
in ring 3 that sets TF and RSP 2^47 and lands on `mov ss; syscall`
(`popfq` cannot leave RSP outside the lower half, so only `iretq` can set
both), and `mov ss; syscall` and `mov ss; int3` in the last page (attack
1). On QEMU each `mov ss` probe gets its `#DB` in ring 3 after `mov ss`,
and the `iretq` probe stops at QEMU's SMAP `#PF`. On a CPU the deferral is
real: these are the Hyper-V run's lines. By the M5 Hyper-V result
(`int 0x80` and `ud2` dropped the pending step), the `#PF`, `int 0x30` and
`sysenter` probes should end in their own fault; a `fatal trap` on another
stub would mean a CPU delivers the deferred `#DB` there.

### Attack 4: the Hyper-V run (K1, K4, K5)

CI's new artifact `microl4-vhdx-m10-check` (`.github/workflows/ci.yml`,
"Build the M10 check images", one step that later briefs add their tests
to) carries `redteam-exceptions`, `redteam-movss` and `redteam-entry`;
`tools/hyperv/README.md`, "At M10", has the download, the expectations and
what each log settles. **The owner has run none of them yet.** They
settle:

- `redteam-exceptions`: the 11 `retfq` and `iretq` probes QEMU stops at a
  SMAP `#PF` (37 to 43, 48 to 50 and 52; and 53, whose `iretq` to kernel
  text takes either), `int1` from ring 3 (`#DB` by the SDM, from memory;
  QEMU gives `#UD`), and non-canonical accesses (`#GP` or `#SS` where QEMU
  gives `#PF`).
- `redteam-entry`: the deferred steps of attack 3, the last page on a
  CPU, `xgetbv 1` and AVX, the descriptor table, about 25,000 ring-3
  `#DB`s on IST4 with every 128th iteration's `syscall` stepped (a ring-0
  `#DB` at `syscall_entry`, if the CPU traps there), and the CPU vendor.
- `redteam-movss`: that the M5 fix still holds on the M10 tree.

The 11 SMAP probes and `int1` stay open in STATUS.md until then.

### Attack 5: GS and the IST stacks (K5)

**Every writer of a GS base** sanitises (attack 2). The flags part then
puts both bases on a fake `PerCpu` in the thread's own memory (its own
address, a kernel stack top, a user RSP, then a pattern): if any ring-0
path read GS with the user's base loaded, SMAP would fault it in ring 0
and the kernel would panic. Over 3,020,000 iterations that toggle AC, DF
and NT in all eight combinations, under about a second of 100 Hz ticks,
then with TF in one word of 16 and 312 `#BP`, 78 `#UD`, 39 `#PF`, 156
stepped `Yield`s and 24,686 single steps, the area stayed untouched and
both bases were the thread's at the end.

**Every path that reads GS**, from the source: only `syscall_entry` and
`compat_entry` use a `gs:` operand, each after its own `swapgs`; Rust code
reaches `PerCpu` through its static. `trap_common_entry` runs `swapgs`
exactly when the saved CS has RPL 3, and no stub can misread CS: the stubs
push a zero error code exactly where the CPU pushes none; the vectors that
cannot occur arrive only as interrupts, with no error code (17, `#AC`,
needs CR0.AM, which `fpu::init` clears; 21, `#CP`, needs CR4.CET, which
nothing sets); and the local APIC refuses vectors 0 to 15 (from memory),
which hold `#DF` and 10 to 14, so no MSI reaches an error-code stub.
`trap_fatal_entry` (NMI, `#DF`, `#MC`) runs no `swapgs` and nothing after
it reads GS.

**The windows** in which ring 0 runs with the user's RSP or GS:

| Code | Instructions | User's |
| --- | --- | --- |
| `syscall_entry` | the instruction boundary before `swapgs` | RSP and GS |
| | `swapgs`, `mov gs:[user_rsp], rsp`, `mov rsp, gs:[stack_top]` | RSP |
| `exit_sysret` | `mov rsp, [rsp + rsp_slot]` (from it), `swapgs` | RSP |
| | `sysretq` | RSP and GS |
| `exit_iret` | `iretq` | GS |
| a stub entered from ring 3, before `trap_common_entry`'s `swapgs` | `push 0`, `push v`, `clac`, `cld`, `jmp`, `test`, `jz` | GS (RSP is RSP0 or the IST stack) |

In each, IF is 0 (`IA32_FMASK`, interrupt gates, the kernel), TF is 0
(cleared by `syscall` and by every gate) and DR7 is `0x400`, so no
interrupt, single step or breakpoint arrives; no instruction there can
fault (the stores go to `PerCpu` and the kernel stack, `sysretq` has RCX
below 2^47, `iretq` a frame `exit_frame` built). What remains is NMI and
`#MC`, each on its own IST stack and fatal, and the two `#DB`s the design
returns from: the one a `syscall` with TF may raise at `syscall_entry`'s
first instruction, and the one `mov ss; int3` defers onto the `#BP` stub's
first instruction. `compat_entry` is unreachable: the GDT has no 32-bit or
16-bit code segment (attack 9).

**IST pairs.** NMI (IST2), `#DF` (IST1) and `#MC` (IST3) never return, so
none of them nests over its own live frame: a second NMI stays blocked
because no `iretq` follows the first, a second `#MC` while MCIP is set
shuts the core down (hardware), and a `#DF` on IST1's own overflow is
R10. A `#DB` (IST4) can nest over a live IST4 frame only if a ring-0 `#DB`
arrives while one is live: the ring-0 `#DB`s at `syscall_entry` and on
the `#BP` stub are taken with no other `#DB` frame live (both are the
first ring-0 instruction of an entry from ring 3) and return at once; a
`#DB` from ring 3 leaves its frame on IST4 while `debug_from_user` runs on
the kernel stack, where TF is 0 and no breakpoint is armed, so nothing
raises another. Across vectors: NMI or `#MC` during a `#DB` handler is
fatal on its own stack and overwrites nothing; `#DB` during NMI, `#MC` or
`#DF` cannot be raised (TF 0, DR7 `0x400`); a single step pending at the
same boundary as an NMI is delivered first (SDM priority 4 before 5, from
memory), and the NMI then arrives on the `#DB` handler's first
instruction, on IST2, fatal. No pair reuses a live IST frame.

### Attack 6: flags in ring 0 (K3)

The kernel has two `sti`, both in `.text.idle`; the release kernel has
only `idle_loop`'s. The disassembly check now enforces it for the release
kernel, with no `popf` and no `stac` anywhere (above). `return_to_kernel`
is the one path that restores a saved RFLAGS into ring 0: its frames are
the ring-0 `#DB`s at `syscall_entry` (RFLAGS after `IA32_FMASK`: IF, TF,
DF, AC and NT clear) and on the `#BP` stub (after the `#BP` gate: IF, TF
and NT clear, but AC and DF the user's, since gates clear neither); the
stub's `push 0; push 3` then run with the user's AC and DF, pushing to the
kernel stack, before its `clac; cld`. The same is true of every stub
entered from ring 3: a gate clears IF, TF and NT but not AC or DF, so each
stub's one or two pushes run with the thread's AC and DF before its `clac;
cld`. Those pushes touch only the kernel stack, a supervisor page, and no
string instruction runs, so SMAP and DF change nothing there; the window
holds, but K3's "kernel code runs with DF = AC = 0" is true only from each
stub's `clac; cld` on.

### Attack 7: SMEP and SMAP (M1, M3)

**No user pointer is dereferenced**, by review: every access the kernel
makes outside its stacks, statics and device window goes through
`phys_to_virt` of a physical address taken from a capability or object
(`objects.rs`, `fpu.rs`'s XSAVE area); the entry stubs save the frame from
the kernel stack into the TCB; the IPC buffer is read through its frame's
direct-map address. Probes with RSP unmapped (`0x5000_0000_0000`) or in
read-only, no-execute data (`.rodata`): `int3` (UserException 3, RSP kept
as it was), `Yield` then `int3` (the same), a load from 0 and a `push`
(VMFault, not-present write `0x6`, protection write `0x7`).

**CR0, CR4 and EFER are never cleared after boot**, by review of every
writer in `kernel/src/`: CR0 once, in `fpu::init` (boot step 3), which
keeps WP and changes only EM, TS, AM, MP and NE; CR4 in `gdt::init` (MCE),
`fpu::init` (OSFXSR, OSXMMEXCPT, OSXSAVE on, FSGSBASE and PKE off),
`paging::init` (SMEP, SMAP, PGE and UMIP on, PCIDE and FSGSBASE off, then
the PGE toggle) and `unmap_rootimage` (boot step 8: PGE off and on again
at once, read-modify-write, so SMEP and SMAP stay); EFER once, in
`entry::init`, which ORs in SCE and keeps NXE. Nothing after boot writes
any of them; `paging.rs` asserts WP and NXE, which the loader sets.

### Attack 8: FP state (M20, K7)

`vaddps ymm0` and `vzeroupper` with XCR0 = 3: `#UD`. `xgetbv` with ECX 0
from ring 3 reads XCR0 = `0x0:0x3`; with ECX 1, no fault on QEMU (it
reports XINUSE), and the Hyper-V run records the CPU's. XMM7 survived
`TCB_WriteRegisters`, XMM5 a UserException reply and XMM6 an
UnknownSyscall reply. The kernel's FP instructions are the four of K7, in
`fpu.rs`; XRSTOR64 restores only images the kernel's XSAVE64 wrote, and
the bad headers and MXCSR bits a thread can try reach only its own
`xrstor` (`redteam-exceptions` 70 to 72). FP state across a thread deleted
mid-switch stays `redteam-selfdelete`'s.

### Attack 9: selectors and descriptors (R8)

**R8 re-tested:** thread A loaded DS, ES, FS and GS with each of the 12
selectors ring 3 may load (null with each RPL, user data `0x18` to `0x1B`,
readable user code `0x20` to `0x23`) and yielded to B, whose FS and GS
bases point at markers. In all 12 rounds B saw A's selector values, the
covert channel R8 accepts, and read its own markers through FS and GS:
only the values cross, never the bases.

**`lar`, `lsl`, `verr` and `verw`** on every selector from 0 to `0x4F`
(every RPL, TI = 1 for the absent LDT, the TSS's two halves at `0x28` and
`0x30`, past the limit `0x37`): exactly 8 visible, `0x18` to `0x1B` (access
rights `0x00C0_F300`: DPL 3 data, B = 1, limit `0xFFFF_FFFF`, readable and
writable) and `0x20` to `0x23` (`0x00A0_FB00`: DPL 3 code, L = 1, D = 0,
readable, not writable); none faulted. `mov ss, 0x23` is `#GP(0x20)`.

**espfix** needs a 16-bit stack segment and a 16-bit or 32-bit code
segment; the GDT (`l4core::trap`) has user data with B = 1 and only L = 1
code segments, and the LDT is null, so no `iretq` can reach compatibility
mode or a 16-bit SS, and the RSP-bits leak cannot occur.

**AMD `sysretq`** keeps SS's hidden attributes as ring 0 left them (from
memory), which only compatibility-mode code notices; there is none. The
test prints the CPU vendor for the owner's run; QEMU TCG's default model
reports `AuthenticAMD`.

### Attack 10: recursion and the kernel stack (K6)

No kernel function in the capability, CSpace, derivation, paging, IPC or
TCB code (`core/src/{cspace,cdt,cnode,vspace,ipc,tcb,invoke}.rs`) calls
itself; lookups and derivation walks are loops (brief 1 tests depth-4095
chains), and destruction recurses at most two levels through Zombies (M15,
brief 2). So no user controls the kernel's stack depth; an overflow of its
64 KiB, below a guard page, still ends in a `#DF` report (`stack_overflow`).

### Also: `int n` for every vector (K4)

`int n` for each n from 0 to 255, from a table of four-byte stubs: `#GP`
with error code `8n + 2` at the instruction for every n but 3, and `#BP`
past it for `int 3`. No vector's handler, the NMI, `#DF`, `#MC`, the
cannot-occur vectors and every device, IPI, timer and spurious vector
included, ran from ring 3.

## Accepted risks re-tested or recorded

- **R1 (Meltdown):** the M3 Hyper-V check recorded `cpu: meltdown: not
  vulnerable`; QEMU TCG prints `unknown`. The M10 run's line goes in its
  log.
- **R8:** re-tested above; only selector values cross.
- **R10:** unchanged; `df_stack` passes.
- **R22 (Spectre v2):** no mitigation, as recorded; nothing new.

## Left untried

- **The release kernel.** `redteam-entry` runs on the selftest kernel,
  whose entry and exit code is the release kernel's plus the
  `USER_ENTRY_HOOK` check and the exit counters; a release-kernel run
  needs root's console path (`fuzz.release=1` shows how) and was not
  built. The disassembly rule covers the release kernel.
- **A timer tick on every instruction.** Ticks land where they fall: the
  flags loop gives them about a second of loop to land in, and single
  steps cover every instruction of a stepped iteration, but no test forces
  an interrupt at each instruction of the loop.
- **A ring-3 `#DB` with RF or a data breakpoint**, and ICEBP with every
  prefix: DR7 is `0x400` and ring 3 cannot change it, so only TF, `int1`
  and `mov ss` reach `#DB`.
- **SMAP with `AC` in ring 0 beyond the `#BP` stub's two pushes:** found by
  review only (attack 6).

## What the brief and the threat model get wrong

- **The brief's "a `Call` that fails" may end in a fault:** a `Call` of an
  empty slot returns `InvalidCapability` by `sysretq`, as `docs/abi.md`
  says; only a CPtr that does not resolve gives a CapFault. Both are now
  cases.
- **`pop ss` is invalid in 64-bit mode** (`#UD`), so attack 3's `pop ss`
  defers nothing; and a `syscall` with a non-canonical RSP after `mov ss`
  with TF is reachable only through an `iretq` in ring 3, which QEMU 8.2
  stops at SMAP.
- **"11 SMAP probes":** 12 of `redteam-exceptions`' probes stop at QEMU's
  SMAP `#PF`; the twelfth, 53 (`iretq` to kernel text), allows it through
  `SmapVmOr`.
- **K2's "an RSP at or above 2^47 reads back as 0"** holds for what the
  thread sees after an exit and for every writer; `TCB_ReadRegisters` of a
  thread blocked in a fault, and its fault message, give the raw RSP the
  CPU saved, as the ABI says ("reads return the stored values"). The row
  could say so.
- **K3's "user code always runs with NT = 0"** means after each exit: a
  thread can set NT, AC, DF and TF itself with `popfq`, and the kernel
  clears NT at its next exit. And its "kernel code runs with DF = AC = 0"
  holds from each stub's `clac; cld` on: the one or two pushes before them
  run with the thread's AC and DF (attack 6), harmlessly.
- **`docs/design.md`'s invariant rows** (Kernel execution model, "no `sti`
  outside the idle loop (review, M10 brief 5)"; Kernel entry and exit,
  "M10 brief 5 scenario: `syscall` in the last mappable page"; the IST and
  GS rows' "M10 brief 5") can now name `redteam-entry` and the disassembly
  rule; this report leaves `docs/design.md` to the lead.
