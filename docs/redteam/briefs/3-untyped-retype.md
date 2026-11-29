# M10 brief 3: untyped and retype

Break the memory allocator: make retype overlap a live object, step
outside its untyped, overflow its arithmetic, misalign an object, hand
out memory that is not zero, or turn device or kernel memory into
something it must never be. Prove each break with a test. This brief is
a session of its own.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` ([Severity and
outcomes](../../threat-model.md#severity-and-outcomes), [How a finding is
proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept)),
ADR 0010 (the watermark) and ADR 0024 (the framebuffer untyped), and in
`docs/design.md` Memory and retype (all of it), Boot ("What each physical
page becomes", "Untyped", "Initial CSpace and BootInfo") and ACPI and the
timer ("What user space gets, and kernel devices"); in `docs/abi.md`,
`Untyped_Retype`, its error table in check order, and Object types and
sizes. Record `git log --oneline -1`.

## The guarantees

| ID | Guarantee, in short |
| --- | --- |
| A7 | An untyped with children is never copied (`RevokeFirst`) |
| A20 | The root task never holds a capability to kernel memory, as a frame or an untyped |
| M8 | Kernel objects come only from RAM untyped inside the direct map; device untyped yields only Frames and device untyped and is never cleared |
| M12 | Retype never overlaps a live object, stays inside its untyped with no overflow, aligns every object; an untyped with children is never reset; RAM at or above the watermark is zero; a preempted reset is consistent |
| M13 | No untyped covers kernel memory, `[0, 1 MiB)`, firmware or bad memory, or the LAPIC, MSI window, I/O APIC and HPET pages; untyped are disjoint and aligned; the direct map's cache types and the untyped agree |
| K11 | The kernel allocates nothing after boot |

## The attacker

A test thread with a RAM untyped of its own (a child of root's largest,
so it can be revoked and reused), a destination CNode with a guard, and,
for M8, a device untyped (a child of BootInfo's framebuffer untyped,
whose frames only draw pixels). The root task's own BootInfo is the
attacker for A20 and M13: it holds every untyped there is, so if it
cannot reach kernel memory, nothing can.

## What earlier passes did

| Pass | What | Found |
| --- | --- | --- |
| M2 | `l4core::untyped` against `model/` on fake memory: extreme arguments, alignment, the watermark, reset steps, random preemption | |
| M4 red team | `core/src/invoke/redteam.rs`: `retype_registers_at_every_boundary`, `the_largest_untyped_at_the_top_of_physical_memory`, `moved_untyped_and_interrupted_resets`, and random calls audited over all of fake memory (live objects disjoint, zero above every watermark, every object a descendant of the untyped covering it) | nothing |
| M4 | `test=retype` (kernel self-test): revoke and retype give the same objects at the same addresses, and the second run's memory is zero; `test=bootinfo` checks every BootInfo descriptor against the kernel memory `arch` finds without the plan; boot proptests over generated machines (`random_machines`, `a_reserved_page_where_the_boot_region_would_go`, `more_untyped_than_bootinfo_holds`) | |
| M5 red team | `test=redteam-selfdelete`: a TCB retyped at a dead one's address starts with FS base 0 and XMM0 0 | nothing |
| M8 | ADR 0024's framebuffer untyped rejections and their host tests | |
| M9 | `libsys::objects::Carver` carves device frames at chosen addresses by splitting device untyped; `test=pci` uses it for ECAM and the BARs | |

## Attacks to try first

1. **Arithmetic at every boundary** (M12): for each object type,
   `size_bits` 0, 3, 4, 42, 43, 47, 48, 63, 64 and `u64::MAX` (Untyped
   takes 4 to 47, CNode a radix of 1 to 42, fixed-size types ignore it
   below 64); `num_objects` 0, 1, 255, 256, 257 and `u64::MAX`;
   `node_offset` at `2^radix - 1`, `2^radix` and where `node_offset +
   num_objects` wraps; an untyped of 16 bytes and one of 2^47. The
   errors must come in the abi's order, and nothing may change on an
   error.
2. **Alignment and the watermark** (M12): a small object, then a large
   one, so the start must be aligned up; a retype that exactly fills the
   untyped; one byte too many; an untyped smaller than the 4 KiB reset
   chunk.
3. **Copies of an untyped** (A7, M12): design, "Copies, revoke and
   reclaim": copying an untyped needs it to have no children, the copy
   keeps the source's watermark, and the source's watermark goes to its
   size. Copy, then retype from each; Move a copy (it carries its
   watermark); Mint one (the data is ignored); send one by IPC and retype
   on both sides; delete the copy while its objects live (they pass to the
   source, whose watermark covers them); revoke the source. At every step
   the live objects must stay disjoint.
4. **A reset preempted while another thread acts** (M12): start a retype
   of a 64 MiB untyped (its first retype clears it, in 4 KiB chunks with a
   preemption point after each), and at its preemption points let a
   higher-priority thread, woken by the PIT as `test=redteam-irq` runs it,
   move the untyped, copy it (it has no children), retype from the copy,
   revoke it, or retype a different type into it; or rewrite the
   retype's own arguments before the restart (the type, `size_bits`,
   `num_objects`, the destination CNode and `node_offset`, in its
   registers by `TCB_WriteRegisters` or in its IPC buffer from a second
   thread in its VSpace), so the call that restarts is not the one that
   was cut short. The restarted call resolves its pointer again and must
   never hand out memory that is not zero or that a live object holds.
5. **Device memory** (M8): every kernel object type from a device
   untyped (`InvalidArgument`), a child untyped from it (device, at every
   depth), Frames from it mapped write-back (refused) and write-combining
   (allowed); check that a device retype never writes the memory.
6. **Kernel memory from ring 3** (A20, M13): from BootInfo alone, check
   that no untyped covers the LAPIC page and the MSI window
   (`0xFEE0_0000`-`0xFEEF_FFFF`), the I/O APIC page (`0xFEC0_0000` on
   Hyper-V, read at the M3 check; the same on q35, from memory: BootInfo
   gives the I/O APICs' GSI ranges, not their addresses), the HPET's
   (`0xFED0_0000` on q35, from memory; Hyper-V has none), `[0, 1 MiB)` or
   another untyped; then try to carve a frame at each of those addresses with
   `Carver` and expect it to fail for want of an untyped. `test=bootinfo`
   checks this from the kernel's side; this is the attacker's side.
7. **No allocator** (K11): list both kernels' symbols (`llvm-objdump
   --syms` on `target/xtask/release-kernel/<profile>/kernel.elf` and the
   selftest kernel) and check there is no `__rust_alloc`, `__rdl_alloc`
   or global allocator; if there is none, the guarantee holds by
   construction, and the report says so.
8. **Stale state after reuse** (M12): retype each object type, use it
   (an endpoint with a queue, a notification with a word, a CNode full of
   capabilities, a PML4 with mappings, a TCB with registers and FP
   state), revoke the untyped, retype the same type and every other type
   at the same addresses, and look for anything left over.

## Where to attack from

- **Host first.** `core/src/invoke/redteam.rs` already audits all of
  fake memory after every attempt; add the copy sequences of attack 3 and
  a preemption hook that copies or moves the untyped mid-reset (attack
  4). These run under Miri in CI.
- **Ring 3:** `test=redteam-retype`, `user/root/src/redteam/retype.rs`,
  `tests/qemu/redteam-retype.scenario` with `forbid: KERNEL PANIC`, for
  the real reset's preemption, the device untyped and attack 6.

## Done when

- Every attack above has been tried, with the test that shows it held or
  the finding that broke it; K11 has its symbol check.
- Each finding has its write-up `docs/redteam/m10-<name>.md` and its
  proof of concept.
- The report `docs/redteam/m10-brief-3.md` names the commit, the
  guarantees attacked, what held and by which test, the findings, and
  what was left untried and why.

## After the run

Brief 3 ran at `f9cd8ab` and found nothing; its report is
[`m10-brief-3.md`](../m10-brief-3.md). Its notes on this brief:

- **Attack 1**: fixed-size types ignore `size_bits` at every value,
  `u64::MAX` included, as `docs/abi.md` says. "Below 64" is seL4's rule
  (design, Memory and retype, "Compared with seL4").
- **Attack 4**: a new child untyped starts with its watermark at 0, so its
  first retype clears nothing. Only an untyped that was filled and freed
  resets all of it, which is how the test prepares its 64 MiB untyped.
