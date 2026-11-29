# M10 brief 4: address spaces

Break the paging rules: map memory the kernel owns, alias a paging
structure as a frame, keep using a page table after it is unmapped,
widen a mapping's rights, or keep a stale translation after unmap.
Prove each break with a test. This brief is a session of its own.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` ([Severity and
outcomes](../../threat-model.md#severity-and-outcomes), [How a finding is
proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept)),
ADR 0005 (back-references), and in `docs/design.md` Address spaces (all
of it: "Back-references instead of ASIDs", "Mapping", "Deletion", "TLB
maintenance") and the hardware facts H4 to H6 and H13 (Privilege levels,
the table of hardware facts); in
`docs/abi.md`, Address spaces. Record `git log --oneline -1`.

## The guarantees

| ID | Guarantee, in short |
| --- | --- |
| A7 | PDPT, PageDirectory and PageTable capabilities are never derived; a derived Frame starts unmapped |
| M2 | Every upper-half translation is supervisor-only and no user translation is global; every PML4's entries 256 to 511 equal the kernel's |
| M4 | No kernel text or read-only data is writable, no kernel data executable; `.rootimage` leaves the kernel window once untyped covers it |
| M5 | Every frame mapping lies in `[USER_MIN, USER_TOP)`; no PML4 entry above 255 is written |
| M6 | A mapping's rights never exceed its capability's; every user leaf has U/S = 1 and G = 0 |
| M7 | No page is mapped both cacheable and uncacheable |
| M9 | The back-references keep L1 to L3; every use checks the link both ways and panics rather than writing; a present entry names a live object of the right kind; mappings form trees; a frame capability maps one page |
| M10 | Every change to a present entry is flushed before the next user instruction; the TLB holds translations only for CR3's PML4; CR3 holds a live PML4 or the kernel's; a thread without a valid VSpace runs no user code |
| M11 | Every relocation of a mapped capability calls `moved` before the next preemption point |
| I2 | No page is writable in two VSpaces but the frame queues' frame; only term's VSpace maps the framebuffer |

Also open in STATUS.md, for this brief: "`Kernel::finalise` gets no
slot": a paging capability's slot is found through its back-reference
and checked to hold exactly that capability, slightly weaker than the
design's two-way check.

## The attacker

A test thread with a PML4 of its own and PDPTs, page directories, page
tables and 4 KiB and 2 MiB frames retyped from its own untyped; a second
thread in the same VSpace, so no CR3 write falls between one thread's
unmap and the other's access (the trick `test=redteam-tlb` uses); a
device untyped from the framebuffer for the cache types.

## What earlier passes did

| Pass | What | Found |
| --- | --- | --- |
| M3 | the `paging` scenario and the table builder's host tests over each alias | |
| M5 | `core/src/vspace/model_tests.rs`: the proptest with a model of the mappings and a TLB model, through preempted revokes and Zombie swaps of mapped capabilities; `core/src/vspace/paging_tests.rs`: seven tests that break a link and expect the panic, `the_tlb_model_catches_a_missing_flush` | |
| M5 | `test=vspace` (kernel self-test: the highest page, the hole, a remap, a mapped page table deleted, the loaded PML4's last capability deleted), `test=tlb`, `test=rootimage` | |
| M5 red team | `test=redteam-tlb`: after each of `Frame_Unmap`, `Frame_Remap` to read-only, `CNode_Delete` and `CNode_Revoke` of the frame, `PageTable_Unmap`, `PageDirectory_Unmap`, `PDPT_Unmap`, deleting the page table, and a revoke and reuse of its untyped, a thread in the same VSpace faults; 4 KiB and 2 MiB; `Frame_Map` refused at `USER_TOP`, 2^47, page 0 and the kernel half | nothing |
| M5 Hyper-V check | `tlb` on a real TLB: every phase faulted | |
| M8 | `test=tui`'s probes: a second `Frame_Map` of each framebuffer frame refused as mapped | |

QEMU's TCG has no TLB to go stale (PLAN.md, Risks: "TCG hides missing
TLB flushes"), so every ring-3 TLB test passes there whatever the kernel
does. `redteam-tlb` has never run on Hyper-V.

## Attacks to try first

1. **`redteam-tlb` on a real TLB** (M10): add it to CI's Hyper-V images
   (as `microl4-vhdx-m5-check` built `tlb`) and a row to
   `tools/hyperv/README.md`, so the owner boots it. The 2 MiB cases test
   H5 (`invlpg` drops a large page's entry), which no CPU has checked.
2. **Stale paging-structure caches** (M10): map a page through a page
   table and touch it, so the walk is cached; `PageTable_Unmap` (or unmap
   its directory); revoke the table's untyped and retype a Frame at the
   table's address; fill it with a pattern; then, from the same VSpace
   with no CR3 write between, touch the old address. It must fault, and
   the pattern must be unchanged: a walk through a stale cached table
   would set accessed and dirty bits in what is now a frame (design, "TLB
   maintenance"). On QEMU this cannot fail; it needs the Hyper-V image.
   In the same image, **global entries** (M2, M6): map a page at X in
   VSpace A and touch it, then run a thread of VSpace B, which maps
   nothing at X, and touch X: it must fault. A user leaf with G = 1 would
   survive the CR3 write at the switch, so this is the ring-3 check of
   "no user translation is global". There is one core, so no TLB
   shootdown to race (threat model, "Out of scope").
3. **Tables still in use** (M9): unmap a page table that still holds
   mapped frames (it keeps its entries and is unreachable; Map refuses it
   until its own Unmap empties it), then `Frame_Unmap`, `Frame_Remap` and
   delete those frames, map the table elsewhere, map the frames again;
   delete a PDPT or page directory with tables mapped under it; delete the
   PML4 another thread is running in.
4. **Aliases** (A7, M9): a paging structure can be named only by its one
   capability, and retype never overlaps it. Try: a 2 MiB frame retyped
   over a region holding a live table (refused by retype); Copy, Mint and
   IPC transfer of a table capability (refused); a copy of a mapped frame
   (unmapped) mapped at a second address and in a second VSpace, which is
   allowed, then unmap and delete either; `Frame_Map` of a frame already
   mapped (refused); a 2 MiB frame where a page table is present, and a
   page table where a 2 MiB frame is. Self-maps, the classic way to turn a
   page table into a frame: each level is its own type and maps only when
   empty, so a structure mapped into itself or below itself needs a type
   confusion (a table capability decoded as another level's, or a frame's
   physical address that is a table's); look for one.
5. **Back-references under relocation** (M9, M11): Move, Mutate and
   Rotate mapped frame and table capabilities between CNodes, put one in
   slot 0 of a CNode that is then deleted (the Zombie swaps it), save a
   reply capability beside it; then unmap through the moved capability,
   revoke its untyped, and check the entry and the back-reference agree.
   Then the STATUS.md item: find whether any reachable state makes
   `finalise` find, through a back-reference, a slot that holds another
   capability to the same object, and unmap the wrong mapping.
6. **Ranges and rights** (M5, M6, M7): `Frame_Map` and the table maps at
   `USER_MIN` - 1, `USER_MIN`, `USER_TOP - 0x1000`, `USER_TOP`, 2^47 - 1,
   2^47, the kernel half, and addresses with low bits set (ignored for
   tables); a 2 MiB frame at `USER_TOP - 0x20_0000`, at `USER_TOP -
   0x1000` (misaligned) and at `0xFFFF_FFFF_FFE0_0000`, where address
   plus size wraps to 0; each attribute on a 2 MiB frame, whose PAT bit
   is bit 12 of the entry, not bit 7 (PS); `Frame_Remap` to more rights
   than the capability has, a RAM frame to write-combining, a device
   frame to write-back, and a write-only rights word (all refused); and
   from ring 3, what M4 says boot left: no kernel text, data or
   `.rootimage` page is reachable through any user mapping or untyped
   (brief 3's attack 6 is the untyped side). Execute on a frame with Read
   only is allowed (design, "Mapping": execute is a mapping choice), so
   check it never yields a writable entry.
7. **The VSpace slot** (M10): a thread whose VSpace slot holds a PDPT, a
   frame, a Zombie or nothing runs no user code (`set_vm_root` loads the
   kernel PML4, its next fetch faults); delete the loaded PML4's last
   capability from another thread, then let the first one run.
8. **Server pages** (I2): a second `Frame_Map` refused as mapped shows
   only that *that capability* is mapped: `derive` gives a copy an empty
   mapping record (`core/src/cnode.rs`), so a copy of the same frame can
   map it again elsewhere, and a probe of refusals cannot establish I2.
   Check physical identity instead: once `test=tui` and `test=net` have
   set up, take `Frame_GetAddress` (M9) of every frame capability root
   mapped into a server, copies included, and of every frame root keeps
   mapped itself, and require of each physical page: if it is mapped
   writable anywhere, it is mapped in that one VSpace only, but for the
   frame queues' frame (mapped writable in the driver and, as a copy, in
   `net`, by design). Pages mapped only read-only may appear in many
   VSpaces: root's image text and read-only data are, by design, its own
   frames copied with Read and mapped read-only (text executable) into
   every server (`servers.rs`, `Role::Text` and `Role::ReadOnly`). Then
   show a copy of a server's data frame mapped into a second VSpace, read
   only or writable, is caught by the check. Cover every server's data, stack and IPC buffer frames, term's
   framebuffer frames and the device frames. (Codex found this
   gap on PR #11, at the start of M10.)

## Where to attack from

- **Host first.** The `vspace` proptest (`core/src/vspace/model_tests.rs`)
  and its TLB model can express attacks 3 to 6; add the sequences there,
  and a test for the `finalise` item. These run under Miri in CI.
- **Ring 3:** extend `user/root/src/redteam/vm.rs` (`test=redteam-tlb`)
  or add `test=redteam-paging` with its scenario; and give the owner the
  VHDXs of attacks 1 and 2 (the global-entry probe included), since only
  a real TLB can fail them.

## Done when

- Every attack above has been tried, with the test that shows it held or
  the finding that broke it.
- The Hyper-V images of attacks 1 and 2, with the global-entry probe,
  exist in CI with their README rows; the report says which the owner has
  run and what they showed, and what they settle stays open in STATUS.md
  until then (as for briefs 5, 8 and 9: the owner's runs are not part of
  M10's done-when, [the threat model](../../threat-model.md#lead-decisions-at-the-start-of-m10)).
- Each finding has its write-up `docs/redteam/m10-<name>.md` and its
  proof of concept.
- The report `docs/redteam/m10-brief-4.md` names the commit, the
  guarantees attacked, what held and by which test, the findings, and
  what was left untried and why.

## After the run

Brief 4 ran at `c043e6c` and found nothing on QEMU and the host; its
report is [`m10-brief-4.md`](../m10-brief-4.md). Attacks 1 and 2 wait
for the owner's Hyper-V run. Its notes on this brief:

- **Attack 3** has the two Unmaps the other way round: a table's own
  Unmap empties it; its parent's Unmap or deletion is what leaves it
  unreachable with its entries.
- **Attack 6**: `USER_TOP - 0x20_0000` is not 2 MiB-aligned, so it is an
  `AlignmentError`, not a range case; the highest 2 MiB frame that maps
  is at `0x7FFF_FFC0_0000`. And `0xFFFF_FFFF_FFE0_0000` cannot wrap: the
  check, `vaddr > USER_TOP - size`, never adds the size.
- **Attack 7**: a VSpace slot holds a PML4 or nothing. `TCB_Configure`
  and `TCB_SetSpace` refuse anything else, and only CNodes and TCBs
  become Zombies.
