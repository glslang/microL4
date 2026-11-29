# M10 red team, brief 4: address spaces

**Brief:** [`briefs/4-address-spaces.md`](briefs/4-address-spaces.md).
Run against `c043e6c` ("docs: M10 brief 5's report; the threat model names
its tests") with the lead's `600227a` cherry-picked (root's tests map near
the top of root's page table), on QEMU 8.2.2 TCG and the host.

**Guarantees attacked:** A7, M2, M4, M5, M6, M7, M9, M10, M11 and I2
([threat model](../threat-model.md#assets-and-guarantees)), and STATUS.md's
"`Kernel::finalise` gets no slot".

**Findings:** none. Every attack the brief lists held on QEMU and the host;
the new tests stay in the default run as regression tests, and the threat
model's rows for the guarantees above name them. Attacks 1 and 2 can only
fail on a real TLB: their images are in `microl4-vhdx-m10-check` with rows
in [`tools/hyperv/README.md`](../../tools/hyperv/README.md#at-m10), not yet
run by the owner, so what they settle stays open.

**Scope:** `core/src/vspace/paging.rs` (map, remap, unmap, table unmap,
`finalise`, `moved`, the range, rights and attribute checks), the paging
part of `core/src/cnode.rs` (`derive`, the moves and the Zombie swap's
`swap_slots`), `kernel/src/arch/x86_64/paging.rs` (`apply`, `set_vm_root`,
`finalise`), and root's server set-up for I2 (`user/root/src/servers.rs`,
`user/root/src/pci.rs`). New tests: `core/src/vspace/redteam.rs` (nine host
tests) and a check in the testkit's `finalise` hook
(`core/src/vspace/testkit.rs`); `test=redteam-paging`
(`user/root/src/redteam/paging.rs`, `tests/qemu/redteam-paging.scenario`)
and `test=redteam-paging-servers` (`user/root/src/redteam/pages.rs`,
`tests/qemu/redteam-paging-servers.scenario`).

## What held

### Attack 1: `redteam-tlb` on a real TLB (M10, H5)

`redteam-tlb` now has an image in `microl4-vhdx-m10-check` and a README row.
On QEMU it passes as before; only the owner's run can show whether every
unmap, remap, delete and revoke flushes, and whether `invlpg` of a 2 MiB
page's address drops its large-page entry (H5). **Open until the owner's
run.**

### Attack 2: stale paging-structure caches and global entries (M10, M2, M6)

`redteam-paging` part 1, twice: a page table at `0x100_0000_0000` (then a
page directory at `0x100_4000_0000`, with a page table under it), each from
an 8 KiB untyped of its own, maps a frame; the root task writes it and a
prober thread in the same VSpace reads it, so the walk is cached; the
structure's Unmap; the untyped revoked and retyped as two frames at the
structure's address, the first filled with 512 entries that would map a
frame of ours (`P | RW | US | XD` PTEs to a 4 KiB frame with a marker, then
`PS` PDEs to a 2 MiB one), the second with a pattern. The prober's read and
write of the old address then fault (`fsr 0x4`, `0x6`), and all 1024 words
read back as written: no walk went through a cached entry or set an accessed
or dirty bit.

Part 2: the root task's VSpace and a VSpace B map different frames at
`0x100_0040_7000`, and only root's maps the page above. Three rounds of the
prober and a thread of B alternating, with nothing but the switch's CR3
write between them: each sees its own frame's marker, B faults on the
page only root maps, and B's write after the root task's own faults. A
global user leaf would survive the CR3 write on a real TLB.

QEMU's TCG cannot fail either part (PLAN.md, Risks), which this run did not
check by planting a missing flush. **Open until the owner's run.**

### Attack 3: tables still in use (M9)

A table's own Unmap empties it; the parent's Unmap or deletion is what
orphans it with its entries (the brief's wording has the two the other way
round). Host, `an_orphan_tables_frames_unmap_remap_and_delete_through_it`:
after `PageDirectory_Unmap`, a page table keeps three frames; `Frame_Remap`
through the orphan changes its entry with the page's flush (and a read-only
frame asked for Write stays read-only), `Frame_Unmap` and deletion clear
theirs, Map refuses the orphan and its frames elsewhere as mapped while a
copy of one stays mapped in PML4 B untouched; the orphan's own Unmap empties
it, and then both map in B, the page twice through two copies.
`deleting_upper_structures_with_tables_under_them`: a PDPT deleted with a
directory, a page table, a 4 KiB and a 2 MiB frame under it; each level is
emptied by its own Unmap or deletion, with a CR3 reload each time. Ring 3,
`redteam-paging` part 1 does the same through the hardware: the orphan page
table under the unmapped directory is emptied at the end. Deleting the PML4
another thread runs in is attack 7. Every step ends in the testkit's
`check` (L1 to L3, the tree shape, entry formats, kernel half, TLB model).

### Attack 4: aliases (A7, M9)

`copies_of_a_mapped_frame_map_once_each_anywhere` and `redteam-paging`
part 3: a copy of a mapped frame maps at a second address and, read-only,
in a second VSpace; a write through the first is read through both, B's
write faults, a mapped frame or copy mapped again is `InvalidCapability(0)`,
and unmapping or deleting each leaves the others until the last. Copy and
Mint refuse every table type, mapped or not (`IllegalOperation`). A 2 MiB
frame where a page table is and a page table where a 2 MiB frame is are
`DeleteFirst`; a 4 KiB frame inside a 2 MiB one is a failed lookup with 21
bits left.

Self-maps: none is reachable. Each level is its own capability type, the
decoder routes each label to one type only (`a_label_of_another_type_or_
level_is_illegal_before_the_length`), `walk_to` follows an entry only after
`child` has checked that its back-reference's slot holds a capability of
exactly the level above (`holder_level`), a map needs an unmapped, empty
structure, and retype never overlaps a live object (brief 3). A type
confusion would need two capabilities over one object, which only an
overlapping retype makes.

### Attack 5: back-references under relocation (M9, M11), and `finalise`

`relocated_mapped_capabilities_unmap_from_where_they_are` and
`redteam-paging` part 4: a mapped frame moved and unmapped through its new
slot (the old one is empty), a mapped page table mutated with data and
unmapped through its new slot, a mapped frame and page table swapped by
`CNode_Rotate` and a three-slot rotate, each unmapped through where it is;
a mapped frame in slot 0 of a CNode deleted from another CNode's slot, which
the nested deletion's Zombie swap carries out, and a mapped page directory
the same way; the untyped revoked (D's Zombie with it) and its memory
retyped and mapped where the old tables were. `CNode_SaveCaller` moves only
a reply capability, whose `moved` call the paging part ignores; it was not
tried beside a mapped capability.

**The STATUS.md item.** `paging::finalise` takes the slot a mapped
capability's back-reference names and checks that it holds exactly the
capability. Two capabilities equal in every bit carry the same mapping
record, so whichever slot it picks, it clears the entry both name: it can
never unmap another mapping (`a_twin_unmaps_only_the_entry_both_name`). It
can pick a slot other than the one being deleted only if two slots hold the
same mapped capability, which breaks L3 and which no operation makes:
`derive` clears a frame's record and refuses tables, and every move leaves
its source empty. The testkit's `finalise` hook now checks that at every
finalisation, so the `vspace` proptest's 512 random sequences (copies,
moves, rotates, swaps, preempted revokes, Zombie swaps) check it too, and
`a_twin_of_a_mapped_capability_is_caught_at_finalisation` shows the check
catches a twin planted by hand. The weaker check costs nothing; the item can
close, or stay as the small API change it names.

### Attack 6: ranges and rights (M4, M5, M6, M7)

Host, `every_map_at_the_range_edges`, and ring 3, `redteam-paging` part 5:
4 KiB frames at `USER_MIN - 1` (`AlignmentError`), 0 (`InvalidArgument(0)`),
`USER_MIN` (maps; page 0 still faults), `USER_TOP - 0x1000` (maps, the last
page), `USER_TOP`, 2^47 - 1 (alignment), 2^47, the direct map, kernel text
and `0xFFFF_FFFF_FFFF_F000`; 2 MiB frames at `0x7FFF_FFC0_0000` (the
highest that maps), `0x7FFF_FFE0_0000` (ends at 2^47), `USER_TOP -
0x20_0000` and `USER_TOP - 0x1000` (both misaligned: the brief's first is
not a range case) and `0xFFFF_FFFF_FFE0_0000`, whose sum with the size
would wrap, though the check `vaddr > USER_TOP - size` never forms it; table
maps whose base is at or past 2^47 with low bits set, refused, and the
lowest and highest tables with low bits set, mapped. No PML4 entry above
255 changed (`check` after every step).

`a_two_mib_frame_carries_each_cache_type_in_bit_12`: a device 2 MiB frame
WC has PAT in bit 12 with PS in bit 7, UC has PCD and PWT, each remap
changes only those, and the link checks find the frame after each (the
entry's address mask leaves bit 12 out); a RAM 2 MiB frame takes WB, with
or without execute, and nothing else. `rights_never_widen_through_remap_or_
execute` and ring 3: a read-only copy and a read-only frame, mapped and
remapped with every rights word holding Read and with execute, never get a
writable entry (every write faults `fsr 0x7`); a rights word without Read
(write-only, none, Grant alone) is refused at Map and Remap. RAM frames
refuse UC and WC, and a framebuffer device frame refuses WB, at Map and
Remap; it maps UC and remaps WC. From ring 3 the kernel half faults as
supervisor-only and present (`fsr 0x5`); that `.rootimage` leaves the
kernel window is `rootimage`'s self-test and brief 3's attack 6.

### Attack 7: the VSpace slot (M10)

`redteam-paging` part 6: `TCB_Configure` refuses a PDPT, a frame, an
endpoint, a CNode and an empty slot as the VSpace (`IllegalOperation`).
Nothing else writes the slot, and only CNodes and TCBs become Zombies, so a
VSpace slot holding a PDPT, a frame or a Zombie is unreachable; it can only
become empty, when its PML4 dies. A thread whose VSpace's untyped is revoked
before it runs faults on its first fetch (`fsr 0x14`). Two threads in one
VSpace at one priority, one spinning, the other revoking that VSpace's
untyped while it is loaded: the revoker faults on its next fetch and so
does the other when it runs again; the kernel loads its own PML4, survives,
and the root task finishes any revoke a tick cut short.

### Attack 8: server pages by physical identity (I2)

`redteam-paging-servers` starts uart, console, term, tui, virtio-net and
net as `test=tui` and `test=net` do. `servers.rs` and `pci.rs` now reach
`frame_map` and `frame_unmap` through `redteam::pages::vspace`, a shadow of
`libsys::vspace` that records each mapping root makes (frame slot, VSpace,
address, Write asked) and forgets it at its unmap; root's boot mappings come
from BootInfo. Once the servers run, each of the 2496 recorded mappings in 7
VSpaces is checked live against the kernel (its capability refuses a map as
mapped; its entry is taken, by a 4 KiB leaf or, with 21 bits left, a 2 MiB
one), then every pair is compared by `Frame_GetAddress`: every physical page
mapped writable is in one VSpace only but the frame queues' frame (the
driver's and net's at `frames::WINDOW`), and one VSpace, not root's, maps
the framebuffer. A copy of a server's data frame mapped read-only, then
read-write, in root's VSpace is caught each time, and the check passes again
once it is unmapped. The frame queues' exception covers the queues' two
capabilities alone, the original the driver maps and `net`'s copy, which
`servers.rs` names to the check (`pages::queues_are`): a mapping through any
other slot that shares a writable page is reported, and a third copy of the
queues' frame mapped at their window in root's VSpace, read-only, then
read-write, is caught each time. (The exception first went by the window's
address alone, so a third VSpace mapping the queues there passed, Codex's
finding on 13aac47; then by a count of two VSpaces, which a wrong pair
would still pass, the fresh reviewer's.) Every server's data, stack and IPC buffer frames,
term's framebuffer and state frames, virtio-net's DMA and region frames and
the frame queues' are in the record. On Hyper-V the same image adds vmbus,
netvsc and the SynIC frames (**open until the owner's run**).

What the check rests on (R in the threat model's row): that root maps
nothing for the servers outside `servers.rs` and `pci.rs` (every other
`Frame_Map` in root is a test's), and that servers hold no frame or PML4
capability (brief 1's `redteam-caps-servers`). A scan of root's CNode would
not need the first, but invoking an unknown slot may be an IPC `Call`.

## Left untried, and why

- **The owner's Hyper-V runs** of `redteam-tlb`, `redteam-paging` and
  `redteam-paging-servers`: not part of M10's done-when (the threat model's
  lead decisions). What each settles is in the README's row.
- **A PDPT variant of attack 2** (a cached PML4 entry over a reused PDPT):
  the page-table and directory variants share its code path (`Flush::All`
  after a non-leaf clear); not added for time.
- **Whether TCG really cannot fail attack 2:** taken from PLAN.md and the
  brief, not shown by planting a missing flush in this run.
- **`CNode_SaveCaller` beside a mapped capability** (attack 5): it moves
  only a reply capability, which the paging `moved` ignores.
- **A 2 MiB device frame in ring 3:** the framebuffer's untyped need not
  hold an aligned 2 MiB; the host test covers its PAT bit.
- **M4 from ring 3 beyond the kernel half's faults:** `.rootimage`'s
  removal from the kernel window is the `rootimage` self-test's, and the
  untyped side brief 3's.

## What the brief gets wrong

- Attack 3: a table's own Unmap empties it; it is the parent's Unmap or
  deletion that leaves it mapped-frames-in and unreachable.
- Attack 6: `USER_TOP - 0x20_0000` is not 2 MiB-aligned, so it is an
  `AlignmentError`, not the highest 2 MiB frame (`0x7FFF_FFC0_0000`), and
  `0xFFFF_FFFF_FFE0_0000` cannot wrap: the range check never adds the size.
- Attack 7: a VSpace slot can only ever hold a PML4 or nothing.
