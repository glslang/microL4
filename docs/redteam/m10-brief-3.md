# M10 red team, brief 3: untyped and retype

**Brief:** [`briefs/3-untyped-retype.md`](briefs/3-untyped-retype.md).
Run against `f9cd8ab` ("threat model, briefs: the lead's decisions at the
start of M10"), on QEMU 8.2.2 TCG and the host.

**Guarantees attacked:** A7, A20, M8, M12, M13 and K11
([threat model](../threat-model.md#assets-and-guarantees)).

**Findings:** none. Every attack the brief lists held; the tests below stay
in the default run as regression tests. The threat model's A7, A20, M8,
M12 and M13 rows now name them; K11's stays C, by construction.

**Scope:** `core/src/untyped.rs`, the untyped paths of `core/src/cnode.rs`
(`derive`, `insert_copy`, `mint_data`, `mutate_data`) and
`core/src/invoke.rs` (`untyped_invocation`), the kernel's `zero` and
`init_object` (`kernel/src/arch/x86_64/objects.rs`), and the BootInfo the
kernel hands root. New tests: `core/src/invoke/redteam/retype.rs` (four host
tests, a child module of the M4 red team's audited world in
`core/src/invoke/redteam.rs`) and `test=redteam-retype`
(`user/root/src/redteam/retype.rs`, `tests/qemu/redteam-retype.scenario`).

## What held

### Attack 1: arithmetic at every boundary (M12)

`retype_errors_come_in_the_abi_s_order` sweeps `Untyped_Retype` against an
oracle written from `docs/abi.md`'s error table alone, row by row, not from
`untyped::retype`. Seven untyped: 32 KiB and 4 KiB with children, 16 bytes,
4 KiB device, one at derivation depth 4095, one of 2^47 bytes (outside fake
memory, watermark 0) and 8 KiB with none. For each:

- `type` 0 to 12, 64 and `u64::MAX` against `size_bits` 0, 1, 3, 4, 5, 11,
  12, 13, 21, 41, 42, 43, 47, 48, 63, 64 and `u64::MAX`;
- five shapes (Endpoint, Untyped 4, CNode radix 1, Frame4K, TCB) with
  `node_offset` 0, 1, `2^radix - 2`, `2^radix - 1`, `2^radix`, 2^63,
  `u64::MAX - 1` and `u64::MAX` (so `node_offset + num_objects` wraps)
  against `num_objects` 0, 1, 2, 15, 16, 17, 255, 256, 257 and `u64::MAX`,
  into the 64-slot root CNode and a 16-slot CNode;
- an occupied slot, a run that reaches one, a destination that is an
  endpoint or empty, `node_depth` 65 and `u64::MAX`, a `root` that is not a
  CNode, five registers and no `root`.

About 7,700 calls; every one returned exactly the oracle's error, detail
words included, and each error changed no memory (the world's audit). Each
success put its objects where the design's six steps say, aligned to their
size, inside the untyped, with full rights, the untyped's device bit and the
untyped as parent. `size_bits` is ignored for fixed-size types at every
value, `u64::MAX` included, as `docs/abi.md` says (the brief's "below 64" is
seL4's behaviour, not microL4's). Planting a swap of the `NotEnoughMemory`
and device checks fails the test at once.

### Attack 2: alignment and the watermark (M12)

`alignment_exact_fills_and_small_resets`: 32 bytes then a 4 KiB frame
aligns the frame up to 4 KiB and fills an 8 KiB untyped; 256 endpoints fill
8 KiB exactly and one more is `NotEnoughMemory(0)`; an 8 KiB untyped in an
8 KiB untyped holding one endpoint is `NotEnoughMemory(8160)`; the parent,
which has children, places it past them. A 16-byte untyped and a 2 KiB
TCB's memory reset in one zeroing with no preemption point, even told to
preempt at the first; a dirty 32 KiB untyped resets top down in eight 4 KiB
chunks with seven points.

### Attack 3: copies of an untyped (A7, M12)

`copies_of_an_untyped_never_overlap`, audited after every step (live
objects disjoint, each a descendant of every untyped covering it, RAM above
every watermark zero): with a child, Copy and Mint are `RevokeFirst`;
without, the copy takes the watermark and the source goes full, so the
source's retype is `NotEnoughMemory(0)`; Move carries the watermark; Mutate
and Rotate with `0xFFFF_FFFF` and `u64::MAX` data keep it; Mint's data word
is ignored; a copy deleted while its objects live hands them to the full
source; in a chain of three copies, deleting the middle one hands the last
and its objects to the first; a sub-untyped with a child cannot be copied,
and once its child is gone its copy allocates where the child was; a revoke
of the top clears it all, and the region retypes whole. Planting a copy that
leaves the source's watermark fails it. IPC transfer copies through
`cnode::copy`, and `ipc::transfer`'s
`an_untyped_copy_takes_the_free_space_as_cnode_copy_gives_it` already shows
the watermarks and the refusal once the source has a child.

### Attack 4: a reset preempted while another thread acts (M12)

On the host, `a_reset_stopped_anywhere_then_another_call`: a dirty 16 KiB
untyped stopped at each of its three preemption points, then 17 different
follow-ups, each run unpreempted and preempted at every point: Move, Copy
then a retype from the copy, Mint then a retype, Revoke, Delete, a CNode,
four frames (an exact fill) or a whole untyped retyped into it, the same
call with its type, `size_bits`, destination CNode, `node_offset` or count
changed, a PML4 pair, five frames (one too many), a revoke of its parent, a
retype from its parent and a copy of the parent. Then the original call
restarts wherever the untyped went. The audit held at every attempt, no
reset zeroed a live object, and every endpoint made was zero.

From ring 3, `test=redteam-retype`: U, 64 MiB, a child of the largest RAM
untyped P, dirtied through 32 frames of 2 MiB (two words in each page) and
freed, so its next retype clears all of it. The root task at priority 100
retypes U into 16 frames of 2 MiB; the PIT at 1 kHz wakes thread A at 200,
which acts at the third time it finds the root task stopped at a `syscall`
instruction inside that call, that is, preempted in the reset (the reset
stopped there 3 to 169 times a round). Nine rounds, each from a fresh,
dirty U:

| A's act | The restarted call | Checked |
| --- | --- | --- |
| nothing | succeeds | 16 frames zero at every dirty word |
| moves U | `InvalidCapability(0)`; a retype from the new slot finishes | its frames zero |
| copies U, retypes a 2 MiB frame from the copy | `NotEnoughMemory(0)` | A's frame zero |
| retypes a notification from U | succeeds above it | frames start 2 MiB up, zero; the notification has no word |
| rewrites MR4 and MR5 in the root task's IPC buffer | makes 8 frames at the new offset | they are zero; the old slots stay empty |
| rewrites `type` and `size_bits` (r10, r8) by `TCB_WriteRegisters` | makes 16 Untyped of 2 MiB | a frame from each is zero |
| revokes U | succeeds | frames zero |
| deletes U | `InvalidCapability(0)` | |
| revokes P | `InvalidCapability(0)` | |

The restarted call is always a new call: only the watermark carries
progress, and it is consistent at every stop. The host tests cannot see
the kernel's own `zero`; with a bug planted there that skips one 4 KiB
chunk in 64 (`kernel/src/arch/x86_64/objects.rs`, never committed), the
host tests pass and the scenario fails in its first round: "the retype's
frames: 0xd1e700000003f1f8 at 0x803f1f8: memory a retype handed out is
not zero".

### Attack 5: device memory (M8)

`test=redteam-retype`: from the framebuffer's first device untyped of at
least 64 KiB, a chain D1 (32 KiB), D2 (16 KiB), D3 (8 KiB): all eight kernel
types (TCB, endpoint, notification, CNode, the four paging structures) from
each of the four are `InvalidArgument(0)`, 32 refusals, each with room to
fit. D3's frame is at that untyped's base; mapped write-back it is
`InvalidArgument(2)`, uncached and write-combining it maps, and as the root
task's IPC buffer it is refused. Two words written through it survive a
revoke of D2 and fresh retypes of D3 and its frame, so no device reset or
retype writes the memory. A RAM frame mapped uncached or write-combining is
`InvalidArgument(2)`.

### Attack 6: kernel memory from ring 3 (A20, M13)

`test=redteam-retype`, from BootInfo alone, on QEMU's 116 untyped (253,124
KiB of RAM, 40-bit physical addresses): each is an aligned power of two of 4
KiB to 2^47, below 2^40, disjoint from every other, RAM ones below 64 GiB;
none overlaps `[0, 1 MiB)`, the LAPIC page and MSI window
`0xFEE0_0000`-`0xFEEF_FFFF`, the I/O APIC page `0xFEC0_0000`, the HPET page
`0xFED0_0000` (skipped on Hyper-V, which has none) or the span of the boot
region's 216 frames (IPC buffer, BootInfo's two, the image's), found by
`Frame_GetAddress`. The Carver refuses 225 frames there for want of an
untyped (`NotHeld`), and the six device frames it carves at the edges of the
device untyped either side of the three kernel device pages lie where
BootInfo says, outside the pages. The kernel image itself has no address in
BootInfo, so ring 3 cannot name it; `test=bootinfo` checks it from the
kernel's side.

### Attack 7: no allocator (K11)

`llvm-objdump --syms` on the selftest kernel
(`target/x86_64-unknown-none/debug/kernel`, 2,186 symbols) and the release
kernel (`target/xtask/release-kernel/debug/kernel.elf`, 1,576 symbols): no
symbol contains `alloc` at all, so there is no `__rust_alloc`,
`__rdl_alloc`, `__rg_alloc` or global allocator. `l4core` declares `extern
crate alloc` only under `cfg(any(test, feature = "testing"))`, and the
kernel enables neither. K11 holds by construction.

### Attack 8: stale state after reuse (M12)

`test=redteam-retype`, in a 64 KiB untyped S: an endpoint with a thread
blocked receiving on it, a notification signalled, a CNode holding copies, a
TCB with registers and a TLS base (the receiver), a frame full of data, and
a PML4 with a PDPT, page directory, page table and frame mapped. After a
revoke of S, the same types at the same addresses: the notification has no
word, the CNode's 16 slots are empty, a send to the endpoint reaches no one,
the TCB reads all zero but RFLAGS `0x202`, the frame reads zero, and the
tables and frame map into the new PML4 at the same address, so no entry
survived. Then, with the new TCB configured and the CNode filled again, a
revoke and other types over each other: a TCB over the dead CNode and
endpoint reads clean, a CNode of 64 slots over the dead TCB's slots is
empty, and 16 frames over all of S read zero.

## Left untried

- **The owner's Hyper-V.** `test=redteam-retype` runs on QEMU only; on
  Hyper-V it would also check the I/O APIC page and the absent HPET
  against real firmware. The lead's decisions keep Hyper-V runs out of
  M10's done-when, and this brief builds no VHDX.
- **The kernel image from ring 3.** BootInfo names no kernel physical
  address, so the attacker's side covers the boot region and the device
  pages, and the kernel image only through `test=bootinfo`.
- **Retyping all of RAM.** The audit that RAM untyped hide no kernel
  memory reads only what retype hands out, which is zeroed first; reading
  all 248 MiB through frames would show only zeros and was not done.
- **Miri in CI.** The four host tests are ignored under Miri with the M4
  red team's reason, as every test in `core/src/invoke/redteam.rs` is
  ("audits all fake memory after every call; l4core has no unsafe"). Each
  attempt audits all 48 KiB of fake memory, so a 1-in-400 sample of the
  two sweeps ran past five minutes, and the two small tests alone past
  six without finishing, against the 20-minute limit of CI's whole Miri
  shard.

## What the brief and the threat model get wrong

- Attack 1 says fixed-size types ignore `size_bits` "below 64". That is
  seL4's `decodeUntypedInvocation`; microL4 ignores it at every value, as
  `docs/abi.md` and the design's "Compared with seL4" say, and the sweep
  confirms.
- Attack 4 says the 64 MiB untyped's first retype clears it. A new child
  untyped starts with its watermark at 0, so its first retype clears
  nothing; only one that was filled and freed resets all of it, which is
  how the test prepares U.
