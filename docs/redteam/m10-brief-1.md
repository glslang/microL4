# M10 red team, brief 1: capability confusion

**Brief:** [`briefs/1-capabilities.md`](briefs/1-capabilities.md).
**Ran against:** `f9cd8ab` (threat model, briefs: the lead's decisions at
the start of M10); the tests and this report are the three commits on
it, from `5feb2ef` (`git log f9cd8ab..`).
**Guarantees attacked:** A1 to A7, A9 to A13, I1, and R16's exploitability
in the system root builds ([threat model](../threat-model.md#a--gain-authority)).
**Findings:** none. Every attack the brief lists first was tried; every
guarantee held. The tests stay as regression tests in `cargo xtask test`.

## The tests

| Where | What | Runs |
| --- | --- | --- |
| `core/src/cnode/redteam.rs` | `CNode_Copy`, `CNode_Mint`, `CNode_Mutate` and each half of `CNode_Rotate` (and the swap) through `l4core::invoke::invoke`, on a capability of every type and form: CNode, Endpoint and Notification badged and not, a plain copy, Hypervisor unrestricted and restricted, IOPort, IRQHandler, Frame mapped and not, device and not, 4 KiB and 2 MiB, PageTable, PageDirectory, PDPT, PML4, Untyped with and without a child, TCB, Reply, Zombie, IRQControl, IOPortControl. Ten rights words (each right, none, all, bits 4 to 63 set) and 68 data words (the boundary words, CNode guards of size 0, 1, 2, 57, 58, 59, 61, 62 and 63 with bits set above `guard_size` and above bit 58, every row of the Hypervisor Mint data word table, bits 26 and 63). Sources at depth 0, 4094 and 4095. Each result is compared field by field with an oracle written from `docs/abi.md`'s Rights, Capability data and Mint data word tables, not from `cnode.rs`: the copy's whole capability, its node (depth, original, `low`, its place right after its source), the source after (an untyped's watermark full), and no word of memory changed by a failed attempt. About 16,000 attempts per depth; planting `guard_size + radix > 65` or a Frame copy that keeps its mapping record fails it at once | host, and under Miri (sampled, 78 s) |
| the same, `plain_copies_have_no_children_whatever_is_derived_from_them` | attack 10's host half: a copy of a plain copy, a Mint with badge 0 from it, a badge from that, a copy of the badge; revoking each plain copy deletes nothing, the badged one survives its source's deletion, a second badge is refused, the original's revoke reaches everything | host, Miri |
| `user/root/src/redteam/caps.rs`, `test=redteam-caps` (`tests/qemu/redteam-caps.scenario`) | ring 3, the root task and threads of its own: the depth chain, IPC transfer of what `derive` refuses, rights, lookups, TCB slots, finalisation and a Zombie caught in view (below) | every `cargo xtask test` |
| the same, `test=redteam-caps-servers` (`tests/qemu/redteam-caps-servers.scenario`, `nic: virtio-net`) | I1: before each of uart, console, term, tui, virtio-net and net starts, a probe thread whose CSpace reaches that very CNode through a guard tries all 16 slots through the CNode's own capability in slot 1, as the server could; a hook at the end of `servers::fill` (`user/root/src/servers.rs`), which does nothing unless this test enabled it | every `cargo xtask test` |

## Attack by attack

1. **Data words, type by type** (A2, A3, A4). Host, `core/src/cnode/redteam.rs`.
   Held: a badged Endpoint or Notification refuses Mint; badge 0 is a
   plain, non-original copy and a badge from that copy is an original
   sibling of it; Mutate and Rotate refuse every word on Endpoints and
   Notifications (0 included); a CNode guard keeps only its low
   `guard_size` bits, at most 58, and `guard_size + radix` = 65 is refused;
   a Hypervisor Mint only narrows (bits 26 to 63, another connection, a
   right the source lacks refused) and makes an original, and Mutate and
   Rotate with non-zero data refuse it; IOPort, IRQHandler, Frame, paging
   and every other capability keep their data word (a Frame copy's is 0,
   a moved Frame's mapping record is kept).
2. **Rights words** (A2, A9). Host (the rights mask, every type);
   `redteam-caps`: `CNode_CancelBadgedSends` with each three of the four
   rights, badged and not, is `IllegalOperation`; rights words
   `0xFFFF_FFFF_FFFF_FFF0` and `u64::MAX` give no rights and all four; a
   copy with no rights cannot `Call`; Write without Grant or GrantReply
   cannot `Call`; a `Send` through a Read-only endpoint returns at once; a
   signal through a Read-only notification does not arrive (and its
   `Call` fails), one through a Write-only one does; binding through a
   Write-only notification is refused; a poll and a `Recv` on a Write-only
   notification, a `Recv` on a Write-only endpoint and a poll of a
   no-rights endpoint each end in a receive-phase cap fault to the root
   task. Reply capabilities without Grant carry nothing back:
   `test=captransfer` and `a_reply_carries_capabilities_only_if_its_reply_capability_has_grant`
   already show it.
3. **Lookups** (A4). `redteam-caps`: slot arguments with depth 0, 65 and
   `u64::MAX` are `RangeError(1, 64)`; through a CNode G with a 3-bit guard
   whose slot 1 holds G's own capability with a 57-bit guard, one slot is
   named with 5 bits and again with 64 through G twice; a wrong guard bit,
   too few bits for a level and a leftover bit at a non-CNode give the
   abi's `GuardMismatch` and `DepthMismatch` words; after G's guard is
   Mutated between two lookups, the old name fails with the new guard in
   its description and the new name reaches the slot. The self-referential
   CNode walked to 64 levels and guards filling 64 bits are M4's
   `a_cnode_that_names_itself` and `guards_filling_all_64_bits`.
4. **The depth limit** (A5). `redteam-caps`: an untyped copied 4,092 times
   along a 4,096-slot CNode, all live, reaches depth 4093; two untyped
   retyped from its end sit at 4094 and from one of them a PML4, a frame,
   a CNode, an endpoint and a notification at 4095. Copy and Mint of each
   (and of an untyped copied to 4095), a retype from that untyped,
   `TCB_Configure` with the CNode (with and without a guard), the PML4 or
   the frame, `TCB_SetSpace` with the CNode or the PML4,
   `TCB_SetIPCBuffer` with the frame, `IRQHandler_SetNotification` with the
   notification and its IPC transfer (the helper sees `extra_caps` 0 and
   an empty slot) are all refused, while the same paths one level up work.
   `CNode_SaveCaller` moves, so depth never applies to it; the helper
   answers every transfer through a saved reply capability. One
   `CNode_Revoke` of the chain's top then deletes all 4,100-odd
   capabilities under it, through its preemption points, without a
   kernel panic: under QEMU TCG the chain took about 160 ms to build and
   the revoke 25 to 32 ms.
5. **What `derive` refuses, through every path** (A1, A7). Host: Copy and
   Mint of every refused type, an untyped with a child (`RevokeFirst`, the
   abi's order). `redteam-caps`: IPC transfer of IRQControl, IOPortControl,
   the root task's PDPT, page directory and page table and an untyped with
   a child moves nothing; a mapped image frame arrives unmapped (the
   helper maps its copy); the PML4 and the TCB arrive. Review of creation:
   `cdt::insert_root` is called only by boot (`boot.rs`, BootInfo's slots)
   and by `Untyped_Retype` for a TCB's reply master (`untyped.rs`);
   `cdt::insert_derived` only by `cnode::insert_copy` (Copy, Mint and IPC
   transfer, all through `cnode::derive`), `Untyped_Retype`, the
   IOPortControl and IRQControl issues, the TCB installs (through
   `cnode::derive` in `tcb::invocation::install`), `setup_caller_cap`
   (a reply capability from its master, at `Call` and fault delivery) and
   `IRQHandler_SetNotification`. The last does not call `derive`: it
   inserts the notification capability unchanged once it has checked the
   type and Write, which is what `derive` would give a notification. Every
   other slot write changes only an existing capability's data (an
   untyped's watermark, a mapping record, a Zombie's count). So every
   capability is one of A1's sources or derived from one its holder has.
6. **Badges in the built system** (A11, R16, I1). Review of `servers.rs`
   and `network.rs`, then `redteam-caps-servers`: every endpoint and
   notification capability any of the six servers holds with Write is
   badged, minted by root from the unbadged original or copied from root's
   own badged copy (each F a badged copy, never F itself); the only
   unbadged ones are the servers' own receive endpoints, with Read only
   (vmbus's with Read and Grant). A server can mint a badge only from
   those, and the result has no Write. So no server can make `watch`
   blame another, nor speak with another client's badge; R16 is not
   exploitable as root builds the system.
7. **Transfer and unwrap** (A10). Already covered on the host by
   `core/src/ipc/transfer/tests.rs` (unwrap whatever the rights, badged and
   not, only for the carrying endpoint; the first capability that can be
   neither unwrapped nor copied ends the loop, a reply capability and an
   untyped with children among them; a full, missing, non-CNode or
   wrong-depth receive slot takes nothing; a reply never unwraps and
   carries capabilities only with Grant) and `test=captransfer`; brief 1
   adds the refused types through IPC in ring 3 (attack 5). A receive slot
   reached only through a Zombie: a lookup stops at the Zombie
   (`cspace::resolve`), and `receive_slot` then finds no CNode (host);
   in ring 3 the Zombie below is no lookup root and does not transfer.
8. **TCB slots and binding** (A12, A13). `redteam-caps`: an endpoint as
   CSpace, a PDPT as VSpace, an endpoint as VSpace in `TCB_SetSpace`, a
   device frame as IPC buffer are `IllegalOperation`; a misaligned buffer
   is `AlignmentError`; a 2 MiB frame is accepted as a buffer (its use
   modulo 2 MiB is `core/src/tcb/tests.rs`'). A thread whose CSpace root's
   62-bit guard fails every lookup, its fault endpoint's included, makes
   one `Send`, cap faults with no handler it can reach, and stops; the
   kernel reports it and goes on. Binding is one to one: a second thread
   on a bound notification, a bound thread bound again and a notification
   with a waiter are refused, and a wait on a notification bound to
   another thread is a receive-phase cap fault.
9. **Each server's set from ring 3** (I1). `redteam-caps-servers`, on
   QEMU, before each server starts: every slot `fill` did not fill is
   empty (slot 0, and each from the end of the server's table to 15);
   slot 1 is a CNode over the server's own (every probe goes through it);
   each listed slot answers as its entry says. A badged entry refuses
   Mutate data (an endpoint or notification), refuses a new badge, cannot receive (cap fault) and has
   not all four rights; a receive endpoint ("with Read") mints a badge,
   whose copy cannot `Call` (no Write), receives, and has not all four
   rights; uart's slot 3 reads COM1's scratch register and slot 4 acks
   IRQ 4; nothing else is an IOPort or IRQHandler. The probe cannot test a
   positive Write without sending to a live server, so Write on the
   badged slots rests on `fill`'s rights words, which review confirms.
   Planting an unbadged Write notification in uart's slot 5 fails the
   scenario. **vmbus and netvsc** (`start_hyperv`, by review): vmbus holds
   VB with Read and Grant (unbadged, no Write), a copy of the unrestricted
   Hypervisor capability, NH badged `CHANNEL`, F badged `VMBUS`, C badged 6,
   and at run time its saved reply (slot 7) and the restricted capability
   it mints for netvsc (slot 8, signal-only on netvsc's connection,
   `Restriction::signal_only`); netvsc holds NS with Read, VB badged 1
   with Write and GrantReply (no Grant, so its `Call`s carry nothing), NN
   badged `FRAMES`, F badged `NETVSC`, C badged 7, and in slot 7 what
   `Attach`'s reply carries. Only vmbus receives with Grant, and only
   netvsc and root's Stats capability `Call` it; root never sets a receive
   slot there, so vmbus's replies can fill only netvsc's slot 7 (seL4's
   Grant rule, the threat model's [Compared with
   seL4](../threat-model.md#compared-with-sel4)). No other server
   receives with Grant.
10. **Copies and originals** (A6). Host (above) and `redteam-caps`: a
    thread blocks in `Recv` on a copy of endpoint E; E's original, a badged
    copy and that copy's copy are moved into a CNode beside a CNode G's
    original and copy, which Rotate and a swap move among them. Deleting
    E's original, G's, E's badged copy, G's copy (G's last: G is
    finalised) and the badged copy's copy leaves the thread blocked;
    deleting E's last capability restarts it, and its restarted `Recv`
    cap faults.

**A Zombie in view** (attacks 3, 5 and 8, added). A thread deletes the
last capability to a CNode of 2^18 slots, which takes TCG several time
slices; a second thread at its priority runs when the timer preempts the
deletion, finds a Zombie in the slot (it answers a reserved label with
`InvalidCapability` 0, yet the slot is full), and moves it with Mutate
(data ignored). The moved Zombie refuses Copy and Mint, is `InvalidRoot`
as a slot argument's root, is `IllegalOperation` as a CSpace in
`TCB_Configure`, transfers nothing by IPC, and a `Call` on it is
`InvalidCapability` 0. The first thread's restarted Delete finds its slot
empty and returns; deleting the moved Zombie finishes the CNode. (If a
faster machine clears 2^18 slots inside one slice, the test tries 2^20.)

## Notes on the brief and the threat model

- **Attack 10's Rotate.** Rotate applies Mutate's data word to both
  capabilities it moves, and an Endpoint or Notification takes none, not
  even 0 (abi, "Capability data", the Mutate column; seL4's
  `updateCapData` with `preserve`). So copies of the endpoint a thread
  waits on can only be Moved; the test rotates another object's copies
  among them, and checks that Rotate of endpoints is refused.
- **Attack 3's root slot "holding a Zombie, an endpoint or nothing".** A
  running thread's CSpace root can hold none of these: `TCB_Configure` and
  `TCB_SetSpace` install only a CNode, and a thread needs one of them to
  get a VSpace and run. Only a dead TCB's slot 0 can hold a Zombie, or
  briefly another container's slot-0 capability, during its own
  destruction. `InvalidRoot` is covered on the host
  (`cspace::lookup_slot`, the model).
- **A5's "every install path reports a refused insert".** True; the only
  install that does not go through `cnode::derive` is
  `IRQHandler_SetNotification`, which needs no derive (attack 5).
- **R16's re-test** ("brief 1 checks no server holds an unbadged
  capability it could mint from"): servers do hold unbadged capabilities
  they can mint from, their receive endpoints; what matters, and holds, is
  that none of them has Write.

## Left untried, and why

- **A differential test of decoded invocations against `model/`**
  (STATUS.md's open issue). The model's harness drives `l4core::cnode`
  directly; to send the same actions through `l4core::invoke::invoke` its
  `Tracked` kernel would need `Threads`, `Interrupts`, `IoPorts`,
  `Hypercalls` and `PagingStore`, and its slot names paths from the
  root. Not done in the time; the decoder is covered by M4's random
  invocations with their audit and by this brief's oracle test.
- **A Zombie on a receive slot's path, or as a VSpace root, in ring 3.**
  The Zombie caught in view is tried as a CSpace root, a lookup root and
  an extra capability; the rest is the host's
  (`revoke_and_delete_on_zombies`, `configure_errors_in_order`,
  `cspace`). A TCB's Zombie (five slots, a few preemption points) was not
  caught.
- **A probe on Hyper-V.** vmbus and netvsc are checked by review only; no
  VHDX was built, as the lead's decision allows.
- **A thread running with a 2 MiB IPC buffer.** Accepted in ring 3; its
  addressing is host-tested.
- **The release kernel.** Both scenarios boot the selftest kernel; the
  capability code they exercise is `l4core`'s, which both kernels share.
