# M10 brief 1: capability confusion

Break the capability rules: widen rights through Mint, Mutate and Copy
edge cases, trick a guard, abuse capability-pointer depth, or reach a
capability a server's slot table does not give it. Prove each break with
a test. This brief is a session of its own; it needs nothing from the
other eight.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` (above all [Severity and
outcomes](../../threat-model.md#severity-and-outcomes) and [How a finding
is proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept)),
and in `docs/design.md` the sections Kernel objects, Capability
addressing, Derivation tracking ("Slot operations", "Badges, revoke and
`CNode_CancelBadgedSends`"), IPC ("Capability transfer", "Badges") and
Notifications ("Binding"); in `docs/abi.md`, Capabilities, Capability
transfer and the CNode invocations. Record `git log --oneline -1`: your
report names the commit you ran against.

## The guarantees

From the threat model's table; the ID is what a write-up cites.

| ID | Guarantee, in short |
| --- | --- |
| A1 | Capabilities come only from boot, retype, the control issues, `Call` and fault delivery, and deletion; every other one is derived from one its holder has |
| A2 | Rights never grow; a badge is set once, only by Mint, on an unbadged source; IPC copies keep rights and badge |
| A3 | A Hypervisor Mint only narrows (its Mint side; brief 8 has the invocations) |
| A4 | CNode radix at least 1 and `guard_size + radix <= 64`; a lookup reaches only live CNodes from its root, resolves exactly `depth` bits for a slot argument, ends within 64 levels and never panics |
| A5 | Depth never exceeds 4095; every install path reports a refused insert |
| A6 | A plain copy has no children; capabilities to one object are adjacent, so `is_final` is exact |
| A7 | Reply, Zombie, the control capabilities and PDPT, PageDirectory and PageTable are never derived; an untyped with children is never copied; a derived Frame starts unmapped |
| A9 | Send and Call need Write, Call also Grant or GrantReply, receive needs Read; a fault endpoint needs Write and Grant or GrantReply |
| A10 | IPC moves a capability only with Grant, into one empty slot the receiver named; only a capability to the carrying endpoint is unwrapped; a reply never unwraps |
| A11 | The badge a receiver sees is the invoked capability's, or 0 for a reply |
| A12 | Binding is one to one; only a bound thread waits on its notification |
| A13 | A TCB's slots hold only their types; no `CPtr` names a TCB slot |
| I1 | Each server holds only what its `slot` table lists, with the rights root gives |

Accepted, so not findings: R16 (queued senders keep their badge until
`CNode_CancelBadgedSends`; a holder of an unbadged endpoint capability can
mint any badge). But check it is never exploitable in the system as root
builds it (attack 6).

## The attacker

- **A test thread** with a CSpace of two levels (a root CNode with a
  guard, a second CNode with a guard of its own in one of its slots), an
  untyped of its own, unbadged and badged endpoints and notifications with
  every combination of rights, and a TCB capability to a thread of its
  own. No control capability.
- **Each server's set** (I1): `uart::slot`, `console::slot`, `term::slot`,
  `tui::slot`, `virtio_net::slot`, `vmbus::slot`, `netvsc::slot`,
  `net::slot`, filled by `servers::fill` in `user/root/src/servers.rs`.
  Every server's slot 1 is its own CNode, so it can copy, mint, move,
  rotate, delete and revoke inside it. Note that `vmbus` receives on its
  endpoint with Read and Grant, so its replies can carry capabilities.
- **Root's set**, for robustness only: a kernel panic on any CNode
  invocation, even root's, is a finding, rated one level lower.

## What earlier passes did

| Pass | What | Found |
| --- | --- | --- |
| M2 review | `core/src/review_tests.rs`: hand-written capability sequences on a checking kernel with a parent-map model, each naming the invariant it attacks | kept as regression tests |
| M2 | `model/tests/random.rs` and `scenarios.rs`: the capability model beside `l4core` after every step | |
| M4 red team | `core/src/invoke/redteam.rs`: random Untyped and CNode invocations with boundary words, audited after every attempt over all of fake memory; `guards_filling_all_64_bits`, `a_cnode_that_names_itself`, `rotate_with_aliased_slots`, `revoke_and_delete_on_zombies` | nothing |
| M6 red team | `core/src/ipc/redteam.rs`: random IPC with up to three extra capabilities, receive slots full or invalid, `CNode_SaveCaller`, Mint and Copy; `test=redteam-ipc` | nothing |
| M6 | `test=badge` (four clients' badges, Mint of a badged capability refused), `test=captransfer` (unwrap, refusals, revoke reaching the server's copy), `test=ipcntfn` | |
| M9 | `core/src/hyperv/invocation/tests.rs`: `mint_narrows_never_widens_and_makes_an_original` | |

The model never sends an untyped by IPC and models neither derivation
depth nor revoke (STATUS.md, "The IPC model's limits"); there is no
differential check of decoded invocation sequences against `model/`
(STATUS.md). Those are open ground.

## Attacks to try first

1. **Data words, type by type** (A2, A3, A4): Mint, Mutate and each half
   of Rotate with the boundary words of `docs/abi.md`'s Capability data
   table, on every capability type. CNode: `guard_size` 0, 57, 58, 59 and
   63, a guard with bits set above `guard_size` and above bit 58,
   `guard_size + radix` = 64 and 65. Endpoint and notification: Mint on a
   badged source, Mint with badge 0 (a Copy, not an original) and then a
   badge from that copy, Mutate with any word. Hypervisor: every row of the
   abi's Mint data word table, bits 26 to 63 set, a restricted source with
   another connection or a right it lacks, Mutate and Rotate with non-zero
   data. IOPort, IRQHandler, Frame and paging capabilities: data must
   change nothing; check the copy's fields, not only the error.
2. **Rights words** (A2, A9): bits 4 to 63 set; a copy with no rights;
   then use each copy for every operation its rights forbid. In particular
   `CNode_CancelBadgedSends` with three of four rights, signal through a
   Read-only notification, wait or bind through a Write-only one, and a
   reply capability, whose only right is the Grant of the capability its
   holder received on (abi: Reply capability): with a receive capability
   lacking Grant, no reply may carry a capability back, whatever rights
   the caller's capability had.
3. **Lookups** (A4): a capability lookup ignores bits left over, a slot
   argument resolves exactly `depth` bits, so the same `CPtr` names
   different slots in the two. Try: `depth` 0 (allowed only as
   `Untyped_Retype`'s `node_depth`), 1, 63, 64, 65 and `u64::MAX`; a path
   through a CNode whose guard another thread Mutates between two calls;
   a CNode that holds its own capability, walked to 64 levels; a root slot
   holding a Zombie, an endpoint or nothing (`InvalidRoot`); a path that
   reaches a CNode being destroyed (lookups stop at its Zombie).
4. **The depth limit** (A5): build a chain to depth 4095 by copy and
   delete in ring 3 (the host tests did it through `l4core::invoke`; the
   kernel's own stack and time under a real chain are untested), then
   every install path at 4095: Copy, Mint, retype from an untyped at 4095,
   `TCB_Configure`, `SetSpace` and `SetIPCBuffer`, `IRQHandler_SetNotification`,
   IPC transfer, and `CNode_SaveCaller`.
5. **What `derive` refuses, through every path** (A1, A7): Copy, Mint and IPC
   transfer of a Reply, a Zombie, IRQControl, IOPortControl, a PDPT, a
   PageDirectory, a PageTable and an untyped with children; a mapped Frame
   must arrive unmapped. `l4core::cnode::derive` is the one function; find
   a path that does not go through it. A1's review part is the same
   question asked of creation: list every caller of `insert_root` and
   `insert_derived` (`l4core::cdt`) and show each is one of A1's sources.
6. **Badges in the built system** (A11, R16, I1): for every server, list
   the endpoint and notification capabilities it holds with Write and no
   badge; from any of them it can mint a badge of its choosing. The fault
   endpoint F that `watch` reads is the sharpest case: a server that could
   mint F with another server's `fault_badge` would make `watch` blame
   that server. Check `servers.rs` and `network.rs` fill each one as a
   badged copy, and prove it from ring 3 (attack 9).
7. **Transfer and unwrap** (A10): send a capability to the carrying
   endpoint with fewer rights, a badged one, an unbadged one, and one to
   another endpoint without Grant; three extra capabilities where the
   second cannot be derived; a receive slot in a CNode the receiver's
   CSpace reaches only through a Zombie, a full slot, a slot named with a
   wrong depth; a reply carrying capabilities when the endpoint it was
   received on had no Grant.
8. **TCB slots and binding** (A12, A13): Configure and SetSpace with a
   CNode whose guard makes every lookup fail, with a Zombie, an endpoint
   or a PDPT as the CSpace or VSpace; SetIPCBuffer with a device frame, a
   2 MiB frame and a misaligned address; then run the thread and see what
   the kernel does with it. Bind a notification that has waiters, bind two
   threads to one notification, wait on one bound to another thread.
9. **Each server's set from ring 3** (I1): there is no query that reads
   a capability back, so test by behaviour. For each server, a probe
   thread in a CNode root fills exactly as `servers::fill` fills that
   server's (or in that very CNode, before the server starts) tries every
   invocation each slot's type has, and Mint with a badge on each endpoint
   slot, and reports which succeed. Compare with the slot table and the
   rights the fill entries give. `vmbus` and `netvsc` are filled only on
   Hyper-V (`start_hyperv`): review that code, and give the owner a VHDX
   if you add a probe there. By seL4's policy rule (threat model,
   "Compared with seL4"), `vmbus`'s Grant on VB lets it hand `netvsc`
   anything it holds: confirm no other server receives with Grant on an
   endpoint another server Calls.
10. **Copies and originals** (A6): use a plain copy as the source of Copy
    and Mint (its copies are its siblings, so revoking it deletes
    nothing), and a Mint with badge 0 (a copy) then a revoke of it;
    interleave copies of two objects in one CNode by Move and Rotate, then
    delete them one by one: only the last capability to each object may
    finalise it, observed by a thread blocked on an endpoint that restarts
    only then.

## Where to attack from

- **Host first.** Extend `core/src/invoke/redteam.rs`'s generator (its
  `Rng`, `Gen` and `BOUNDARY` words) with per-type data words and the
  depth chain; add hand-written sequences in the style of
  `core/src/review_tests.rs`; add a differential test of decoded
  invocations against `model/` if the model can express them (STATUS.md
  lists its absence as an open issue). These run under Miri in CI.
- **Ring 3** for what needs the real kernel: `test=redteam-caps`,
  `user/root/src/redteam/caps.rs`, `tests/qemu/redteam-caps.scenario`
  with `forbid: KERNEL PANIC`. The depth chain, real lookups through
  guards, and the server probes of attack 9 belong here.

## Done when

- Every attack above has been tried, with the test that shows it held or
  the finding that broke it.
- I1 is checked for all eight servers: six by ring-3 probe on QEMU,
  `vmbus` and `netvsc` by review of `start_hyperv` (or a probe and a VHDX).
- Each finding has its write-up `docs/redteam/m10-<name>.md` and its
  proof of concept, as the threat model says.
- The report `docs/redteam/m10-brief-1.md` names the commit, the
  guarantees attacked, what held and by which test, the findings, and
  what was left untried and why.

## After the run

Brief 1 ran at `f9cd8ab` and found nothing; its report is
[`m10-brief-1.md`](../m10-brief-1.md). Its notes on this brief:

- **Attack 10's Rotate of endpoint copies** cannot happen: Rotate applies
  Mutate's data word to both capabilities it moves, and an endpoint or
  notification refuses every word, 0 included (abi, "Capability data").
  The test rotates another object's copies among the endpoint's, and
  checks that a Rotate of endpoints is refused.
- **Attack 3's root slot "holding a Zombie, an endpoint or nothing"**
  cannot be reached for a running thread: `TCB_Configure` and
  `TCB_SetSpace` install only a CNode. Only a dead TCB's slot 0 can hold a
  Zombie. `InvalidRoot` is covered on the host.
- **R16's re-test** (attack 6): servers do hold unbadged capabilities they
  can mint from, their receive endpoints. What holds is that none of them
  has Write, so no badge a server mints can send.
