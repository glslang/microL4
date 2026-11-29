# M10 brief 2: revoke and delete races

Break what deletion and revoke promise while other work is in flight:
IPC queued on a capability that goes, an endpoint, notification or TCB
deleted with threads blocked on it, a revoke preempted while another
thread changes the tree under it, finalisation nested inside
finalisation. Prove each break with a test. This brief is a session of
its own.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` ([Severity and
outcomes](../../threat-model.md#severity-and-outcomes), [How a finding is
proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept)),
and in `docs/design.md` Kernel objects ("Deletion and finalisation"),
Derivation tracking ("Deleting from the middle", "Slot operations",
"Badges, revoke and `CNode_CancelBadgedSends`"), IPC ("Deletion and
cancellation", "Reply capabilities"), Notifications ("Deletion"),
Threads and TCBs ("Suspend, Resume and deletion") and Interrupts
("Deletion"). Record `git log --oneline -1`.

## The guarantees

| ID | Guarantee, in short |
| --- | --- |
| A6 | The derivation list stays consistent; `is_final` is exact |
| A8 | A non-master reply capability exists only while its thread is `BlockedOnReply`, at most one per thread; masters are touched only by finalisation |
| M11 | Every relocation calls `moved` before the next preemption point |
| M14 | A capability never outlives its object; no queue, binding, mapping, IRQ node, FP owner or scheduler reference survives the last capability to its target; the last capability is finalised exactly once |
| M15 | Destroying a CNode or TCB is preemptible, at most two levels deep, and keeps every invariant; nothing reaches or fills a slot of a container being destroyed |
| M16 | Every slot address the kernel uses is a live CNode or TCB slot, or an IRQ-node slot |
| M17 | Revoke deletes exactly the descendants; no capability survives a completed revoke of an ancestor, whatever is in progress, except after a partial revoke |
| K12 | IPC and notification state stay consistent at every exit; a blocked thread leaves only by completing or by a cancel |
| K13 | After a TCB is finalised, nothing names it |

Accepted, so not findings, but re-tested here: R15 (a partial revoke
ends where preemption falls) and R16 (queued senders keep their badge
until `CNode_CancelBadgedSends`).

## The attacker

Test threads in ring 3 holding endpoints, notifications, TCBs of their
own, CNodes of one and two levels and an untyped, at priorities the test
picks, so that one thread's long call is preempted while another acts.
The timer preempts every 10 ms; for a sharper interleaving, root runs
the PIT on GSI 2 as `test=redteam-irq` does
(`user/root/src/redteam/irq.rs`: channel 0 at `0x40`-`0x43`, ISA IRQ 0),
and a high-priority thread waiting on its notification acts at each
interrupt, which lands at the long call's next preemption point.

## What earlier passes did

| Pass | What | Found |
| --- | --- | --- |
| M2 | the capability model's proptest with random preemption, nested and cyclic containers, a slot deleted inside the container its own deletion destroys | |
| M4 red team | `core/src/invoke/redteam.rs`: `revoke_and_delete_on_zombies`, `moved_untyped_and_interrupted_resets`, `revoke_stopped_anywhere_then_a_different_call` | nothing |
| M5 red team | `test=redteam-selfdelete`: a thread deletes its own TCB, which holds the last capability to the loaded PML4; another revokes the untyped holding its own TCB, VSpace and IPC buffer | nothing |
| M6 | `model/tests/ipc_random.rs`: the IPC model deletes endpoints, notifications and TCBs in every state, a `Call` included; `core/src/ipc/redteam.rs` | nothing |
| M6 red team | `test=redteam-ipc`: a saved reply capability after its caller is suspended and resumed, a saved reply sent twice, a bound thread deleted while it receives, a notification deleted while its bound thread waits on an endpoint | nothing |
| M6 | `test=captransfer` (a revoke takes the server's copy and its mapping), `test=badge` (revoke, then `CNode_CancelBadgedSends`) | |
| M7 red team | `test=redteam-irq`: revoking a bound notification's untyped empties the IRQ node; a handler finalised inside a CNode's Zombie deletes the last capability to a notification a thread waits on | nothing |

The IPC model does not model revoke or derivation depth (STATUS.md, "The
IPC model's limits"), so no random test mixes revoke with queued IPC.

## Attacks to try first

1. **Revoke under queued IPC** (M14, M17, K12): sender S sends with
   three extra capabilities and blocks; another thread revokes the
   ancestors of those capabilities, deletes S's endpoint capability, or
   moves something else into S's slots; then a receiver arrives. The
   transfer resolves S's pointers when it happens (abi: Capability
   transfer), so check that it moves only what S's CSpace holds then,
   derived from it, and nothing a revoke has removed.
2. **An endpoint dies with every kind of waiter** (K12, K13): queue
   senders, callers, a thread delivering a fault and receivers (in turn,
   since one queue holds one kind), then delete the last capability
   directly, through a revoke of its untyped (finalised inside the revoke
   loop, with preemption between its other deletions), and through a
   CNode's Zombie. Every thread must restart, look its pointer up again,
   and find an empty slot or whatever is there now; a fault re-raises and
   looks its handler up again.
3. **Reply capabilities whose holder or caller goes** (A8): the caller is
   deleted, suspended or restarted while its reply capability sits saved
   in a CNode that is being revoked, or in the holder's caller slot as the
   holder receives again or is deleted. Check what `docs/abi.md` ("Reply
   capability") says becomes of the caller, and that nothing names the
   deleted capability afterwards; then use a stale saved slot (a `Send` on
   it must reach nobody).
4. **Notifications** (M14, K12): delete a notification that has waiters,
   is bound to a thread waiting on an endpoint, and has a copy in an IRQ
   node; delete the bound TCB while it waits on the notification; revoke
   the untyped of a notification while a signal from an interrupt is
   pending on it.
5. **A preempted revoke and a second thread** (M17, R15): while a long
   revoke is preempted, a higher-priority thread
   - moves the revoked slot away, so the restarted call names whatever is
     there now;
   - deletes a CNode on the revoker's lookup path, the partial revoke R15
     accepts: show that it needs the last capability to a CNode on that
     path, which root never gives a server or client;
   - copies a descendant it holds, again and again, faster than the
     revoke deletes them: at a higher priority it can starve the revoker
     anyway; at the same priority, find whether the revoke still finishes,
     and say how long it takes;
   - retypes from the untyped being revoked, or from a copy of it;
   - rewrites the revoker's arguments before its restart: its `rdi` and
     MR words with `TCB_WriteRegisters` while it is `Restart`, or its IPC
     buffer from a second thread in its VSpace, so the restarted call names
     another slot, depth or object (K9: the call restarts with whatever
     arguments it then has; the work done must stay done, and the new call
     must act as a fresh one). Do the same to a preempted `CNode_Delete`
     of a CNode; brief 3 does it to a preempted `Untyped_Retype`.
6. **Zombies left behind** (M15): leave a Zombie with a call cut short,
   then Copy, Mint, Move, Rotate, invoke and look up through its slot;
   finish it with Delete and with a revoke of an ancestor untyped; under a
   boot untyped, show the region stays dead and nothing reaches it.
7. **The badge recipe** (R16): revoke, then `CNode_CancelBadgedSends`, as
   the design says; then the wrong orders: cancel without revoke (the
   released senders queue again with the old badge), cancel with badge 0,
   cancel on a receive queue, revoke while the badged senders are queued
   with a `Call` whose message was already received.
8. **Finalisation inside finalisation** (M14, M15, M16): a CNode holding
   the last capability to its own TCB's CSpace root; a TCB whose IPC
   buffer, VSpace and CSpace all come from the untyped being revoked (the
   selfdelete test's round 1) with another thread blocked on it; a PML4
   finalised while its thread is blocked in IPC; an IRQ handler whose node
   slot holds the last capability to a notification whose last other
   capability is in a CNode being deleted.

## Where to attack from

- **Host first.** Mix `CNode_Revoke` and preemption into the M6 host
  fuzzer, `core/src/ipc/redteam.rs`, which already audits every slot
  after every step; or teach `model/`'s IPC harness revoke, which closes
  the gap STATUS.md records. The capability core's preemption hooks let a
  test act between any two steps of a revoke (`revoke_stopped_anywhere_then_a_different_call`
  shows how). These run under Miri in CI.
- **Ring 3** for the real kernel's preemption and finalisation hooks:
  `test=redteam-races`, `user/root/src/redteam/races.rs`,
  `tests/qemu/redteam-races.scenario`, with the PIT as in
  `redteam/irq.rs` and `forbid: KERNEL PANIC`.

## Done when

- Every attack above has been tried, with the test that shows it held or
  the finding that broke it; attack 5's same-priority race has a measured
  answer.
- Each finding has its write-up `docs/redteam/m10-<name>.md` and its
  proof of concept.
- The report `docs/redteam/m10-brief-2.md` names the commit, the
  guarantees attacked, what held and by which test, the findings, and
  what was left untried and why, with the R15 and R16 re-tests' results.

## After the run

Brief 2 ran at `a605c59` and found nothing; its report is
[`m10-brief-2.md`](../m10-brief-2.md). Its notes on this brief:

- **Attack 5's rewritten arguments "or its IPC buffer"**: `CNode_Revoke`
  and `CNode_Delete` take their arguments in MR0 and MR1, which are
  registers, and no capability, so only `TCB_WriteRegisters` can change
  them. The buffer matters for the calls whose extra capabilities are
  buffer words (Retype, Copy, Mint, Move, Mutate, Rotate).
- **Attack 5's partial revoke "needs the last capability to a CNode on
  that path"**, and R15's "holding a CNode on its path": a plain copy of
  such a CNode cannot cut the revoke short, and deleting its original
  hands its children to its untyped. What can is a revoke of an ancestor
  of every capability to the CNode (its original or its untyped), or the
  revoker's TCB. Root gives neither to a server or client. The threat
  model's R15 now says so.
- **Attack 5's same-priority copier**: the revoke finishes against one
  and three copiers; about seven could hold it off, which only root can
  make. The threat model records it as
  [R26](../../threat-model.md#accepted-risks).
- **K13** (threat model): its tests checked the queues and bindings of
  live objects only; `dead_names_nothing` now checks from the dead side.
