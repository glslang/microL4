# M10 red team, brief 2: revoke and delete races

**Brief:** [`briefs/2-revoke-delete.md`](briefs/2-revoke-delete.md).

**Ran against:** `a605c59` (the lead's base for this brief: `f9cd8ab` with
brief 6's host fuzzer, `core/src/syscall/redteam.rs`, and
`test=redteam-fuzz`), with the lead's `600227a` cherry-picked as
`88bf6e4` (root's tests map their pages near the top of its page table,
so `captransfer`, `tlb` and `redteam-selfdelete` survive the image
growing past 0x500000; its `redteam/caps.rs` hunk dropped, as this base
has no brief 1). On this brief's last commit: `cargo fmt --all --check`,
`cargo xtask clippy` and `cargo +1.100 xtask clippy` clean, the full
`cargo xtask test` passed (65 scenarios, `redteam-races` among them),
and Miri passed the three Miri forms (`cargo +nightly miri test -p
l4core --lib syscall::redteam::races`, 3 min 51 s with the build: about
70 s a test, which CI's "Miri on core (the rest)" shard gains).

**Result:** no finding, so no write-up of one, no fix and no ADR
(`docs/abi.md` is unchanged). Every attack of the brief was tried and
held. Attack 5's same-priority race has a measured answer: the revoke
finishes, and deletes about seven times faster than a ring-3 thread can
copy (below).

## What was built

### Host: `core/src/syscall/redteam/races.rs`

A child module of brief 6's fuzzer (one line, `mod races;`, in
`core/src/syscall/redteam.rs`), so it reuses brief 6's world, its kernel
`Fuzz` (`IpcTestKernel` with `arch::Objects`'s paging hooks) and its
checks: after every system call `World::check` (`sched::check_exit`,
`ipc::check`, `check_notifications`, `irq::check`, `cdt::check_slot` on
every live slot and no link to a dead one, the paging links, the reply
capability rules, `is_final`), and this module's own:

- **`dead_names_nothing`** (K13, M14): every thread no TCB capability or
  TCB Zombie names is `Inactive`, in no ready queue, endpoint or
  notification queue, unbound and without a fault; `current` is live; no
  reply capability names a dead thread; and no live thread is blocked on,
  or bound to, an endpoint or notification no capability names. Brief 6's
  checks walk only live objects, so a dead thread left bound, or a thread
  left queued on a finalised endpoint, passes them: with `cancel_all_ipc`
  removed from endpoint finalisation, or `unbind_notification` from
  `tcb::finalise`, only this check fails (both tried).
- **`arena_is_clear`** (M17): after a completed revoke of the 2 MiB arena
  untyped, it has no children and no capability in any live slot (CNodes,
  TCBs, Zombies, the IRQ node, and slots found through derivation links)
  names memory in it.
- **`check_transfer`** (attack 1): when a receiver takes thread 0's queued
  message, what moved is exactly what thread 0's three pointers name at
  that moment: two capabilities to the endpoint unwrapped with their
  badge and the third copied beside its source; an empty slot or a Zombie
  ends the transfer with nothing; another capability put there since is
  copied as it is now. All three cases occur.

**The races world**, built from the arena by `Untyped_Retype`: endpoints
E1 and E2, notifications N1 and N2, CNode K (radix 2, a 6-bit guard), a
4 KiB untyped U, frame F, a PML4 and TCB T6, with copies and badged
copies of each. Threads block on them every way there is: T6, whose
CSpace is K, VSpace the arena PML4 and IPC buffer F, received C2's `Call`
(so it holds C2's reply capability) and sends on E1 through K; thread 3
received thread 1's `Call` and saved the reply capability into K's slot
1; threads 3 and 4 (bound to N2) receive on E2; thread 0 sends on E1
with three capabilities; thread 2's fault goes to E1; thread 5, bound to
N1, waits on N1, a copy of which is GSI 5's IRQ node capability. A
revoker R and an actor A are threads of their own.

**A's twenty-one moves**, made at a preemption point of R's call: receive
on E1; copy a descendant; move the revoked slot away; retype from the
arena; copy the arena (`RevokeFirst`); rewrite R's MR0 with
`TCB_WriteRegisters`; raise GSI 5; Ack its handler and raise it again
(once the first signal has woken N1's waiter, this one stays pending on
N1, as it did at 9 points); delete K (itself preempted); suspend
and resume thread 1; delete T6 and unbind thread 4; revoke E1 (itself
preempted); send on E2; delete thread 1 (the caller whose reply is saved
in K); delete thread 5 (bound, waiting on its notification); send on
K's slot 1 (the saved reply capability, or what is left); cancel E1's
badge-0x21 senders; delete the arena PML4's root capability; give T6
another VSpace while it is blocked (its PML4's last capability goes);
refill thread 0's emptied pointer slots with other capabilities.

| Test | Attacks | What it does |
| --- | --- | --- |
| `a_revoke_preempted_once_anywhere_with_every_move` | 1, 2, 3, 4, 5, 8 | R revokes the arena, preempted once at each of its points, each move made there; then the arena is revoked again wherever it is, must be clear, C2 still waits for its lost reply, and every thread restarts: a `Send` does nothing, a `Recv` faults to its handler, thread 2's fault looks its handler up again and stops |
| `a_revoke_preempted_everywhere_with_moves_between` | the same | R preempted at every point, A moving between each, the moves in turn from each start and 40 random orders |
| `an_endpoint_and_a_notification_die_inside_a_cnodes_zombie` | 2, 5, 8 | K holds the last capabilities to E1 (a sender and a fault queued), E2 (two receivers) and GSI 5's handler, whose IRQ node slot holds N1's last capability but K's: R deletes K, preempted anywhere and everywhere, A raising the interrupt, rewriting R's arguments, receiving, suspending the caller, deleting the bound waiter, retyping; N1 is finalised inside the handler's finalisation inside K's Zombie |
| `zombies_left_behind_refuse_everything_but_moves_and_finish` | 6 | a Delete of K (a CNode) or T6 (a TCB) cut short at each point: Copy, Mint, CancelBadgedSends, SaveCaller into it, invoking it and invoking through it all fail and change nothing; Mutate, Move and Rotate move it whole; Delete, a revoke of the arena, or the arena's deletion then Delete, finish it, and no untyped then covers the region |
| `only_an_ancestor_of_the_revokers_path_cuts_its_revoke_short` | 5 (R15) | R's CSpace is CNode P; A, at every point of R's revoke, deletes or revokes its plain copy of P, deletes P's original, gives R another CSpace with `TCB_SetSpace`, or revokes P's original |
| `a_thread_deletes_its_own_last_tcb_capability_from_its_own_cspace` | 8 | T6's last TCB capability lies in K, its own CSpace root, and K's last capability but one in T6's slot 0; T6 deletes it, preempted anywhere |
| `the_badge_recipe_and_its_wrong_orders` | 7 (R16) | below |
| `random_calls_leave_nothing_naming_the_dead` | K13, M14 | brief 6's random calls with `dead_names_nothing` over every TCB the run has seen, until its memory is used again |
| `a_revoke_preempted_with_moves_under_miri`, `a_cnodes_zombie_under_miri` | | short forms for Miri, with the badge test's recipe; the rest are `#[cfg_attr(miri, ignore)]`, and under Miri `audit` runs every sixteenth time |

The arena's revoke passes 25 preemption points in the races world; the
three revoke tests run 587 revokes between them (each move at each of
the 25 points, and 61 revokes preempted at every point).
`random_calls_leave_nothing_naming_the_dead` ran 600,000 steps (six
seeds of 100,000, `REDTEAM_SEEDS=6`, release profile) and 200,000 more
with a count: 7,909 of those steps ended with a finalised thread to check.
Its default run (three seeds of 6,000) has none, so only the long run
counts.

### Ring 3: `test=redteam-races`

`user/root/src/redteam/races.rs` and `races/pit.rs`,
`tests/qemu/redteam-races.scenario` (`forbid: KERNEL PANIC`, `forbid:
TEST FAIL`, `exit: success`). Every exit of the selftest kernel runs
`sched::check_exit` and every slot access `Objects::check_slot` (debug
assertions), so these runs also check the real kernel's hooks:
`tcb::finalise` with `fpu::forget`, `thread::forget` and the debug list,
`ipc::finalise`, `irq::finalise` and the paging hooks.

1. **The same-priority race** (attack 5): CNode C (4,096 slots) holds
   4,000 children of B, an endpoint badged 1; V revokes B. Each child went
   right after B, so the revoke deletes C[3999] first and C[0] last; a
   copier plays its best game, copying C[i] and then always its own newest
   copy, so every copy lands behind the revoke's front, into C's free
   slots and then those the revoke frees, a busy one retried until free.
2. **The PIT race** (attacks 1, 2, 4): an untyped U holds E1, E2, N, a
   256-slot CNode with 240 copies of them, and W0's TCB (W0 receives on
   E2). X0 sends and X1 calls on E1, X2 receives on E2, X3, bound to N,
   waits on it. V (100) revokes U while the PIT at 18.6 kHz on GSI 2
   preempts it; the root task (255), waiting on the PIT's notification,
   acts at each interrupt: receives X0's message, sends on E2, then copies
   a descendant of U each time. Then X1's `Call` must get
   `InvalidCapability`, X2 (unless the send reached it) and X3 must
   restart, find nothing and deliver a `CapFault` to the root task's
   endpoint, and a retype from U must succeed (no children).

Two runs (QEMU 8.2.2 TCG, dev profile, selftest kernel; the second
inside the full `cargo xtask test`, beside another boot):

| Race | V's revoke took | Copies made during it |
| --- | --- | --- |
| no copier | 19.9 ms, 19.6 ms | 0 |
| 1 copier, started after V | 42.7 ms, 41.3 ms | 492, 495 |
| 1 copier, started before V | 41.3 ms, 29.5 ms | 504, 263 |
| 3 copiers, started before V | 143.6 ms, 85.9 ms | 1,391, 1,502 |
| the PIT race | 2,008 and 27 preemptions, the root task acting at each | one per interrupt from the third |

The root task's own 4,000 copies took 138 to 228 ms.

## Attack by attack

1. **Revoke under queued IPC.** Held. A receiver taking thread 0's message
   at any point of the arena's revoke gets exactly what the pointers name
   then (`check_transfer`): both unwrapped while E1's badged copy lives,
   the frame's copy beside its source while it lives, nothing once a
   pointer's slot is empty, and the new capability once the slot is
   refilled; every received copy is a descendant, so the completed revoke
   leaves none (`arena_is_clear`). Deleting the sender's endpoint
   capability (`RevokeE1`, the arena's revoke) restarts it once it is the
   last; on ring 3 X0's send completes either way.
2. **An endpoint dies with every kind of waiter.** Held, by the three
   routes: deleted directly (the moves `RevokeE1`, `DeleteK`), finalised
   inside a revoke of its untyped with preemption between the other
   deletions (both exhaustive tests; ring 3 with the PIT), and inside a
   CNode's Zombie (`an_endpoint_and_a_notification_die_inside_a_cnodes_zombie`).
   Every sender, caller, receiver and waiter restarts, looks its pointer
   up again and finds an empty slot (a `Send` does nothing, a `Call` gets
   `InvalidCapability`, a `Recv` faults to its handler); thread 2's fault
   re-raises, finds its fault endpoint gone and stops.
3. **Reply capabilities whose holder or caller goes.** Held (A8). The
   caller deleted (`DeleteCaller`), suspended and resumed
   (`SuspendCaller`) while its reply capability sits in K during the
   arena's revoke: the saved capability goes with it, and a `Send` on K's
   slot 1 afterwards reaches nobody (`SendSavedReply`). The holder T6
   deleted with C2's reply capability in its caller slot: C2 stays
   `BlockedOnReply`, as `docs/abi.md` ("Reply capability", lost reply)
   says, and nothing names T6.
4. **Notifications.** Held. N1, with its bound thread waiting on it and a
   copy in the IRQ node, dies inside the revoke and inside K's Zombie
   (there inside the IRQ handler's own finalisation); thread 5, bound and
   waiting, deleted mid-revoke (`DeleteBoundWaiter`); N2, bound to thread
   4 waiting on E2, finalised under it; GSI 5 raised at preemption points,
   and raised again after an Ack, so that a signal is pending on N1
   (`Active`) when the revoke finalises it.
5. **A preempted revoke and a second thread.** Held:
   - the revoked slot moved away: the restarted call revokes the empty
     slot (`NoError`), the moved untyped keeps its remaining descendants,
     and a revoke of it finishes;
   - R15: see below;
   - a copier at the same priority: the revoke finishes (the table);
   - a retype from the untyped being revoked makes a child the revoke
     then deletes; a copy of it is `RevokeFirst`;
   - R's MR0 rewritten with `TCB_WriteRegisters` while it is `Restart`:
     the restarted call revokes (or, for K's Delete, deletes) U instead,
     a fresh call; the work done stays done, and the arena's revoke
     finishes the rest. A preempted `CNode_Delete` of a CNode, rewritten
     the same way, leaves K's Zombie, which a Delete of K finishes.
6. **Zombies left behind.** Held (M15): see the Zombie test. A Mutate of
   a Zombie succeeds as a Move, the data word applying only to a CNode,
   as Mutate does for every non-CNode type; invoking through a Zombie is
   `InvalidCapability`, since the lookup stops at it as at any non-CNode.
7. **The badge recipe.** Held (R16, below).
8. **Finalisation inside finalisation.** Held (M14 to M16): T6 deleting
   its own last TCB capability inside its own CSpace; T6, whose CSpace,
   VSpace and IPC buffer are all arena objects, with C2 blocked on its
   reply and itself queued on E1, finalised by the arena's revoke; the
   arena PML4 finalised while T6 is blocked (`ReplaceT6Space` after
   `DeletePml4`); GSI 5's handler, whose IRQ node slot holds N1's last
   capability, finalised inside K's Zombie while N1's other capability
   was in K.

## The guarantees attacked

| ID | Held | By |
| --- | --- | --- |
| A6 | yes | `cdt::check_slot` on every live slot after every call of every test above, and `is_final` against every other live capability |
| A8 | yes | the reply rules after every call; `DeleteCaller`, `SuspendCaller`, `SendSavedReply`; C2's lost reply |
| M11 | not directly | no mapped capability moves in these tests; the `vspace` proptest and brief 4 cover it |
| M14 | yes | `dead_names_nothing`, `arena_is_clear`; ring 3: the PIT race's retype from U |
| M15 | yes | the Zombie test, the CNode-Zombie test, T6's self-deletion |
| M16 | yes | brief 6's slot checks after every call; both kernels' `check_slot` on ring 3 |
| M17 | yes | `arena_is_clear` after every completed revoke; `test=redteam-races`'s empty C |
| K12 | yes | `ipc::check` and `check_notifications` after every call; every restarted thread run to the end |
| K13 | yes | `dead_names_nothing`, here and over 800,000 of brief 6's random steps |

**R15 re-test** (`only_an_ancestor_of_the_revokers_path_cuts_its_revoke_short`).
R's lookup path runs through its CSpace root P (in its TCB) and P's slot
1. With a plain copy of P, A cannot cut R's revoke short at any point:
deleting or revoking the copy changes nothing on the path (a plain copy
has no children), nor does deleting P's original, whose children, R's
root and P[1], pass to P's untyped and keep P alive. With R's TCB, A's
`TCB_SetSpace` makes the restarted call a fresh one in the new CSpace
(it fails its lookup); R's old root cannot be deleted while it is P's
last capability (`check_cspace_deletion`). With P's original, A's
revoke deletes R's root and P[1], its children: R's restarted call finds
no CSpace and stops on the fault, the arena's revoke left part done
(seen at most points; at the last one the work was already done), and A
finishes it through its own path. So making another thread's revoke
partial takes an ancestor of every capability to a CNode on its path, or
its TCB. Root gives no server or client either: each CSpace's original
and every untyped stay root's, and no server holds a TCB (I1). The
revoke's own work destroying its path (R15 proper) was not set up on
the host; `redteam-selfdelete` meets it on ring 3.

**R16 re-test** (`the_badge_recipe_and_its_wrong_orders`): revoke B,
then `CNode_CancelBadgedSends`: the copy is gone, both released senders
restart and find it empty, the queue stays empty, and the caller already
received keeps its reply capability and gets its reply with badge 0.
Cancel without revoke: both released senders queue again with badge 0x42
(the accepted risk, as stated). Cancel through the unbadged original
(badge 0) does nothing; through the clients' copy, without all four
rights, `IllegalOperation`. Cancel on a receive queue leaves both
receivers waiting.

## Attack 5's same-priority race, answered

The revoke finishes. On QEMU TCG it deletes about 200 capabilities a
millisecond (4,000 in 20 ms alone); a ring-3 `CNode_Copy` takes about 35
µs (the root task's 4,000 in 139 to 228 ms), so one copier at the
revoker's priority, playing its best game, doubles the revoke's time and
adds 260 to 500 copies, and three take it to 86 to 144 ms (about 1,400
to 1,500 copies).
Each slice the revoker deletes more than the copiers add, so the
remaining run shrinks every round. Extrapolated, about seven copiers at
the revoker's priority, each with an IPC buffer and free slots, would
add as much as it deletes and could hold the revoke off for as long as
they run: the revoker still gets its share of the CPU (T2 holds), but
its work grows. That needs threads at the revoker's priority holding a
descendant, which only root can make (no server holds a TCB or an
untyped, I1, and servers run above their clients, T5); seL4's revoke has
the same property. No guarantee claims more, so this is recorded, not a
finding. At a higher priority one copier starves the revoker anyway
(T1). The PIT race is the opposite case: the root task at 255 copying
one descendant at every interrupt (every 54 µs) still lost to the revoke,
however many interrupts it took (27 in one run, 2,008 in another, as the
boot shared the machine).

## What was left untried, and why

- **Seven or more same-priority copiers**: root's buffer frame gives
  three thread IPC buffers; more need frames mapped for them. The
  threshold above is extrapolated from one and three.
- **R15 proper on the host** (a revoke whose own work destroys a CNode on
  its path): covered by `l4core`'s `a_revoke_restarted_by_looking_its_slot_up_again_is_cut_short`
  and `redteam-selfdelete`; not repeated.
- **M11 under races**: no mapped Frame or paging structure is moved or
  swapped in these tests (the `vspace` proptest does that with random
  preemption).
- **Ring 3 for the Zombie and badge tests**: host only; `test=badge`
  already runs the recipe on ring 3.
- **Rewriting a preempted revoker's IPC buffer**: not possible to matter.
  `CNode_Revoke` and `CNode_Delete` take their two arguments in MR0 and
  MR1, which are registers, and no capability; only `TCB_WriteRegisters`
  can change them, which was tried.

## What the brief or the threat model gets wrong

- Attack 5 asks to rewrite a preempted revoke's or delete's arguments
  "or its IPC buffer from a second thread": their arguments are in
  registers only, so the buffer is irrelevant to them (it matters for
  Retype, Copy, Mint, Move, Mutate and Rotate, whose extra capabilities
  are buffer words; brief 3 does Retype).
- R15 says "no thread can make another's revoke partial without holding
  a CNode on its path". Holding a capability to such a CNode is not
  enough: a plain copy gives no power over the path. What is needed is
  an ancestor of every capability to a CNode on the path (its original
  or its untyped), or the revoker's TCB. The conclusion stands: root
  gives neither to a server or client.
- K13's "Enforced by" named host tests that check the queues and
  bindings of live objects only; nothing checked from the dead side.
  `dead_names_nothing` does now, and could join brief 6's `World::check`
  cheaply (it is quadratic only in the threads).
