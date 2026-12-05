# M12 red team: a racing host cannot keep synthvid writing for ever

**Guarantee:** I6, and the threat model's "Out of scope", which says the
drivers "must not crash, loop for ever, or act outside their own pages"
on what the host sends, attacked by the M12 red-team pass.

**Severity:** low. A hostile VMBus host that writes the outbound ring's
read index in step with `synthvid`'s two loads of it keeps `synthvid`
spinning at priority 135, above term (125) and tui (100), which then
never run again on that core; it gains no authority, and the host can
deny the screen anyway.

**Where:** `user/synthvid/src/video.rs` (`Video::send`, a plain `loop`
round `Outbound::write` and `Outbound::ask_room`); the design's
`synthvid` ("asks for room as netvsc does") and `vmchan`; netvsc's
bounded `Adapter::write` (`user/netvsc/src/adapter.rs`), which M10's
brief 8 hardened against the same host.

**Status:** fixed in the M12 close (the commit that adds this file).
Found by the M12 red-team pass at `0e5e8d5`.

## What breaks

1. A `DAMAGE` signal from term (or a `CHANNEL` signal from `vmbus`) runs
   `Video::on_signal`, which drains the inbound ring and then sends a
   dirty rectangle (or the pointer messages it owes) through
   `Video::send`.
2. `send` calls `Outbound::write`, which loads the outbound ring's
   `READ_INDEX`. The host has just set it 8 bytes past the write index,
   so the ring looks full: `WriteError::Full`.
3. `send` calls `Outbound::ask_room`, which stores the pending send size,
   fences and loads `READ_INDEX` again. The host has now set it equal to
   the write index, so the ring looks empty: `Ok(true)`, and `send`
   loops to step 2.
4. A host on its own processor that times its stores against those two
   loads every time round keeps `synthvid` in `send` for ever. No
   affinity is set, so it holds core 0 at priority 135: console, `vmbus`
   and `hvkbd` above it still run, term and tui below it do not.

netvsc's `write` stops after its second try ("the room was there and
then was not: only a host that moved its read index back"); synthvid's
copy of the pattern dropped that bound. A host flipping the index
blindly only lengthens the loop; keeping it going needs M10 brief 8's
racing host (`preempt.rs`).

## The test

`user/synthvid/src/tests/e2e/redteam.rs`,
`a_host_that_moves_its_read_index_back_cannot_keep_synthvid_sending_for_ever`:
an honest rig with dirt wanted, then a hook before each load of the
outbound `READ_INDEX`, odd loads seeing the ring full and even ones
empty; term publishes one rectangle and signals `DAMAGE`. The test
requires at most 4 loads, the rectangle still pending and nothing
written. Before the fix the hook panicked at load 10,001: `synthvid read
the outbound read index 10001 times in one DAMAGE signal`.

`cargo test -p synthvid --lib redteam`

**How sure:** certain for the loop (the test drives the real `Video`
through the real rings); that a real Hyper-V host can win the race every
time round is M10 brief 8's model, not observed.

## Proposed fix

Bound `send` as netvsc's `write` is: two tries, then `Wrote::Wait`; the
pending send size `ask_room` stored makes the host signal once there is
room, and the dirt waits for that signal.

## The fix

As proposed: `Video::send` tries at most twice and returns
`Wrote::Wait` after, with netvsc's comment. The test runs in the suite
(no longer ignored) and passes; the other 25 synthvid tests are
unchanged.
