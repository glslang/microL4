# M10 red team: netvsc never crashes on what the host does

**Guarantee:** I6 (and the threat model's "Out of scope", which says the
drivers "must not crash, loop for ever, or act outside their own pages"
on what the host sends), attacked by brief 8.

**Severity:** low. A hostile VMBus host, or an honest one whose
administrator hot-removes the network adapter, can make `netvsc` panic
at its next signal, which ends the run through root's `watch`; it gains
nothing else, and the host can deny the network service anyway.

**Where:** `user/vmbus/src/bus.rs` (`Bus::rescind`: a CHRESCIND of
netvsc's channel revokes the capability vmbus minted, `System::revoke`),
`user/netvsc/src/run.rs` (`Host::signal_event`: an invocation error is a
panic) and `user/netvsc/src/adapter.rs` (`Adapter::doorbell`: a status
other than success is `Failure::Signal`, which `run` makes a panic); the
design's `vmbus` ("Offers": a rescind "revokes the capability `vmbus`
minted for it ... and `netvsc` stops hearing from the host") and `netvsc`
("Signalling": "a status other than success is a failure, and `run`
panics").

**Status:** accepted by the lead, as
[R25](../threat-model.md#accepted-risks); the `netvsc`-only fix below
is a follow-up, not done. Found by brief 8 at `9b93f1f`.

## What breaks

The design says that after a rescind of netvsc's channel `netvsc` "stops
hearing from the host". It does, but it does not stop talking to it:

1. The host posts CHRESCIND for netvsc's channel, at any time after the
   channel is open. On Hyper-V that is what removing the VM's network
   adapter while it runs does (from memory of Linux's hot-remove path);
   a hostile host can send one whenever it likes.
2. `vmbus::Bus::rescind` prints `vmbus: netvsc channel <id> rescinded`,
   calls `System::revoke`, which revokes and deletes slot 8 (the
   narrowed original), so the copy in netvsc's slot 7 goes, and stops.
3. `netvsc` is not told. The next time it writes the outbound ring (a
   frame from `net`, or an acknowledgement still queued), it signals the
   host: `Hypervisor_SignalEvent` on an empty slot 7, an
   `InvalidCapability` error, which `run.rs`'s `Host::signal_event` turns
   into `panic!("netvsc: Hypervisor_SignalEvent: ...")`.
4. Root's `watch` gets netvsc's fault and ends the run.

The same end comes without a rescind from a host that answers a
`SignalEvent` with any status but success (`Failure::Signal`), as the
design intends, and from every setup step the host refuses
(`netvsc::Failure`), and on vmbus's side from a host that takes none of
the three VMBus versions or fails 20 posts in a row: all are the host
denying service, which it can always do. What is new here is that an
ordinary host operation, a rescind, ends `netvsc` without the host
refusing anything, while the design says only that `netvsc` goes quiet.

No authority moves: the revoke works as designed (I7), and nothing past
netvsc's own CSpace is touched.

## The test

`user/netvsc/src/tests/redteam.rs`,
`a_rescind_mid_traffic_ends_netvsc_at_its_next_signal` (`cargo test -p
netvsc --lib a_rescind_mid_traffic`): netvsc up on the mock host, one
frame sent, the channel rescinded, then the revoked capability modelled
as a refused signal (the host rig cannot make the kernel's
`InvalidCapability`; on the target that path panics one line earlier, in
`run.rs`); `net`'s next frame ends in `Failure::Signal { connection: 14,
status: HV_STATUS_INVALID_CONNECTION_ID }`. The test asserts the
accepted behaviour, and passes.

**How sure:** certain for the code path (review of `run.rs` and
`Bus::rescind`, and the test for the adapter's half); that Hyper-V sends
CHRESCIND on a hot-remove is from memory.

## Proposed fix

Accept: only the host reaches it, the run ends with a line that names the
cause, and the host can always deny service. If the lead prefers a fix,
the smallest is in `netvsc` alone: treat a failed `SignalEvent`, the
invocation error included, as the channel gone, print `netvsc: the
channel is gone (<why>); stopping`, and from then on take frames from
`TX_FILLED` and drop them (counted), as `vmbus` already stops; `Stats`
keeps working. The threat model's "must not crash" should then also say
that a driver may stop, by design, on a host that refuses its setup.

## The fix

None: accepted by the lead (R25). The threat model's "Out of scope"
now says a driver may stop on a host that refuses it.
