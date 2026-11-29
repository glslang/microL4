# M10 brief 8: the Hyper-V interface

Break the Hyper-V boundary: use the Hypervisor capability beyond its own
connection and rights, make the kernel read or write a SynIC page, reach
a hypercall or a synthetic MSR from ring 3, or make `vmbus` or `netvsc`
crash, loop or act outside their pages on what a hostile VMBus host
sends. A hostile hypervisor is out of scope (PLAN.md; threat model, "Out
of scope"). Prove each break with a test. This brief is a session of its
own. QEMU's TCG has no Hyper-V interface, so its ring-3 tests run only on
the owner's machine: the brief ends with images and instructions for
that run.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` ([Severity and
outcomes](../../threat-model.md#severity-and-outcomes), [How a finding is
proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept)),
ADRs 0020 and 0029, `tools/hyperv/README.md`, and in `docs/design.md`
Hyper-V interface (all of it, above all "The Hypervisor capability (M9)"
and "Attack surface") and Networking ("`vmbus`", "`netvsc`", "The mock
VMBus host", "DMA and trust", "The M9 Hyper-V check"); in `docs/abi.md`,
Hypervisor (its invocations, the Mint data word, the SynIC frames).
Record `git log --oneline -1`.

## The guarantees

| ID | Guarantee, in short |
| --- | --- |
| A3 | A Hypervisor Mint only narrows; a restricted capability acts only on its own connection with its own rights; `Eom` and `VpIndex` need an unrestricted one |
| A19 | User code can neither make a hypercall nor touch a synthetic MSR |
| M18 | The kernel never uses a SynIC page as an IPC buffer and never reads or writes the SIM or SIEF page after boot |
| M21 | For a user, the hypervisor touches only the kernel's input page and the SynIC frames, apart from the pages a VMBus message names; no overlay page covers untyped or any kernel object but its own page |
| K16 | A SINT is unmasked only while a handler exists, and its delivery follows the edge rule (at most three per Ack) |
| K17 | The kernel calls the hypercall page only once the MSR reads back enabled at `.hvcall`; it touches a synthetic MSR only with its privilege bit |
| I3 | `vmbus` names to the host only pages root gave it; `netvsc` can make the host write only its receive buffer |
| I6 | `vmbus` and `netvsc` take nothing the host writes on trust; `netvsc` acknowledges every receive-buffer packet once |
| I7 | `netvsc`'s Hypervisor capability may only signal its own connection; `vmbus` keeps the original |

Accepted, so not findings: R4 (`vmbus`, or any restricted capability
with `post`, can name any guest page; re-test that no capability with
`post` ever leaves `vmbus`), R5 (the host may write a GPADL's pages after
they are freed; check the teardown order by review), R19 (with
`netvsc.mnf=1`, other channels' doorbells), R20 (a hostile host's first
netvsc offer wins).

## The attacker

- **A compromised `vmbus`**: `vmbus::slot` (the unrestricted Hypervisor
  capability in slot 3, a copy of root's slot 12; its endpoint with Read
  and Grant; the slot 8 it mints `netvsc`'s capability into), the SIM and
  SIEF frames mapped write-back in its VSpace, SINT 2's notification, and
  `Frame_GetAddress` for its shared pages. It is trusted with the machine
  (R4); what it must not do is gain what the kernel forbids even it.
- **A compromised `netvsc`**: `netvsc::slot`, with the restricted
  capability in slot 7 (signal only, its channel's connection).
- **A thread holding a copy** of either capability, or of a narrowed one,
  by IPC.
- **A hostile VMBus host**, as far as `vmbus` and `netvsc` parse what it
  writes: SynIC messages, offers, ring buffers, NVSP and RNDIS packets.

## What earlier passes did

| Pass | What | Found |
| --- | --- | --- |
| M9 | `core/src/hyperv/invocation/tests.rs`: the four invocations' errors in the abi's order, `mint_narrows_never_widens_and_makes_an_original`, `a_restricted_capability_acts_only_on_its_connection_with_its_rights`; `core::hyperv`'s read-back decision | |
| M9 | `hvmock`, the mock host, with its own codec and hostile modes: `user/vmbus/src/tests/hostile.rs` (`hostile_messages_are_counted_and_ignored`, `offers_past_32_are_ignored`, `random_hostile_messages_never_derail_vmbus`), `user/netvsc/src/tests/hostile.rs` (`hostile_packets_are_refused_never_followed`, `raw_ring_bytes_never_panic`); `hvmock::Host::signal_restricted` fails a signal on another connection or without `signal` | |
| M9 red team | the drivers and the kernel's M9 pieces | nothing |
| M9 Hyper-V check | `m9-net` and `m9-net-mnf`: the hypercall MSR read back at `.hvcall`, SIMP and SIEFP on the slot 13 and 14 frames, SINT 2 as IRQ 1, VMBus 4.0, NVSP 5, NDIS 6.30, 100 of 100 datagrams echoed each | |
| M5 red team | `test=redteam-exceptions`' `rdmsr` and `wrmsr` probes (non-synthetic MSRs, on QEMU) | nothing |

Left open in STATUS.md for this brief: `netvsc`'s link block is written
once; FreeBSD's `hn_rndis_rxinfo` loops for ever on a per-packet element
of size 0 at offset 0, which `netvsc` refuses; a hostile host's first
offer wins. Nothing has run `vmcall` or touched a synthetic MSR from ring
3, on any platform.

## Attacks to try first

1. **The restricted capability** (A3, I7): every invocation, on a
   restricted capability with each combination of `post` and `signal`,
   on its own connection and on another; Mint chains: unrestricted to
   restricted `(c, post | signal)`, to `(c, signal)`, back to `(c, post)`
   (refused), to another connection (refused), with bits 26 to 63 set
   (refused); Mutate and Rotate with non-zero data; IPC transfer keeps the
   fields; a revoke of `vmbus`'s narrowed original reaches every copy
   made from it, through any number of Mints.
2. **No `post` leaves `vmbus`** (R4): read `vmbus::Bus::mint_data` and
   `start_hyperv`, and show from the host tests that the only capability
   `vmbus` mints carries `signal` alone.
3. **`PostMessage` and `SignalEvent` arguments** (M21): connection
   `2^24 - 1` and `2^24`; message type 0, 1, `2^31 - 1` and `2^31`;
   payload size 240 and 241; fewer registers than `3 + ceil(size / 8)`;
   flag `2^16 - 1` and `2^16`. A short post after a long one: the kernel
   writes the whole 256-byte input block every call, zeroing the payload
   past `payload_size`, so no byte of an earlier post, or of anything else
   in kernel memory, reaches the hypervisor; prove it with a host test
   over `core::hyperv`'s block encoder.
4. **Hypercalls and synthetic MSRs from ring 3** (A19): add probes in
   the style of `user/root/src/redteam/probes.rs`: `vmcall` (`0F 01 C1`),
   `vmmcall` (`0F 01 D9`), and `rdmsr` and `wrmsr` of the guest OS ID
   (`0x4000_0000`), the hypercall MSR (`0x4000_0001`), the VP index
   (`0x4000_0002`), the reference counter (`0x4000_0020`) and the SynIC's
   SCONTROL, SIEFP, SIMP, EOM and SINT2 (`0x4000_0080`, `0x82`, `0x83`,
   `0x84`, `0x92`; `core/src/hyperv.rs` names all but SINT2, which is
   `MSR_SINT0 + 2`). An MSR access at
   CPL 3 raises #GP before the hypervisor sees it; `vmcall` below CPL 0
   raises #UD (TLFS). On QEMU they show TCG's behaviour; build a VHDX for
   the owner's run, which is the one that counts.
5. **The SynIC pages** (M18): `TCB_SetIPCBuffer` and `TCB_Configure`
   with root's slot 13 and 14 frames, and with copies of them, must be
   `InvalidCapability`: the host test `set_ipc_buffer_errors_in_order`
   checks it against recorded addresses, but no test has offered the real
   frames on Hyper-V, so add a ring-3 probe to the image; grep
   `kernel/src/` for every use of
   `synic_pages` and of the recorded addresses, and show no path reads a
   frame through a capability but the IPC buffer's.
6. **A hostile host** (I6): extend `hvmock`'s hostile modes: a SIM slot
   whose header claims more than 240 bytes, message types out of range,
   the pending flag toggled, offers with duplicate IDs or another offer's
   connection ID, a rescind of `netvsc`'s channel mid-traffic, GPADL
   answers for unknown handles, ring indices past the ring or moving
   backwards, packets whose lengths cross the ring's end, RNDIS offsets
   and lengths whose sum overflows 32 bits, the per-packet element of size
   0 at offset 0, NVSP completions for unknown IDs, receive sections past
   the buffer, and link changes after setup. Each must be counted and
   refused, never followed, and never panic or loop. Then the double
   fetch: the host writes the rings, the SIM slot and the receive buffer
   while the guest reads them, so let `hvmock` rewrite a packet's header,
   a length, an RNDIS offset or a message's size between any two of the
   driver's reads of it (preemption at every access, as the end-to-end
   tests do, with the host hostile). Every value must be read once,
   checked, and used as read.
7. **Pages named to the host** (I3, R5): `vmbus` names only pages
   computed from `vmbus::Start` and `vmbus::layout` (`hvmock` fails any
   other: `a_connect_naming_another_page_fails_the_test`,
   `a_gpadl_naming_another_page_fails_the_test`); review
   `root::network::vmbus_start`'s page checks; review that no driver
   releases a page it shared before its GPADL is torn down, and that root
   never revokes them during the run.
8. **The hypercall page** (K17): review `kernel/src/arch/x86_64/hyperv.rs`
   against ADR 0029: no capability unless the MSR reads back enabled at
   `.hvcall`; `HypercallMsr::off` for a page enabled elsewhere, which no
   test reaches; the disassembly check's `.hvcall` rule. Then M21's other
   half: for every overlay the firmware or the kernel may have enabled
   (the hypercall page, the SIM and SIEF, the VP assist page, the
   reference TSC page; the monitor pages are `vmbus`'s, R4), say where it
   lies and show that no untyped or kernel object but its own page covers
   it (the design's "No hypervisor overlay page" row; at the M3 check the
   firmware had left only SCONTROL on, which the kernel turned off).
9. **A SINT flood** (K16, Hyper-V only): the host can send messages as
   fast as `vmbus` takes them; the kernel's delivery is the edge rule
   (three per Ack). Review, and measure on the owner's run if a probe is
   cheap.

## Where to attack from

- **Host first:** `core/src/hyperv/` for the capability and the
  hypercall input, `user/hvmock/`, `user/vmbus/src/tests/` and
  `user/netvsc/src/tests/` for the host's side. CI runs Miri on `l4core`
  only; run the drivers' tests under Miri locally, as M9 did.
- **Ring 3:** new probes in `redteam/probes.rs` or `test=redteam-hyperv`,
  with a scenario that passes on QEMU (where the probes show TCG's
  behaviour and `GetSint` is `IllegalOperation`) and a VHDX for Hyper-V.
- **The owner's run:** a CI artifact with each image (as
  `microl4-vhdx-m9-check`), a `tools/hyperv/*.scenario` for
  `Test-L4Vhdx.ps1 -Scenario` where it helps, and a README row naming the
  lines to record.

## Done when

- Every attack above has been tried, with the test that shows it held or
  the finding that broke it.
- The Hyper-V images exist in CI with their README rows, and the report
  says which the owner has run and what they showed; A19 and M18 stay
  open in STATUS.md until then.
- Each finding has its write-up `docs/redteam/m10-<name>.md` and its
  proof of concept.
- The report `docs/redteam/m10-brief-8.md` names the commit, the
  guarantees attacked, what held and by which test, the findings, the R4
  re-test, and what was left untried and why.

## After the run

Brief 8 ran at `9b93f1f` and found one low finding, accepted; its report
is [`m10-brief-8.md`](../m10-brief-8.md). `redteam-hyperv` waits for the
owner's Hyper-V run. Its notes on this brief:

- **"Make `vmbus` or `netvsc` crash ... on what a hostile VMBus host
  sends"**, and attack 6's "never panic": the design has both stop on
  purpose on a host that refuses them (`vmbus` when the host takes none
  of its versions or fails 20 posts, `netvsc` on a refused setup step or
  `SignalEvent`), which is the host denying service. The threat model's
  "Out of scope" now allows a driver to stop on a host that refuses it.
  Attack 6's rescind of `netvsc`'s channel mid-traffic is the finding: it
  ends `netvsc` at its next signal with no refusal
  ([`m10-netvsc-rescind-panic.md`](../m10-netvsc-rescind-panic.md),
  [R25](../../threat-model.md#accepted-risks)).
- **Attack 3's "fewer registers than `3 + ceil(size / 8)`"** is
  `TruncatedMessage` only after the three value checks: a size of 241
  with no payload is `InvalidArgument(2)`, in the order the abi's table
  gives.
