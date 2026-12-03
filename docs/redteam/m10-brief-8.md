# M10 red team, brief 8: the Hyper-V interface

**Brief:** [`briefs/8-hyperv.md`](briefs/8-hyperv.md), with the lead's
changes: base `9b93f1f` (briefs 1 to 7 landed), the Hyper-V tests added to
CI's `microl4-vhdx-m10-check` loop and `tools/hyperv/README.md`'s "At
M10".

**Ran against:** `9b93f1f`, with this brief's tests on top; every
scenario of `cargo xtask test` ran on the final commit.

**Guarantees attacked:** A3, A19, M18, M21, K16, K17, I3, I6, I7; R4
re-tested, R5, R19 and R20 recorded.

**Result:** no finding against the kernel. One low finding against
`netvsc`, proposed as accepted, and fixed after the milestone (R25; the
write-up's "The fix"):
[`m10-netvsc-rescind-panic.md`](m10-netvsc-rescind-panic.md) (I6): a
rescind of netvsc's channel, which a hostile host can send at any time
and Hyper-V sends when the adapter is removed, makes vmbus revoke
netvsc's capability without telling netvsc, whose next `SignalEvent` is
then an invocation error that `run` makes a panic, ending the run. Only
the host reaches it, and the host can always deny service; a proposed fix
is in the write-up.

**The owner's run:** `redteam-hyperv` is in `microl4-vhdx-m10-check`, with
its expected lines and a row in `tools/hyperv/README.md`; it has not run
yet, so A19 and M18 stay open in `STATUS.md` until it does. On QEMU it
passes with the probes alone (TCG's behaviour) and slots 12 to 14 null.

## What held, and the tests that show it

| Attack | Guarantee | Held by |
| --- | --- | --- |
| 1, the restricted capability | A3, I7 | `core/src/hyperv/redteam.rs`: `every_invocation_of_every_capability_follows_the_abi` (eight kinds, each made by `CNode_Mint` from the boot capability: unrestricted, and restricted with each of `post` and `signal` on `0x2_0011`, 0 and `2^24 - 1`; about 10,000 calls of `PostMessage` and `SignalEvent` on their own connection, its neighbours, 0, `2^24 - 1`, `2^24`, `c + 2^24`, `c + 2^32` and `u64::MAX`, with every type, size and length edge, `Eom`, `VpIndex` and every reserved label, against an oracle written from `docs/abi.md`'s tables: the error in the abi's order, no hypercall and no slot changed by a failure, exactly the oracle's hypercall and input otherwise); `mint_chains_narrow_and_never_widen` (boot to `(c, post | signal)` to `(c, signal)`, back to `(c, post)`, sideways to `c ± 1` and 0, and each of bits 26 to 63 from three kinds, all `IllegalOperation`; down to no right and never back; data 0 copies with the fields kept and not an original; connection 0 with `signal` is a data word of `1 << 25`, so no Mint turns a restricted capability into a copy of the unrestricted one; Mutate and Rotate with any non-zero data refuse every kind and leave the source); `ipc_transfer_keeps_the_fields_and_a_revoke_takes_the_copy_back`; `a_revoke_of_a_narrowed_original_reaches_every_copy_through_any_number_of_mints` (64 seeds of random copies, narrowing Mints, Mints with data 0, Moves and IPC transfers from one narrowed original, beside copies of another: its revoke empties every slot made from it and nothing else). Two of three planted bugs caught (the third, a mask on the connection, is unreachable behind the `2^24` check). On Hyper-V: `redteam-hyperv` part 3 |
| 2, no `post` leaves `vmbus` | R4 | review: `vmbus::run`'s `Os::mint` is the only `CNode_Mint`, of slot 3 into slot 8 with `Bus::mint_data`, which is `Restriction::signal_only(connection).data()`; the only capability `vmbus` sends is slot 8, in `Attach`'s reply (`run::message`). `user/vmbus/src/tests/redteam.rs`: `no_capability_with_post_ever_leaves_vmbus` (netvsc offered on the message connection 1, on 0, on `2^24 - 1`, on storvsc's connection, and on connections with reserved bits, which the offer table refuses so the next netvsc offer wins: every Mint word is the connection with bit 25 alone, never bit 24, never 0); `a_re_offer_after_a_rescind_mints_nothing`; `the_bus_survives_a_host_racing_its_slot` (300 seeds: only signal-only words). R4 stands as accepted: only `vmbus` itself holds `post` |
| 3, the arguments and the input block | M21 | `core/src/hyperv/redteam.rs`: `every_argument_edge_of_post_message_and_signal_event` (every payload size 0 to 241 with exactly `3 + ceil(size / 8)` registers and with one fewer, connection `2^24 - 1` and `2^24`, type 1, `2^31 - 1`, 0, `2^31`, `2^32 + 1`, flag `2^16 - 1`, `2^16`, `2^48`; each passing edge reaches the hypervisor as the abi encodes it, `rdx` bits 48 to 63 always 0); `a_short_post_after_a_long_one_carries_nothing_of_it` (after a 240-byte post of `0xFF`s, every size 0 to 240 with every payload register, the registers past them and the IPC buffer's 120 words all `0xFF`: the block equals one built byte by byte from `HvCallPostMessage.md`'s layout, the reserved word 0 and every byte past the size 0); `the_block_encoder_takes_only_the_payload_bytes` (20,000 random payload slices of 0 to 39 words, sizes 0 to 299). Review: `arch::hyperv::post_message` writes the whole 32-word block with one volatile store of `*call.block()` into the input page, a page-aligned BSS static nothing else writes; `SignalEvent` passes `r8 = 0`. A planted bug that keeps the bytes past the size is caught by four of the tests. On Hyper-V: `redteam-hyperv` part 3 sends the edges through the real hypercalls, on connections no channel uses |
| 4, ring 3 | A19 | `test=redteam-hyperv` part 1 (`tests/qemu/redteam-hyperv.scenario`): `vmcall` and `vmmcall` end in `#UD`; `rdmsr` and `wrmsr` of the guest OS ID, hypercall, VP index, reference counter, reference TSC page, TSC frequency, APIC EOI, VP assist page, SCONTROL, SIEFP, SIMP, EOM, SINT2 and STIMER0 MSRs each end in `#GP(0)`, all 30 as the root task's fault handler receives them, on QEMU (TCG's behaviour). The Hyper-V image is the one that counts. Review: `.hvcall` is in the kernel's text, mapped only in the kernel half, and named by no capability (the disassembly check allows its address only in `hyperv::hvcall_page` and a call into it only from `hyperv::hypercall`) |
| 5, the SynIC pages | M18 | review: `synic_pages` is read only by `Objects::synic_pages` (`arch/x86_64/objects.rs`, and its wrapper in `paging.rs`), for `tcb::invocation::check_buffer_frame`, which both `TCB_SetIPCBuffer` and `TCB_Configure` call; the kernel reaches a frame's contents through a capability only as an IPC buffer (`Threads::buffer_*`, from the TCB's buffer slot), and that slot is filled only after `check_buffer_frame`, since no `CPtr` names a TCB slot (A13); the SynIC frames come from the boot region, which no untyped covers, so no retype or reset zeroes them. `core/src/hyperv/redteam.rs`: `synic_frames_and_every_copy_of_them_are_refused_as_ipc_buffers` (the two frames and copies made by Copy with Read alone, Mint, Move, Mutate, a copy through a second CNode and IPC transfer, each `InvalidCapability(1)` and `(3)`, the thread's buffer unchanged; the pages beside them accepted, so the check is exact). On Hyper-V: `redteam-hyperv` part 2, the real frames and four copies, never offered before |
| 6, a hostile host | I6 | `user/vmbus/src/tests/redteam.rs`: `every_slot_field_is_read_once_under_a_racing_host` (4,000 seeds, the host rewriting the slot's type, size, flags or any payload word before any of `synic::take`'s accesses, at 5%, 30% and every access: one 64-bit read of the header gives the type, size and flags; exactly the payload words that size covers, at most 30, are read; the origination once; nothing outside the slot; bytes past the size 0; a size over 240 no payload; a planted second read of the size is caught); `the_bus_survives_a_host_racing_its_slot`; `a_rescind_during_teardown_stops_vmbus_without_a_panic`. `user/netvsc/src/tests/redteam.rs`: `rndis_offsets_and_lengths_whose_sums_wrap_are_refused` (lengths, offsets and elements near `2^32`, alone and in pairs whose `u32` sum wraps, each refused by its own check; a query answer whose offset plus length wraps); `a_data_packet_rewritten_after_its_check_is_delivered_as_checked` (the host rewrites the message length, data offset and data length right after netvsc read them: the 60-byte frame it checked is delivered, nothing past it read; a planted re-read of the data length is caught, and panics); `a_host_racing_netvsc_s_reads_never_makes_it_panic_or_write_outside_its_parts` (120 seeds, inbound ring data and receive-buffer words rewritten before netvsc's reads at 0.5% to 20%, through setup and 20 frames each way). The earlier hostile tests (`hostile.rs` in both crates) already name the rest of attack 6's list: SIM sizes over 240, types out of range, duplicate offers, unknown GPADL handles, broken ring indices and headers, packets over 4 KiB, ranges past the buffer, the per-packet element of size 0 at offset 0 (`rndis_packet_checks`), completions of nothing. Review of the double fetches that remain: `synic::take` reads `MessageType` twice (a 32-bit load to see a message, then the 64-bit header), and the second is the one used, so a type changed between them is a message ignored; `Inbound::next` copies a packet's header twice (its lengths once into `Header`, then the whole packet), and only bytes 16 and up of the second copy are used; netvsc reads an RNDIS message's type twice when it is a completion (`message`, then `rndis::completion`), and `control_answer` checks the second against the step's own, so a change between them is a refusal the host could make anyway. Link changes after setup print `netvsc: link up` or `down` and do not reach `net`, whose link block is written once (STATUS.md, as designed) |
| 7, pages named to the host | I3, R5 | review: every page number `vmbus` posts comes from `Start` (`channel_page`, `monitor`, `monitor2`, `event_flags`) and `layout` (`make_gpadl`, `connect`); `root::network`'s `vmbus_start` makes the three from one untyped retype each, and `vmbus::Start::from_words` refuses overlaps, misalignment and pages past `2^52`. Teardown order (R5): `vmbus` tears GPADLs down only on a refused setup, buffers' first, then CHCLOSE, then the ring's, each waiting for GPADL_DISCONNRESP; nothing releases or revokes a shared page during the run (root keeps the frames for good; `servers::fill` and `network` revoke nothing after start). `netvsc` names to the host only its request page (GPA packets) and section numbers of the send buffer; it writes only its own parts of the frame (`a_host_racing_netvsc_s_reads_never_...` records every store and finds none in the receive buffer or the inbound ring's data). The host writes only through GPADLs `vmbus` made, so netvsc can make it write only the receive buffer (I3). R5 stands as recorded |
| 8, the hypercall page | K17, M21 | review against ADR 0029: `set_up_hypercalls` writes the guest OS ID, then the hypercall MSR (bits 11:2 kept, Locked clear), reads it back, and records the input page (so `hypercalls_enabled`) only if `hypercall_enabled_at(read_back, .hvcall)`; otherwise a page enabled elsewhere is turned off with `HypercallMsr::off`, and slots 12 to 14 are null. `hypercall` asserts `hypercalls_enabled` before its `call`. The overlays: the hypercall page is `.hvcall` in the kernel image, which no untyped covers (M13); the SIM and SIEF are the two boot-region frames, outside every untyped; the reference TSC page and VP assist page are turned off at step 5 if their privileges allow (`LEFTOVERS`), and never enabled again; the monitor pages are `vmbus`'s (R4). One gap, by review only: the kernel turns the VP assist page off only with `AccessIntrCtrlRegs`, which the TLFS does not name for it (design, "Firmware leftovers"); a partition without that bit whose firmware left the page on would keep an overlay over memory that may become untyped. The owner's host has the bit (privileges `0x2E7F`), and the M3 check found only SCONTROL on, so it is recorded, not a finding |
| 9, a SINT flood | K16 | review: `sint_action` writes SINTn only for `GetSint` (vector `0x30` to `0xEF`, unmasked) and for the last handler's deletion (mask bit); delivery is constant work per edge (`Sint(n)` in the IRQ table, one signal, one EOI), and the hypervisor raises SINT 2 only when the slot goes from empty to full or a flag from clear to set (TLFS), so a host sending as fast as it can costs one interrupt per message `vmbus` takes. Not measured: the owner's run already carries M9's counts (`vmbus 20 messages, 93 events relayed, 14 Eoms`); a probe would need a host that floods, which ours does not. Brief 7's question: nothing on the Hyper-V side reaches vectors 0 to 15 or `0xFF` without a device. SINT vectors come from the kernel's `0x30`-`0xEF` pool; the synthetic timers, which could target a SINT, are off from step 5 and no invocation writes them; the time-unhalted timer (NMI) is off; a masked SINT drops its edges (TLFS) |

## Left untried, and why

- **The owner's Hyper-V run** of `redteam-hyperv`: not run yet (the
  images are built by CI). Until it is, A19's probes have run only on
  QEMU's TCG, M18's refusal of the real frames has never run, and the
  argument edges have never reached a real hypervisor.
- **A SINT flood on Hyper-V**, measured: no cheap probe makes the real
  host flood SINT 2.
- **A mock host's rescind with the capability really revoked:** the host
  rigs model netvsc's capability as `hvmock::Restriction`, which a vmbus
  revoke does not reach; the rescind finding's target half is review of
  `run.rs`.
- **`HypercallMsr::off`'s path** (a page that reads back enabled
  elsewhere) and the Locked hypercall page: neither can be made on QEMU
  or on the owner's host; review only, as the design says.

## What the threat model and the brief get wrong

- The threat model's "Out of scope" says the drivers "must not crash"
  on what the host sends, but the design has them panic, on purpose, on a
  host that refuses setup: `vmbus` on no version taken and on 20 failed
  posts, `netvsc` on every refused setup step and on any failed
  `SignalEvent`. Each is the host denying service, which the same
  paragraph grants; the wording should say a driver may stop on a host
  that refuses it, and must not crash, loop or act outside its pages on
  anything else. `the_bus_survives_a_host_racing_its_slot` accepts the
  version panic for that reason.
- The brief's attack 3 asks for "fewer registers than `3 + ceil(size /
  8)`" to be `TruncatedMessage`; it is, but only after the three value
  checks (a size of 241 with no payload is `InvalidArgument(2)`), as
  `invocation.rs` records; the abi's table lists the rows in that order.
- I7's row says "R for root's set-up on Hyper-V"; with `redteam-hyperv`
  part 3 the capability's half runs on Hyper-V too, but root's set-up
  (slot 3 to vmbus, slot 8 minted) is still review plus M9's runs.
