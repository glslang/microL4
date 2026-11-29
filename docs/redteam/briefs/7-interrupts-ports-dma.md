# M10 brief 7: interrupts, I/O ports and DMA

Break the device boundary: reach a port outside an IOPort's range, steal
or flood an interrupt, make the kernel misread an interrupt it did not
expect, or turn a hostile device or the wire into a crash or a write
outside a driver's memory. Record, as PLAN.md asks, that a driver that
programs DMA without an IOMMU can write anywhere. Prove each break with
a test. This brief is a session of its own.

**Before you start:** run `tools/setup.sh`; read `CLAUDE.md`,
`docs/threat-model.md` ([Severity and
outcomes](../../threat-model.md#severity-and-outcomes), [How a finding is
proven and kept](../../threat-model.md#how-a-finding-is-proven-and-kept),
and "What each server can do to the others"), ADRs 0019, 0027 and 0028,
`docs/redteam/m7-disasm-computed-port.md`, and in `docs/design.md`
Interrupts (all of it, above all "Vector map" and "MSI (M9) and the
trust model"), I/O ports, and Networking ("DMA and trust", "The frame
queues", "`net`", "PCI on QEMU", "`virtio-net`"); in `docs/abi.md`,
Interrupts, I/O ports and Hyper-V. Record `git log --oneline -1`.

## The guarantees

| ID | Guarantee, in short |
| --- | --- |
| A16 | Each interrupt source has at most one issued handler, each vector at most one source; an IRQ node slot holds only a Write notification capability that names a live notification |
| A17 | An IOPort touches only its range, width included, with no wrap; issued ranges are disjoint and hold no kernel-reserved port; a range comes back only with its last capability |
| A18 | Ring 3 cannot execute `in` or `out` |
| A21 | Without `debug` the kernel touches `0x3F8`-`0x3FF` only in IOPort invocations and has no UART code |
| K4 | Vectors that cannot occur panic without misreading a frame |
| K15 | Interrupt handling takes constant time and reads no user memory; a signal never blocks; every fixed interrupt is EOI'd once |
| K16 | At most three deliveries per Ack on a pin; no pin unmasked with Remote IRR set; deleting the last handler masks and frees; an MSI vector is reserved exactly while its handler exists; the kernel writes nothing to PCI; the PIC, LINT0 and LINT1 stay masked |
| I3 | Only `virtio-net` and `vmbus` can make a device or the host write memory they were not given; `net` can do neither |
| I4 | No driver maps configuration space, the MSI-X table or the PBA; a driver's device frames are only its regions, uncached |
| I5 | `virtio-net` takes a used element only for a descriptor the device holds |
| I8 | Neither side of a frame queue follows a bad entry |
| I9 | `Stack::input` never panics, does bounded work, and `net` sends no amplification or loop |

Accepted, so not findings: R3 (no IOMMU: DMA, MSI and configuration
space are each as strong as the kernel), R12, R13 (dangerous ports are
issuable; re-test that root gives them to no server). A hostile device
that writes memory by DMA is the host, which is out of scope.

## The attacker

- **A test thread** with IOPort capabilities over ranges root issues for
  it and IRQHandlers root issues (root keeps IRQControl and
  IOPortControl; a handler capability can be copied), and the PIT as an
  interrupt source it drives (`0x40`-`0x43`, ISA IRQ 0 on GSI 2), as
  `test=redteam-irq` does.
- **A compromised driver**: `virtio-net`, with its BAR regions mapped,
  its DMA frame, its MSI-X vector and its frame queues; or `net`, with
  the frame queues alone.
- **A hostile device** as far as `virtio-net` reads it (used rings,
  indices, lengths, configuration and ISR registers), and **a hostile
  peer** as far as `net` parses its frames.
- **Root**, for the kernel's own robustness: IRQControl and
  IOPortControl invocations with any words must never panic the kernel.

## What earlier passes did

| Pass | What | Found |
| --- | --- | --- |
| M7 | the IRQ table's and the port bitmap's proptests against models; `test=irq` (edge and level rules, `Clear`, deletion, revoke of IRQControl), `test=ioport` (both ends of COM1's range, width included), `test=irq_stale` and `irq_stale_0x11` (a stranded Remote IRR on I/O APIC versions `0x20` and `0x11`) | |
| M7 red team | `test=redteam-irq`: a PIT storm at about 18.6 kHz on GSI 2 (at most three signals per Ack), stealing an issued pin, 300 issues and deletions of one GSI, every GSI at once, a revoked notification under a bound handler, a handler finalised inside a Zombie | nothing in the kernel |
| M7 red team | the release kernel's disassembly check missed a computed COM1 port | one low finding, fixed: `docs/redteam/m7-disasm-computed-port.md` |
| M9 | `test=msi` (kernel self-test: all 192 vectors, the HPET's FSB message as a device's MSI, with `-global hpet.msi=on`); `virtio-net`'s model device (`descriptor_rules`, `bad_used_elements_are_counted_never_followed`, `a_used_index_out_of_reach_is_counted_and_taken_as_none`); `libsys::frames`' model (`a_hostile_peer_is_counted_and_never_followed`); `net`'s `random_and_mutated_frames_keep_the_invariants` | |
| M9 red team | the drivers, the frame queues and the kernel's M9 pieces | nothing; two low findings in `net`, fixed: `m9-martian-sources.md`, `m9-echo-service-loop.md` |

## Attacks to try first

1. **IOPort ranges** (A17): `In` and `Out` of each width at `first`,
   `last`, `last - 1` and `last - 3`; port `0xFFFF` with width 2 and 4; a
   port word above `0xFFFF`; `IOPortControl_Issue` with `first > last`,
   `last > 0xFFFF`, and ranges that touch `0x20`-`0x23` or `0xA0`-`0xA1`
   by one port; copies, moves and IPC transfers of a range, then the
   last deletion, which alone frees it.
2. **Dangerous ports in the built system** (R13): every server's slot
   table and root's set-up issue no port in R13's list. Root issues COM1
   to `uart`, the exit port to itself in release tests, and the PIT in
   `redteam-irq`; read `servers.rs` and `network.rs` for any other.
3. **IRQ issue and handler misuse** (A16, K16): `GetISA` with an ISA
   number of 16 or more and one that is another IRQ's override target,
   `GetIOAPIC` with a GSI no I/O APIC serves and with trigger and polarity
   words carrying extra bits, a full or invalid destination slot (checked
   before anything is written); `SetNotification` with a notification
   lacking Write, a badged one, one bound to a thread; `Ack` before any
   notification is set; `Clear` then `Ack`; deleting a level handler with
   a delivery pending; revoking IRQControl during a PIT storm.
4. **Vectors nobody expects** (K4, K15, R3): an MSI can name any vector
   from `0x10` to `0xFF` with any delivery mode; the LAPIC refuses 0 to 15
   (from memory). For each class, read `arch::irq::handle` and
   `kernel/src/arch/x86_64/trap.rs` and say what the kernel does: 16 and
   19 (#MF, #XM, which have no error code, arriving while a thread runs:
   is a fault blamed on that thread?), 17, 21, 29 and 30 (which have the
   no-error-code stub), 18 (#MC, fatal), `0x20`-`0x2F` (the PIC's), the
   device vectors with no handler, `0xF0`-`0xFC`, `0xFD` (the timer: an
   extra tick), `0xFE` and `0xFF`. Where the code cannot tell, prove it
   with the HPET's FSB route, as `test=msi` sends a message (a kernel
   self-test hook beside `kernel/src/arch/x86_64/m9test.rs`), or through
   `virtio-net`'s MSI-X entry, which `root::pci::program_msix` writes.
   Everything here is R3's, so the result is a record, unless it breaks
   state without a driver's help.
5. **Floods** (K15, K16): a level pin held high with no Ack, and one
   Acked in a tight loop; the PIT at its highest rate (`redteam-irq` does
   not drive it); measure the kernel time each costs other threads, and
   check the three-per-Ack bound and that every vector is EOI'd once.
6. **The DMA record** (I3, I4, R3): show where root gives Bus Master,
   MSI and the BAR regions (`root::pci`, `servers::start_qemu`), that
   configuration space and the MSI-X table are unmapped before the driver
   starts, and that `virtio-net`'s descriptors name only its DMA frame
   (the model device's `descriptor_rules`). No proof of concept is needed
   for the limitation itself; the report states it as PLAN.md asks.
7. **A hostile device** (I5, I8): give `virtio-net`'s model device a
   hostile mode (random used elements, a used index that jumps or goes
   back, lengths beyond the buffer, an `id` used twice, a configuration
   generation that changes mid-read, `DEVICE_NEEDS_RESET`, a garbage ISR)
   and a proptest that the driver never panics, never follows a bad
   element, never names memory outside its DMA frame, and keeps the frame
   queues' owners' rules. Then the double fetch, the classic bug of
   drivers that share memory with something hostile: a device that
   rewrites a used element's `id` or `len`, and a hostile side of the
   frame queues (a compromised driver against `net`, or `net` against the
   driver) that rewrites an entry, a length or an index, between any two
   of the other side's reads, with preemption at every access as the
   end-to-end tests do but the peer hostile. Every value must be read
   once, checked, and used as read.
8. **The wire** (I9): extend `net`'s proptest with IHL and total-length
   extremes, IP options, fragments, UDP lengths 0, 7, 8 and past the
   payload, odd ICMP lengths, ARP with wrong hardware or protocol sizes,
   and an ARP reply that rebinds the gateway's address (ARP has no
   authentication: record what `net` then does), and a flood at the
   queues' depth (at most 128 frames a signal).
9. **The disassembly check** (A21): the M7 red team's computed port is
   caught now; try a port read from a table in read-only data, a port
   built with arithmetic across a call, and a call into `io.rs` through a
   function pointer.
10. **A compromised server against root** (the TCB): root reads what
   every server sends it (uart's, console's, term's, the network
   servers' `Stats` replies, decoded by `root::check` and
   `libsys::proto`; tui's report; the probe's MR0 to MR3). Give each
   decoder and verdict every word a hostile server could send (lengths,
   counts, labels, a reply of the wrong shape, a capability where none is
   due) and show root never panics or loops on them, and never takes a
   server's word for something only the kernel can say. Root is trusted
   ([Trust boundaries](../../threat-model.md#trust-boundaries-and-the-tcb));
   a root that a server can stop is a finding.

## Where to attack from

- **Host first:** `core/src/irq/` and `core/src/ioport/` tests and
  proptests (their models are in `core/src/irq/tests/model.rs` and the
  port bitmap's); `user/virtio-net/src/tests/` for the device;
  `user/net/src/tests/` for the wire; `xtask/src/disasm.rs`'s tests for
  attack 9. These run under Miri locally (CI runs Miri on `l4core` only).
- **Ring 3:** extend `user/root/src/redteam/irq.rs` or add
  `test=redteam-devices` with its scenario, `forbid: KERNEL PANIC`.
- **Kernel self-test** for injected vectors, if attack 4 needs one.

## Done when

- Every attack above has been tried, with the test that shows it held or
  the finding that broke it, and attack 4 has a table of what the kernel
  does for each vector class.
- The report states the DMA limitation (R3) as PLAN.md asks, with where
  root grants each power.
- Each finding has its write-up `docs/redteam/m10-<name>.md` and its
  proof of concept.
- The report `docs/redteam/m10-brief-7.md` names the commit, the
  guarantees attacked, what held and by which test, the findings, and
  what was left untried and why.

## After the run

Brief 7 ran at `e540702` and found two things, both accepted by
construction under R3; its report is [`m10-brief-7.md`](../m10-brief-7.md).
Its notes on this brief:

- **Attack 4's "the LAPIC refuses 0 to 15 (from memory)"**: QEMU 8.2's
  local APIC delivers MSI vectors 0 to 15, and on 8 and 10 to 14 the
  kernel misreads the frame
  ([`m10-msi-exception-vectors.md`](../m10-msi-exception-vectors.md),
  [R24](../../threat-model.md#accepted-risks)). Whether Hyper-V refuses
  them is unchecked.
- **Attack 4 names 16 and 19** as the vectors with no error code to
  watch; they read right. The misread ones are the error-code vectors, 8
  and 10 to 14, whose stubs push no error code because the CPU pushes
  one, which an interrupt does not. The brief does not name them.
- **Attack 4's `0xFF`**: an MSI there sets its ISR bit, which the kernel
  never clears, so every interrupt stops
  ([`m10-msi-spurious-vector.md`](../m10-msi-spurious-vector.md),
  [R23](../../threat-model.md#accepted-risks)). The design's "`0xFF`
  never" EOI'd holds only for the local APIC's own spurious interrupt.
