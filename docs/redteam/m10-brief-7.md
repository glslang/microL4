# M10 red team, brief 7: interrupts, I/O ports, DMA, and a compromised server against root

**Brief:** [`briefs/7-interrupts-ports-dma.md`](briefs/7-interrupts-ports-dma.md),
with the lead's changes: base `e540702` (briefs 1, 3 and 6 landed), no
Hyper-V image (what only Hyper-V settles is named below).

**Ran against:** `e540702`, with this brief's tests on top and the
lead's `600227a` cherry-picked (root's image grew past the pages `tlb` and
`captransfer` mapped at fixed addresses, which failed without it); every
scenario of `cargo xtask test` ran on the final commit.

**Guarantees attacked:** A16, A17, A18 (by review: A18's tests are brief
5's), A21, K4, K15, K16, I3, I4, I5, I8, I9, and root's handling of what
servers send it (attack 10, the TCB); R3 and R13 re-tested.

**Result:** two findings, both accepted by construction (R3: only a driver
that can make its device write the local APIC's message window reaches
them), with write-ups and the lead to confirm. Both were hardened after
the milestone (R23, R24; each write-up's "The fix"):

- [`m10-msi-spurious-vector.md`](m10-msi-spurious-vector.md) (K15): an
  MSI on the spurious vector `0xFF` sets its ISR bit, which the kernel
  never EOIs, so PPR holds back every vector for good: no timer tick, no
  device interrupt. `test=redteam-vectors` shows it on QEMU and asserts the
  accepted behaviour. A one-line hardening is proposed (EOI `0xFF` exactly
  when its ISR bit is set, as for the PIC's range).
- [`m10-msi-exception-vectors.md`](m10-msi-exception-vectors.md) (K4):
  QEMU 8.2's local APIC delivers MSI vectors 0 to 15, which the design
  took to be refused (the SDM's rule); on 8 and 10 to 14, whose stubs push
  no error code, the kernel reads the frame one word short, runs `swapgs`
  from ring 0 and takes the ring-3 path with a ring-0 frame, ending in a
  panic or in a fault blamed on the running thread. Shown by single runs
  of `test=redteam-vector-<v>[-user[-cf]]`; `redteam-vector-frame` keeps
  the one that does not panic (a `#GP` blamed on a ring-3 thread with
  `ip` 0x23), asserting the accepted behaviour.

Nothing else broke: no port outside a range, no stolen or unbounded
interrupt, no device or wire input followed past its checks, no double
fetch, and no server word that makes root panic. No ADR: `docs/abi.md` is
unchanged.

## What held, and the tests that show it

| Attack | Guarantee | Held by |
| --- | --- | --- |
| 1, IOPort ranges | A17 | `core/src/ioport/redteam.rs`: every Issue with both ends within 16 ports of `0x20`-`0x23` or `0xA0`-`0xA1` refused exactly when it holds one (against a model written from the design's table); every In and Out of each width from 4 below a range to 4 above, `0xFFFF` with widths 2 and 4, and port words `0x1_0000`, `2^32 + p`, `2^63 + p` and `u64::MAX`; a range moved, minted with data naming every port, and sent by IPC, issued while any copy lives and freed by the last deletion only; 6,000 calls of any label and words on IOPortControl and IOPorts, with copies, deletions and revokes, keeping the bitmap the union of the live ranges, disjoint and free of the kernel's ports |
| 2, dangerous ports (R13) | A17, R13 | review: root issues COM1 to `uart` (`servers::start`) and the exit port `0xF4`-`0xF7` to `watch`, root's own thread (`servers::exit_port`), and nothing else in `servers.rs`, `network.rs` or `pci.rs` (PCI goes through ECAM); `redteam-caps-servers` (brief 1) finds every server slot as `fill` lists it and only uart's IOPort over COM1. R13 stands |
| 3, IRQ issue and handlers | A16, K16 | `core/src/irq/redteam.rs`: 12,000 steps on q35's I/O APIC at `0x20` and `0x11` of IRQControl and IRQHandler invocations with any labels and words (GetISA past 15 and of IRQ 2, GetIOAPIC of GSIs no I/O APIC serves and flags with extra bits, full and bad destinations, SetNotification with notifications lacking Write, badged or Read-only, Ack and Clear in any order), copies, deletions, revokes of IRQControl, line changes and stale MSIs: `irq::check`, no pin unmasked with Remote IRR set, every unissued pin masked, at most three deliveries of a pin between its Acks, and every IRQ node slot empty or a Write notification capability to a live notification, after every step. Also a handler bound to a notification bound to a thread wakes its receive with the badge, and Clear then Ack with an edge masked unmasks and the next edge is lost but advances the pin. The M7 tests already name the rest of attack 3's cases (`irq_control_errors_in_order`, `irq_handler_errors_in_order`, `a_level_interrupt_pending_at_deletion_is_dropped_and_its_eoi_clears_remote_irr`) |
| 4, vectors nobody expects | K4, K15, R3 | the table below; `test=redteam-vectors`, `redteam-vector-frame` |
| 5, floods | K15, K16 | `test=redteam-devices`: the PIT at its highest rate (divisor 2, about 597 kHz) on GSI 2, in one run: 2 signals in 100 ms with no Ack; Acked in a tight loop, 25 signals for 756 Acks; GSI 2 level and held high, 1 signal with no Ack and 846 for 846 Acks; revoking IRQControl in the storm, 0 signals after. The cost: under TCG, QEMU's emulation of a 597 kHz PIT alone cuts a polling loop to 39% of its quiet rate with GSI 2 masked and issued to no one, and 2.5% in another run; the loop with the pin issued and bound ran at 121% of that masked rate, so the kernel's share is lost in QEMU's, and the test prints the rates without bounding them. Each Ack lets in at most one level re-fire, or three edges |
| 6, the DMA record | I3, I4, R3 | below |
| 7, a hostile device | I5, I8 | `user/virtio-net/src/tests/redteam.rs`: `a_hostile_device_is_never_followed` (256 cases of up to 120 steps: random used elements on both queues, `id` past 64, used twice or never posted, lengths 0 to `u32::MAX`, used indices that jump, go back or wrap, the used flags, between signals and `net`'s sends and takes): no panic, no descriptor's address or length changed, every receive descriptor the device's again after each signal, `net` given only frames of an allowed length, the owners' rule and no bad queue entry; `each_used_field_is_read_once_and_used_as_read`: a DMA memory that rewrites each used `id`, `len` and index after every read, 400 signals: each field read at most once between two reads of its used index, every frame as long as a `len` read; `user/libsys/src/frames/tests/redteam.rs`: the same race against each side of the frame queues (heads, tails and entries rewritten after every read): each entry read once between two heads, every frame as long as its entry said. The driver maps no ISR region (`Which::ALL` is the common, notify and device regions) and reads the configuration generation and the device status only during setup, so a hostile one there is setup's: a generation that changes on every read is `ConfigUnstable`, a status that never resets `NoReset` (`setup.rs`); `DEVICE_NEEDS_RESET` later is never read, so it costs only the device's own service |
| 8, the wire | I9 | `user/net/src/tests/redteam_wire.rs`: IHL 0 to 4 malformed and 5 to 15 (NOP options) answered once; headers longer than the total or the packet, totals 0, 1, 19, past the frame, 1,501 and `0xFFFF` malformed; total 20 short; fragments (MF, offsets, with DF, the reserved bit) never answered; UDP lengths 0, 1, 7, 19 and `0xFFFF` dropped, 8 echoed empty, one short of the payload echoed to its length only; ICMP data of 0 to 1,472 bytes, odd included, answered with a checksum that verifies, messages under 8 bytes short; ARP with hardware type 6, IPv6, hardware sizes 0, 5, 7, 255, protocol sizes 0, 3, 16 or 27 bytes malformed; 20,000 frames from 40 stations, 128 at a time then the transmit side full: never more than three frames per input, every one the proptest's `check_sent` accepts. Every case is counted once (`check_state`). Recorded, not a finding: an ARP reply from another station for the gateway's address rebinds it, and the next echo beyond the gateway goes to that station (`an_arp_reply_rebinds_the_gateway`); ARP has no authentication, RFC 826 allows it, and only a peer on the link, which can already drop or forge any frame, can send one |
| 9, the disassembly check | A21 | `xtask/src/disasm/redteam.rs`: a port loaded from a read-only table, and one built with arithmetic across a call, both caught by the call-site rule outside the three callers; a function pointer to `io.rs` caught wherever it is taken. Recorded, not a finding: inside `pic::init`, `arch::exit` or the executor a computed port passes the port rules, which the design calls a second line behind a reader's check of those three; and a pointer computed from another symbol's address plus an offset (`lea rax, [pic::init]; add rax, ...; call rax`) is not seen at all. Neither is a mistake made by accident; both are R14's kind (deliberate kernel code) |
| 10, a server against root | the TCB | `user/root/src/check/redteam.rs`: 20,000 hostile replies to each `Stats` decoder (`check::net::reply`, then `from_words` of uart's, term's, virtio-net's, vmbus's, netvsc's and net's counters), each verdict and each line's `Display`; tui's report through `proto::decode` and `check::tui::report`, anything else on D (`OnD`), a fault on F with any badge (`FaultLine`), the console clients' reports, the probe's MR0 to MR3 (`ProbeReport`) and any frame of 0 to 1,514 bytes through the probe's `arp_reply`: no panic, and no decoder reads a word past the length it was given. Root takes from no server what only the kernel can say: tui's report only with tui's badge, a fault's "who" from its badge; and root names no receive slot in any call to a server, so no reply can put a capability in its CSpace. A server can still end the run with a message on F (as faulting would) or stop root by never answering its `Stats` call or console's `Read`, which the threat model's "What each server can do" already grants (console is trusted with its clients' liveness) |

### Attack 4: what the kernel does for each vector class

Every message was an MSI from the HPET's FSB route, fixed-mode unless a
row names another, on QEMU 8.2.2 TCG; "run" rows are `test=redteam-vectors` (kept)
or `test=redteam-vector-<v>[-user[-cf]]` (single runs, the message
taken in the idle loop or, with `-user`, while a thread of root's spins in
ring 3 with CF clear or set; quoted in
[`m10-msi-exception-vectors.md`](m10-msi-exception-vectors.md)); "code"
rows are from `arch::irq::handle`, `trap.rs` and `l4core::entry::classify`.

| Vectors | What the kernel does | How known |
| --- | --- | --- |
| 0 to 15 by MSI | QEMU delivers them (the SDM says hardware refuses them, ESR "received illegal vector"; Hyper-V not run). 2, 5: fatal panic, frame read right (2 on IST2). 8 and 10 to 14: the frame is read one word short; from the idle loop `swapgs` runs from ring 0 and the ring-3 path panics (`fatal trap from ring 3 ... in ring 2`); from ring 3 the same panic with CF clear, and with CF set a `#GP` or `#PF` fault blamed on the thread, its registers shifted (`ip` 0x23). Accepted (R3) | run (2, 5, 8, 13 and 14, from the idle loop and from ring 3) |
| NMI delivery mode | NMI on IST2: fatal panic | run |
| 16 (`#MF`), 19 (`#XM`) | from the idle loop: panic as a ring-0 exception, frame right; while a thread runs in ring 3: `UserException` 16 or 19 to that thread's handler, registers right, for an exception it did not cause (R3: the driver could send worse) | run (both) |
| 17, 21, 29, 30 | `CannotOccur`, no-error-code stubs: panic from either ring, frame right | run (17 from both rings, 21 and 29 from the idle loop); code (30) |
| 18 (`#MC`) | fatal on IST3 | run |
| `0x20`-`0x2F` | logged; ISR bit set by the message, so EOI'd once; a tick follows | run (`0x22`, `0x2F`, and `0x22` in lowest-priority mode) |
| device vector with no handler | `Free` entry: counted stale, nothing signalled, EOI'd | run (`0xEF`) |
| device vector with a handler | `deliver` as for its source: a level or edge I/O APIC pin is masked or marked pending as by its own delivery, an MSI's notification signalled; another driver's spurious signal, which drivers treat as a hint | code; host (`core/src/irq/redteam.rs` sends such stale MSIs) |
| `0xF0`-`0xFC` | logged, EOI'd | run (`0xF0`, `0xFC`) |
| `0xFD` | an extra tick: EOI, `sched::tick` | run |
| `0xFE` | ESR read and cleared, logged, EOI'd | run |
| `0xFF` | no EOI, but the message set ISR bit `0xFF`: PPR `0xF0`, every vector held back for good. Accepted (R3): [`m10-msi-spurious-vector.md`](m10-msi-spurious-vector.md) | run |
| ExtINT delivery mode | QEMU delivers nothing | run |

### Attack 6: the DMA record (R3, as PLAN.md asks)

There is no IOMMU on either target, so the kernel cannot confine DMA. A
driver that programs its device's DMA can make it read and write any
physical page, kernel memory included; one that can make it write the
local APIC's message window `0xFEEx_xxxx`, by MSI or by placing a ring
or buffer there (a device's DMA write to that window is a message: from
memory of QEMU's MSI path, not run), can send any vector with any delivery mode (NMI, INIT, `#MC`'s
vector, `0xFF`); write access to configuration space is as strong (Bus
Master, the BARs); and the kernel cannot revoke DMA once programmed. Root
grants these powers only to `virtio-net` on QEMU, and only here
(`user/root/src/servers.rs`, `start_qemu`; `user/root/src/pci.rs`):

- **MSI:** `pci::get_msi` takes the vector with `IRQControl_GetMSI` (root
  keeps the handler), `pci::program_msix` writes MSI-X entry 0 through
  root's own mapping of the table's page, then unmaps it.
- **The BAR regions:** `start_qemu` carves the pages of the common,
  notify and device regions from device untyped and maps them uncached in
  the driver's VSpace, and no other page of a BAR.
- **DMA:** the one 2 MiB DMA frame, mapped in the driver's VSpace, whose
  physical address root passes in the driver's start words; the
  descriptors name only buffers in it (`virtq::Virtq::init`, the model
  device's `descriptor_rules`, and `a_hostile_device_is_never_followed`'s
  check that no descriptor changes).
- **Bus Master:** set last, once every frame the device may reach is
  mapped; then root unmaps all of configuration space (`ecam.unmap()`)
  before the driver starts, so no driver ever maps configuration space,
  the MSI-X table or the PBA (the `pci`, `virtio_net` and `net` scenarios'
  "unmapped" lines).
- `net` gets the frame queues alone and maps no memory a device writes;
  on Hyper-V, `vmbus` and `netvsc` hold R4's and R19's powers instead
  (brief 8).

So `virtio-net` is trusted with the whole machine, by design; both
findings above are things it can do, and so is anything else DMA can.

## Left untried, and why

- **Hyper-V.** Whether its virtual APIC refuses MSI vectors 0 to 15 and
  sets ISR for an MSI on `0xFF`, and SINT floods (K16's SINT rows): no
  device there sends MSIs but the host, and the brief builds no image;
  `core/src/irq/tests/m9.rs` and `hvmock` cover the SINT logic on the
  host.
- **The idle loop with CF set** for vectors 13 and 14 (from the code:
  `save_current` panics with no current thread); the idle loop's `hlt`
  had CF clear in every run.
- **INIT and SMI delivery modes:** not sent; INIT would reset the CPU, and
  what OVMF's SMM handler does is the firmware's.
- **The kernel's cost of a flood** could not be measured apart from
  QEMU's own emulation cost under TCG; on Hyper-V or KVM it could.

## What the threat model and the brief get wrong

- `docs/design.md`, "Vector map", says an MSI cannot inject vectors 0 to
  15; on QEMU it can ([`m10-msi-exception-vectors.md`](m10-msi-exception-vectors.md)).
  And "Every fixed interrupt is EOI'd exactly once ... `0xFF` never" holds
  only for the APIC's own spurious interrupt, not for a message on `0xFF`.
- The brief's attack 4 lists 16 and 19 as "no error code": right, and they
  are read correctly; the vectors that are misread are the error-code
  ones, 8 and 10 to 14, which the brief does not name.
- K4's row names vectors 9, 15, 17 and 20 to 31; by MSI on QEMU, 0 to 15
  are reachable too.
