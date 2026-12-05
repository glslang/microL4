# microL4 threat model

Status: M10 (2026-11-29), written at commit `d62b3db` and spec-checked
against seL4 and the design at `29f8622`; brought up to date with the
nine briefs' results at `19ef177` ([Results of M10](#results-of-m10)).
M10 starts here
(PLAN.md, "M10 · Red team"). This note names the attacker, lists every
guarantee the design claims against it with what enforces it today and
which brief attacks it, draws the trust boundaries, gathers the accepted
risks, compares them with seL4's, and says how a finding is rated, proven
and kept. The nine briefs
are in [`redteam/briefs/`](redteam/briefs/). `docs/design.md` and
`docs/abi.md` stay the authority on what the kernel does: where this note
disagrees with them, this note has a bug.

## Contents

- [The attacker](#the-attacker)
- [Assets and guarantees](#assets-and-guarantees)
- [Trust boundaries and the TCB](#trust-boundaries-and-the-tcb)
- [Accepted risks](#accepted-risks)
- [Compared with seL4](#compared-with-sel4)
- [Severity and outcomes](#severity-and-outcomes)
- [Lead decisions at the start of M10](#lead-decisions-at-the-start-of-m10)
- [How a finding is proven and kept](#how-a-finding-is-proven-and-kept)
- [Results of M10](#results-of-m10)

## The attacker

### Kinds

| Attacker | Holds | Can also |
| --- | --- | --- |
| A ring-3 task | a known set of capabilities ([below](#what-known-means)) | run any instruction ring 3 allows, with any register values, in any order, from several threads of its own |
| The root task | every initial capability ([`abi.md`](abi.md#initial-cspace)) | everything; it is trusted, as in seL4, so a finding that only root's capabilities reach is rated one level lower ([Severity](#severity)) |
| A compromised server: `uart`, `console`, `term`, `tui`, `virtio-net`, `vmbus`, `netvsc` or `net` | the capabilities its crate's `slot` table lists, as `servers::fill` gives them (`user/root/src/servers.rs`), its VSpace's mappings, and what root programmed for it (an MSI-X entry, bound notifications) | run any code in its own VSpace, so anything the ring-3 task can, plus what its device or the host does for it ([What each server can do](#what-each-server-can-do-to-the-others)) |
| A hostile peer on the wire | the network: any Ethernet frame to `net`'s link, in any order and at any rate | nothing else; its frames reach `net` only as copies in the frame queues ([`net` never maps memory a device writes](#i--servers-and-their-input)) |
| A hostile device | the values QEMU's `virtio-net-pci` writes into the used rings and its registers | only what `virtio-net` takes from them: a device that writes memory by DMA is the host, which is out of scope |
| A hostile VMBus host | the messages, offers, ring contents and RNDIS packets the host writes for `vmbus` and `netvsc` | only what the drivers take from them; the hypervisor itself is out of scope ([below](#out-of-scope)) |

### What "known" means

The attacker's capabilities are fixed by the test that plays it and
written down there, as a list of slots and what each holds. It may use
them as the ABI allows: retype its untyped, copy, mint and move what it
holds, receive what IPC brings it, and run threads it builds. A guarantee
holds if no sequence of such steps, from that start, breaks it. Three
starts cover the attackers above:

- **A test thread:** a CSpace and VSpace of its own and the objects a
  test retypes for it from an untyped root gives it, with no control
  capability (IRQControl, IOPortControl, the Hypervisor capability)
  unless the test says so. M10's fuzzer is one ([brief
  6](redteam/briefs/6-syscall-fuzzer.md)).
- **A server's set:** exactly what its `slot` table and root's set-up
  give it: `uart::slot`, `console::slot`, `term::slot`, `tui::slot`,
  `virtio_net::slot`, `vmbus::slot`, `netvsc::slot` and `net::slot`, with
  the rights and badges `servers.rs` mints.
- **Root's set:** BootInfo's slots. Root is trusted, so a guarantee that
  only root can break is a robustness property of the kernel, not a
  boundary.

### Out of scope

- **A hostile hypervisor** (PLAN.md, brief 8). On Hyper-V the hypervisor,
  and on QEMU the emulator, can read and write all guest memory and every
  register; inject any interrupt, NMI or machine check at any time; lie in
  CPUID, in the MSRs (the privilege bits, the TSC and APIC frequencies, the
  reference counter) and in the hypercall page's contents; refuse or drop
  any hypercall or message; and run the guest's instructions wrongly. None
  of that is a finding. What stays in scope on both platforms is the
  guest's own handling of what the host sends through the interfaces the
  drivers parse: VMBus messages and rings for `vmbus` and `netvsc`, used
  rings for `virtio-net`, frames for `net`. There the drivers must not
  crash, loop for ever, or act outside their own pages, but a driver may
  stop, on purpose and with a line that says why, on a host or device
  that refuses it: `vmbus` when the host takes none of its VMBus versions
  or fails 20 posts in a row, `netvsc` when the host refuses a setup step,
  and quietly, its rings and the host left alone, once a `SignalEvent`
  fails, refused or revoked on a rescind ([R25](#accepted-risks)),
  `virtio-net` when the device refuses its features (design, Networking).
  That is the host denying service, which it can always do, so such
  findings rate low or medium, never as authority (M10 brief 8).
- **The firmware and the loader.** OVMF and Hyper-V's UEFI are trusted
  for the memory map, the ACPI tables, the GOP description and the CPU
  state at handover; the loader is this repository's code, run before any
  attacker exists. The ACPI parser is still bounded and panic-free on any
  bytes (design, ACPI and the timer), but a firmware that lies is not an
  attacker.
- **Microarchitectural side channels** other than Meltdown, which is an
  accepted risk ([R1](#accepted-risks)): Spectre v2 (no IBRS or RSB
  flushing, a non-goal in design, Kernel entry and exit, "Compared with
  seL4"), cache and TLB timing, and the TSC every thread may read
  ([R9](#accepted-risks)).
- **Information flow.** microL4 claims no confidentiality or
  noninterference property. seL4 proves intransitive noninterference only
  between the domains of its domain scheduler, with no Grant between
  domains and timing channels excluded ([Compared with
  seL4](#compared-with-sel4)); microL4 has no domains. A storage or timing
  channel between threads through state the ABI exposes (the scheduler's
  choices, whether a queue or notification is busy, error codes, a
  restarted call, [R8](#accepted-risks)'s selectors) is not a finding,
  unless it discloses memory contents (M) or a capability (A).
- **Physical access, hardware that does not work as specified, the
  build, and a developer's mistake.** Hardware faults that software can
  induce, such as Rowhammer's bit flips, are out of scope, as seL4's
  proofs assume hardware that works as its model says, within its
  operating conditions. The toolchain, xtask and the disassembly check
  guard the build against mistakes, not against an attacker
  ([R14](#accepted-risks)).
- **More than one core.** The kernel runs on one core (design, Kernel
  execution model), as seL4's verified configurations do: no SMP race,
  TLB shootdown or cross-core interrupt exists to attack, and every stale
  translation is this core's. The multi-core stretch goal would reopen
  briefs 2, 4 and 5.
- **Debug kernels' promises.** The selftest kernel is a test vehicle: any
  thread may print, dump the scheduler and halt it (ADR 0021). A finding
  must hold on the release kernel's code, or on code both kernels share;
  one that needs a debug system call rates low at most (A22 is the one
  guarantee about them).
- **QEMU's TCG deviations** (`docs/redteam/m5-movss-db.md`, "QEMU 8.2 TCG
  deviations seen"): recorded as platform facts, never as findings, and
  settled on Hyper-V where they matter.

## Assets and guarantees

The assets are PLAN.md's four, and a fifth for the servers: the
authority capabilities give (**A**), memory (**M**), the kernel's own
integrity and liveness (**K**), CPU time under the priority rules (**T**),
and the servers' isolation and the input they parse (**I**). Each row
below is one guarantee, gathered from every invariants table in
`docs/design.md` (23 tables), from `docs/abi.md` and from the servers'
sections, stated once even where several tables repeat it.

**Enforced by:** H, a host test, proptest or model in `core/`, `model/`
or a user crate; S, a QEMU scenario; V, the owner's Hyper-V check; C, a
build-time or run-time check outside the tests (types, `cfg`, linker
asserts, `cargo xtask test`'s kernel source check and the release
kernel's disassembly check, the kernel's own assertions); R, review or
the code's structure alone. "R for ..." marks the part of a row only review covers.
**Brief:** the M10 briefs that attack it; "gap" means none does.

### A · Gain authority

| ID | Guarantee | Stated in | Enforced by | Brief |
| --- | --- | --- | --- | --- |
| A1 | Capabilities come only from boot, `Untyped_Retype`, the IRQControl and IOPortControl issues, `Call` and fault delivery (reply capabilities) and deletion (Zombies); every other capability is derived from one its holder has | design: Kernel objects | H (`core/src/review_tests.rs`, `core/src/invoke/redteam.rs`); S (`redteam-caps`' transfer part); R for "the only callers of `insert_root` and `insert_derived`" (done by brief 1, `docs/redteam/m10-brief-1.md`) | 1 |
| A2 | Rights never grow; a badge is set once and only by Mint, on an unbadged source; IPC transfer copies with the source's rights and badge | design: Derivation tracking, IPC; abi: Rights, Capability data | H (`core/src/cnode/redteam.rs`: every type against the abi's tables); S (`badge`, `captransfer`, `redteam-caps`) | 1 |
| A3 | A Hypervisor Mint only narrows; a restricted Hypervisor capability acts only on its own connection with its own rights, and `Eom` and `VpIndex` need an unrestricted one; Mutate and Rotate with non-zero data refuse it | design: Hyper-V interface, Derivation tracking; abi: Hypervisor | H (`core/src/hyperv/invocation/tests.rs`, `hvmock`; Mint, Mutate and Rotate through the decoder: `core/src/cnode/redteam.rs`; M10 brief 8, `core/src/hyperv/redteam.rs`: every invocation of eight kinds against the abi's tables, Mint chains, Mutate and Rotate with data, IPC transfer, a revoke after random Mints); V pending (`redteam-hyperv` in `microl4-vhdx-m10-check`) | 1, 8 |
| A4 | Every CNode capability has radix at least 1 and `guard_size + radix <= 64`; a lookup returns only a slot of a live CNode reachable from its root, resolves exactly `depth` bits for a slot argument, ends within 64 levels and never overflows or panics | design: Capability addressing; abi: Capability lookup | H (proptest against `model/`); S (`redteam-caps`' lookups, through two guarded levels) | 1, 6 |
| A5 | Derivation depth never exceeds 4095 or wraps, and every path that installs a derived copy reports a refused insert; the two control-capability issues, which `.expect` success, cannot be refused | design: Derivation tracking, Threads and TCBs | H (tests at depth 4095 per path, `core/src/cnode/redteam.rs`); S (`redteam-caps`: a live chain of 4,092 copies, every install path at 4095, one revoke of it) | 1 |
| A6 | A plain copy has no children; all capabilities to one object are adjacent, so `is_final` is exact; the derivation list stays consistent after every step | design: Derivation tracking | H (proptest, the decoder's `random_messages_keep_every_slot_consistent`, `plain_copies_have_no_children_whatever_is_derived_from_them`); S (`redteam-caps`' finalisation) | 1, 2 |
| A7 | Null, Zombie, Reply, IRQControl, IOPortControl, PDPT, PageDirectory and PageTable capabilities are never derived; an untyped with children is never copied; a derived Frame starts unmapped | design: Slot operations; `l4core::cnode::derive` | H (`core/src/cnode/redteam.rs`; for untyped, `copies_of_an_untyped_never_overlap`); S (`redteam-caps`: IPC transfer of IRQControl, IOPortControl, each paging table and an untyped with a child, each refused, and a mapped frame arriving unmapped; and a moved Zombie, whose transfer moves nothing; Reply and Null by the host test alone); H, S for the paging capabilities (M10 brief 4: `vspace::redteam`'s `copies_of_a_mapped_frame_map_once_each_anywhere`, `redteam-paging` part 3: Copy and Mint of each table type refused, mapped or not) | 1, 3, 4 |
| A8 | A reply capability other than a master exists only while the thread it names is `BlockedOnReply`, at most one per thread; a thread `BlockedOnReceive` has an empty caller slot; each TCB's master stays in its `reply` slot from retype to finalisation, and only finalisation copies, moves, revokes or deletes it | design: IPC | H (`ipc::check`, the IPC model; `syscall::redteam::races`, M10 brief 2: saved and held reply capabilities whose CNode, holder or caller goes during a preempted revoke); S (`redteam-ipc`) | 2 |
| A9 | `Send` and `Call` need Write, `Call` also Grant or GrantReply, receiving needs Read; a fault endpoint needs Write and Grant or GrantReply, checked at fault time | design: IPC, Faults | H; S (`fault`, `redteam-caps`' rights) | 1, 6 |
| A10 | A capability moves by IPC only with Grant, into one empty slot the receiver named, unchanged, derived below the depth limit; only a capability to the endpoint carrying the message is unwrapped, the receiver learns only its badge, and a reply never unwraps | design: IPC; abi: Capability transfer | H (`core/src/ipc/transfer/tests.rs`, proptests); S (`captransfer`) | 1 |
| A11 | The badge a receiver sees is that of the capability the sender invoked, or 0 for a reply; no sender chooses it | design: IPC | H; S (`badge`) | 1 |
| A12 | Binding is one to one; while a notification is bound, only its bound thread waits on it | design: Notifications | H; S (`ipcntfn`, `redteam-ipc`, `redteam-caps`) | 1 |
| A13 | A TCB's slots hold only their types: slot 0 a CNode (or a Zombie of an interrupted deletion), slot 1 a VSpace root, slot 2 a non-device Frame that is no SynIC page; no `CPtr` names a TCB slot | design: Threads and TCBs | H (`configure_errors_in_order` and its neighbours); S (`redteam-caps`' TCB slots) | 1 |
| A14 | No invocation sets a priority or MCP above the authority's MCP | design: Scheduling | H (`check_prio_bounds_by_the_authority_mcp`; M10 brief 9: `sched::redteam`'s `the_mcp_ceiling_at_its_edges` and `no_setter_sequence_passes_the_attacker_s_ceiling`); S (`redteam-sched`'s MCP ceiling) | 9 |
| A15 | A fault message carries only the faulting thread's own registers and fault data; a fault reply sets only the registers its fault type names, through `sanitise`, and only label 0 restarts | design: Faults; abi: Fault replies | H; S (`redteam-entry`: the UnknownSyscall and UserException replies with RIP and RSP at 2^47 - 1, 2^47, 2^48, the kernel half and `u64::MAX` and RFLAGS all ones, read back sanitised) | 5, 6 |
| A16 | Each interrupt source (GSI, SINT, MSI vector) has at most one issued IRQHandler, copies aside, and each vector in `0x30`-`0xEF` at most one source; an IRQ node slot holds only a notification capability with Write that names a live notification | design: Interrupts | H (the IRQ table's proptest; any words: `core/src/irq/redteam.rs`); S (`irq`, `redteam-irq`, `msi`) | 7 |
| A17 | An IOPort invocation touches only ports inside its capability's range, width included, with no wrap past `0xFFFF`; issued ranges are disjoint and hold no kernel-reserved port; a range is issuable again only once its last capability is deleted | design: I/O ports | H (the port bitmap's proptest; `core/src/ioport/redteam.rs`: ranges by the kernel's ports, every edge and width, transfers, any words); S (`ioport`) | 7 |
| A18 | Ring 3 cannot execute `in` or `out`: IOPL is 0 at every exit and every register write, and the TSS has no I/O bitmap | design: Privilege levels, I/O ports | H (`exit_rflags_keep_only_what_ring_3_may_set`); S (`ring3`, `redteam-exceptions`; `redteam-entry`: RFLAGS written with each of its 64 bits runs with IOPL 0) | 5, 7 |
| A19 | User code can neither make a hypercall nor touch a synthetic MSR | design: Hyper-V interface | S (`redteam-exceptions`' `rdmsr` and `wrmsr` probes, on QEMU; `redteam-hyperv`, M10 brief 8: `vmcall`, `vmmcall` and both accesses of 14 synthetic MSRs, on QEMU); V pending (`redteam-hyperv` in `microl4-vhdx-m10-check`); R for the hypercall page's mappings | 8 |
| A20 | The root task never holds a capability to kernel memory (image, stacks, descriptor and page tables, kernel device pages, the boot region), as a frame or an untyped | design: Boot | H (`check_plan`, `check_untyped`); S (`bootinfo`, `rootimage`; `redteam-retype` from BootInfo alone, for the boot region and the kernel device pages) | 3 |
| A21 | Without `debug` the kernel contains no UART code, touches ports `0x3F8`-`0x3FF` only in IOPort invocations, and raises `UnknownSyscall` for numbers 16 to 31 | design: Debug, I/O ports | C (`cfg`, the disassembly check); H (`xtask/src/disasm/redteam.rs`: ports from tables and arithmetic, function pointers); S (`release`, `release_fault`) | 6, 7 |
| A22 | Debug system calls read no user memory and take no capability | design: Debug | R | 6 |
| A23 | User threads cannot set debug registers: no invocation writes them, and DR7 keeps `0x400` | design: Threads and TCBs | S (`redteam-exceptions`' `mov dr7` probe; `redteam-entry`: DR6 and DR7 read and written from ring 3 after a single step); R for "no invocation" | 5 |

### M · Read or write memory not given

| ID | Guarantee | Stated in | Enforced by | Brief |
| --- | --- | --- | --- | --- |
| M1 | The kernel never dereferences a user virtual address: it reaches user memory only through frames in the direct map; SMAP is on, and the kernel never executes `stac` | design: Kernel execution model, Privilege levels | C (the kernel source check for `stac`, `xtask/src/source.rs`; the release kernel's disassembly check, no `stac`); S (the boot summary's CR4; `redteam-entry`: `int3`, `syscall` and `#PF` with RSP unmapped or read-only, and a thread's GS base on a fake per-CPU area in its own memory, which SMAP would fault in ring 0 if the kernel read GS with it); R for "never dereferences" | 5 |
| M2 | User code runs only in ring 3, in 64-bit mode, on the user selectors; every upper-half translation is supervisor-only and no user translation is global; every PML4's entries 256 to 511 equal the kernel PML4's; no address space keeps the loader's 1:1 map | design: Privilege levels | H (`a_new_pml4_gets_the_kernel_half_and_nothing_else`; the testkit's `check` after every `vspace::redteam` step); S (`vspace`, `ring3`; `redteam-paging` part 2: two VSpaces alternating at one address each see their own frame, which a global user leaf would break on a real TLB, and part 5: the kernel half faults from ring 3); V pending (`redteam-paging` in `microl4-vhdx-m10-check`) | 4, 5 |
| M3 | CR0.WP, EFER.NXE, CR4.SMEP, SMAP and PGE are set before the first user instruction and never cleared; the kernel refuses a CPU without NX, PGE, PAT, SMEP, SMAP and XSAVE | design: Privilege levels | S (`cpu_refuse`, the boot summary); V (M3 and M5 checks) | 5 |
| M4 | No mapping of kernel text or read-only data is writable and none of kernel data executable, but `.rootimage`'s alias; no page of `.rootimage` stays mapped in the kernel window once untyped covers it | design: Privilege levels, Boot | H (the table builder's tests); S (`rootimage`) | 4 |
| M5 | Every frame mapping lies in `[USER_MIN, USER_TOP)`; no invocation writes a PML4 entry above 255 | design: Address spaces | H (`frame_map_errors_in_abi_order`, `table_maps_ignore_the_low_bits_and_reach_the_top`, `vspace::redteam`'s `every_map_at_the_range_edges`); S (`vspace`, `redteam-tlb`; `redteam-paging` part 5: page 0, `USER_MIN`, the last page, the highest 2 MiB frame, 2^47, the kernel half and the wrap at `0xFFFF_FFFF_FFE0_0000`) | 4 |
| M6 | A mapping's rights never exceed its capability's; every user-half leaf has U/S = 1 and G = 0 | design: Address spaces | H (`frame_rights_and_attributes_reach_the_entry`, `vspace::redteam`'s `rights_never_widen_through_remap_or_execute`); S (`vspace`; `redteam-paging` part 5: a read-only copy mapped and remapped read-write and executable faults on every write) | 4 |
| M7 | No physical page is mapped both cacheable and uncacheable: a RAM frame maps only write-back, a device frame only uncached or write-combining, and the direct map is UC over device pages (a WC mapping over the UC alias is accepted, [R12](#accepted-risks)) | design: Address spaces, Privilege levels | H (`the_attributes_word`, the direct-map tests, `vspace::redteam`'s `a_two_mib_frame_carries_each_cache_type_in_bit_12`); S (`redteam-paging` part 5: RAM frames refuse UC and WC at Map and Remap, a framebuffer device frame refuses WB) | 4 |
| M8 | Paging structures, TCBs, endpoints, notifications and CNodes come only from RAM untyped inside the direct map, below 64 GiB; device untyped yields only Frames and device untyped and is never cleared | design: Memory and retype, Kernel objects | H; C (with debug assertions, which every xtask build has, both kernels check every slot and zeroed range against `ObjectMemory`: `debug_assert!`s in `kernel/src/arch/x86_64/objects.rs`, not the `debug` feature); S (`redteam-retype`: device untyped three deep refuse every kernel type, and their memory survives retypes) | 3 |
| M9 | The paging back-references keep L1 to L3 after every operation; every use checks the link both ways and panics on a mismatch rather than writing; a present entry points at a live object of the right kind; a paging structure is mapped at most once, only when empty, under a PML4, so mappings form trees; a frame capability maps at most one page | design: Address spaces | H (the `vspace` proptest with its model; seven link-breaking tests; `vspace::redteam`: orphaned tables used, upper structures deleted, relocations, and the testkit's `finalise` hook, which checks at every finalisation that no other slot holds the capability, so `finalise`'s slot is the deleted one); S (`redteam-paging` parts 3, 4 and 6) | 4 |
| M10 | Every change to a present user entry is flushed before the next user instruction; with PCID off the TLB holds user translations only for the PML4 in CR3; CR3 holds the kernel PML4 or a live PML4; a thread without a valid VSpace runs no user code | design: Address spaces, TLB maintenance | H (the TLB model, `the_tlb_model_catches_a_missing_flush`); S (`vspace`, `tlb`, `redteam-tlb`, `redteam-paging`: stale paging-structure caches over reused table memory, and threads whose VSpace is revoked or deleted under them, which TCG cannot fail for a missing flush); V (`tlb` at the M5 check; `redteam-tlb` and `redteam-paging` pending in `microl4-vhdx-m10-check`) | 4 |
| M11 | Every relocation of a capability calls `moved` before the next preemption point, so back-references stay exact | design: Kernel objects | H (`moves_rotates_and_swaps_rewrite_back_references`, the `vspace` proptest, `vspace::redteam`'s `relocated_mapped_capabilities_unmap_from_where_they_are`); S (`redteam-paging` part 4) | 2, 4 |
| M12 | Retype never overlaps a live object, stays inside its untyped with no arithmetic overflow and aligns every object; an untyped with children is never reset or copied; RAM at or above a watermark is zero, so every new object starts zeroed; a preempted reset leaves a consistent untyped | design: Memory and retype | H (proptest with extreme arguments and random preemption; `core/src/invoke/redteam/retype.rs`: every argument boundary against the abi's error order, copies, a reset stopped at each point then another call); S (`retype`, `root`, `redteam-retype`: a 64 MiB reset preempted by a thread that moves, copies, retypes, revokes or deletes the untyped or rewrites the call's arguments) | 3 |
| M13 | No untyped covers the kernel image, the boot region, a kernel-reserved page, `[0, 1 MiB)`, `ACPI_NVS`, `FIRMWARE` or `BAD` memory, the LAPIC page and MSI window, an I/O APIC page or the HPET page; untyped are disjoint and aligned; no device untyped lies in a write-back direct-map page and no RAM untyped in a 2 MiB page that holds a kernel device page; no object lies at physical 0 | design: Boot, ACPI and the timer | H (proptest over generated machines, the recorded maps); S (`bootinfo`; `redteam-retype`, the attacker's side) | 3 |
| M14 | A capability never outlives its object, and a reply capability never outlives its TCB; no kernel reference (queue, binding, mapping, IRQ node, FP owner, scheduler) survives the last capability to its target; the last capability is finalised exactly once, before its slot empties | design: Kernel objects, IPC, Threads and TCBs | H (proptest counting finalisations, the IPC model; `syscall::redteam::races`, M10 brief 2: after every call nothing names a finalised thread, endpoint or notification, and no capability names a revoked untyped's memory); S (`redteam-selfdelete`, `redteam-irq`, `redteam-ipc`, `redteam-races`) | 2 |
| M15 | Destroying a CNode or TCB is preemptible, recurses at most two levels and keeps every invariant; no lookup reaches, and the kernel inserts nothing into, a slot of a container being destroyed; the Zombie code clears only CNode and TCB slots, never IRQ-node slots | design: Kernel objects | H (proptest over nested and cyclic containers; `syscall::redteam::races`, M10 brief 2: Zombies left by a preempted Delete, finalisations inside a Zombie and inside an IRQ handler's finalisation); S (`redteam-irq`) | 2 |
| M16 | Only `core/` writes slots, and every slot address it uses is a slot of a CNode or TCB whose memory has not been reset, or an IRQ-node slot | design: Kernel objects | H (fake memory panics on a stray access; `syscall::redteam` checks every live slot's links after every random step); C (`Objects::check_slot`, a `debug_assert!`, so in both kernels as xtask builds them) | 2, 6 |
| M17 | Revoke deletes exactly the slot's descendants, and deletion hands children to the nearest surviving ancestor; no capability survives a completed revoke of an ancestor, whatever IPC, preemption or deletion is in progress, except after a partial revoke ([R15](#accepted-risks)) | design: Derivation tracking, Slot operations | H (proptest against `model/`; `syscall::redteam::races`, M10 brief 2: a revoke preempted at every point while another thread receives, copies, retypes, moves or rewrites its arguments); S (`captransfer`, `badge`, `redteam-races`) | 2 |
| M18 | The kernel reads an IPC buffer only through a non-device frame in the TCB's buffer slot, with Read, writes it only with Write, and touches only its 128 words; it never uses a SynIC page as a buffer and never reads or writes the SIM or SIEF page after boot | design: IPC, Threads and TCBs, Hyper-V interface | H (`buffer_words_need_a_frame_with_the_rights`, `set_ipc_buffer_errors_in_order`; M10 brief 8: `synic_frames_and_every_copy_of_them_are_refused_as_ipc_buffers`); V pending (`redteam-hyperv`: the real frames and copies of them, in `microl4-vhdx-m10-check`) | 6, 8 |
| M19 | A receiver gets the first delivered-length words of the sender's message and nothing else from any thread; its other message registers keep its own values | design: IPC | H (the IPC model compares every register and buffer word); S (`pingpong`) | 6 |
| M20 | A thread never observes another thread's x87 or SSE state, a deleted thread's included; a TCB retyped at a dead one's address starts clean | design: FP and SIMD | S (`isolation`, `ring3`, `redteam-selfdelete`; `redteam-entry`: XMM across `TCB_WriteRegisters` and both fault replies); V (`isolation` at the M5 check) | 5 |
| M21 | On a user's behalf the hypervisor touches only the kernel's input page and the two SynIC frames, apart from the pages a VMBus message names ([R4](#accepted-risks)); no hypervisor overlay page covers untyped or any kernel object but its own page | design: Hyper-V interface | H for the input (M10 brief 8, `core/src/hyperv/redteam.rs`: every argument edge, and a short post after a long one, the block byte for byte); R for the overlays (QEMU has no Hyper-V interface; the M9 check ran the code but cannot see this) | 8 |
| M22 | User FS and GS bases stay below 2^47, and CR4.FSGSBASE is 0 | design: Threads and TCBs | H (`sanitise_at_the_canonical_boundaries`); S (the boot summary, `isolation`; `redteam-entry`: `TCB_WriteRegisters`, `TCB_SetTLSBase` on another thread and on the caller, and `TCB_CopyRegisters` at 2^47 - 1, 2^47, 2^48, the kernel half and `u64::MAX`) | 5 |

### K · Crash or hang the kernel

| ID | Guarantee | Stated in | Enforced by | Brief |
| --- | --- | --- | --- | --- |
| K1 | No user action makes the kernel take an exception in ring 0 | design: Faults | S (`redteam-exceptions`' 80 probes; `redteam-fuzz` and `cargo xtask fuzz`'s million, M10 brief 6; `redteam-entry`, M10 brief 5); H (`syscall::redteam`'s million host steps); R | 5, 6 |
| K2 | `sysretq` never runs with RCX at or above 2^47; `sysretq`, `iretq` and the FS and GS base `wrmsr`s at an exit cannot fault in ring 0; every register value installed for ring 3 passes `sanitise`, and an RSP at or above 2^47 reads back as 0 after an exit (`TCB_ReadRegisters` of a thread blocked in a fault, and its fault message, give the raw RSP the CPU saved: the abi's "reads return the stored values", M10 brief 5) | design: Kernel entry and exit, Threads and TCBs; abi: System-call entry and exit | H (`exit_frame`'s tests and proptest, `sanitise_holds_for_any_word`); S (`ring3`, `redteam-exceptions`; `redteam-entry`: `syscall` in the last mappable page, returning to `USER_TOP`, for seven kinds of call with TF clear and set, and every register writer and fault reply at the lower half's boundaries) | 5 |
| K3 | User code runs with IF = 1, IOPL = 0 and NT = 0 after every exit (a thread may set NT, AC, DF and TF itself with `popfq`), and with RFLAGS `(rflags & 0x0024_0DD5) \| 0x0202` after a system call; kernel code runs with IF = 0 outside `idle_loop`, and with DF = AC = TF = NT = 0 from `syscall` on and from each stub's `clac; cld` on (a gate clears neither DF nor AC, so a stub's one or two pushes before them run with the thread's, onto the kernel stack, M10 brief 5); `sysenter`, compatibility-mode `syscall` and far transfers cannot enter ring 0 | design: Kernel execution model, Kernel entry and exit; abi: System-call entry and exit | H; S (`ring3`, `redteam-exceptions`; `redteam-entry`: AC, DF, NT and TF toggled under the timer and single steps); C (the release kernel's disassembly check: `sti` only in the idle loop, no `popf`) | 5 |
| K4 | `int n` from ring 3 reaches no handler but #BP's; vectors 9, 15, 17 and 20 to 31 reach no fault handler or the interrupt path, and panic from either ring without misreading a frame; an MSI on 8 or 10 to 14, which QEMU 8.2 delivers, is EOI'd by its stub, which reads no frame ([R24](#accepted-risks), hardened) | design: Kernel entry and exit, Interrupts | S (`redteam-exceptions`, `trap_cannot_occur`; `redteam-entry`: `int n` for all 256 vectors; `redteam-vector-0d` and `redteam-vector-08` from the idle loop and `redteam-vector-frame` from a thread in ring 3 with CF set, R24's hardening, each failing without it; single runs of the other `test=redteam-vector-<v>[-user[-cf]]`, M10 brief 7: 17 from both rings, 21 and 29 from the idle loop, frame read right; after the hardening 10, 11, 12 and 14 from the idle loop and 8, 13 and 14 from ring 3 EOI'd by their stubs, [`m10-msi-exception-vectors.md`](redteam/m10-msi-exception-vectors.md)) | 5, 7 |
| K5 | NMI, #DF, #MC and #DB run on their IST stacks, never on the interrupted RSP, and never read GS; GS points at `PerCpu` whenever another ring-0 path reads it; a ring-0 #DB returns only at `syscall_entry` or the #BP stub's first instruction | design: Kernel entry and exit, Faults | H (`single_step_into_breakpoint_stub_needs_db_ring_0_and_vector_3s_stub`); S (`ring3`, `redteam-movss`; `redteam-entry`: `mov ss` with TF before a `#PF`, `int 0x30`, `sysenter` and a `syscall` in the last page, and the GS base on a fake per-CPU area under ticks, exceptions and 24,686 single steps); V (`redteam-movss` at the M5 check); R | 5 |
| K6 | An overflow of the kernel stack or an IST stack ends in a #DF report, never in silent corruption; the kernel stack holds no state across entries | design: Kernel entry and exit | S (`df_stack`, `stack_overflow`, `nmi_stack`, `ring3`) | 5 |
| K7 | XRSTOR64 in the kernel never faults; the kernel executes no FP or SIMD instruction but XSAVE64, XRSTOR64, XSETBV and XGETBV | design: FP and SIMD | H (`xrstor_accepts_the_template`); C (the target, `compile_error!` on SSE); S (`redteam-entry`: AVX and `vzeroupper` `#UD` with XCR0 3, `xgetbv` from ring 3); R for the assembly | 5 |
| K8 | Every ring-3 exception the configuration allows, and every failed lookup, ends in a fault message or the thread `Inactive`; fault delivery never blocks or faults the kernel and allocates nothing | design: Faults | H (the IPC model's random exceptions and lookups); S (`fault`, `ring3`); R for delivery's bound | 5, 6 |
| K9 | An unknown system-call number, or a debug one without `debug`, raises `UnknownSyscall`; a preempted call restarts with its caller's arguments and never repeats a completed step, but for the three cases the design names | design: Kernel entry and exit, Kernel execution model | H (`a_preempted_invocation_restarts_its_syscall_and_finishes`, the restart proptests; `syscall::redteam`, every preempted call of random ones); S (`root`, `release`, `cargo xtask fuzz --kernel release`) | 6 |
| K10 | Every kernel operation a ring-3 task can lengthen has a preemption point, except the queue-cancel loops ([R2](#accepted-risks)); a paging operation touches at most 512 entries; every IPC call finishes in one kernel entry, bounded by the message (120 words, 3 capabilities) or by its queue; no argument makes the kernel block or panic | design: Kernel execution model, IPC | H (restarts at every preemption point); R for "no other loop" (STATUS: two M6 rows rest on the code's structure) | 6, 9 |
| K11 | The kernel allocates no memory after boot | design: Kernel execution model | C (the kernel links no allocator) | 3 |
| K12 | IPC and notification state stay consistent at every exit: a thread is in at most one queue, the one of the object it is blocked on; an endpoint is `Idle` exactly when its queue is empty; queues are FIFO; a blocked thread leaves only by completing or by a cancel; a fault record exists only while it is delivered, and a suspended or deleted thread has none; a notification's state matches its queue and word, and a bound thread is never in an endpoint receive while its notification is `Active`; no signalled bit is lost | design: IPC, Notifications, Threads and TCBs | H (`ipc::check`, `check_notifications`, the IPC model's and notification proptests; `syscall::redteam::races`, M10 brief 2: every kind of waiter on objects a preempted revoke or Zombie finalises); S (`redteam-races`, the PIT preempting a revoke) | 2 |
| K13 | At every exit after a TCB is finalised, no queue, reply capability, scheduler action, `current`, FP owner, debug list, notification queue or binding names it | design: Threads and TCBs | H (the TCB finalisation tests, the IPC model; `syscall::redteam::races`, M10 brief 2: `dead_names_nothing` after every call, and over brief 6's random calls) | 2 |
| K14 | At every exit the current thread is runnable or idle, each runnable thread is in exactly its priority's queue, the bitmap matches, a `SwitchTo` names a runnable unqueued thread; the idle thread is never queued, owns no FP state and holds no capability | design: Scheduling | H (proptest against the model; `sched::redteam`'s setter proptest, every exit); C (under debug assertions, `kernel/src/arch/x86_64/thread.rs`: `sched::check_exit_current` at every exit, constant time, and the whole `sched::check_exit` in debug kernels only, `docs/redteam/m10-exit-check-walk.md`) | 6, 9 |
| K15 | Handling an interrupt takes constant time and reads no user memory; a signal never blocks or fails, so delivery never waits on user space; every fixed interrupt is EOI'd exactly once, an MSI on `0xFF` included ([R23](#accepted-risks), hardened), and on 8 or 10 to 14 by its stub ([R24](#accepted-risks)); an MSI taken as another exception is not, which holds back only vectors below 32 ([R3](#accepted-risks)) | design: Interrupts, Notifications | H (`every_fixed_interrupt_is_eoied_once`, the IRQ table's proptest); S (`ticks`, `irq`, `console`; `redteam-vectors`: an MSI on each class of vector nobody issued, `0xFF` included, then a tick, [`m10-msi-spurious-vector.md`](redteam/m10-msi-spurious-vector.md)); R for the time bound | 7 |
| K16 | Between two Acks an I/O APIC pin delivers at most three interrupts; a pin with no issued handler stays masked, and none is unmasked with Remote IRR set; deleting the last handler masks its source, empties its IRQ node slot and frees its vector; a SINT is unmasked only while a handler exists; an MSI's vector is reserved exactly while its handler exists, and the kernel writes nothing to any PCI device; the PIC, LINT0 and LINT1 stay masked and the PIC and IMCR ports are never issued | design: Interrupts, I/O ports | H (`FakeIoApic`'s counts, `core/src/irq/tests/m9.rs`); S (`irq`, `irq_stale`, `irq_stale_0x11`, `redteam-irq`, `msi`; `redteam-devices`: the PIT at its highest rate, edge and level, with and without Acks); V (SINT 2 at the M9 check) | 7, 8 |
| K17 | The kernel calls the hypercall page only once the hypercall MSR reads back enabled at `.hvcall`, after a non-zero guest OS ID, and touches a synthetic MSR only with its privilege bit | design: Hyper-V interface | H (`core::hyperv`'s read-back decision); C (the disassembly check's `.hvcall` rule); V | 8 |

### T · Starve threads beyond the priority rules

| ID | Guarantee | Stated in | Enforced by | Brief |
| --- | --- | --- | --- | --- |
| T1 | A lower-priority thread never runs while a higher-priority thread is runnable | design: Scheduling | H (proptest against the model; `sched::redteam`'s setter proptest checks it at every exit) | 9 |
| T2 | A thread at the highest runnable priority waits at most one slice per other thread at that priority, plus one tick; slices are charged in whole ticks ([R6](#accepted-risks)). The bound does not hold for a thread whose equal-priority peer calls a higher-priority server before each tick: the server's reply runs the peer ahead of it by the tie rule, so the peer can take nearly all their time (R6) | design: Scheduling | H (`equal_priorities_take_turns_one_tick_each`; `sched::redteam::fairness`: a Call pair, a Yield loop and a ping-pong beside a spinner, and R6's exception, `r6_a_thread_woken_by_a_higher_server_s_reply_takes_all`); S (`threads`; `redteam-sched`'s shares, which also show R6 at its strongest, `docs/redteam/m10-brief-9.md`); V (`threads` at the M5 check) | 9 |
| T3 | IPC never changes a thread's priority or timeslice | design: IPC; ADR 0018 | H (every IPC host test checks no priority changed) | 9 |
| T4 | The longest stretch the kernel runs with interrupts off is bounded by its preemption points, except the queue-cancel loops, which the TCBs in existence bound (2^18 in 512 MiB) | design: Kernel execution model, IPC ("Deletion and cancellation") | S (`redteam-sched-release`: the exit's cost with 8,192 threads runnable, the cancel loops measured, a reset and a revoke finishing under a fast PIT; `redteam-sched`: paging deletions and 120-word IPC); H (`invoke::redteam::livelock`); R for "no other loop" | 9 |
| T5 | Every server's priority is at least each of its clients' (immediate priority ceiling) and its MCP equals its priority: `uart` above `console` above its clients; `console` above `term` above `tui`; `console` above `vmbus` above `netvsc`, each driver above `net` | design: User-level drivers and console, Framebuffer, terminal and TUI, Networking | H (`the_priorities_and_clients`, `the_priorities_line`); S (the `servers:` lines of `console`, `tui`, `net`); V (`m9-net`) | 9 |

### I · Servers and their input

| ID | Guarantee | Stated in | Enforced by | Brief |
| --- | --- | --- | --- | --- |
| I1 | Each server holds only what its `slot` table lists: none holds a TCB, VSpace, untyped, paging or frame capability, none but `uart` an IOPort or IRQHandler, and none but `vmbus` Grant, which it has on the receiving side of its endpoint, so its replies can carry `netvsc`'s Hypervisor capability or any other it holds (the slot tables; the design's M7, M8 and M9 rows each state part of this, and the M9 row names no TCB or VSpace); `uart` is the only holder of COM1's IOPort and the IRQ 4 handler besides root | design: User-level drivers and console, Framebuffer, terminal and TUI, Networking | H (`servers::fill` against the slot tables, the plan tests); S (`console` prints uart's slots; `redteam-caps-servers` probes each server's CNode on QEMU before it starts); R (`vmbus` and `netvsc`, `docs/redteam/m10-brief-1.md`) | 1 |
| I2 | No page is writable in two VSpaces, except the frame queues' frame, shared by one driver and `net`; only term's VSpace maps the framebuffer | design: the same three sections | H (`m6s_image`, the plan tests); S (`tui`'s mapped-frame probes; `redteam-paging-servers`: every mapping root makes for the servers, checked live against the kernel, by `Frame_GetAddress`: each page writable in one VSpace but the frame queues', one VSpace not root's maps the framebuffer, and a copy of a server's data frame mapped in root's VSpace is caught); V pending (Hyper-V's servers, in `microl4-vhdx-m10-check`); R for "in term's VSpace" (the check finds one VSpace, not which) and for the record's completeness (root's `Frame_Map`s outside `servers.rs` and `pci.rs`) | 4 |
| I3 | Only `virtio-net` and `vmbus`, besides root, can make a device or the host write memory they were not given; `netvsc` can make the host read any page but write only its receive buffer; `net` can do neither, and never maps memory a device or the host writes | design: Networking ("DMA and trust") | H (the model device's `descriptor_rules`, `hvmock`'s `a_gpadl_naming_another_page_fails_the_test`; M10 brief 8: netvsc writes only its own parts of the frame under a racing host, `user/netvsc/src/tests/redteam.rs`); R for `net`'s mappings | 7, 8 |
| I4 | No driver maps configuration space, the MSI-X table or the PBA; root maps them only during setup; a driver's device frames are the pages of the regions it uses, inside BARs root sized, mapped uncached | design: Networking ("PCI on QEMU") | H (`pci`'s plan tests); S (`pci`, `virtio_net` and `net`'s "unmapped" lines) | 7 |
| I5 | `virtio-net` takes a used element only for a descriptor the device holds and could have seen, takes a used index more than 64 ahead as none, never reposts a descriptor the device holds, and accepts only `VERSION_1`, `MAC` and `STATUS` | design: Networking ("`virtio-net`") | H (`bad_used_elements_are_counted_never_followed`, `a_used_index_out_of_reach_is_counted_and_taken_as_none`, the model device's rules; `user/virtio-net/src/tests/redteam.rs`: a hostile device, and every used field read once against a racing one) | 7 |
| I6 | `vmbus` and `netvsc` take nothing the host writes on trust: every message, offer, index, packet length, range and RNDIS offset is checked before use, nothing is read outside their pages, and `netvsc` acknowledges every receive-buffer packet once | design: Networking ("`vmbus`", "`netvsc`") | H (`hvmock`'s hostile modes, `random_hostile_messages_never_derail_vmbus`, `hostile_packets_are_refused_never_followed`, `raw_ring_bytes_never_panic`; M10 brief 8, against a host that rewrites what the drivers read between their reads: `every_slot_field_is_read_once_under_a_racing_host`, `a_data_packet_rewritten_after_its_check_is_delivered_as_checked`, `a_host_racing_netvsc_s_reads_never_makes_it_panic_or_write_outside_its_parts`); V (the M9 runs) | 8 |
| I7 | `netvsc`'s Hypervisor capability may only signal its own channel's connection, and `vmbus` keeps the original | design: Networking | H (`netvsc_s_capability_signals_only_its_connection`; M10 brief 8: `no_capability_with_post_ever_leaves_vmbus`, whatever connection the host offers); R for root's set-up on Hyper-V | 8 |
| I8 | Neither side of a frame queue follows an entry with an index out of range, a buffer it owns or a length that does not fit, nor reads more than 128; an honest side never holds a buffer twice | design: Networking ("The frame queues") | H (`a_hostile_peer_is_counted_and_never_followed` and the owners' check; `user/libsys/src/frames/tests/redteam.rs`: each entry read once against a racing peer, both sides); S (0 bad entries in `net`) | 7 |
| I9 | `Stack::input` never panics, does bounded work, sends at most three frames and counts every frame once; `net` never sends from a source not its own, to an address learnt from a packet that is not unicast, an echo to a broadcast or to a port below 1024, or an answer to a martian source; every checksum it sends is correct | design: Networking ("`net`") | H (`random_and_mutated_frames_keep_the_invariants`, the goldens, `user/net/src/tests/redteam.rs`, `redteam_wire.rs`); S (`net`) | 7 |
| I10 | No `console` client can move the cursor out of its own line, erase or overwrite the status line or another client's line, or put an escape sequence on COM1; each typed line reaches only the client focused when it was read; routing is a function of the byte stream alone | design: User-level drivers and console, Framebuffer, terminal and TUI | H (the proptest of eight clients, `user/console/src/tests/redteam.rs`) | gap |
| I11 | `uart` blocks only in its receive, `console` never blocks on a client, and `term` only in its receive and in calls to `console`; every `Read` is answered at most once | design: User-level drivers and console, Framebuffer, terminal and TUI | H (the interleaving proptests); R for the blocking rules | gap |
| I12 | `term` accepts every byte stream: no panic, bounded work per byte, the cursor and every write in the grid, every pixel inside the visible area; a DSR or DA reply is queued whole and never inside an unfinished key (limits recorded, [R18](#accepted-risks)) | design: Framebuffer, terminal and TUI | H (`random_streams_keep_the_invariants_however_they_are_split`, `user/term/src/tests/redteam.rs`) | gap |

### Not guarantees against the attacker

These invariant rows hold before any attacker runs, or are about the build
or a server's function rather than a boundary, so no brief attacks them:

- **Boot-time:** the boot step order (no `LOADER` read after step 2, no
  `USABLE` page written before step 5, no interrupt before the IDT), the
  kernel image and handoff inside the direct map and at most 16 MiB, boot
  never dropping memory silently, BootInfo's slot plan, the root task's
  entry state and its image's checks, the timer's calibration and 100 Hz,
  the ACPI parser's bounds and the kernel reading ACPI only at boot.
  Briefs 3 and 4 still check the state boot leaves (A20, M4, M13).
- **Build-time:** `unsafe` only in `arch/`, BootInfo's layout identical in
  the kernel and `libsys`, the TCB size equal in both builds, the font's
  licence.
- **A server's function:** `uart`'s burst, byte order and IER rules,
  `console`'s byte order, `term`'s frame equal to its screen model after a
  `Write`, the screen depending only on its size and the bytes typed,
  `udp::exchange`'s verdict, the debug boot summary, and a server's fault
  ending the run (`watch`), which is a property of the tests.

### What the tables add up to

- **79 guarantees:** 23 of authority, 22 of memory, 17 of the kernel's
  integrity, 5 of time and 12 of the servers.
- **1 rests on review alone:** A22 (debug calls read no user memory),
  which brief 6 confirmed by review. At the start of M10 there were three;
  brief 8 gave M21's input block host tests and brief 9 gave T4 its
  scenarios, and the review left in each is now an "R for" part. **17 more
  have a part only review covers:** A1, A19, A23, M1, M21, K1, K5, K7,
  K8, K10, K15, T4, I1, I2, I3, I7 and I11, each naming it in its "R for"
  text or ending with R. Brief 5 moved K3's "no `sti` outside the idle
  loop" from review to the release kernel's disassembly check; K1 has its
  systematic test in brief 6's fuzzers. K14's run-time check on the
  release kernel is only its constant-time part, `sched::check_exit_current`:
  the whole walk runs in the selftest kernel, the host proptests and the
  fuzzers ([`m10-exit-check-walk.md`](redteam/m10-exit-check-walk.md)).
- **The gaps:** no brief attacks I10 to I12, the guarantees `console` and
  `term` give their clients. PLAN.md's nine briefs are all about the
  kernel, the drivers and the scheduler; the M7 and M8 red-team passes
  (`docs/redteam/m7-console-escapes.md`, `m8-reply-cut-short.md`) attacked
  these, and their tests stay in the host run. M10 accepted that coverage
  ([Lead decisions](#lead-decisions-at-the-start-of-m10)). Root's handling
  of what servers send it (`watch`'s fault messages on F, which any server
  can forge with its own badge, tui's report on D, the `Stats` replies)
  went to brief 7, attack 10: root is trusted, but those words are a
  compromised server's, and a crash or wrong verdict there rates as that
  server reaching root. Its host tests (`user/root/src/check/redteam.rs`)
  found none.
- **Hyper-V only:** M21, K16's SINTs, K17, I6 and I7 run only on the
  owner's machine, and M18's refusal of the real SynIC frames has never
  run anywhere; host tests cover their logic, and brief 8's
  `redteam-hyperv`, in `microl4-vhdx-m10-check`, waits for the owner's
  run ([Results of M10](#open-until-the-owners-hyper-v-runs)).

## Trust boundaries and the TCB

### The TCB

| Part | Trusted for | Boundary |
| --- | --- | --- |
| The CPU, and the hypervisor or emulator under it | executing the ISA as documented, isolating the guest | out of scope ([above](#out-of-scope)) |
| The firmware and the loader | the memory map, ACPI, GOP, the handover state | run before any attacker |
| The kernel | every guarantee above; it is the only code in ring 0 | the system-call ABI, exceptions and interrupts |
| The root task | holds every initial capability and decides what each server gets; trusted, as seL4's root server | its own tests and set-up; a bug there is a configuration finding, rated as the authority it gives away |
| The servers | each only for what its capabilities and devices give it ([below](#what-each-server-can-do-to-the-others)) | IPC protocols, the frame queues, the devices and the host |

A server is not in the kernel's TCB: no server's failure may break a
kernel guarantee. Some are trusted with the machine all the same, through
their devices, because there is no IOMMU ([R3](#accepted-risks)).

### What each server can do to the others

By design, with the capabilities and devices root gives it:

| Server | Can, to the rest of the system | So it is trusted with |
| --- | --- | --- |
| `uart` | drop, alter or invent any byte on COM1, in both directions; stop answering `console`'s calls, which blocks `console` and every client | COM1's integrity and `console`'s liveness |
| `console` | read and alter every client's output and input, route a line to the wrong client, never answer a client's `Read` or `Write`; from M12 it takes `Type` only from the keyboard client root names at its spawn | every console client's data and liveness |
| `term` | read `tui`'s output and keys, draw anything on the framebuffer, never answer `tui`; from M12 publish any word in the damage page, which `synthvid` checks against the mode | the screen and `tui`'s data |
| `ps2` (M12, QEMU) | drop, alter or invent every key typed on the PS/2 keyboard (console's `Type`); through port `0x64`, pulse the reset line or drive A20, which on QEMU is wired to the processor | the keys, and the machine as uart is with COM1 (design, "`ps2`", and its invariant) |
| `hvkbd` (M12, Hyper-V) | drop, alter or invent every key the host sends (console's `Type`); signal only its own channel's connection | the keys |
| `synthvid` (M12, Hyper-V) | set any mode the host offers; name any guest address as the VRAM, which the host then shows (whether it also writes there is from memory, so not relied on); send any dirty rectangle or none; signal only its own channel's connection. It holds no framebuffer capability | the screen, and the VRAM address it names: a compromised `synthvid` can show the host other pages, as `netvsc`'s GPA packets can ([R19](#accepted-risks)) |
| `tui` | nothing beyond its own screen through `term` | nothing |
| `virtio-net` | make the device read or write any physical page by DMA, and send any MSI vector with any delivery mode (NMI, INIT, vector 18, a vector that panics the kernel; `0xFF` stopped every interrupt until [R23](#accepted-risks)'s hardening), whatever root wrote in the MSI-X table | the whole machine ([R3](#accepted-risks)) |
| `vmbus` | name any guest page in a GPADL or `CONNECT` for the host to read and write; post or signal on any connection; never relay `netvsc`'s events; put any capability it holds, the unrestricted Hypervisor capability included, in `netvsc`'s slot 7 (from M12 also `hvkbd`'s and `synthvid`'s slot 6) through `Attach`'s reply, since it receives on VB with Grant | the whole machine ([R4](#accepted-risks)), and so each channel driver's authority: I7 holds only while `vmbus` does ([Compared with seL4](#compared-with-sel4)) |
| `netvsc` | make the host read any guest page (a GPA packet names page numbers); write only its receive buffer; with `netvsc.mnf=1`, ring other channels' doorbells | the confidentiality of memory, not its integrity ([R19](#accepted-risks)) |
| `net` | drop, alter or forge any frame; fill the frame queues | the network service only; the wire's input stops here |
| root | everything | the root task |

The split is deliberate (design, Networking, "DMA and trust"): the code
that parses the wire runs in `net`, where no DMA reaches from it, and the
drivers only copy whole frames.

### What the hypervisor, QEMU and the firmware are trusted for

- **Hyper-V:** the TLFS interface as documented (hypercalls `0x5C` and
  `0x5D`, the SynIC, the reference counter), the CPUID privilege bits, and
  delivering VMBus messages only into the SIM page; a hostile hypervisor is
  out of scope.
- **QEMU:** the q35 devices the tests use (PIT, HPET, I/O APIC, COM1,
  `isa-debug-exit`, `virtio-net-pci`) behaving as their specifications say;
  `fw_cfg`'s DMA interface can write any guest page (from memory), which is
  why no server gets its ports ([R13](#accepted-risks)).
- **OVMF and Hyper-V's UEFI:** the handover the loader documents
  (`docs/boot.md`).

## Accepted risks

Every risk already accepted, from `STATUS.md`'s list, the design's
"accepted" rows and open questions, the ADRs, and the earlier red-team
write-ups, and from R23 the risks M10's findings and measurements added,
each accepted by the lead ([Results of M10](#results-of-m10)). M10
re-tests a risk when its reason could have changed or a measurement is
owed; "record" means the brief restates it in its report without a new
test. The M10 column says what each brief was asked to do, corrected
where the run showed the ask wrong (R15, R16); what each found is in
[Accepted risks re-tested](#accepted-risks-re-tested).

| ID | Risk | Recorded in | Why accepted | M10 |
| --- | --- | --- | --- | --- |
| R1 | Meltdown: on a CPU open to rogue data cache load, ring 3 reads all RAM through the supervisor-only direct map; there is no skim window | ADR 0004; design: Privilege levels; STATUS | cost of a skim window; the owner's host reports `cpu: meltdown: not vulnerable` (the M3 check) | record (brief 5) |
| R2 | The IPC queue-cancel loops (`cancel_all_ipc`, `cancel_badged_sends`, `cancel_all_signals`) are not preemptible: up to 2^18 TCBs with interrupts off | design: IPC ("Deletion and cancellation"); STATUS | as in seL4; a plain restartable loop would livelock | re-test: brief 9 measures the worst case, as the design asks |
| R3 | No IOMMU: a driver that programs DMA can read and write any page, one that programs MSI can send any vector with any delivery mode, and write access to configuration space is as strong; the kernel cannot revoke DMA. And, as seL4's assumptions also say, a driver's writes to its device's registers may stop the machine (a wedged device, a machine check, which is fatal) | design: Address spaces ("No revocation of DMA"), Interrupts ("MSI (M9) and the trust model"), Networking ("DMA and trust"); ADR 0020; STATUS | neither platform offers an IOMMU to the guest; seL4's verified configurations assume DMA off or trusted, and its x86 IOMMU support is unverified | re-test: brief 7 checks that only `virtio-net` and root have DMA or MSI power on QEMU, and records the limitation as PLAN.md asks; its two MSI findings are R23 and R24, both hardened since. From M11 such a driver can also aim an MSI at an AP: INIT parks it, and the next remote call to it waits for good (a debug kernel panics after ten seconds); `0xF0` or `0xF1` costs that core a spurious remote-call or reschedule entry, which finds nothing to do |
| R4 | `vmbus` can name any guest page in a VMBus message, and so could any restricted Hypervisor capability with `post`; the host then reads and writes it | ADR 0020; design: Hyper-V interface ("Attack surface"), Open questions; STATUS | checking GPADLs would put VMBus parsing in the kernel | re-test: brief 8 checks no capability with `post` leaves `vmbus` |
| R5 | The host may write a GPADL's pages after their frames are deleted and the memory retyped | design: Hyper-V interface ("Attack surface") | the kernel tracks no GPADL; `vmbus` tears GPADLs down before frames go, as a DMA driver stops its device | record (brief 8): check the teardown order by review |
| R6 | Slices are charged in whole ticks: a thread that always yields or blocks just before the tick is never charged. Under QEMU TCG one that yields 2 ms before each tick took 77 to 79% of the time against an equal-priority spinner's 18%; one that calls a server one priority up 2 ms before each tick, the server working across it, took 56 to 58% and left its peer 0.9 to 1.5%, waiting up to the whole second, since the server's reply runs the caller ahead of its peer by the tie rule (M10 brief 9). So with a higher thread's help a thread can take nearly all its peers' time, and T2's bound does not hold for them | design: Scheduling ("Timer tick", "Scheduler action and decision"), Open questions; [`m10-brief-9.md`](redteam/m10-brief-9.md) | as seL4's non-MCS scheduler, whose direct switch the tie rule follows (design, "Scheduler action and decision"); the fix is a one-shot timer | re-test: brief 9 demonstrates it and measures the share (`redteam-sched`'s R6 line; host `r6_a_thread_that_yields_before_each_tick_takes_nearly_all`, `r6_a_thread_woken_by_a_higher_server_s_reply_takes_all`) |
| R7 | No priority inheritance: a server below a client's priority can be starved by middle-priority threads | design: IPC ("Priorities"), Open questions; ADR 0018 | as seL4; root gives every server a priority at least its clients' (T5) | re-test: brief 9 checks root's configuration |
| R8 | DS, ES, FS and GS selector values survive a thread switch, a covert channel | abi: System-call entry and exit; design: Open questions | as seL4; bases are 0 in every user-loadable descriptor | re-test: brief 5 confirms only selector values cross |
| R9 | `rdtsc` and `rdtscp` work in ring 3, a timing side channel | ADR 0025 | every busy loop is one already | none |
| R10 | An overflow of the #DF stack re-enters the #DF handler over its own frames, so the first report may be cut short | design: Kernel entry and exit; STATUS (`df_stack`) | the machine stops either way | none |
| R11 | In a debug kernel any thread may print, halt the machine and dump the scheduler, whose walk has no preemption point | ADR 0021; design: Debug; STATUS | debug kernels make no security or timing claim | none; the fuzzer avoids `DebugHalt` and `DebugPutChar` |
| R12 | A device frame mapped write-combining keeps an uncached alias in the direct map, a mixed-type alias the SDM forbids | design: Address spaces ("Mapping") | both types are uncacheable and the kernel never touches the alias | none |
| R13 | Ports that reset or reach the whole machine are issuable: `0x64`, `0x92`, `0xCF9`, the ACPI PM1 control port, `0xCF8`-`0xCFF`, QEMU's `fw_cfg` `0x510`-`0x51B`; ICH chipsets' PIC aliases are not reserved (neither target decodes them) | design: I/O ports ("Ports the kernel uses"); STATUS | root gives them to no server; reserving them would need a list per chipset | re-test: brief 7 checks every server's slot table |
| R14 | Kernel code that forges a capability in a real slot could reach COM1 and pass the disassembly check | `docs/redteam/m7-disasm-computed-port.md`; STATUS | a developer's mistake that breaks every guarantee at once | none |
| R15 | A partial revoke, whose work destroys a CNode on the lookup path that named its slot, ends where preemption falls, leaving descendants alive; a deleted boot untyped's region stays dead | design: Derivation tracking ("Slot operations"); STATUS | as in seL4; what it leaves is safe and can be finished | re-test: brief 2 checks that no thread can make another's revoke partial without power over its path. Holding a CNode on the path is not that power: a plain copy has no children, so deleting or revoking it cannot cut the revoke short, and deleting the CNode's original hands its children to its untyped. A revoke of an ancestor of every capability to such a CNode (its original or its untyped) can, and so can the revoker's TCB (`TCB_SetSpace`); root gives neither to a server or client (`only_an_ancestor_of_the_revokers_path_cuts_its_revoke_short`) |
| R16 | Queued senders keep the badge they sent with until `CNode_CancelBadgedSends`; a holder of an unbadged endpoint capability can mint any badge | design: Derivation tracking ("Badges, revoke and `CNode_CancelBadgedSends`") | as in seL4; servers mint each badge once and give out only badged copies | re-test: brief 1 checks that no server can send with a badge it mints. Servers do hold unbadged capabilities they can mint from, their receive endpoints; what holds is that none of them has Write (`redteam-caps-servers`; `vmbus` and `netvsc` by review). Brief 2 tests the revoke-then-cancel recipe and its wrong orders (`the_badge_recipe_and_its_wrong_orders`) |
| R17 | A `console` client can print a plain line that reads like a status line (not in reverse video) | `docs/redteam/m7-console-escapes.md`; STATUS | console's status lines alone are in reverse video | none |
| R18 | `term`: a DSR or DA reply can still land inside a key whose first part the client has read, or inside a UTF-8 character split across two `ReadRaw`s | `docs/redteam/m8-reply-cut-short.md`; design: Framebuffer, terminal and TUI; STATUS | `term` has no timer to hold a reply back; `tui` asks neither | none |
| R19 | With `netvsc.mnf=1`, `netvsc` can ring other channels' doorbells through the monitor page | design: Networking ("DMA and trust") | an availability matter on the host side | record (brief 8) |
| R20 | A hostile host's first netvsc-type offer wins the channel | STATUS | `vmbus` cannot tell offers apart | record (brief 8) |
| R21 | `vmbus` retries a failed `PostMessage` 20 times, up to about 20 s, busy at priority 145 during setup | STATUS | setup only; a user timer is a later question | record (brief 9) |
| R22 | Spectre v2: no IBRS or return-stack flushing | design: Kernel entry and exit ("Compared with seL4") | a non-goal | none |
| R23 | An MSI on the spurious vector `0xFF` sets its ISR bit. Until R23's hardening the kernel never EOI'd `0xFF`, so PPR held back every vector for good: no tick, no device interrupt (K15). Now `l4core::apic::needs_eoi` EOIs it exactly when its ISR bit is set, as `0x20`-`0x2F`; a real spurious interrupt sets none and gets no EOI (SDM, from memory). What remains is R3's: such a driver can stop the machine with an NMI or INIT anyway | [`m10-msi-spurious-vector.md`](redteam/m10-msi-spurious-vector.md); design: Interrupts ("Vector map", Invariants) | hardened after M10; the rest by construction under R3: only a driver that can make its device write the local APIC's message window reaches it (`virtio-net` on QEMU) | found by brief 7; `redteam-vectors` asserts the EOI and a tick after it, and fails without the hardening (PPR `0xf0`) |
| R24 | QEMU 8.2's local APIC delivers MSI vectors 0 to 15, which the SDM says it refuses (from memory). On 8 and 10 to 14, whose stubs push no error code because the CPU pushes one, the kernel read an interrupt's frame one word short until R24's hardening: it ran `swapgs` from ring 0 and took the ring-3 path, which panicked or blamed the running thread for a fault with shifted registers (K4). Now each of those stubs tests its vector's ISR bit, which an MSI sets and an exception never does, and if it is set EOIs the message and returns before reading the frame. Vectors 2, 5, 16 to 19, 21 and 29 read right; what remains is R3's, a panic or a fault on those | [`m10-msi-exception-vectors.md`](redteam/m10-msi-exception-vectors.md); design: Interrupts ("Vector map"), Kernel entry and exit (Invariants) | hardened after M10; the rest by construction under R3, as R23; no authority moves. Whether Hyper-V's virtual APIC refuses these vectors is unchecked: no device there sends an MSI but the host | found by brief 7; `redteam-vector-0d` and `redteam-vector-08` (the idle loop) and `redteam-vector-frame` (a thread in ring 3, CF set) assert the hardening and fail without it; single runs of the other `test=redteam-vector-<v>[-user[-cf]]` show the rest |
| R25 | A rescind of `netvsc`'s channel, which a hostile host can send at any time and Hyper-V sends on a hot-remove (from memory), makes `vmbus` revoke `netvsc`'s capability without telling it. Until R25's hardening `netvsc`'s next `SignalEvent` failed and `run` panicked, which ended the run through `watch` (I6, low). Now a failed `SignalEvent`, refused or revoked, means the channel is gone: `netvsc` says so once, never touches the rings or the host again, and drops what `net` sends, counted (`NetvscStats`' MR15); `Stats` still answers. It notices only once a `SignalEvent` fails, and may make none (the host's interrupt mask set on the outbound ring, everything waiting for ring room or send sections, or `netvsc.mnf=1` on a monitored offer): then it stalls, as against a silent host. What remains is the host ending the network service, which it always can | [`m10-netvsc-rescind-panic.md`](redteam/m10-netvsc-rescind-panic.md); design: Networking ("`vmbus`", "`netvsc`") | hardened after M10; only the host reaches what remains, and the revoke works as designed, so no authority moves (I7) | found by brief 8; `a_rescind_mid_traffic_stops_netvsc_quietly` and `a_refused_signal_means_the_channel_is_gone` assert the quiet stop and fail without it |
| R26 | Copiers at a revoker's priority race its revoke: each slice it deletes more than they add, so it finishes against one or three (QEMU TCG: 20 ms alone, 30 to 43 ms against one, 86 to 144 ms against three), but about seven, each with an IPC buffer and free slots, would add as much as it deletes and could hold it off for as long as they run (extrapolated, not run) | [`m10-brief-2.md`](redteam/m10-brief-2.md), attack 5 | only root can make threads at the revoker's priority that hold a descendant: no server holds a TCB or an untyped (I1), and servers run above their clients (T5); the revoker still gets its share (T2); seL4's revoke has the same property (brief 2, from memory) | measured by brief 2: `redteam-races`' same-priority race, with one and three copiers |

## Compared with seL4

The M10 spec check read seL4's own statements, all from GitHub raw: the
manual's LaTeX (`seL4/seL4`, `manual/parts/{intro,cspace,ipc,io,bootup,threads}.tex`),
the l4v proofs' READMEs and `proof/access-control/Access.thy`
(`policy_wellformed`), and the website's "What the Proofs Assume", "seL4
Proofs" and FAQ (`seL4/website`, `Verification/*.html`, `About/FAQ.md`).
What it did not read is marked "from memory".

| seL4 | microL4 | Here |
| --- | --- | --- |
| Functional correctness: the C code, and on some architectures the binary, implements the abstract specification; x86-64 has the C proof only (FAQ) | no proof: every row above is a test or review claim | the briefs test what seL4 proves |
| Integrity: no data is modified without a capability with Write to it (`proof/access-control`) | the A and M rows, each tested on its own; nothing shows that they compose | none |
| Authority confinement, over a well-formed policy: no subject has Control of another; a Grant into a receiver, or a Call to a receiver that has Grant, makes the two mutually in Control (`Access.thy`, `policy_wellformed`) | root's fills are the policy. One pair meets the Grant rule: `netvsc` Calls `vmbus`, which receives with Grant, so `vmbus` can hand `netvsc` any capability it holds. No server holds a TCB capability (I1), the other way to Control | [What each server can do](#what-each-server-can-do-to-the-others) says so; I7 is `vmbus`'s promise, and R4 already trusts `vmbus` with the machine |
| Confidentiality: intransitive noninterference between the domains of the domain scheduler, storage channels only (`proof/infoflow`; "What the Proofs Assume": no timing channels) | no domains and no such claim | [Out of scope](#out-of-scope): information flow |
| Availability: the kernel allocates nothing after boot, so no thread takes the memory another was given ("seL4 Proofs", FAQ); CPU time follows priorities, without MCS | K11 and M12; T1 to T5, with R6 and R7 as in non-MCS seL4 | none |
| A sound worst-case execution time analysis (manual, `intro.tex`; for Arm, from memory) | preemption points; the cancel loops' cost measured, not bounded (T4, R2) | brief 9 measures it |
| Assumed, not proved: the entry and exit assembly, TLB and cache management, boot code, hardware working as specified, DMA off or trusted; the FAQ reports defects found in each of these unverified classes, even in verified configurations | the same code is where microL4's own checks are weakest, and the briefs aim at it: entry and exit (5), TLB maintenance (4), what boot leaves (3 and 4: A20, M4, M13); DMA is R3 | none |
| Verified configurations are uniprocessor; SMP is unverified (FAQ) | one core | [Out of scope](#out-of-scope): more than one core |
| An x86 IOMMU (VT-d, `IOSpace` objects), unverified (`io.tex`, FAQ) | none | R3 |
| A Send without Write, or one that fails, returns nothing, so a send-only capability carries no back channel (`ipc.tex`) | the same (abi, "Errors, faults and silent drops") | none |
| A Call without Grant or GrantReply still sends, then suspends the caller (`ipc.tex`) | refused with `InvalidCapability` before anything is sent | none: stricter |
| IOPortControl issues any range that overlaps no issued one (`io.tex`) | also refuses the PIC and IMCR ports | none: stricter; R13 for the rest |
| Optional Meltdown skim window and Spectre v2 mitigations (`CONFIG_KERNEL_SKIM_WINDOW`, `CONFIG_KERNEL_X86_IBRS_BASIC`: the design's comparison tables, from seL4's source) | none | R1, R22 |

Of the accepted risks, seL4 shares R2, R6, R7, R8, R15 and R16 (each
"as in seL4" above), R3 and the DMA form of R5 in its verified
configurations, and R13, since its manual names no port IOPortControl
keeps back; and,
from memory, R9 (x86 seL4 leaves `rdtsc` to user code), R11 (a debug
build gives every thread its debug calls) and R26 (its revoke races
copiers the same way). R23 and R24 are R3's, which seL4's verified
configurations avoid by assuming DMA off or trusted. It offers
mitigations for R1 and R22 that microL4 does not. R4, R5's GPADL form,
R17 to R21 and R25 are about microL4's servers and Hyper-V, R10 its IST
stacks, R12 its direct map and R14 its disassembly check: seL4 has none
of these to compare.

## Severity and outcomes

### Severity

| Level | The attacker can |
| --- | --- |
| Critical | gain authority: a capability, a right or a badge it was not given, or a route to one (A); read or write kernel memory, or memory of another VSpace not shared with it (M) |
| High | crash the kernel from ring 3 (a panic, a triple fault, a reset) or hang it; or corrupt kernel state without a crash (K) |
| Medium | starve threads beyond the priority rules (T); break a server's isolation: a compromised server, a client or the wire reaching what the server's capabilities do not give it, or corrupting another client's data (I) |
| Low | anything else: a wrong error code or error order, a leak through an accepted channel, a server that misleads only its own client, a check that misses a developer's mistake |

- **One level lower** when only root's capabilities reach it (root is
  trusted), and when only a hostile host or device reaches it.
- **Accepted by construction** when only a driver trusted with the
  machine reaches it through its device ([R3](#accepted-risks),
  [R4](#accepted-risks)), unless the same effect is reachable without
  DMA, MSI or `post`.
- The write-up names the guarantee's ID and the weakest attacker of
  [Kinds](#kinds) that reaches it.

### Fixed and accepted

- **Fixed:** the fix is committed; the proof of concept fails without it
  (shown once, by the red team's run before the fix or by reverting it)
  and passes with it; it stays as a regression test in the default run
  (`cargo xtask test`); the write-up's **Status** names the fix's commit.
- **Accepted:** the write-up says why, as the rows of [Accepted
  risks](#accepted-risks) do, and the risk joins that table and
  `STATUS.md`'s list; the proof of concept stays as a test that asserts
  the accepted behaviour, or `#[ignore]`d with its reason. Critical and
  high findings are never accepted, except where only a trusted attacker
  reaches them (root, or a driver trusted with the machine). The lead
  decides; the fresh M10 reviewer checks each acceptance.
- **Open** is not an end state: M10 is not done while any finding is
  neither fixed nor accepted.

### The write-up

One file per finding, `docs/redteam/m10-<name>.md`, on the template the
earlier six follow (`m5-movss-db.md`, `m8-reply-cut-short.md`):

```markdown
# M10 red team: <the broken guarantee, as a claim>

**Guarantee:** <ID from docs/threat-model.md>, attacked by brief <n>.

**Severity:** <level>. <One sentence: what the weakest attacker who reaches it can do, and what it cannot.>

**Where:** <files and functions; the design section that states the guarantee>.

**Status:** <open | fixed in commit `<sha>` | accepted>. Found by brief <n> at `<sha>`.

## What breaks
<The guarantee, the mechanism, the attack, step by step.>

## The test
<The proof of concept: the scenario or host test, how to run it, and its output before the fix.>

**How sure:** <certain | high | medium>, and why; what is from memory.

## Proposed fix
<The red team's proposal.>

## The fix
<The lead's fix, once made: what changed, the tests, the docs.>
```

A brief with no finding still writes its report (below), with a "What
held" section as `m5-movss-db.md` has.

## Lead decisions at the start of M10

- **The owner's Hyper-V runs are not part of M10's done-when.** PLAN.md's
  done-when names the briefs, the findings and the fuzzer, all of which
  run on QEMU and the host. Briefs 4, 5, 8 and 9 build their Hyper-V
  images and `tools/hyperv/README.md` rows into one CI artifact,
  `microl4-vhdx-m10-check`; what those runs settle stays open in
  STATUS.md until the owner runs them, and a finding they show is handled
  then.
- **No tenth brief.** I10 to I12 (console's and term's guarantees to
  their clients) are server guarantees, not the kernel's, which M10 is
  about ("every way an unprivileged task can break the kernel's
  guarantees"); the M7 and M8 red-team passes attacked them and their
  tests stay. Root's parsing of what servers send it is the TCB's,
  so it goes to brief 7 (attack 10).
- **Each brief fixes its own findings** in its worktree: the smallest
  fix, the proof of concept turned into a regression test, and the
  write-up. A fresh reviewer and a fresh re-check review every fix at the
  end of M10, as for M7 to M9.
- **The fuzzer's preemption-injection knob** in the selftest kernel is
  optional: brief 6 builds it only if the rest is done.
- **Red-team scenarios stay `tests/qemu/redteam-*.scenario`**
  ([below](#scenarios-stay-in-testsqemu)); the lead records the path for
  the owner's next export of PLAN.md.

## How a finding is proven and kept

### Where a proof of concept lives

| The broken logic is in | The proof of concept is | Where |
| --- | --- | --- |
| `l4core` (capabilities, retype, IPC, scheduler, paging decisions, IRQ table, ports, Hyper-V checks) | a host test, run under Miri in CI | `core/src/<module>/redteam.rs`, beside `core/src/invoke/redteam.rs` and `core/src/ipc/redteam.rs` |
| a reference model's disagreement with `l4core` | a `model/` test | `model/tests/` |
| a server's own logic | a host test in its crate | `user/<crate>/src/tests/redteam.rs`, as `console`, `term` and `net` have |
| `kernel/src/arch/` (entry, exit, traps, paging's application, flushes, the APICs), or the hardware | a ring-3 root-task test `test=redteam-<name>` and its scenario | `user/root/src/redteam/<name>.rs`; `tests/qemu/redteam-<name>.scenario` |

Host tests come first wherever the logic runs on the host (CLAUDE.md,
Conventions). Every M10 red-team scenario has `forbid: KERNEL PANIC`, so a
kernel that panics fails it by name, and `exit: success`, so a release
kernel's panic, which prints nothing and exits with failure, fails it too;
the five earlier ones (`redteam-exceptions`, `-ipc`, `-movss`,
`-selfdelete`, `-tlb`) have `exit: success` alone, which a panic fails
without naming it. `redteam-vector-0d` and `redteam-vector-08` asserted
R24's accepted panics with `exit: failure` until its hardening; now they
assert that the stub EOIs the message, as every other one does.
A proof of concept that panics the kernel is committed with its fix; the
write-up quotes the failing log. One that needs Hyper-V also gets a CI
image (as `microl4-vhdx-m5-check` built `redteam-movss`'s) and a row in
`tools/hyperv/README.md` for the owner's run.

### Scenarios stay in `tests/qemu/`

PLAN.md puts red-team scenarios in `tests/qemu/redteam/`. They stay where
the six earlier ones are, as `tests/qemu/redteam-<name>.scenario`, and no
`tests/qemu/redteam/` directory is made:

- `scenario::load_dir` reads `tests/qemu/*.scenario` and no deeper
  (`xtask/src/scenario.rs`); a scenario's name is its file stem, which is
  also its run directory (`target/xtask/scenarios/<name>/`) and what
  `cargo xtask test <name>` takes.
- The six earlier ones are named so in CI's M5 image list,
  `tools/hyperv/README.md`, `docs/redteam/m5-movss-db.md` and
  `docs/design.md`; root routes every `test=redteam-*` to
  `redteam::run` (`user/root/src/main.rs`).
- The `redteam-` prefix already groups them, and they run in every
  `cargo xtask test` as regression tests, which is where a fixed finding's
  proof of concept belongs.

So xtask needs no change for proofs of concept. The plan doc should say
`tests/qemu/redteam-*.scenario`; the lead records that for the owner, who
re-exports PLAN.md.

### The fuzzer campaign needs one xtask command

The done-when's million fuzzer invocations do not fit one boot
([brief 6](redteam/briefs/6-syscall-fuzzer.md) estimates 10,000 to
20,000 a second under TCG, so 50 to 100 s, against the 60-second limit,
and the lower end or less once its faults are counted; the campaign
measured 3,273 to 4,032 a second in the dev profile every scenario
boots, and 22,893 in cargo's release profile,
[`m10-brief-6.md`](redteam/m10-brief-6.md)),
and ten scenario files of 100,000 each would add 30 to 60 s to every
`cargo xtask test`, whose 63 scenarios take about 50 s today (two at a
time, about 1.5 s each on CI, run 46247838269). So:

- `tests/qemu/redteam-fuzz.scenario`, one seed and 20,000 invocations,
  runs in every `cargo xtask test`;
- a new `cargo xtask fuzz [--seeds <a>-<b>] [--count <n>] [--kernel
  release] [--release]` builds the scenarios in memory from one template (`cmdline:
  test=redteam-fuzz fuzz.seed=<s> fuzz.count=<n>`, its `expect:` lines,
  `forbid: KERNEL PANIC`, `forbid: TEST FAIL`, `exit: success`) and runs
  them through the same `scenario::run_all`, two at a time, each under the
  60-second limit, with logs in `target/xtask/scenarios/fuzz-<seed>/`. It
  skips the host tests. The defaults, seeds 1 to 10 at 100,000 each, are
  the million; brief 6 adds a seed on the release kernel and one in
  cargo's release profile, the one build no scenario boots today (every
  xtask kernel, the release kernel included, is a dev-profile build with
  debug assertions and overflow checks on).

That command is the only xtask change M10 needs (brief 6 builds it).

### Done, for a brief and for M10

- **A brief is done** when it has tried every attack its file lists
  first, and any it added; each finding has a write-up and a proof of
  concept; and its report, `docs/redteam/m10-brief-<n>.md`, names the
  commit it ran against, the guarantees it attacked with the tests that
  show each held or the finding that broke it, and what it left untried
  and why.
- **"Against the current tree"** (PLAN.md's done-when): a brief that ran
  before another brief's fix landed counts if its proofs of concept still
  pass, and no later fix touched the files its report names as its scope;
  otherwise its attacks on those files run again.
- **M10 is done** when all nine reports are in, every finding is fixed or
  accepted, `cargo xtask fuzz` has run its million on the final tree with
  no `KERNEL PANIC` or `TEST FAIL`, STATUS.md's accepted risks match [Accepted
  risks](#accepted-risks), and a fresh reviewer has signed off.

## Results of M10

All nine briefs ran, each against the commit its report names, and each
report is in `docs/redteam/m10-brief-<n>.md`. They found four things:
one high finding, fixed (brief 9; the red team rated it medium at 8,192
threads), and three accepted, two by
construction under R3 (brief 7) and one low (brief 8). Briefs 1 to 6
found nothing; brief 2's same-priority race and brief 9's R6 shares are
measurements, recorded as R26 and in R6. Every other guarantee the
briefs attacked held, and the rows above name the tests that show it.
This section was written at `19ef177`.

### The briefs

| Brief | Report | Ran against | Its tests | Findings | From review to a test |
| --- | --- | --- | --- | --- | --- |
| 1, capabilities | [`m10-brief-1.md`](redteam/m10-brief-1.md) | `f9cd8ab` | `core/src/cnode/redteam.rs`; `test=redteam-caps`, `test=redteam-caps-servers` | none | I1 for the six servers QEMU starts, each probed in ring 3 before it runs (`vmbus` and `netvsc` stay review); A1's list of creators, reviewed |
| 2, revoke and delete | [`m10-brief-2.md`](redteam/m10-brief-2.md) | `a605c59` | `core/src/syscall/redteam/races.rs`; `test=redteam-races` | none; attack 5's race measured (R26) | none; K13 and M14 gained a check from the dead side (`dead_names_nothing`) |
| 3, untyped and retype | [`m10-brief-3.md`](redteam/m10-brief-3.md) | `f9cd8ab` | `core/src/invoke/redteam/retype.rs`; `test=redteam-retype` | none | none; K11 holds by construction (no allocator symbol in either kernel) |
| 4, address spaces | [`m10-brief-4.md`](redteam/m10-brief-4.md) | `c043e6c` | `core/src/vspace/redteam.rs` and the testkit's `finalise` hook; `test=redteam-paging`, `test=redteam-paging-servers` | none | I2 checked live, by physical address, over every mapping root makes for the servers (R stays for which VSpace is term's and the record's completeness) |
| 5, entry and exit | [`m10-brief-5.md`](redteam/m10-brief-5.md) | `3fbe07d` | `test=redteam-entry`; the release kernel's disassembly check (`sti` only in the idle loop, no `popf` or `stac`) | none on QEMU | K3's "no `sti` outside the idle loop", now the disassembly check |
| 6, the fuzzers | [`m10-brief-6.md`](redteam/m10-brief-6.md) | `f9cd8ab` | `core/src/syscall/redteam.rs`; `test=redteam-fuzz`, `cargo xtask fuzz` (a million on each side, a release-kernel seed and a release-profile seed) | none | K1's first systematic test (its R part stays); A22 stays review |
| 7, interrupts, ports and DMA | [`m10-brief-7.md`](redteam/m10-brief-7.md) | `e540702` | `core/src/{ioport,irq}/redteam.rs`, `user/virtio-net/src/tests/redteam.rs`, `user/libsys/src/frames/tests/redteam.rs`, `user/net/src/tests/redteam_wire.rs`, `user/root/src/check/redteam.rs`, `xtask/src/disasm/redteam.rs`; `test=redteam-devices`, `test=redteam-vectors`, `redteam-vector-frame` | K15, MSI on `0xFF`, accepted by construction, hardened since (R23, [`m10-msi-spurious-vector.md`](redteam/m10-msi-spurious-vector.md)); K4, MSI on vectors 0 to 15 on QEMU, accepted by construction, hardened since (R24, [`m10-msi-exception-vectors.md`](redteam/m10-msi-exception-vectors.md)) | root's parsing of what servers send it, a gap, now host-tested |
| 8, Hyper-V | [`m10-brief-8.md`](redteam/m10-brief-8.md) | `9b93f1f` | `core/src/hyperv/redteam.rs`, `user/vmbus/src/tests/redteam.rs`, `user/netvsc/src/tests/redteam.rs`; `test=redteam-hyperv` | I6, a rescind ends `netvsc`, low, accepted, hardened since (R25, [`m10-netvsc-rescind-panic.md`](redteam/m10-netvsc-rescind-panic.md)) | M21's input block (the overlays stay review); A19's `vmcall` and `vmmcall`, on QEMU, with the Hyper-V run pending |
| 9, the scheduler | [`m10-brief-9.md`](redteam/m10-brief-9.md) | `13aac47` | `core/src/sched/redteam.rs`, `core/src/invoke/redteam/livelock.rs`; `test=redteam-sched`, `redteam-sched-release` | T4 (K14's run-time check), every exit walked every runnable thread, high (the red team's medium at 8,192 threads; high at 2^18, by the fresh reviewer), fixed in `01537bc` (`11afb92` on brief 9's branch; [`m10-exit-check-walk.md`](redteam/m10-exit-check-walk.md)) | T4: the exit's cost, the cancel loops, a reset, a revoke and IPC measured (R stays for "no other loop") |

Brief 9's fix touched `core/src/sched.rs` and
`kernel/src/arch/x86_64/thread.rs`, which no other report names in its
scope, so the briefs before it count against the final tree once their
proofs of concept pass there ([Done, for a brief and for
M10](#done-for-a-brief-and-for-m10)). `cargo xtask fuzz`'s million ran
on brief 6's commit and again on the final tree's kernel, on both kernels
and both profiles, after every change to the fuzzer's own CSpace model
(Codex's findings, to 37b9ce5); none panicked.

### The lead's decisions

- **Brief 7's two MSI findings are accepted by construction** under R3,
  which already says a driver that programs MSI can send any vector with
  any delivery mode: R23 and R24. Both were hardened after the milestone,
  as follow-ups: `0xFF` is EOI'd exactly when its ISR bit is set, as
  `0x20`-`0x2F` are (R23), and the error-code stubs EOI an MSI on their
  vector before reading the frame (R24).
- **Brief 8's rescind is accepted** (R25, low): only the host reaches
  it, and the host can always deny service. The fix the write-up
  proposes, in `netvsc` alone, followed the milestone: `netvsc` now stops
  quietly once a `SignalEvent` fails. [Out of scope](#out-of-scope) lets
  a driver stop on a host that refuses it.
- **Brief 2's race is recorded, not a finding** (R26): no guarantee
  claims more, and only root can make the copiers.
- **Brief 9's R6 shares** keep R6 accepted, with the numbers in its row;
  T2 says where its bound fails.
- **Brief 9's finding is fixed** by `01537bc`: the whole `check_exit`
  walk runs only with the `debug` feature, and every kernel built with
  debug assertions runs `sched::check_exit_current` at every exit, in
  constant time. `redteam-sched-release` is its regression test.
- **No dying-marker loop yet** (R2): on TCG 8,192 waiters cost 25 to
  48 ms; the owner's `redteam-sched-release` run, with every TCB the
  largest untyped holds, decides, and a release of all of them taking
  more than a slice there calls for the loop.
- The fresh M10 reviewer checks each acceptance and the fix ([Fixed and
  accepted](#fixed-and-accepted)).

### Accepted risks re-tested

| Risk | Brief | Result |
| --- | --- | --- |
| R1 | 5 | QEMU TCG prints `cpu: meltdown: unknown`; `redteam-entry`'s Hyper-V log records the owner's line |
| R2 | 9 | on the release kernel under TCG, 8,192 waiters: a `CancelBadgedSends` that releases none 5 to 8 ms, releasing all 36 to 48 ms, deleting the endpoint's last capability 25 to 30 ms, the notification's 26 to 27 ms, an interrupt waiting the whole loop each time; stands |
| R3 | 7 | root gives DMA, MSI and BAR regions only to `virtio-net` on QEMU (`servers::start_qemu`, `root::pci`) and unmaps configuration space before it starts; stands, with R23 and R24 found, both hardened since |
| R4 | 8 | only `vmbus` holds `post` (`no_capability_with_post_ever_leaves_vmbus`); stands |
| R5 | 8 | by review: `vmbus` tears GPADLs down only on a refused setup, in order, and nothing releases a shared page during the run; stands |
| R6 | 9 | stronger than the old wording: reworded above |
| R7 | 9 | by review: every server's priority is above each client's and its MCP equals it (`uart` 200, `console` 150, `vmbus` 145, `netvsc` and `virtio-net` 140, `net` 130, `term` 125, `tui` and clients 100); stands |
| R8 | 5 | of the 12 selectors ring 3 may load, only the values cross a switch, never the bases (`redteam-entry`); stands |
| R13 | 7 | by review of `servers.rs`, `network.rs` and `pci.rs`: root issues COM1 to `uart` and the exit port to `watch`, its own thread, and no port to any other server; stands |
| R15 | 2 | the re-test's wording was too loose: corrected above |
| R16 | 1, 2 | not exploitable as root builds the system: no server holds Write on an unbadged capability; the recipe and its wrong orders hold |
| R19, R20 | 8 | recorded unchanged |
| R21 | 9 | not measured |
| R10, R22 | 5 | unchanged |

### Open until the owner's Hyper-V runs

CI's `microl4-vhdx-m10-check` holds one VHDX per test, with the lines to
record in [`tools/hyperv/README.md`](../tools/hyperv/README.md#at-m10).
The runs are not part of M10's done-when ([Lead
decisions](#lead-decisions-at-the-start-of-m10)); until they are made,
STATUS.md keeps each open, and a finding they show is handled then.

| Image | Brief | Settles |
| --- | --- | --- |
| `redteam-exceptions` | 5 | the `retfq` and `iretq` probes QEMU stops at a SMAP `#PF` (12, of which probe 53 allows either outcome), `int1` from ring 3, non-canonical accesses |
| `redteam-movss` | 5 | that the M5 fix still holds |
| `redteam-entry` | 5 | deferred single steps before a `#PF`, `int 0x30` and `sysenter`; the last page on a CPU; the ring-0 `#DB` at `syscall_entry`; the CPU vendor; R1's line |
| `redteam-tlb` | 4 | every flush on a real TLB, and `invlpg` of a 2 MiB page (M10, H5) |
| `redteam-paging` | 4 | stale paging-structure caches and global user leaves, which TCG cannot fail (M2, M10) |
| `redteam-paging-servers` | 4 | I2 with Hyper-V's servers and the SynIC frames |
| `redteam-hyperv` | 8 | A19; M18 with the real SynIC frames; A3 on the real capability; M21's argument edges reaching the hypervisor |
| `redteam-sched` | 9 | R6 and T2 on a real tick; the paging deletions' and long IPC's stretches |
| `redteam-sched-release` | 9 | R2's worst case and the dying-marker question; the 4 KiB reset chunk; no livelock |

No image settles whether Hyper-V's virtual APIC refuses MSI vectors 0
to 15 or sets the ISR bit of an MSI on `0xFF` (R23, R24), since no device
there sends an MSI but the host, nor a SINT flood (K16), which needs a
host that floods.
