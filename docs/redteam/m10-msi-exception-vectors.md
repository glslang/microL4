# M10 red team: on QEMU an MSI on vector 8 or 10 to 14 makes the kernel misread its frame

**Guarantee:** K4 ("vectors that cannot occur panic ... without misreading a
frame"), and the design's statement that an MSI cannot inject vectors 0 to
15; attacked by brief 7.

**Severity:** accepted by construction ([R3](../threat-model.md#accepted-risks)),
and a QEMU TCG deviation from the SDM. A driver that can make its device
write `0xFEEx_xxxx` (`virtio-net`) can make the kernel read a frame one word
short, run `swapgs` from ring 0 and take the ring-3 path with a ring-0
frame, which ends in a panic, or blame the running thread for a fault with
shifted registers; it gains no authority, and it could stop the machine
with an NMI anyway.

**Where:** the trap stubs and `trap_common_entry`
(`kernel/src/arch/x86_64/trap.rs`), `l4core::trap::ERROR_CODE_VECTORS`,
`l4core::entry::classify`; `docs/design.md`, "Vector map" ("An MSI cannot
inject vectors 0-15, which the LAPIC rejects as illegal (SDM, from
memory)") and "MSI (M9) and the trust model".

**Status:** accepted by the lead, by construction under R3, as
[R24](../threat-model.md#accepted-risks). Found by brief 7 at `e540702`.

## What breaks

The stubs of `#DF` (8) and of 10 to 14 push no error code, since the CPU
pushes one for those exceptions. An interrupt on the same vector pushes
none, so the frame is one word short: `trap_common_entry` tests the saved
CS's ring three words above the vector, which is then RFLAGS, whose bit 1
is always set. So it runs `swapgs` whatever the ring and calls
`trap_from_user`. There `classify` reads RFLAGS as CS: ring 2 or 3 as CF
is clear or set, the error code is the interrupted RIP, RIP is CS, RSP is
RFLAGS and SS lies one word past the frame the CPU pushed.

The SDM says the local APIC refuses vectors 0 to 15 in a message (ESR's
"received illegal vector") and never sets their IRR bits, which is why the
design took these vectors to be unreachable. QEMU 8.2's local APIC under
TCG delivers them.

What follows, for each place the message can land:

| Interrupted | CF | What the kernel does |
| --- | --- | --- |
| the idle loop | 0 | `swapgs` from ring 0; `classify` sees ring 2: `fatal trap from ring 3` panic, its report one word off (run) |
| the idle loop | 1 | `swapgs` from ring 0; ring 3, so `Exception { 13 or 14 }`; `save_current` finds no current thread and panics (from the code; the idle loop's CF was clear in every run) |
| a ring-3 thread | 0 | ring 2: `fatal trap from ring 3` panic (run, vector 13) |
| a ring-3 thread | 1 | ring 3: the thread is sent a fault it did not cause, its registers shifted: for 13 a `UserException` `#GP` with `ip` 0x23, `rsp` 0x1b, `rflags` its RSP and the error code its RIP; for 14 a `VMFault` at address 0 (CR2) from `ip` 0x23 with its RIP as the status. The TCB keeps those registers (its saved RFLAGS has IOPL bits from the RSP value, which the exit clears, A18), so the thread can only fault again; the kernel survives (run, vectors 13 and 14) |
| `#DF` (8) | any | the fatal path on IST1: a panic whose report is one word off (run, from the idle loop and from ring 3) |

## The test

`test=redteam-vector-<v>` (`kernel/src/arch/x86_64/redteam_vectors.rs`)
sends one fixed MSI on vector `v` with the HPET's FSB route, taken in the
idle loop; `-user` and `-user-cf` after `v` send it while a thread spins in
ring 3. `tests/qemu/redteam-vector-frame.scenario` keeps the one case
that does not panic, `test=redteam-vector-0d-user-cf`, and asserts the
accepted behaviour (the thread's `#GP` with `ip` 0x23 and `rsp` 0x1b, the
kernel alive); `tests/qemu/redteam-vector-0d.scenario` and
`redteam-vector-08.scenario` (`exit: failure`) assert the idle loop's
accepted panics on vectors 13 and 8, as the fresh reviewer asked, and must
change if the kernel ever reads those frames right; the other cases end in
the panics below. With `cmdline: test=redteam-vector-0d` and
`qemu_args: -global hpet.msi=on`, QEMU 8.2.2 printed:

```
KERNEL PANIC at kernel/src/arch/x86_64/entry.rs:328: fatal trap from ring 3: #GP general protection (vector 13) in ring 2: error 0xffffffff80024511 (external, GDT selector 0x4510), RIP 0x8, RSP 0x10, RFLAGS 0xffffffff801cc000, CS 0x246, frame on the kernel stack
KERNEL PANIC at kernel/src/arch/x86_64/entry.rs:328: fatal trap from ring 3: #PF page fault (vector 14) in ring 2: error 0xffffffff80024511 (present, supervisor instruction fetch, other bits 0xffffffff80024500), CR2 0x0, RIP 0x8, RSP 0x10, ...
KERNEL PANIC at kernel/src/arch/x86_64/trap.rs:280: fatal trap: #DF double fault (vector 8) in ring 2: error 0xffffffff80024511, CR2 0x0, RIP 0x8, RSP 0x10, RFLAGS 0xffffffff801cc000, CS 0x246, frame on IST1
```

The interrupted RIP `0xffffffff80024511` (the idle loop's `hlt`) sits in
the error code, CS `0x8` in RIP. Vectors 2, 5, 16 to 19, 21 and 29 read
their frames correctly (the brief's table in `docs/redteam/m10-brief-7.md`).

With `-user` (`test=redteam-vector-0d-user`, `-0d-user-cf`, `-0e-user-cf`,
`-08-user-cf`) the message comes two seconds after the root task starts,
while its thread spins in ring 3 (`user/root/src/redteam/vector.rs`, at
`0x41ba47` with CF clear, `0x41ba4d` with CF set, RSP `0x4d5fb8`):

```
KERNEL PANIC at kernel/src/arch/x86_64/entry.rs:328: fatal trap from ring 3: #GP general protection (vector 13) in ring 2: error 0x41ba47 (external, IDT vector 5960), RIP 0x23, RSP 0x1b, RFLAGS 0x4d5fb8, CS 0x202, frame on the kernel stack
redteam: vector: the spinner got fault label 3: MR0 to MR4 0x23 0x1b 0x4d5fb8 0xd 0x41ba4d; its rip 0x23, rsp 0x1b, rflags 0x4d5fb8
redteam: vector: the spinner got fault label 5: MR0 to MR4 0x23 0x0 0x0 0x41ba4d 0x0; its rip 0x23, rsp 0x1b, rflags 0x4d5fb8
KERNEL PANIC at kernel/src/arch/x86_64/trap.rs:280: fatal trap: #DF double fault (vector 8) in ring 3: error 0x41ba4d, CR2 0x0, RIP 0x23, RSP 0x1b, RFLAGS 0x4d5fb8, CS 0x203, frame on IST1
```

**How sure:** certain that QEMU 8.2 TCG delivers MSI vectors below 16 and
that each case but one goes as shown (run); the idle loop with CF set is
from the code. Whether Hyper-V's virtual APIC refuses them, as the SDM
says hardware does, only a Hyper-V run would settle; no device there can
send one but the host.

## Proposed fix

None needed for R3's sake. If the kernel should read every frame right
even then: an exception never sets an ISR bit, so the six error-code stubs
can test their vector's ISR bit in the local APIC before anything else and,
if it is set, push a zero error code and go on as an interrupt (which then
panics through `Kind::Exception` from ring 0, or faults the thread with the
right registers); or, simpler, panic at once with "an MSI on exception
vector v". The design's sentence on vectors 0 to 15 should say that QEMU
delivers them.
