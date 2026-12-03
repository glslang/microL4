# M10 red team: an MSI on the spurious vector is never EOI'd, and every interrupt stops

**Guarantee:** K15 ("every fixed interrupt is EOI'd exactly once"), attacked
by brief 7.

**Severity:** accepted by construction ([R3](../threat-model.md#accepted-risks)).
One message from a driver that can make its device write `0xFEEx_xxxx`
(`virtio-net`, through its MSI or a ring placed there) stops every interrupt
for good, the timer's included; it gains nothing else, and such a driver can
already stop the machine with an NMI or INIT.

**Where:** `l4core::apic::needs_eoi` (`core/src/apic.rs`) and
`arch::irq::handle` (`kernel/src/arch/x86_64/irq.rs`); `docs/design.md`,
"Vector map" (`0xFF`: "return, no EOI") and the invariant "Every fixed
interrupt is EOI'd exactly once: `0x30`-`0xFE` always, `0x20`-`0x2F` only when
its ISR bit is set, `0xFF` never".

**Status:** accepted by the lead, by construction under R3, as
[R23](../threat-model.md#accepted-risks), then hardened after the
milestone as proposed below ("The fix"). Found by brief 7 at `e540702`.

## What breaks

The local APIC's spurious vector, `0xFF` in the SVR, is delivered without
setting an ISR bit, so it must not be EOI'd (SDM, "Spurious Interrupt", from
memory). The design and `needs_eoi` rely on that: `0xFF` never gets an EOI.
But a fixed-mode MSI that names vector `0xFF` is an ordinary interrupt: the
local APIC sets IRR and then ISR bit `0xFF` when the CPU takes it, and only
an EOI clears it. The kernel writes none, so ISR bit `0xFF` stays set, the
processor priority (PPR) stays at class 15, and the local APIC delivers no
vector of class 15 or below again: no timer tick (`0xFD`), no APIC error, no
device vector. The CPU then runs whatever thread it was running for ever,
and the idle loop halts for ever.

The design already handles the same case one range lower: an injected MSI on
the PIC's `0x20`-`0x2F` sets an ISR bit, so `needs_eoi` EOIs those exactly
when the bit is set. `0xFF` was left out.

## The test

`test=redteam-vectors` (`kernel/src/arch/x86_64/redteam_vectors.rs`,
`tests/qemu/redteam-vectors.scenario`, with `-global hpet.msi=on`): the
HPET's last comparator, with FSB delivery, plays the driver and sends one
fixed MSI per vector class, each taken in the idle loop. For `0xFF` the
resume hook finds the ISR bit still set after the interrupt path, PPR
`0xf0`, and, after 30 ms with interrupts off, the timer's vector waiting in
IRR. At M10 the test asserted that (the accepted behaviour), wrote the EOI
itself, and went on; a timer tick then arrived.

```
redteam-vectors: ok   the spurious vector (0xff): no EOI, so its ISR bit stays set, PPR 0xf0 holds back every vector, and a tick waits in IRR after 30 ms: accepted (R3)
redteam-vectors: ok   a timer tick arrived after the spurious vector
```

Without the test's own EOI no interrupt would arrive again and the scenario
would time out. Since the hardening the test asserts the opposite (below).

**How sure:** certain on QEMU 8.2 TCG, run. That a message on `0xFF` sets
ISR on hardware and on Hyper-V's virtual APIC is the SDM's rule for any
fixed interrupt (from memory); only a Hyper-V run of an MSI on `0xFF`
would show it there, and no device there can send one but `vmbus`'s host.

## Proposed fix

Treat `0xFF` as the PIC range is treated: `needs_eoi(0xFF, in_service)`
returns `in_service`, and `arch::irq::handle` reads the ISR bit for
`Kind::Spurious` as it does for `Kind::Pic`. A true spurious interrupt sets
no ISR bit and still gets no EOI; an injected one is EOI'd once. Host test
`every_fixed_interrupt_is_eoied_once` and the design's invariant change to
match, and `redteam-vectors` then asserts the bit clear. It does not change
R3: a driver with MSI power can still send NMI or INIT.

## The fix

As proposed, after the milestone: `l4core::apic::needs_eoi` returns
`in_service` for `Kind::Spurious`, as for `Kind::Pic`, and
`arch::irq::handle` reads the ISR bit for both (and prints a line when an
MSI, not a spurious interrupt, set it). `every_fixed_interrupt_is_eoied_once`
now has `0xFF` EOI'd with its ISR bit set and not without.
`redteam-vectors` now fails if the bit is still set after the interrupt
path, and no longer writes the EOI itself; on the unfixed kernel it fails
with PPR `0xf0`:

```
redteam-vectors: ok   the spurious vector (0xff): its ISR bit was set, so the kernel EOI'd it, and nothing is held back
redteam-vectors: ok   a timer tick arrived after the spurious vector
```
