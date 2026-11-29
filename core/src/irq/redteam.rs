//! M10 red team, brief 7, attack 3 (`docs/redteam/briefs/7-interrupts-ports-dma.md`):
//! IRQControl and IRQHandler with any words (A16, K16), as root, the one
//! holder of IRQControl, could send them, interleaved with line changes,
//! stale and spurious MSIs and the deliveries they cause, on q35's I/O
//! APIC at version `0x20` and Hyper-V's `0x11`.
//!
//! After every step: `irq::check`'s invariants and the world's
//! (`checked`), no pin unmasked with Remote IRR set, every pin with no
//! entry masked, at most three deliveries of an I/O APIC pin between two
//! of its Acks (`docs/abi.md`, "IRQHandler"), and every IRQ node slot
//! empty or holding a notification capability with Write that names a
//! live notification, whatever the words.
//!
//! Then the cases of attack 3 the M7 tests do not name:
//! `SetNotification` with a notification bound to a thread (the interrupt
//! wakes that thread's receive with the handler's badge), and `Clear`
//! then `Ack` with an edge pending and masked.

use std::collections::BTreeMap;
use std::vec::Vec;

use super::tests::{
    B0, QEMU, S_CONTROL, S_H, S_N0, S_N0_BADGED, S_N1, ack, checked, entry, get_isa, interrupt,
    invoke, masked, node, nt, ok, set_ntfn, world,
};
use super::*;
use crate::cap::{CapType, Rights};
use crate::invoke::label as cnode_label;
use crate::ipc::NtfnState;
use crate::ipc::tests::*;
use crate::syscall::Outcome;

/// The handler slots the fuzz issues into, 25 to 31.
const FIRST: u64 = 25;
const SLOTS: u64 = 7;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A word as a hostile caller picks one.
    fn word(&mut self) -> u64 {
        match self.below(8) {
            0 => [0, 1, 2, 3, u64::MAX, 1 << 63, 1 << 32, 64][self.below(8) as usize],
            1 | 2 => self.below(26),
            3 => 0x1_0000_0000 | self.below(24),
            4 => FIRST + self.below(SLOTS),
            5 => self.below(70),
            6 => 2 | self.below(4) << 1,
            _ => self.next(),
        }
    }
}

/// The IRQs of every handler capability in the root CNode.
fn live(w: &World) -> BTreeMap<u8, u64> {
    let mut m = BTreeMap::new();
    for i in 0..32 {
        if let Some(irq) = handler_irq(&w.cap(rs(i))) {
            m.insert(irq, i);
        }
    }
    m
}

fn run(version: u8, seed: u64, steps: u32) {
    let mut w = world(version);
    let mut rng = Rng(seed);
    // Deliveries of each I/O APIC IRQ since its last Ack or issue.
    let mut since_ack: BTreeMap<u8, u32> = BTreeMap::new();
    // Issues, Acks, signals and interrupts with no notification.
    let mut paths = [0u32; 4];
    for step in 0..steps {
        match rng.below(10) {
            // IRQControl, any label near its range, any words.
            0..=2 => {
                let label = match rng.below(5) {
                    0 => rng.next() & 0xF_FFFF_FFFF_FFFF,
                    _ => 0x58 + rng.below(0x18),
                };
                let slot = FIRST + rng.below(SLOTS);
                let (label, mut mrs, mut caps): (u64, Vec<u64>, Vec<u64>) = match rng.below(5) {
                    0 => {
                        let n = rng.below(7) as usize;
                        let caps = (0..rng.below(3))
                            .map(|_| [S_ROOT, S_ROOT, S_EP0, 31, S_N0][rng.below(5) as usize])
                            .collect();
                        (label, (0..n).map(|_| rng.word()).collect(), caps)
                    }
                    1 => (
                        label::GET_ISA,
                        std::vec![rng.below(18), slot, 64],
                        std::vec![S_ROOT],
                    ),
                    2 | 3 => (
                        label::GET_IOAPIC,
                        std::vec![rng.below(26), rng.below(3), rng.below(3), slot, 64],
                        std::vec![S_ROOT],
                    ),
                    _ => (label::GET_MSI, std::vec![slot, 64], std::vec![S_ROOT]),
                };
                if !mrs.is_empty() && rng.below(4) == 0 {
                    let i = rng.below(mrs.len() as u64) as usize;
                    mrs[i] = rng.word();
                }
                if rng.below(10) == 0 {
                    caps.clear();
                }
                let before = live(&w);
                let r = invoke(&mut w, A, S_CONTROL, label, &mrs, &caps);
                if r.0 == 0 {
                    paths[0] += 1;
                    for irq in live(&w).keys() {
                        if !before.contains_key(irq) {
                            since_ack.insert(*irq, 0);
                        }
                    }
                    // Often bound at once, as a driver would.
                    if w.cap(rs(slot)).cap_type() == CapType::IrqHandler && rng.below(3) > 0 {
                        let n = [S_N0, S_N0_BADGED, S_N1][rng.below(3) as usize];
                        let _ = set_ntfn(&mut w, slot, n);
                    }
                }
            }
            // A handler slot, any label near the handler's, any words and
            // notifications of every kind.
            3..=5 => {
                let slot = FIRST + rng.below(SLOTS);
                let label = match rng.below(6) {
                    0 => rng.next() & 0xF_FFFF_FFFF_FFFF,
                    _ => 0x60 + rng.below(0x10),
                };
                let label = match rng.below(3) {
                    0 => label,
                    _ => [
                        label::ACK,
                        label::ACK,
                        label::SET_NOTIFICATION,
                        label::CLEAR,
                    ][rng.below(4) as usize],
                };
                let n = rng.below(3) as usize;
                let mrs: Vec<u64> = (0..n).map(|_| rng.word()).collect();
                let mut caps: Vec<u64> = (0..rng.below(3))
                    .map(|_| {
                        [S_N0, S_N0_BADGED, 23, S_N1, S_EP0, S_ROOT, slot, 31]
                            [rng.below(8) as usize]
                    })
                    .collect();
                if label == label::SET_NOTIFICATION && rng.below(2) == 0 {
                    caps = std::vec![[S_N0, S_N0_BADGED, S_N1][rng.below(3) as usize]];
                }
                let cap = w.cap(rs(slot));
                let r = invoke(&mut w, A, slot, label, &mrs, &caps);
                if r.0 == 0
                    && label == label::ACK
                    && let Some(irq) = handler_irq(&cap)
                {
                    paths[1] += 1;
                    since_ack.insert(irq, 0);
                }
            }
            // Copy, delete, or revoke IRQControl.
            6 => {
                let (a, b) = (FIRST + rng.below(SLOTS), FIRST + rng.below(SLOTS));
                let r = match rng.below(8) {
                    0 => invoke(
                        &mut w,
                        A,
                        S_ROOT,
                        cnode_label::CNODE_REVOKE,
                        &[S_CONTROL, 64],
                        &[],
                    ),
                    1 | 2 => invoke(&mut w, A, S_ROOT, cnode_label::CNODE_DELETE, &[a, 64], &[]),
                    _ => invoke(
                        &mut w,
                        A,
                        S_ROOT,
                        cnode_label::CNODE_COPY,
                        &[b, 64, a, 64, 0xF],
                        &[S_ROOT],
                    ),
                };
                let _ = r;
                let now = live(&w);
                since_ack.retain(|irq, _| now.contains_key(irq));
            }
            // A line, or an MSI on a vector no I/O APIC entry holds.
            7 | 8 => {
                if rng.below(4) == 0 {
                    let v = 0x30 + rng.below(192) as u8;
                    let irq = v - 0x30;
                    if !matches!(entry(&w, irq).source, Source::IoApic { .. }) {
                        w.k.dev.msi(u64::from(v));
                    }
                } else {
                    // An issued pin's GSI half the time.
                    let issued: Vec<u32> = live(&w)
                        .keys()
                        .filter_map(|&irq| match entry(&w, irq).source {
                            Source::IoApic { gsi, .. } => Some(gsi),
                            _ => None,
                        })
                        .collect();
                    let gsi = match issued.len() {
                        n if n > 0 && rng.below(2) == 0 => {
                            // A pulse, then the line as the step leaves it.
                            let gsi = issued[rng.below(n as u64) as usize];
                            w.k.dev.set_line(gsi, true);
                            w.k.dev.set_line(gsi, false);
                            gsi
                        }
                        _ => rng.below(24) as u32,
                    };
                    let high = rng.below(2) == 0;
                    w.k.dev.set_line(gsi, high);
                }
            }
            // Take what the local APIC holds.
            _ => {
                while let Some((v, d)) = interrupt(&mut w) {
                    match d {
                        Delivery::Signalled => paths[2] += 1,
                        _ => paths[3] += 1,
                    }
                    let irq = v - 0x30;
                    if matches!(entry(&w, irq).source, Source::IoApic { .. }) {
                        let n = since_ack.entry(irq).or_insert(0);
                        *n += 1;
                        assert!(
                            *n <= 3,
                            "step {step}: IRQ {irq} delivered {n} times since its last Ack"
                        );
                    }
                }
            }
        }
        checked(&w);
        // Every pin with no entry is masked, and every IRQ node slot holds
        // nothing or a Write notification capability naming a live one.
        for gsi in 0..24u32 {
            if w.k.dev.table.holder(gsi).is_none() {
                assert!(
                    masked(&w, gsi),
                    "step {step}: GSI {gsi} unmasked with no entry"
                );
            }
        }
        for irq in 0..IRQS as u8 {
            let c = node(&w, irq);
            if c.is_null() {
                continue;
            }
            assert_eq!(
                c.cap_type(),
                CapType::Notification,
                "step {step}: IRQ {irq}"
            );
            assert!(c.rights().contains(Rights::WRITE), "step {step}: IRQ {irq}");
            assert!(
                (0..NTFNS).any(|i| c.object() == ntfn(i).get()),
                "step {step}: IRQ {irq}'s node names no notification"
            );
            assert!(
                entry(&w, irq).source != Source::Free,
                "step {step}: a free IRQ {irq} with a bound capability"
            );
        }
    }
    assert!(
        cfg!(miri) || paths.iter().all(|&n| n > 10),
        "issues, Acks, signals, others: {paths:?}"
    );
}

#[test]
fn any_words_on_irq_control_and_handlers_keep_the_tables_invariants() {
    let steps = if cfg!(miri) { 25 } else { 4000 };
    let runs = [
        (QEMU, 0x7A11_0001),
        (0x11, 0x7A11_0002),
        (QEMU, 0x7A11_0003),
    ];
    // Under Miri one short run of each version.
    for &(version, seed) in &runs[..if cfg!(miri) { 2 } else { 3 }] {
        run(version, seed, steps);
    }
}

#[test]
fn a_handler_bound_to_a_notification_bound_to_a_thread_wakes_its_receive() {
    let mut w = world(QEMU);
    // Notification 0 bound to B, which then receives on endpoint 0.
    crate::ipc::bind_notification(&mut w.k, tcb(B), ntfn(0));
    assert_eq!(get_isa(&mut w, 4, S_H), ok(&[0, 4, 0]));
    assert_eq!(set_ntfn(&mut w, S_H, S_N0_BADGED), ok(&[]));
    assert_eq!(ack(&mut w, S_H), ok(&[]));
    assert_eq!(w.recv(B, S_EP0), Outcome::Done);
    w.k.dev.set_line(4, true);
    w.k.dev.set_line(4, false);
    assert!(interrupt(&mut w).is_some());
    // The signal ended B's receive with the handler's badge.
    assert!(!matches!(
        w.state(B),
        crate::tcb::ThreadState::BlockedOnReceive { .. }
    ));
    assert_eq!(w.regs(B).rdi, B0, "the bound capability's badge");
    assert_eq!(
        nt(&w, 0).state,
        NtfnState::Idle,
        "delivered, not left pending"
    );
}

#[test]
fn clear_then_ack_with_an_edge_masked_unmasks_and_the_next_edge_is_lost_unbound() {
    let mut w = world(QEMU);
    assert_eq!(get_isa(&mut w, 4, S_H), ok(&[0, 4, 0]));
    assert_eq!(set_ntfn(&mut w, S_H, S_N0_BADGED), ok(&[]));
    for _ in 0..2 {
        w.k.dev.set_line(4, true);
        w.k.dev.set_line(4, false);
        assert!(interrupt(&mut w).is_some());
    }
    assert!(entry(&w, 0).masked && masked(&w, 4));
    let r = invoke(&mut w, A, S_H, label::CLEAR, &[], &[]);
    assert_eq!(r, ok(&[]));
    assert!(
        node(&w, 0).is_null() && entry(&w, 0).masked,
        "Clear touches no pin"
    );
    assert_eq!(ack(&mut w, S_H), ok(&[]));
    assert!(!entry(&w, 0).masked && !masked(&w, 4), "Ack unmasks");
    let before = w.k.dev.table.lost;
    w.k.dev.set_line(4, true);
    w.k.dev.set_line(4, false);
    assert!(interrupt(&mut w).is_some());
    assert_eq!(w.k.dev.table.lost, before + 1, "no notification: lost");
    assert!(entry(&w, 0).pending, "but the pin advanced");
    // Ack before any notification is set again: allowed, changes no slot.
    assert_eq!(ack(&mut w, S_H), ok(&[]));
    assert!(node(&w, 0).is_null() && !entry(&w, 0).pending);
}
