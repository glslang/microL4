//! M10 red team, brief 7, attack 1 (`docs/redteam/briefs/7-interrupts-ports-dma.md`):
//! IOPort ranges (A17) against models written here from `docs/abi.md`
//! ("IOPortControl and IOPort"), not from [`super::reserved`].
//!
//! - Every `IOPortControl_Issue` whose range starts and ends within 16
//!   ports of the kernel's (`0x20`-`0x23`, `0xA0`-`0xA1`) is refused
//!   exactly when it holds one of them, and every one issued is freed.
//! - Every In and Out of each width from 4 ports below a range to 4
//!   above, at `0xFFFF` with widths 2 and 4, and with port words above
//!   `0xFFFF`, is refused or performed exactly as the ABI says, and a
//!   refused one touches no port.
//! - A range moved, minted and sent by IPC stays issued while any copy
//!   lives, works through each, and is freed by the last deletion alone.
//! - Any words, labels and lengths on IOPortControl and on an IOPort keep
//!   the bitmap equal to the union of the live capabilities' ranges.

use std::vec::Vec;

use super::tests::{
    S_CONTROL, S_P, S_P2, S_P3, delete, error, invoke, issue, marks_exactly, ok, world,
};
use super::*;
use crate::abi::Syscall;
use crate::error::SyscallError;
use crate::invoke::label as cnode_label;
use crate::ipc::tests::*;
use crate::ipc::{MessageInfo, word};
use crate::slot::SlotMemory;
use crate::syscall::Outcome;

/// The kernel's ports, by hand from the design's table.
fn kernel_port(p: u32) -> bool {
    (0x20..=0x23).contains(&p) || (0xA0..=0xA1).contains(&p)
}

/// Every case natively; under Miri every `n`th.
fn stride(n: usize) -> usize {
    if cfg!(miri) { n } else { 1 }
}

#[test]
fn issue_near_the_kernels_ports_is_refused_exactly_when_it_holds_one() {
    let mut w = world();
    let mut seen = (0, 0);
    for (lo, hi) in [(0x10u32, 0x33u32), (0x90, 0xB1)] {
        let mut i = 0;
        for first in lo..=hi {
            for last in first..=hi {
                i += 1;
                if i % stride(23) != 0 {
                    continue;
                }
                let holds = (first..=last).any(kernel_port);
                let r = issue(&mut w, first.into(), last.into(), S_P);
                if holds {
                    seen.0 += 1;
                    assert_eq!(
                        r,
                        error(SyscallError::InvalidArgument(0)),
                        "{first:#x}-{last:#x}"
                    );
                    assert!(w.cap(rs(S_P)).is_null());
                    assert_eq!(w.k.dev.ports.count(), 0);
                } else {
                    seen.1 += 1;
                    assert_eq!(r, ok(&[]), "{first:#x}-{last:#x}");
                    assert!(marks_exactly(&w, &[(first as u16, last as u16)]));
                    delete(&mut w, S_P);
                    assert_eq!(w.k.dev.ports.count(), 0, "{first:#x}-{last:#x} freed");
                }
            }
        }
    }
    assert!(seen.0 > 0 && seen.1 > 0, "{seen:?}");
}

/// The access labels and widths.
const ACCESSES: [(u64, u64, bool); 6] = [
    (label::IN8, 1, false),
    (label::IN16, 2, false),
    (label::IN32, 4, false),
    (label::OUT8, 1, true),
    (label::OUT16, 2, true),
    (label::OUT32, 4, true),
];

#[test]
fn every_access_around_a_range_is_inside_it_width_included_or_refused() {
    let mut w = world();
    let ranges = [(0x40u16, 0x43u16), (0x3F8, 0x3F8), (0xFFF8, 0xFFFF)];
    for (i, &(first, last)) in ranges.iter().enumerate() {
        let slot = S_P + i as u64;
        assert_eq!(issue(&mut w, first.into(), last.into(), slot), ok(&[]));
        let mut ports: Vec<u64> =
            (u64::from(first).saturating_sub(4)..=(u64::from(last) + 4).min(0xFFFF)).collect();
        ports.extend([
            0x1_0000,
            0x1_0000 | u64::from(first),
            1 << 32 | u64::from(first),
            1 << 63 | u64::from(first),
            u64::MAX,
        ]);
        for (j, &port) in ports.iter().enumerate() {
            if j % stride(3) != 0 {
                continue;
            }
            for (lbl, width, out) in ACCESSES {
                let before = w.k.dev.port_log.len();
                let mrs = [port, 0x1122_3344_5566_7788];
                let r = invoke(&mut w, slot, lbl, &mrs[..1 + usize::from(out)], &[]);
                let want = if port > 0xFFFF {
                    Some(SyscallError::InvalidArgument(0))
                } else if port < u64::from(first) || port + width - 1 > u64::from(last) {
                    Some(SyscallError::IllegalOperation)
                } else {
                    None
                };
                let what = format_args!("{first:#x}-{last:#x}: label {lbl:#x} at {port:#x}");
                match want {
                    Some(e) => {
                        assert_eq!(r, error(e), "{what}");
                        assert_eq!(w.k.dev.port_log.len(), before, "{what} touched a port");
                    }
                    None => {
                        assert_eq!(r.0, 0, "{what}");
                        let a = w.k.dev.port_log[before..].to_vec();
                        assert_eq!(a.len(), 1, "{what}");
                        assert_eq!(
                            (u64::from(a[0].port), a[0].width.bytes()),
                            (port, width),
                            "{what}"
                        );
                        if out {
                            let mask = (1u64 << (8 * width)) - 1;
                            assert_eq!(a[0].written.map(u64::from), Some(0x5566_7788 & mask));
                        }
                    }
                }
            }
        }
    }
}

/// Thread `t` names `(cnode, index, depth)` its receive slot.
fn offer(w: &mut World, t: usize, cnode: u64, index: u64, depth: u64) {
    w.set_buf(t, word::RECEIVE_CNODE, cnode);
    w.set_buf(t, word::RECEIVE_INDEX, index);
    w.set_buf(t, word::RECEIVE_DEPTH, depth);
}

#[test]
fn a_range_moved_minted_and_sent_frees_only_with_its_last_capability() {
    let mut w = world();
    assert_eq!(issue(&mut w, 0x60, 0x64, S_P), ok(&[]));
    // Moved: the capability keeps its place; nothing is freed.
    let r = invoke(
        &mut w,
        S_ROOT,
        cnode_label::CNODE_MOVE,
        &[S_P2, 64, S_P, 64],
        &[S_ROOT],
    );
    assert_eq!(r, ok(&[]));
    assert!(w.cap(rs(S_P)).is_null() && marks_exactly(&w, &[(0x60, 0x64)]));
    // Minted with data that would name every port: still a copy.
    let r = invoke(
        &mut w,
        S_ROOT,
        cnode_label::CNODE_MINT,
        &[S_P3, 64, S_P2, 64, 0xF, 0xFFFF_0000],
        &[S_ROOT],
    );
    assert_eq!(r, ok(&[]));
    assert_eq!(w.cap(rs(S_P3)), port_cap(0x60, 0x64));
    // Sent by IPC from A to B, which receives into the second CNode.
    offer(&mut w, B, S_CNODE2, 5, 4);
    assert_eq!(w.recv(B, S_EP0), Outcome::Done);
    w.set_buf(A, word::CAPS_OR_BADGES, S_P3);
    let rsi = MessageInfo::new(0x33, 0, 1, 0).word();
    assert_eq!(
        w.syscall(A, Syscall::Send as u64, S_EP0, rsi, Some([0; 4])),
        Outcome::Done
    );
    let got = sa(CNODE2).offset(5);
    assert_eq!(w.cap(got), port_cap(0x60, 0x64));
    w.check();
    // The bitmap holds while any of the three lives; the root CNode's two
    // work.
    for slot in [S_P2, S_P3] {
        assert_eq!(invoke(&mut w, slot, label::OUT8, &[0x64, 7], &[]).0, 0);
    }
    for (left, slot) in [(3, S_P2), (2, S_P3), (1, 0)] {
        assert_eq!(
            issue(&mut w, 0x64, 0x64, 31),
            error(SyscallError::RevokeFirst),
            "with {left} copies left"
        );
        assert!(
            marks_exactly(&w, &[(0x60, 0x64)]),
            "with {left} copies left"
        );
        if slot != 0 {
            delete(&mut w, slot);
        } else {
            let r = invoke(&mut w, S_CNODE2, cnode_label::CNODE_DELETE, &[5, 4], &[]);
            assert_eq!(r, ok(&[]));
            assert!(w.cap(got).is_null());
        }
    }
    assert_eq!(
        w.k.dev.ports.count(),
        0,
        "the last deletion freed the range"
    );
    assert_eq!(issue(&mut w, 0x60, 0x64, S_P), ok(&[]));
}

/// A small generator, so that the words are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A word as a hostile caller picks one: an edge, a port near one, a
    /// slot, or anything.
    fn word(&mut self) -> u64 {
        match self.below(8) {
            0 => [0, 1, 0xFFFF, 0x1_0000, u64::MAX, 1 << 63, 1 << 32, 64][self.below(8) as usize],
            1 | 2 => 0x1C + self.below(0x10),
            3 => 0xFFF0 + self.below(0x14),
            4 => 0x9C + self.below(0x8),
            5 => 21 + self.below(11),
            6 => self.below(70),
            _ => self.next(),
        }
    }
}

#[test]
fn any_words_on_iocontrol_and_an_ioport_keep_the_bitmap_the_live_ranges() {
    let mut w = world();
    let mut rng = Rng(0x5EED_1007);
    let steps = if cfg!(miri) { 60 } else { 6000 };
    let mut logged = 0;
    let mut paths = (0, 0, 0);
    for step in 0..steps {
        let cptr = match rng.below(4) {
            0 | 1 => S_CONTROL,
            _ => 21 + rng.below(11),
        };
        let label = match rng.below(4) {
            0 => rng.next() & 0xF_FFFF_FFFF_FFFF,
            _ => 0x6E + rng.below(0x14),
        };
        // Half the messages are well formed but for one word, the rest
        // anything.
        let (mut mrs, mut caps): (Vec<u64>, Vec<u64>) = if rng.below(2) == 0 {
            let n = rng.below(6) as usize;
            let caps = (0..rng.below(3))
                .map(|_| [S_ROOT, S_EP0, S_P, 31][rng.below(4) as usize])
                .collect();
            ((0..n).map(|_| rng.word()).collect(), caps)
        } else if cptr == S_CONTROL {
            let first = rng.word() & 0xFFFF;
            let last = first + rng.below(12);
            (
                std::vec![first, last, 21 + rng.below(11), 64],
                std::vec![S_ROOT],
            )
        } else {
            // A port near the slot's own range, if it holds one.
            let port = match port_range(&w.k.load(rs(cptr)).cap) {
                Some((a, b)) => (u64::from(a) + rng.below(u64::from(b - a) + 5)).saturating_sub(2),
                None => rng.word(),
            };
            (std::vec![port, rng.next()], std::vec![])
        };
        if !mrs.is_empty() && rng.below(3) == 0 {
            let i = rng.below(mrs.len() as u64) as usize;
            mrs[i] = rng.word();
        }
        if rng.below(8) == 0 {
            caps.clear();
        }
        let label = match rng.below(2) {
            0 if cptr == S_CONTROL => label::ISSUE,
            0 => [
                label::IN8,
                label::IN16,
                label::IN32,
                label::OUT8,
                label::OUT16,
                label::OUT32,
            ][rng.below(6) as usize],
            _ => label,
        };
        let r = invoke(&mut w, cptr, label, &mrs, &caps);
        if r.0 == 0 && cptr == S_CONTROL {
            paths.0 += 1;
        }
        if rng.below(8) == 0 {
            let slot = 21 + rng.below(11);
            let _ = invoke(&mut w, S_ROOT, cnode_label::CNODE_DELETE, &[slot, 64], &[]);
        }
        if rng.below(6) == 0 {
            let (dst, src) = (21 + rng.below(11), 21 + rng.below(11));
            let r = invoke(
                &mut w,
                S_ROOT,
                cnode_label::CNODE_COPY,
                &[dst, 64, src, 64, rng.word()],
                &[S_ROOT],
            );
            if r.0 == 0 {
                paths.1 += 1;
            }
        }
        if rng.below(64) == 0 {
            let _ = invoke(
                &mut w,
                S_ROOT,
                cnode_label::CNODE_REVOKE,
                &[S_CONTROL, 64],
                &[],
            );
        }
        // The bitmap is the union of the live ranges, which are disjoint
        // and hold no kernel port.
        let mut ranges: Vec<(u16, u16)> = (0..32)
            .chain(32..48)
            .filter_map(|i| {
                let s = if i < 32 {
                    rs(i)
                } else {
                    sa(CNODE2).offset(i - 32)
                };
                port_range(&w.k.load(s).cap)
            })
            .collect();
        ranges.sort();
        ranges.dedup();
        assert!(
            ranges.windows(2).all(|p| p[0].1 < p[1].0),
            "step {step}: overlapping ranges {ranges:?}"
        );
        assert!(
            ranges
                .iter()
                .all(|&(a, b)| !(u32::from(a)..=u32::from(b)).any(kernel_port)),
            "step {step}: a kernel port issued: {ranges:?}"
        );
        assert!(marks_exactly(&w, &ranges), "step {step}: {ranges:?}");
        for a in &w.k.dev.port_log[logged..] {
            let p = u32::from(a.port);
            assert!(
                !kernel_port(p),
                "step {step}: the kernel's port {p:#x} touched"
            );
        }
        paths.2 += w.k.dev.port_log.len() - logged;
        logged = w.k.dev.port_log.len();
    }
    // Issues, copies and accesses all happened.
    assert!(
        cfg!(miri) || (paths.0 > 20 && paths.1 > 20 && paths.2 > 20),
        "{paths:?}"
    );
}
