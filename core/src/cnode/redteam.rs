//! M10 red team, brief 1 (`docs/redteam/briefs/1-capabilities.md`,
//! attacks 1, 2, 5 and 10): `CNode_Copy`, `CNode_Mint`, `CNode_Mutate` and
//! each half of `CNode_Rotate`, through the decoder, on a capability of
//! every type, with the boundary words of `docs/abi.md`'s Rights and
//! Capability data tables, at depth 0 and at the depth limit. Each result
//! is checked field by field against an oracle written from those tables
//! (and the Hypervisor's Mint data word table), not from `cnode.rs`:
//!
//! - a failed attempt changes no word of fake memory;
//! - a copy's header equals its source's but for rights, which are the
//!   source's AND the rights word's low four bits; its data word is the
//!   source's, but 0 for a Frame, the new badge, the new guard, or the
//!   narrowed Hypervisor fields; its derivation node sits right after its
//!   source, one level deeper if the source is original, and is original
//!   exactly for an Untyped, a new badge and a narrowed Hypervisor
//!   capability;
//! - Mutate and each half of Rotate keep the capability's rights and its
//!   node, change the data word only of a CNode, and refuse every word on
//!   an Endpoint or Notification and a non-zero one on a Hypervisor;
//! - every slot keeps the derivation-list invariants (`cdt::check_slot`).
//!
//! The M10 pass found nothing here; these are regression tests.

use std::format;
use std::vec;
use std::vec::Vec;

use crate::cap::{
    Cap, CapType, MAX_DERIVATION_DEPTH, Rights, SLOT_SIZE, TCB_BITS, TCB_SLOTS, low_mask,
};
use crate::cdt;
use crate::error::{LookupFailure, SyscallError};
use crate::hyperv::HypervisorCap;
use crate::invoke::{ExtraCap, InvokeError, Message, invoke, label};
use crate::ioport::port_cap;
use crate::irq::handler_cap;
use crate::slot::{Node, Slot, SlotAddr, SlotMemory};
use crate::testing::TestKernel;

const BASE: u64 = 0x1_0000;
/// The root CNode: 32 slots, a 59-bit guard of 0, so slot `n` is `(n, 64)`.
const ROOT: u64 = 0x1_0000;
const ROOT_RADIX: u32 = 5;
/// A second CNode of 4 slots, with a 3-bit guard.
const L2: u64 = 0x1_0400;
const MEM_END: u64 = 0x1_0800;

const S_ROOT: u64 = 0;
/// The slots the sources fill.
const FIRST_SOURCE: u64 = 1;
/// The slot an untyped's child lives in: not a source.
const S_UT_CHILD: u64 = 18;
/// A neutral capability for the other half of a Rotate: a TCB, which
/// every data word leaves alone.
const S_NEUTRAL: u64 = 19;
const S_NEUTRAL2: u64 = 16;
const LAST_SOURCE: u64 = 24;
const S_DST: u64 = 30;

fn sa(a: u64) -> SlotAddr {
    SlotAddr::new(a).unwrap()
}

fn rs(i: u64) -> SlotAddr {
    sa(ROOT + i * SLOT_SIZE)
}

fn root_cap() -> Cap {
    Cap::cnode(ROOT, ROOT_RADIX, 64 - ROOT_RADIX, 0)
}

const W: Rights = Rights::WRITE;
const R: Rights = Rights::READ;
const GR: Rights = Rights::GRANT_REPLY;

fn rights(r: &[Rights]) -> Rights {
    Rights(r.iter().fold(0, |a, x| a | x.0))
}

/// The sources, one per type and form, in slots 1 to 24 (17's child in
/// 18; slot 24 a plain copy of slot 2, made by `CNode_Copy`).
fn sources() -> Vec<(u64, Cap)> {
    let ep = |badge, rights| Cap::new(CapType::Endpoint, 0x2_0000, 5, rights, false, badge);
    let ntfn = |badge, rights| Cap::new(CapType::Notification, 0x2_0040, 6, rights, false, badge);
    let hv = |data| Cap::new(CapType::Hypervisor, 0, 0, Rights::NONE, false, data);
    let restricted = HypervisorCap::Restricted {
        connection: 5,
        post: true,
        signal: false,
    }
    .cap();
    let plain = |ty, object, bits| Cap::new(ty, object, bits, Rights::NONE, false, 0);
    vec![
        (1, Cap::cnode(L2, 2, 3, 0b101)),
        (2, ep(0, Rights::ALL)),
        (3, ep(0x77, rights(&[W, GR]))),
        (4, ntfn(0, rights(&[W, R]))),
        (5, ntfn(5, R)),
        (6, hv(0)),
        (7, restricted),
        (8, port_cap(0x100, 0x107)),
        (9, handler_cap(0x31)),
        (
            10,
            Cap::new(CapType::Frame, 0x3_0000, 12, rights(&[W, R]), false, 0),
        ),
        // A mapped device frame: its data word is a mapping record.
        (
            11,
            Cap::new(CapType::Frame, 0x40_0000, 21, R, true, 0x5_0000 | 1),
        ),
        (
            12,
            plain(CapType::PageTable, 0x6_0000, 13).with_data(0x7_0001),
        ),
        (13, plain(CapType::PageDirectory, 0x6_2000, 13)),
        (14, plain(CapType::Pdpt, 0x6_4000, 13)),
        (15, plain(CapType::Pml4, 0x6_6000, 13)),
        (16, Cap::untyped(0x8_0000, 12, false, 0x100)),
        (17, Cap::untyped(0x9_0000, 12, false, 0x20)),
        (19, plain(CapType::Tcb, 0xA_0000, TCB_BITS)),
        (20, Cap::reply(0xA_0000, false, true)),
        (21, Cap::zombie(0xB_0000, TCB_BITS, TCB_SLOTS, true)),
        (22, plain(CapType::IrqControl, 0, 0)),
        (23, plain(CapType::IoPortControl, 0, 0)),
    ]
}

struct World {
    k: TestKernel,
}

impl World {
    /// The root CNode with every source as a derivation root at `depth`,
    /// 17's child in 18, and in 24 a `CNode_Copy` of slot 2 with Write and
    /// Read, which stays empty at the limit.
    fn new(depth: u32) -> World {
        let mut k = TestKernel::new(BASE, MEM_END - BASE);
        cdt::insert_root(&mut k, rs(S_ROOT), root_cap());
        for (i, cap) in sources() {
            k.store(
                rs(i),
                Slot {
                    cap,
                    node: Node::new(true, depth, depth),
                },
            );
        }
        let child = Cap::new(CapType::Endpoint, 0x9_0000, 5, Rights::ALL, false, 0);
        if depth < MAX_DERIVATION_DEPTH {
            cdt::insert_derived(&mut k, rs(17), rs(S_UT_CHILD), child, true).unwrap();
        } else {
            // At the limit an original has no child: put 17 one level up
            // so that it has one.
            let s = k.load(rs(17));
            k.store(
                rs(17),
                Slot {
                    cap: s.cap,
                    node: Node::new(true, depth - 1, depth - 1),
                },
            );
            cdt::insert_derived(&mut k, rs(17), rs(S_UT_CHILD), child, true).unwrap();
        }
        let mut w = World { k };
        w.call(
            label::CNODE_COPY,
            &[24, 64, 2, 64, u64::from(rights(&[W, R]).0)],
            &[rs(S_ROOT)],
        )
        .ok();
        w.audit();
        w
    }

    fn call(&mut self, label: u64, mrs: &[u64], extra: &[SlotAddr]) -> Result<(), SyscallError> {
        let extra: Vec<ExtraCap> = extra.iter().map(|s| ExtraCap::load(&self.k, *s)).collect();
        let msg = Message {
            label,
            mrs,
            extra_caps: &extra,
        };
        match invoke(&mut self.k, rs(S_ROOT), &msg) {
            Ok(_) => Ok(()),
            Err(InvokeError::Error(e)) => Err(e),
            Err(InvokeError::Preempted) => panic!("a slot operation was preempted"),
        }
    }

    fn slot(&self, i: u64) -> Slot {
        self.k.load(rs(i))
    }

    fn audit(&self) {
        for i in 0..1 << ROOT_RADIX {
            cdt::check_slot(&self.k, rs(i)).unwrap_or_else(|e| panic!("slot {i}: {e}"));
        }
    }
}

/// Rights words: each right alone, none, all, and words with bits 4 to 63
/// set.
const RIGHTS_WORDS: [u64; 10] = [0, 1, 2, 4, 8, 0xF, 0x10, 0xFFF0, 0xF | 1 << 63, u64::MAX];

/// Data words: the boundary words, guards at every interesting size with
/// bits above `guard_size` and above bit 58, and the Hypervisor's.
fn data_words() -> Vec<u64> {
    let mut v = vec![
        0,
        1,
        2,
        3,
        5,
        0x3F,
        64,
        65,
        1 << 6,
        1 << 32,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
        // Hypervisor: each field, connection 5 and 6 with each right,
        // bit 26 and the restricted marker.
        0xFF_FFFF,
        1 << 24,
        1 << 25,
        5,
        5 | 1 << 24,
        5 | 1 << 25,
        5 | 3 << 24,
        6 | 1 << 24,
        5 | 1 << 26,
        1 << 63 | 5 | 1 << 24,
    ];
    for g in [0u64, 1, 2, 57, 58, 59, 61, 62, 63] {
        for guard in [0, 0b101, low_mask(g as u32), u64::MAX >> 6, 1 << 57] {
            v.push(g | guard << 6);
        }
    }
    v
}

/// The guard a CNode data word gives a capability of `radix`, if it fits
/// (abi, "Capability data", CNode data word).
fn guard_oracle(radix: u32, data: u64) -> Option<u64> {
    let guard_size = data & 0x3F;
    if guard_size + u64::from(radix) > 64 {
        return None;
    }
    let guard = (data >> 6) & low_mask(guard_size as u32);
    Some(guard_size | guard << 6)
}

/// The Hypervisor capability's fields after a Mint with `data` (abi, "Mint
/// data word"), and whether the copy is original.
fn hypervisor_oracle(src: HypervisorCap, data: u64) -> Option<(HypervisorCap, bool)> {
    if data == 0 {
        return Some((src, false));
    }
    if data >> 26 != 0 {
        return None;
    }
    let connection = (data & 0xFF_FFFF) as u32;
    let post = data & 1 << 24 != 0;
    let signal = data & 1 << 25 != 0;
    let ok = match src {
        HypervisorCap::Unrestricted => true,
        HypervisorCap::Restricted {
            connection: c,
            post: p,
            signal: s,
        } => c == connection && (p || !post) && (s || !signal),
    };
    ok.then_some((
        HypervisorCap::Restricted {
            connection,
            post,
            signal,
        },
        true,
    ))
}

/// What Copy (`data` `None`) or Mint of `src` gives: the capability and
/// whether it is original, or the error (abi, `CNode_Copy`, `CNode_Mint`).
/// `node` is the source's; `children` whether it has any.
fn copy_oracle(
    src: Cap,
    node: Node,
    children: bool,
    rights_word: u64,
    data: Option<u64>,
) -> Result<(Cap, bool), SyscallError> {
    if src.is_null() {
        return Err(EMPTY);
    }
    let ty = src.cap_type();
    if ty == CapType::Untyped && children {
        return Err(SyscallError::RevokeFirst);
    }
    let refused = matches!(
        ty,
        CapType::Null
            | CapType::Zombie
            | CapType::Reply
            | CapType::IrqControl
            | CapType::IoPortControl
            | CapType::Pdpt
            | CapType::PageDirectory
            | CapType::PageTable
    );
    if refused {
        return Err(SyscallError::IllegalOperation);
    }
    let rights = Rights(src.rights().0 & (rights_word & 0xF) as u8);
    let mut cap = src.with_rights(rights);
    if ty == CapType::Frame {
        cap = cap.with_data(0);
    }
    let mut original = ty == CapType::Untyped;
    if let Some(d) = data {
        match ty {
            CapType::Endpoint | CapType::Notification => {
                if src.data != 0 {
                    return Err(SyscallError::IllegalOperation);
                }
                if d != 0 {
                    cap = cap.with_data(d);
                    original = true;
                }
            }
            CapType::CNode => {
                let g = guard_oracle(src.radix(), d).ok_or(SyscallError::IllegalOperation)?;
                cap = cap.with_data(g);
            }
            CapType::Hypervisor => {
                let fields = HypervisorCap::from_cap(&src).unwrap();
                let (narrowed, o) =
                    hypervisor_oracle(fields, d).ok_or(SyscallError::IllegalOperation)?;
                cap = narrowed.cap();
                original = o;
            }
            _ => {}
        }
    }
    if node.original() && node.depth() >= MAX_DERIVATION_DEPTH {
        return Err(SyscallError::IllegalOperation);
    }
    Ok((cap, original))
}

/// What Mutate, or a half of Rotate, makes of `src` with `data` (abi,
/// "Capability data", the Mutate column).
fn mutate_oracle(src: Cap, data: u64) -> Result<Cap, SyscallError> {
    match src.cap_type() {
        CapType::Endpoint | CapType::Notification => Err(SyscallError::IllegalOperation),
        CapType::CNode => guard_oracle(src.radix(), data)
            .map(|g| src.with_data(g))
            .ok_or(SyscallError::IllegalOperation),
        CapType::Hypervisor if data != 0 => Err(SyscallError::IllegalOperation),
        _ => Ok(src),
    }
}

/// The error for an empty source (abi, `CNode_Copy`).
const EMPTY: SyscallError = SyscallError::FailedLookup {
    source: true,
    failure: LookupFailure::MissingCapability { bits_left: 0 },
};

/// Every source slot.
fn source_slots() -> impl Iterator<Item = u64> {
    (FIRST_SOURCE..=LAST_SOURCE).filter(|&i| i != S_UT_CHILD)
}

/// The words a test uses: all natively, a sample under Miri.
fn sample<T: Copy>(v: &[T]) -> Vec<T> {
    if cfg!(miri) {
        v.iter().copied().step_by(12).collect()
    } else {
        v.to_vec()
    }
}

/// Copy and Mint of every source with every rights word (and for Mint
/// every data word), at `depth`.
fn copy_and_mint_at(depth: u32) {
    let mut w = World::new(depth);
    let data = sample(&data_words());
    let rights = sample(&RIGHTS_WORDS);
    for s in source_slots() {
        for &r in &rights {
            let words: Vec<Option<u64>> = core::iter::once(None)
                .chain(data.iter().map(|&d| Some(d)))
                .collect();
            for d in words {
                let before = w.k.mem.clone();
                let src = w.slot(s);
                let children = cdt::has_children(&w.k, rs(s));
                let want = copy_oracle(src.cap, src.node, children, r, d);
                let got = match d {
                    None => w.call(label::CNODE_COPY, &[S_DST, 64, s, 64, r], &[rs(S_ROOT)]),
                    Some(d) => w.call(label::CNODE_MINT, &[S_DST, 64, s, 64, r, d], &[rs(S_ROOT)]),
                };
                let what = || format!("slot {s} ({:?}), rights {r:#x}, data {d:x?}", src.cap);
                match want {
                    Err(e) => {
                        assert_eq!(got, Err(e), "{}", what());
                        assert!(
                            w.k.mem == before,
                            "{}: a failed attempt changed memory",
                            what()
                        );
                    }
                    Ok((cap, original)) => {
                        assert_eq!(got, Ok(()), "{}", what());
                        let dst = w.slot(S_DST);
                        assert_eq!(dst.cap, cap, "{}", what());
                        let depth = src.node.depth() + u32::from(src.node.original());
                        assert_eq!(dst.node.original(), original, "{}", what());
                        assert_eq!(dst.node.depth(), depth, "{}", what());
                        assert_eq!(dst.node.low(), depth, "{}", what());
                        assert_eq!(dst.node.prev(), Some(rs(s)), "{}", what());
                        assert_eq!(dst.node.next(), src.node.next(), "{}", what());
                        let now = w.slot(s);
                        assert_eq!(now.node.next(), Some(rs(S_DST)), "{}", what());
                        // A copied untyped takes the watermark; its source
                        // is full.
                        let src_cap = if src.cap.cap_type() == CapType::Untyped {
                            src.cap.with_data(1 << src.cap.size_bits())
                        } else {
                            src.cap
                        };
                        assert_eq!(now.cap, src_cap, "{}", what());
                        w.audit();
                    }
                }
                w.k.mem = before;
                w.k.events.clear();
            }
        }
    }
}

#[test]
fn copy_and_mint_follow_the_abi_tables_type_by_type() {
    copy_and_mint_at(0);
}

#[test]
fn copy_and_mint_follow_the_abi_tables_at_the_depth_limit() {
    copy_and_mint_at(MAX_DERIVATION_DEPTH - 1);
    copy_and_mint_at(MAX_DERIVATION_DEPTH);
}

/// Checks that `cap` moved from `from`, whose slot was `old`, to `to`
/// with `want` applied, keeping its node.
fn assert_moved(w: &World, old: Slot, to: u64, want: Cap, what: &str) {
    let now = w.slot(to);
    assert_eq!(now.cap, want, "{what}");
    assert_eq!(now.cap.rights(), old.cap.rights(), "{what}");
    assert_eq!(now.node.original(), old.node.original(), "{what}");
    assert_eq!(now.node.depth(), old.node.depth(), "{what}");
    assert_eq!(now.node.low(), old.node.low(), "{what}");
}

#[test]
fn mutate_and_each_half_of_rotate_follow_the_abi_tables() {
    let mut w = World::new(0);
    let data = sample(&data_words());
    for s in source_slots() {
        let neutral = if s == S_NEUTRAL {
            S_NEUTRAL2
        } else {
            S_NEUTRAL
        };
        for &d in &data {
            let src = w.slot(s);
            let other = w.slot(neutral);
            let want = mutate_oracle(src.cap, d);
            let what = format!("slot {s} ({:?}), data {d:#x}", src.cap);
            // Mutate, then Rotate with the source as the pivot (its cap
            // goes to the destination with `dest_data`), then as the
            // source (to the pivot with `pivot_data`), then a swap.
            let calls: [(&str, u64, Vec<u64>); 4] = [
                ("mutate", label::CNODE_MUTATE, vec![S_DST, 64, s, 64, d]),
                (
                    "rotate, pivot",
                    label::CNODE_ROTATE,
                    vec![S_DST, 64, d, s, 64, 0, neutral, 64],
                ),
                (
                    "rotate, source",
                    label::CNODE_ROTATE,
                    vec![S_DST, 64, 0, neutral, 64, d, s, 64],
                ),
                (
                    "swap",
                    label::CNODE_ROTATE,
                    vec![s, 64, 0, neutral, 64, d, s, 64],
                ),
            ];
            for (how, lbl, mrs) in calls {
                let before = w.k.mem.clone();
                let got = w.call(lbl, &mrs, &[rs(S_ROOT), rs(S_ROOT)]);
                let what = format!("{what}, {how}");
                match want {
                    Err(e) => {
                        assert_eq!(got, Err(e), "{what}");
                        assert!(w.k.mem == before, "{what}: a failed attempt changed memory");
                    }
                    Ok(cap) => {
                        assert_eq!(got, Ok(()), "{what}");
                        match how {
                            "mutate" => {
                                assert!(w.slot(s).cap.is_null(), "{what}");
                                assert_moved(&w, src, S_DST, cap, &what);
                            }
                            "rotate, pivot" => {
                                assert_moved(&w, src, S_DST, cap, &what);
                                assert_moved(&w, other, s, other.cap, &what);
                                assert!(w.slot(neutral).cap.is_null(), "{what}");
                            }
                            "rotate, source" => {
                                assert_moved(&w, other, S_DST, other.cap, &what);
                                assert_moved(&w, src, neutral, cap, &what);
                                assert!(w.slot(s).cap.is_null(), "{what}");
                            }
                            _ => {
                                assert_moved(&w, src, neutral, cap, &what);
                                assert_moved(&w, other, s, other.cap, &what);
                            }
                        }
                        w.audit();
                    }
                }
                w.k.mem = before;
                w.k.events.clear();
            }
        }
    }
}

/// Attack 10: a plain copy has no children. Its copies are its siblings
/// and a Mint with badge 0 is a plain copy too, so revoking either deletes
/// nothing, and a badge minted from such a copy survives the copy's
/// revoke and deletion, but not the original's revoke.
#[test]
fn plain_copies_have_no_children_whatever_is_derived_from_them() {
    let mut w = World::new(0);
    let all = u64::from(Rights::ALL.0);
    let root = [rs(S_ROOT)];
    // Slot 24 is a plain copy of slot 2; 25 a copy of it, 26 a Mint with
    // badge 0 of it, 27 a badge from 26, 28 a copy of 27.
    w.call(label::CNODE_COPY, &[25, 64, 24, 64, all], &root)
        .unwrap();
    w.call(label::CNODE_MINT, &[26, 64, 24, 64, all, 0], &root)
        .unwrap();
    w.call(label::CNODE_MINT, &[27, 64, 26, 64, all, 0x99], &root)
        .unwrap();
    w.call(label::CNODE_COPY, &[28, 64, 27, 64, all], &root)
        .unwrap();
    // A badge cannot be minted again from the badged copy, or its copy.
    assert_eq!(
        w.call(label::CNODE_MINT, &[29, 64, 28, 64, all, 0x98], &root),
        Err(SyscallError::IllegalOperation)
    );
    for s in [24, 25, 26] {
        assert!(!cdt::has_children(&w.k, rs(s)), "slot {s}");
        assert!(cdt::first_child(&w.k, rs(s)).is_none(), "slot {s}");
    }
    assert!(cdt::has_children(&w.k, rs(27)));
    let full = |w: &World| (24..=28).filter(|&i| !w.slot(i).cap.is_null()).count();
    for s in [24, 25, 26] {
        w.call(label::CNODE_REVOKE, &[s, 64], &root).unwrap();
        assert_eq!(full(&w), 5, "revoking plain copy {s} deleted something");
    }
    w.call(label::CNODE_DELETE, &[26, 64], &root).unwrap();
    assert_eq!(w.slot(27).cap.badge(), 0x99);
    assert!(!w.slot(28).cap.is_null());
    // Revoking the badged original deletes its copy only.
    w.call(label::CNODE_REVOKE, &[27, 64], &root).unwrap();
    assert!(w.slot(28).cap.is_null());
    assert!(!w.slot(27).cap.is_null());
    // The original's revoke reaches every copy, badged or not.
    w.call(label::CNODE_REVOKE, &[2, 64], &root).unwrap();
    for s in [24, 25, 27] {
        assert!(w.slot(s).cap.is_null(), "slot {s} survived the revoke");
    }
    w.audit();
}
