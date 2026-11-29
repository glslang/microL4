//! M10 red team, brief 3 (`docs/redteam/briefs/3-untyped-retype.md`):
//! `Untyped_Retype` and the copies of an untyped, attacked through
//! [`invoke`] in the M4 red team's audited world ([`World::attempt`]
//! checks every slot of fake memory after every call, and that a reset
//! zeroes no live object and an error changes nothing).
//!
//! - [`retype_errors_come_in_the_abi_s_order`]: every argument at its
//!   boundaries (attack 1), from seven untyped, against an oracle written
//!   from `docs/abi.md`'s error table alone; on success, the objects'
//!   addresses, alignment, sizes, rights, device bit and parent.
//! - [`alignment_exact_fills_and_small_resets`]: alignment up, an exact
//!   fill, one object too many, and untyped smaller than a reset chunk
//!   (attack 2).
//! - [`copies_of_an_untyped_never_overlap`]: Copy, Mint, Move, Mutate and
//!   Rotate of an untyped, copies of copies, a copy deleted while its
//!   objects live, and the source revoked (attack 3; IPC transfer copies
//!   through `cnode::copy`, which `ipc::transfer`'s own test
//!   `an_untyped_copy_takes_the_free_space_as_cnode_copy_gives_it` covers).
//! - [`a_reset_stopped_anywhere_then_another_call`]: a reset preempted at
//!   each point, then another call on the half-reset untyped, its parent
//!   or its copy, or the same retype with other arguments, before the
//!   restart (attack 4, the host's side).

use super::*;

/// Root slots of the sweeps' objects.
const S_C16: u64 = 20;
const S_EP: u64 = 21;
const S_U16: u64 = 26;
const S_DEEP: u64 = 27;
const S_BIG: u64 = 28;
const S_U8K: u64 = 29;
/// A root slot that stays empty.
const S_EMPTY: u64 = 30;
/// The 4 KiB of fake memory no boot untyped of [`World::new`] covers.
const SPARE: u64 = 0x1_9000;
/// A 2^47 untyped's base, outside fake memory.
const BIG: u64 = 1 << 48;

/// The world the sweeps start from: a 16-slot CNode, an endpoint, a
/// 16-byte untyped, an untyped at the derivation limit, a 2^47 untyped
/// outside fake memory, and an 8 KiB untyped with no children.
fn sweep_world() -> World {
    let mut w = World::new();
    make(&mut w, S_UT, ObjectType::CNode, 4, S_C16, 1);
    make(&mut w, S_UT, ObjectType::Endpoint, 0, S_EP, 1);
    make(&mut w, S_UT2, ObjectType::Untyped, 4, S_U16, 1);
    cdt::insert_root(
        &mut w.k,
        rs(S_DEEP),
        Cap::untyped(SPARE, 12, false, 1 << 12),
    );
    let mut s = w.k.load(rs(S_DEEP));
    s.node = crate::slot::Node::new(true, MAX_DERIVATION_DEPTH, 0);
    w.k.store(rs(S_DEEP), s);
    cdt::insert_root(&mut w.k, rs(S_BIG), Cap::untyped(BIG, 47, false, 0));
    make(&mut w, S_UT, ObjectType::Untyped, 13, S_U8K, 1);
    w.audit().unwrap();
    w
}

/// log2 of an object's size, from `docs/abi.md`'s "Object types and
/// sizes", for a type and a `size_bits` already found in range.
fn abi_bits(ty: ObjectType, size_bits: u64) -> u32 {
    match ty {
        ObjectType::Untyped => size_bits as u32,
        ObjectType::Tcb => 11,
        ObjectType::Endpoint => 5,
        ObjectType::Notification => 6,
        ObjectType::CNode => size_bits as u32 + 5,
        ObjectType::Frame4K => 12,
        ObjectType::Frame2M => 21,
        ObjectType::PageTable | ObjectType::PageDirectory | ObjectType::Pdpt | ObjectType::Pml4 => {
            13
        }
    }
}

/// What `docs/abi.md`'s `Untyped_Retype` error table, read row by row,
/// says a retype from the untyped in root slot `ut` returns. Written from
/// the table, not from `untyped::retype`. Names are root slots `r(i)` or
/// `SELF`; `extra` is the `root` argument's slot, if any.
fn oracle(w: &World, ut: u64, mrs: &[u64], extra: Option<SlotAddr>) -> Result<(), SyscallError> {
    use SyscallError::*;
    let (Some(root), [ty, size_bits, node_index, node_depth, node_offset, n, ..]) = (extra, mrs)
    else {
        return Err(TruncatedMessage);
    };
    let (size_bits, node_offset, n) = (*size_bits, *node_offset, *n);
    let ty = ObjectType::from_number(*ty).ok_or(InvalidArgument(0))?;
    match ty {
        ObjectType::Untyped if !(4..=47).contains(&size_bits) => {
            return Err(RangeError { min: 4, max: 47 });
        }
        ObjectType::CNode if !(1..=42).contains(&size_bits) => {
            return Err(RangeError { min: 1, max: 42 });
        }
        _ => {}
    }
    if *node_depth > 64 {
        return Err(RangeError { min: 0, max: 64 });
    }
    let root = w.cap(root);
    if root.cap_type() != CapType::CNode {
        return Err(FailedLookup {
            source: false,
            failure: LookupFailure::InvalidRoot,
        });
    }
    let dest = match *node_depth {
        0 => root,
        8 => w.cap(rs(*node_index & 63)),
        d => panic!("the sweeps name root slots only, not depth {d}"),
    };
    if dest.cap_type() != CapType::CNode {
        return Err(FailedLookup {
            source: false,
            failure: LookupFailure::MissingCapability { bits_left: 0 },
        });
    }
    let slots = 1u64 << dest.radix();
    if node_offset >= slots {
        return Err(RangeError {
            min: 0,
            max: slots - 1,
        });
    }
    if n == 0 || n > 256 {
        return Err(RangeError { min: 1, max: 256 });
    }
    if n > slots - node_offset {
        return Err(RangeError {
            min: 1,
            max: slots - node_offset,
        });
    }
    if (0..n).any(|i| {
        !w.cap(sa(dest.object() + (node_offset + i) * SLOT_SIZE))
            .is_null()
    }) {
        return Err(DeleteFirst);
    }
    let u = w.cap(rs(ut));
    let children = !w.run_of(rs(ut)).is_empty();
    let free = (1u64 << u.size_bits()) - if children { u.watermark() } else { 0 };
    if free >> abi_bits(ty, size_bits) < n {
        return Err(NotEnoughMemory(free));
    }
    if u.is_device()
        && !matches!(
            ty,
            ObjectType::Untyped | ObjectType::Frame4K | ObjectType::Frame2M
        )
    {
        return Err(InvalidArgument(0));
    }
    let node = w.k.load(rs(ut)).node;
    if node.original() && node.depth() >= MAX_DERIVATION_DEPTH {
        return Err(IllegalOperation);
    }
    Ok(())
}

/// After a retype that succeeded from `before`'s untyped in root slot
/// `ut`: the watermark, and each object where `docs/design.md`'s steps put
/// it, aligned to its size, with full rights, the untyped's device bit and
/// the untyped as its parent.
fn check_made(before: &World, w: &World, ut: u64, mrs: &[u64]) {
    let ty = ObjectType::from_number(mrs[0]).unwrap();
    let bits = abi_bits(ty, mrs[1]);
    let u = before.cap(rs(ut));
    let start = if before.run_of(rs(ut)).is_empty() {
        0
    } else {
        u.watermark()
    };
    let aligned = start.div_ceil(1 << bits) << bits;
    let n = mrs[5];
    assert_eq!(w.cap(rs(ut)).watermark(), aligned + (n << bits), "{mrs:x?}");
    let dest = if mrs[3] == 0 {
        root_cap()
    } else {
        w.cap(rs(mrs[2] & 63))
    };
    for i in 0..n {
        let at = sa(dest.object() + (mrs[4] + i) * SLOT_SIZE);
        let c = w.cap(at);
        let paddr = u.object() + aligned + (i << bits);
        assert_eq!(c.cap_type(), ty.cap_type(), "{mrs:x?}");
        assert_eq!(c.object(), paddr, "{mrs:x?} object {i}");
        assert!(paddr.is_multiple_of(1 << bits), "{c:?} is not aligned");
        assert!(paddr + (1 << bits) <= u.object() + (1 << u.size_bits()));
        assert_eq!(c.rights(), ty.full_rights());
        match ty {
            ObjectType::Untyped => {
                assert_eq!((c.size_bits(), c.watermark()), (bits, 0));
                assert_eq!(c.is_device(), u.is_device());
            }
            ObjectType::CNode => assert_eq!(c.radix() as u64, mrs[1]),
            ObjectType::Frame4K | ObjectType::Frame2M => {
                assert_eq!(c.is_device(), u.is_device());
            }
            _ => assert!(!c.is_device()),
        }
        assert_eq!(cdt::parent(&w.k, at), Some(rs(ut)), "{c:?}'s parent");
    }
}

/// One sweep case: the call, the oracle's verdict, and the objects.
fn sweep_case(start: &World, ut: u64, mrs: &[u64], extra: Option<SlotAddr>) {
    let want = oracle(start, ut, mrs, extra);
    let ty = ObjectType::from_number(mrs[0]);
    // init_object writes into most new objects: not outside fake memory.
    if ut == S_BIG && want.is_ok() && !matches!(ty, Some(ObjectType::Untyped | ObjectType::CNode)) {
        return;
    }
    let mut w = start.clone();
    let extra: Vec<SlotAddr> = extra.into_iter().collect();
    let got = w.attempt(rs(ut), RETYPE, mrs, &extra, None);
    assert_eq!(
        got.map(|_| ()),
        want.map_err(InvokeError::Error),
        "retype from root slot {ut} {mrs:x?} with root {extra:x?}"
    );
    if want.is_ok() {
        check_made(start, &w, ut, mrs);
    }
}

/// The untyped the sweeps retype from: with children (32 KiB and 4 KiB),
/// 16 bytes, device, at the derivation limit, 2^47 bytes and 8 KiB with
/// none.
const SWEEP_UNTYPED: [u64; 7] = [S_UT, S_UT2, S_U16, S_DEV, S_DEEP, S_BIG, S_U8K];

/// Attack 1: every `type` and `size_bits` boundary from every untyped,
/// then `node_offset` and `num_objects` at both ends of two destination
/// CNodes and where their sum wraps, and each destination error, each
/// against the oracle. Nothing changes on an error (`World::attempt`).
#[test]
#[cfg_attr(
    miri,
    ignore = "audits all fake memory after every call; l4core has no unsafe"
)]
fn retype_errors_come_in_the_abi_s_order() {
    let start = sweep_world();
    let root = Some(rs(S_ROOT));
    let types = [0u64, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 64, u64::MAX];
    let sizes = [
        0u64,
        1,
        3,
        4,
        5,
        11,
        12,
        13,
        21,
        41,
        42,
        43,
        47,
        48,
        63,
        64,
        u64::MAX,
    ];
    for &ut in &SWEEP_UNTYPED {
        for &ty in &types {
            for &bits in &sizes {
                sweep_case(&start, ut, &rt_raw(ty, bits, SELF, 40, 1), root);
            }
        }
    }
    // node_offset and num_objects, into the 64-slot root and the 16-slot
    // CNode, for one fixed-size type, an Untyped and a CNode.
    let shapes = [
        (ObjectType::Endpoint as u64, 0u64),
        (ObjectType::Untyped as u64, 4),
        (ObjectType::CNode as u64, 1),
        (ObjectType::Frame4K as u64, 0),
        (ObjectType::Tcb as u64, 0),
    ];
    let counts = [0u64, 1, 2, 15, 16, 17, 255, 256, 257, u64::MAX];
    for &ut in &SWEEP_UNTYPED {
        for &(ty, bits) in &shapes {
            for (node, slots) in [(SELF, 64u64), (r(S_C16), 16)] {
                let offsets = [
                    0,
                    1,
                    slots - 2,
                    slots - 1,
                    slots,
                    1 << 63,
                    u64::MAX - 1,
                    u64::MAX,
                ];
                for &offset in &offsets {
                    for &n in &counts {
                        sweep_case(&start, ut, &rt_raw(ty, bits, node, offset, n), root);
                    }
                }
            }
            // An occupied slot; destinations that are not CNodes; a depth
            // past 64; a root that is not a CNode; too few registers or no
            // root.
            let ep = rt_raw(ty, bits, SELF, S_EP, 1);
            let ep3 = rt_raw(ty, bits, SELF, S_EP - 1, 3);
            let good = rt_raw(ty, bits, SELF, 40, 1);
            let mut more = vec![(ep, root), (ep3, root)];
            for node in [r(S_EP), r(S_EMPTY), (r(S_C16).0, 65), (0, u64::MAX)] {
                more.push((rt_raw(ty, bits, node, 0, 1), root));
            }
            more.push((good.clone(), Some(rs(S_EP))));
            more.push((good[..5].to_vec(), root));
            more.push((good, None));
            for (mrs, extra) in more {
                sweep_case(&start, ut, &mrs, extra);
            }
        }
    }
}

/// A call through the root CNode's capability, as [`World::root_call`]
/// makes it, but audited as [`World::attempt`] audits.
fn audited(w: &mut World, label: u64, mrs: &[u64]) -> Result<Reply, InvokeError> {
    w.attempt(rs(S_ROOT), label, mrs, &[rs(S_ROOT), rs(S_ROOT)], None)
}

/// `Untyped_Retype` registers with a raw type word.
fn rt_raw(ty: u64, size_bits: u64, node: (u64, u64), offset: u64, n: u64) -> Vec<u64> {
    vec![ty, size_bits, node.0, node.1, offset, n]
}

/// The zeroing events of the last attempt, in order.
fn zeroes(w: &World) -> Vec<(u64, u64)> {
    w.k.events
        .iter()
        .filter_map(|e| match *e {
            Event::Zero { paddr, len } => Some((paddr, len)),
            _ => None,
        })
        .collect()
}

/// Attack 2: a small object then a large one aligns up; a retype that
/// fills the untyped exactly, then one object more; a request one byte
/// short of fitting; and untyped smaller than the 4 KiB reset chunk,
/// which reset in one step with no preemption point, while one of 32 KiB
/// resets top down in eight chunks with seven.
#[test]
#[cfg_attr(
    miri,
    ignore = "audits all fake memory after every call; l4core has no unsafe"
)]
fn alignment_exact_fills_and_small_resets() {
    let mut w = sweep_world();
    let u8k = rs(S_U8K);
    let base = w.cap(u8k).object();
    // 32 bytes, then a 4 KiB frame at 4 KiB, then the untyped is full.
    make(&mut w, S_U8K, ObjectType::Endpoint, 0, 40, 1);
    assert_eq!(w.cap(u8k).watermark(), 32);
    make(&mut w, S_U8K, ObjectType::Frame4K, 0, 41, 1);
    assert_eq!(w.cap(rs(41)).object(), base + 4096);
    assert_eq!(w.cap(u8k).watermark(), 8192);
    let ep = rt(ObjectType::Endpoint, 0, SELF, 42, 1);
    assert_eq!(
        w.attempt(u8k, RETYPE, &ep, &[rs(S_ROOT)], None),
        Err(SyscallError::NotEnoughMemory(0).into())
    );
    // Free them: 8 KiB of 32-byte endpoints, 256 of them, fill it exactly
    // after its reset, and nothing more fits.
    for i in [40, 41] {
        audited(&mut w, DELETE, &[r(i).0, 8]).unwrap();
    }
    let mut big = World::new();
    make(&mut big, S_UT, ObjectType::CNode, 8, 20, 1);
    make(&mut big, S_UT, ObjectType::Untyped, 13, 21, 1);
    let fill = rt(ObjectType::Endpoint, 0, r(20), 0, 256);
    assert_eq!(
        big.attempt(rs(21), RETYPE, &fill, &[rs(S_ROOT)], None),
        Ok(Reply::EMPTY)
    );
    assert_eq!(big.cap(rs(21)).watermark(), 8192);
    let c = big.cap(rs(20));
    let last = big.cap(sa(c.object() + 255 * SLOT_SIZE));
    assert_eq!(last.object() + 32, big.cap(rs(21)).object() + 8192);
    assert_eq!(
        big.attempt(rs(21), RETYPE, &ep, &[rs(S_ROOT)], None),
        Err(SyscallError::NotEnoughMemory(0).into())
    );
    // An 8 KiB untyped in 8 KiB holding one endpoint: 8160 bytes free,
    // one alignment step short.
    let ut13 = rt(ObjectType::Untyped, 13, SELF, 42, 1);
    make(&mut w, S_U8K, ObjectType::Endpoint, 0, 40, 1);
    assert_eq!(
        w.attempt(u8k, RETYPE, &ut13, &[rs(S_ROOT)], None),
        Err(SyscallError::NotEnoughMemory(8192 - 32).into())
    );
    // From its parent, which has children: aligned up past the 8 KiB.
    assert_eq!(
        w.attempt(rs(S_UT), RETYPE, &ut13, &[rs(S_ROOT)], None),
        Ok(Reply::EMPTY)
    );
    assert_eq!(w.cap(rs(42)).object(), w.cap(u8k).object() + 8192);

    // The 16-byte untyped: one 16-byte untyped, deleted, then again: the
    // reset clears its 16 bytes in one step and passes no preemption
    // point, even when told to preempt at the first.
    let u16 = rs(S_U16);
    make(&mut w, S_U16, ObjectType::Untyped, 4, 43, 1);
    let child = w.cap(rs(43));
    assert_eq!(
        (child.object(), child.size_bits()),
        (w.cap(u16).object(), 4)
    );
    audited(&mut w, DELETE, &[r(43).0, 8]).unwrap();
    let ut4 = rt(ObjectType::Untyped, 4, SELF, 43, 1);
    let points = w.k.preempt_points;
    assert_eq!(
        w.attempt(u16, RETYPE, &ut4, &[rs(S_ROOT)], Some(0)),
        Ok(Reply::EMPTY)
    );
    assert_eq!(zeroes(&w), [(w.cap(u16).object(), 16)]);
    assert_eq!(w.k.preempt_points, points);
    // Nothing else fits in 16 bytes: a 32-byte endpoint, a second one.
    for mrs in [
        rt(ObjectType::Endpoint, 0, SELF, 44, 1),
        rt(ObjectType::Untyped, 4, SELF, 45, 1),
    ] {
        let res = w.attempt(u16, RETYPE, &mrs, &[rs(S_ROOT)], None);
        assert_eq!(res, Err(SyscallError::NotEnoughMemory(0).into()));
    }

    // A 2 KiB TCB's memory, dirty: one zeroing of 2 KiB, no point.
    let mut t = World::new();
    make(&mut t, S_UT2, ObjectType::Untyped, 11, 20, 1);
    make(&mut t, 20, ObjectType::Tcb, 0, 21, 1);
    audited(&mut t, DELETE, &[r(21).0, 8]).unwrap();
    let points = t.k.preempt_points;
    make(&mut t, 20, ObjectType::Endpoint, 0, 21, 1);
    assert_eq!(zeroes(&t), [(t.cap(rs(20)).object(), 2048)]);
    assert_eq!(t.k.preempt_points, points);

    // 32 KiB, dirty everywhere: eight chunks from the top, seven points.
    let mut t = World::new();
    make(&mut t, S_UT, ObjectType::Frame4K, 0, 20, 8);
    let ut = t.cap(rs(S_UT)).object();
    audited(&mut t, REVOKE, &[r(S_UT).0, 8]).unwrap();
    let points = t.k.preempt_points;
    make(&mut t, S_UT, ObjectType::Endpoint, 0, 20, 1);
    let want: Vec<(u64, u64)> = (0..8).rev().map(|i| (ut + i * 4096, 4096)).collect();
    assert_eq!(zeroes(&t), want);
    assert_eq!(t.k.preempt_points - points, 7);
}

/// Attack 3: an untyped's copies. A copy needs no children and takes the
/// source's watermark, the source going full; only the copy allocates; a
/// moved copy carries its watermark; Mint ignores its data; Mutate and
/// Rotate keep the watermark whatever data they carry; a copy deleted
/// while its objects live hands them to the source, whose watermark
/// covers them; deleting a copy in the middle of a chain of copies hands
/// the rest to the one above; and a revoke of the source clears it all.
/// The audit checks after every step that live objects are disjoint and
/// each is a descendant of every untyped covering it.
#[test]
#[cfg_attr(
    miri,
    ignore = "audits all fake memory after every call; l4core has no unsafe"
)]
fn copies_of_an_untyped_never_overlap() {
    let mut w = World::new();
    let ut = rs(S_UT);
    let size = 1u64 << UT_BITS;
    let copy = |w: &mut World, to: u64, from: u64| audited(w, COPY, &[r(to).0, 8, r(from).0, 8, 0]);
    let full = |w: &World, s: u64| w.cap(rs(s)).watermark() == 1 << w.cap(rs(s)).size_bits();
    // With a child, no copy, by Copy or by Mint.
    make(&mut w, S_UT, ObjectType::Endpoint, 0, 20, 1);
    assert_eq!(
        copy(&mut w, 21, S_UT),
        Err(SyscallError::RevokeFirst.into())
    );
    let mint = [r(21).0, 8, r(S_UT).0, 8, 0xF, 0x1234];
    assert_eq!(
        audited(&mut w, MINT, &mint),
        Err(SyscallError::RevokeFirst.into())
    );
    audited(&mut w, DELETE, &[r(20).0, 8]).unwrap();
    // Without: the copy keeps the watermark (32), the source goes full,
    // and only the copy allocates, from 0 after its reset.
    assert_eq!(w.cap(ut).watermark(), 32);
    copy(&mut w, 21, S_UT).unwrap();
    assert_eq!(w.cap(rs(21)).watermark(), 32);
    assert!(full(&w, S_UT));
    let ep = |slot| rt(ObjectType::Endpoint, 0, SELF, slot, 1);
    assert_eq!(
        w.attempt(ut, RETYPE, &ep(22), &[rs(S_ROOT)], None),
        Err(SyscallError::NotEnoughMemory(0).into())
    );
    make(&mut w, 21, ObjectType::Notification, 0, 22, 2);
    assert_eq!(w.cap(rs(22)).object(), w.cap(ut).object());
    // A copy of the source or of the copy now needs a revoke first.
    assert_eq!(
        copy(&mut w, 28, S_UT),
        Err(SyscallError::RevokeFirst.into())
    );
    assert_eq!(copy(&mut w, 28, 21), Err(SyscallError::RevokeFirst.into()));
    // Move the copy: it carries its watermark and goes on above it.
    audited(&mut w, MOVE, &[r(24).0, 8, r(21).0, 8]).unwrap();
    assert_eq!(w.cap(rs(24)).watermark(), 128);
    make(&mut w, 24, ObjectType::Tcb, 0, 25, 1);
    assert_eq!(w.cap(rs(25)).object(), w.cap(ut).object() + 2048);
    // Mutate and Rotate with data: the watermark stays.
    audited(&mut w, MUTATE, &[r(21).0, 8, r(24).0, 8, 0xFFFF_FFFF]).unwrap();
    assert_eq!(w.cap(rs(21)).watermark(), 4096);
    audited(
        &mut w,
        ROTATE,
        &[r(26).0, 8, 0, r(S_UT).0, 8, u64::MAX, r(21).0, 8],
    )
    .unwrap();
    assert_eq!(w.cap(rs(S_UT)).watermark(), 4096);
    assert_eq!(w.cap(rs(26)).watermark(), size);
    let (src, cp) = (26u64, S_UT);
    // Delete the copy while its objects live: they pass to the source,
    // which is full, so nothing is made over them.
    audited(&mut w, DELETE, &[r(cp).0, 8]).unwrap();
    assert!(cdt::has_children(&w.k, rs(src)));
    assert_eq!(
        w.attempt(rs(src), RETYPE, &ep(27), &[rs(S_ROOT)], None),
        Err(SyscallError::NotEnoughMemory(0).into())
    );
    // Revoke the source: everything goes, and its next retype resets all.
    audited(&mut w, REVOKE, &[r(src).0, 8]).unwrap();
    assert!(!cdt::has_children(&w.k, rs(src)));
    make(&mut w, src, ObjectType::Endpoint, 0, 27, 1);
    assert_eq!(zeroes(&w).iter().map(|z| z.1).sum::<u64>(), size);
    audited(&mut w, DELETE, &[r(27).0, 8]).unwrap();

    // Mint ignores the data word: a copy with the source's watermark, an
    // original that may have children.
    audited(&mut w, MINT, &[r(30).0, 8, r(src).0, 8, 0xF, u64::MAX]).unwrap();
    assert_eq!(w.cap(rs(30)).watermark(), 32);
    assert!(w.k.load(rs(30)).node.original());
    assert!(full(&w, src));
    // A chain of copies: 30, its copy 31, 31's copy 32. Only 32 allocates.
    copy(&mut w, 31, 30).unwrap();
    copy(&mut w, 32, 31).unwrap();
    assert!(full(&w, 30) && full(&w, 31));
    assert_eq!(w.cap(rs(32)).watermark(), 32);
    make(&mut w, 32, ObjectType::CNode, 3, 33, 1);
    make(&mut w, 32, ObjectType::Untyped, 12, 34, 1);
    make(&mut w, 34, ObjectType::Frame4K, 0, 35, 1);
    for s in [30, 31] {
        assert_eq!(
            w.attempt(rs(s), RETYPE, &ep(36), &[rs(S_ROOT)], None),
            Err(SyscallError::NotEnoughMemory(0).into())
        );
    }
    // Delete the middle copy: 32 and its objects pass to 30, still full.
    audited(&mut w, DELETE, &[r(31).0, 8]).unwrap();
    assert_eq!(cdt::parent(&w.k, rs(32)), Some(rs(30)));
    assert_eq!(
        w.attempt(rs(30), RETYPE, &ep(36), &[rs(S_ROOT)], None),
        Err(SyscallError::NotEnoughMemory(0).into())
    );
    // Delete 32 while its CNode and sub-untyped live: they pass to 30.
    audited(&mut w, DELETE, &[r(32).0, 8]).unwrap();
    assert_eq!(cdt::parent(&w.k, rs(33)), Some(rs(30)));
    assert_eq!(cdt::parent(&w.k, rs(34)), Some(rs(30)));
    // The sub-untyped, which has a child, cannot be copied; its frame
    // gone, it can, and its copy allocates where the frame was.
    assert_eq!(copy(&mut w, 37, 34), Err(SyscallError::RevokeFirst.into()));
    audited(&mut w, DELETE, &[r(35).0, 8]).unwrap();
    copy(&mut w, 37, 34).unwrap();
    make(&mut w, 37, ObjectType::Frame4K, 0, 35, 1);
    assert_eq!(w.cap(rs(35)).object(), w.cap(rs(34)).object());
    // Revoke the top: nothing is left in the region, and it retypes whole.
    audited(&mut w, REVOKE, &[r(30).0, 8]).unwrap();
    for s in [33, 34, 35, 37] {
        assert!(w.cap(rs(s)).is_null(), "slot {s} survived the revoke");
    }
    make(&mut w, 30, ObjectType::Untyped, u64::from(UT_BITS), 38, 1);
}

/// Attack 4 on the host: a 16 KiB untyped, dirty, whose next retype
/// resets it in four chunks, is preempted at each of its three points;
/// then, before the restart, one of: Move, Copy (then a retype from the
/// copy, itself preempted), Mint, Revoke and Delete of the untyped; a
/// retype of another type into it; the same call with each argument
/// changed (type, size, destination, offset, count, one too many); a
/// revoke of its parent; a retype from its parent. Then the original call
/// restarts, wherever the untyped went. The audit checks every step; a
/// reset never zeroes a live object and every object made lies in
/// memory that was zeroed.
#[test]
#[cfg_attr(
    miri,
    ignore = "audits all fake memory after every call; l4core has no unsafe"
)]
fn a_reset_stopped_anywhere_then_another_call() {
    let mut start = World::new();
    make(&mut start, S_UT, ObjectType::CNode, 3, 19, 1);
    make(&mut start, S_UT, ObjectType::Untyped, 14, 20, 1);
    make(&mut start, 20, ObjectType::Frame4K, 0, 21, 4);
    start.root_call(REVOKE, &[r(20).0, 8]).unwrap();
    let u = rs(20);
    let base = start.cap(u).object();
    assert_eq!(start.cap(u).watermark(), 16384);
    let orig = rt(ObjectType::Endpoint, 0, SELF, 30, 1);
    let mut points = 0;
    loop {
        let mut w = start.clone();
        let res = w.attempt(u, RETYPE, &orig, &[rs(S_ROOT)], Some(points));
        if res != Err(InvokeError::Preempted) {
            assert_eq!(res, Ok(Reply::EMPTY));
            break;
        }
        let low = w.cap(u).watermark();
        assert_eq!(low, 16384 - 4096 * (points + 1));
        assert!(w.k.mem.is_zero(base + low, 16384 - low));
        let c19 = w.cap(rs(19));
        let in19 = |j| through(r(19), c19, j).unwrap();
        type Step = (SlotAddr, u64, Vec<u64>);
        let follow: Vec<Vec<Step>> = vec![
            vec![(rs(S_ROOT), MOVE, vec![r(40).0, 8, r(20).0, 8])],
            vec![
                (rs(S_ROOT), COPY, vec![r(41).0, 8, r(20).0, 8, 0]),
                (rs(41), RETYPE, rt(ObjectType::Tcb, 0, SELF, 42, 2)),
            ],
            vec![
                (rs(S_ROOT), MINT, vec![r(41).0, 8, r(20).0, 8, 0xF, 1 << 63]),
                (rs(41), RETYPE, rt(ObjectType::Untyped, 14, SELF, 42, 1)),
            ],
            vec![(rs(S_ROOT), REVOKE, vec![r(20).0, 8])],
            vec![(rs(S_ROOT), DELETE, vec![r(20).0, 8])],
            vec![(u, RETYPE, rt(ObjectType::CNode, 4, SELF, 43, 1))],
            vec![(u, RETYPE, rt(ObjectType::Frame4K, 0, SELF, 44, 4))],
            vec![(u, RETYPE, rt(ObjectType::Untyped, 14, SELF, 45, 1))],
            vec![(u, RETYPE, rt(ObjectType::Notification, 0, SELF, 30, 1))],
            vec![(u, RETYPE, rt(ObjectType::Untyped, 13, SELF, 30, 2))],
            vec![(u, RETYPE, rt(ObjectType::Endpoint, 0, in19(0), 0, 1))],
            vec![(u, RETYPE, rt(ObjectType::Endpoint, 0, SELF, 46, 1))],
            vec![(u, RETYPE, rt(ObjectType::Pml4, 0, SELF, 46, 2))],
            vec![(u, RETYPE, rt(ObjectType::Frame4K, 0, SELF, 46, 5))],
            vec![(rs(S_ROOT), REVOKE, vec![r(S_UT).0, 8])],
            vec![(rs(S_UT), RETYPE, rt(ObjectType::Untyped, 14, SELF, 47, 1))],
            vec![(rs(S_ROOT), COPY, vec![r(41).0, 8, r(S_UT).0, 8, 0])],
        ];
        for steps in &follow {
            for every in [0, 1, u64::MAX] {
                let mut t = w.clone();
                for (invoked, label, mrs) in steps {
                    let _ = run(&mut t, every, *invoked, *label, mrs, &[rs(S_ROOT)]);
                }
                // Restart the original wherever the untyped is now.
                let at = [20u64, 40]
                    .into_iter()
                    .find(|&i| t.cap(rs(i)).cap_type() == CapType::Untyped)
                    .map_or(u, rs);
                let before = t.clone();
                let (res, _) = run(&mut t, every, at, RETYPE, &orig, &[rs(S_ROOT)]);
                let ep = t.cap(rs(30));
                if res.is_ok() {
                    // A new endpoint: zero but for what init_object
                    // wrote, its first word.
                    assert_eq!(ep.cap_type(), CapType::Endpoint);
                    assert!(t.k.mem.is_zero(ep.object() + 8, 24));
                } else {
                    assert_eq!(t.cap(rs(30)), before.cap(rs(30)));
                }
                // Revoke everything the run made; the region retypes whole.
                let (res, _) = run(&mut t, every, rs(S_ROOT), REVOKE, &[r(S_UT).0, 8], &[]);
                assert_eq!(res, Ok(Reply::EMPTY));
                make(&mut t, S_UT, ObjectType::Untyped, u64::from(UT_BITS), 50, 1);
            }
        }
        points += 1;
    }
    assert_eq!(points, 3, "a 16 KiB reset has three preemption points");
}
