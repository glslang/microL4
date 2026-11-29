//! M10 red team, brief 8 (`docs/redteam/briefs/8-hyperv.md`): the
//! Hypervisor capability and the hypercall input, attacked through system
//! calls as threads make them, in the world of `crate::ipc`'s tests, and
//! the SynIC frames offered as IPC buffers.
//!
//! - **A3, I7:** every invocation of every kind of Hypervisor capability
//!   (unrestricted; restricted with each of `post` and `signal`, on
//!   connections 0, `c` and `2^24 - 1`) against an oracle written from
//!   `docs/abi.md`'s tables, on its own connection, its neighbours and
//!   connections whose low 24 bits are its own; Mint chains that try to
//!   widen, Mutate and Rotate with data, IPC transfer, and a revoke of a
//!   narrowed original after random copies, Mints, Moves and transfers
//!   from it.
//! - **M21:** `PostMessage` and `SignalEvent` at every argument edge, and
//!   the input block of a short post after a long one, compared byte for
//!   byte with a block built from the abi's layout: nothing of an earlier
//!   post, of the registers past `payload_size` or of the buffer past the
//!   message reaches the hypervisor.
//! - **M18:** the SynIC frames, and copies of them made by every path, as
//!   `TCB_SetIPCBuffer`'s and `TCB_Configure`'s frame.

use std::vec::Vec;

use super::invocation::{HypervisorCap, MINT_POST, MINT_SIGNAL, hypervisor_cap, label};
use super::{BLOCK_WORDS, POST_MESSAGE_INPUT, SIGNAL_EVENT_INPUT, post_message_block};
use crate::cap::TCB_SLOT_IPC_BUFFER;
use crate::cap::{CapType, Rights};
use crate::cdt;
use crate::error::SyscallError;
use crate::invoke::label as cnode_label;
use crate::ipc::tests::*;
use crate::ipc::{MessageInfo, word};
use crate::slot::{SlotAddr, SlotMemory};
use crate::tcb::Tcbs;
use crate::tcb::label as tcb_label;
use crate::testing::Hypercall;

const ILLEGAL: SyscallError = SyscallError::IllegalOperation;
const TRUNCATED: SyscallError = SyscallError::TruncatedMessage;
const ARG0: SyscallError = SyscallError::InvalidArgument(0);
const ARG1: SyscallError = SyscallError::InvalidArgument(1);
const ARG2: SyscallError = SyscallError::InvalidArgument(2);

/// The boot capability's slot, in a world of its own.
const S_HV: u64 = S_FREE;
/// The connection the restricted capabilities name.
const C: u64 = 0x2_0011;

fn world() -> World {
    let mut w = World::new();
    cdt::insert_root(&mut w.k, rs(S_HV), hypervisor_cap());
    w.k.dev.vp_index = 3;
    w
}

/// Root slot `i` of the world, or slot `i - 32` of its second CNode: the
/// slots a test may fill, by one number.
fn slot(i: u64) -> SlotAddr {
    if i < 32 {
        rs(i)
    } else {
        sa(CNODE2).offset(i - 32)
    }
}

/// The CNode capability and the index and depth that name [`slot`] `i`
/// from thread A's CSpace: the root CNode with depth 64, or the second
/// CNode, invoked directly, with its radix.
fn name(i: u64) -> (u64, u64, u64) {
    if i < 32 {
        (S_ROOT, i, 64)
    } else {
        (S_CNODE2, i - 32, 4)
    }
}

/// Free slots a test may use: the root's past [`S_HV`] and all of the
/// second CNode's but 0.
fn free_slots() -> Vec<u64> {
    (S_HV + 1..32).chain(33..48).collect()
}

/// What thread A got back: the label (0 for success) and the words.
fn reply(w: &World) -> (u64, Vec<u64>) {
    let m = MessageInfo::from_word(w.regs(A).rsi);
    (
        m.label(),
        (0..m.length() as usize).map(|i| w.mr(A, i)).collect(),
    )
}

fn error(e: SyscallError) -> (u64, Vec<u64>) {
    let (words, n) = e.detail();
    (e.code(), words[..n].to_vec())
}

fn ok(words: &[u64]) -> (u64, Vec<u64>) {
    (0, words.to_vec())
}

/// Thread A calls `l` on `cptr` with `mrs`, MR4 and up in its buffer,
/// naming `caps`.
fn call_caps(w: &mut World, cptr: u64, l: u64, mrs: &[u64], caps: &[u64]) -> (u64, Vec<u64>) {
    let mut regs = [0; 4];
    for (i, &m) in mrs.iter().enumerate() {
        match regs.get_mut(i) {
            Some(r) => *r = m,
            None => w.set_buf(A, word::MSG + i, m),
        }
    }
    for (i, &c) in caps.iter().enumerate() {
        w.set_buf(A, word::CAPS_OR_BADGES + i, c);
    }
    let rsi = MessageInfo::new(l, 0, caps.len() as u64, mrs.len() as u64).word();
    w.syscall(A, 1, cptr, rsi, Some(regs));
    reply(w)
}

fn call(w: &mut World, cptr: u64, l: u64, mrs: &[u64]) -> (u64, Vec<u64>) {
    call_caps(w, cptr, l, mrs, &[])
}

/// `CNode_Mint` of slot `src` into slot `dst` with all rights and `data`.
fn mint(w: &mut World, dst: u64, src: u64, data: u64) -> (u64, Vec<u64>) {
    let (cnode, di, dd) = name(dst);
    let (_, si, sd) = name(src);
    let src_root = name(src).0;
    call_caps(
        w,
        cnode,
        cnode_label::CNODE_MINT,
        &[di, dd, si, sd, 0xF, data],
        &[src_root],
    )
}

/// `CNode_Copy` of slot `src` into slot `dst`.
fn copy(w: &mut World, dst: u64, src: u64) -> (u64, Vec<u64>) {
    let (cnode, di, dd) = name(dst);
    let (src_root, si, sd) = name(src);
    call_caps(
        w,
        cnode,
        cnode_label::CNODE_COPY,
        &[di, dd, si, sd, 0xF],
        &[src_root],
    )
}

/// `CNode_Move` of slot `src` into slot `dst`.
fn move_cap(w: &mut World, dst: u64, src: u64) -> (u64, Vec<u64>) {
    let (cnode, di, dd) = name(dst);
    let (src_root, si, sd) = name(src);
    call_caps(
        w,
        cnode,
        cnode_label::CNODE_MOVE,
        &[di, dd, si, sd],
        &[src_root],
    )
}

/// `CNode_Mutate` of slot `src` into slot `dst` with `data`.
fn mutate(w: &mut World, dst: u64, src: u64, data: u64) -> (u64, Vec<u64>) {
    let (cnode, di, dd) = name(dst);
    let (src_root, si, sd) = name(src);
    call_caps(
        w,
        cnode,
        cnode_label::CNODE_MUTATE,
        &[di, dd, si, sd, data],
        &[src_root],
    )
}

/// `CNode_Revoke` of root slot `i`.
fn revoke(w: &mut World, i: u64) -> (u64, Vec<u64>) {
    let (cnode, idx, depth) = name(i);
    call(w, cnode, cnode_label::CNODE_REVOKE, &[idx, depth])
}

fn hv(w: &World, i: u64) -> Option<HypervisorCap> {
    HypervisorCap::from_cap(&w.cap(slot(i)))
}

fn restricted(connection: u32, post: bool, signal: bool) -> HypervisorCap {
    HypervisorCap::Restricted {
        connection,
        post,
        signal,
    }
}

/// The Mint data word that narrows to `cap`'s fields (`docs/abi.md`, "Mint
/// data word"), written from the table, not from `invocation.rs`.
fn data_of(cap: HypervisorCap) -> u64 {
    match cap {
        HypervisorCap::Unrestricted => 0,
        HypervisorCap::Restricted {
            connection,
            post,
            signal,
        } => u64::from(connection) | u64::from(post) << 24 | u64::from(signal) << 25,
    }
}

// ---------------------------------------------------------------------------
// The oracle: docs/abi.md, "Hypervisor", row by row
// ---------------------------------------------------------------------------

/// The 256-byte input block of a post, built a byte at a time from
/// `HvCallPostMessage.md`'s layout and the abi's register rule: payload
/// byte `i` is byte `i mod 8` of MR`3 + i / 8`, bytes past `size` 0.
fn block_oracle(connection: u32, ty: u32, size: usize, payload: &[u64]) -> [u64; BLOCK_WORDS] {
    let mut b = [0u8; 256];
    b[0..4].copy_from_slice(&connection.to_le_bytes());
    // Bytes 4 to 7 are reserved and 0.
    b[8..12].copy_from_slice(&ty.to_le_bytes());
    b[12..16].copy_from_slice(&(size as u32).to_le_bytes());
    for i in 0..size {
        b[16 + i] = payload[i / 8].to_le_bytes()[i % 8];
    }
    let mut w = [0u64; BLOCK_WORDS];
    for (i, w) in w.iter_mut().enumerate() {
        *w = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
    }
    w
}

/// May `cap` use `connection` with the right `post` (else `signal`)?
fn allowed(cap: HypervisorCap, connection: u64, post: bool) -> bool {
    match cap {
        HypervisorCap::Unrestricted => true,
        HypervisorCap::Restricted {
            connection: own,
            post: p,
            signal: s,
        } => u64::from(own) == connection && if post { p } else { s },
    }
}

/// What a call of `l` with `mrs` on `cap` must do: its error, or the
/// result words and the hypercall made (`status` is what the hypervisor
/// answers, `vp` the VP index).
fn oracle(
    cap: HypervisorCap,
    l: u64,
    mrs: &[u64],
    status: u16,
    vp: u64,
) -> Result<(Vec<u64>, Option<Hypercall>), SyscallError> {
    let restricted = cap != HypervisorCap::Unrestricted;
    match l {
        0x80 => {
            if mrs.len() < 3 {
                return Err(TRUNCATED);
            }
            let (conn, ty, size) = (mrs[0], mrs[1], mrs[2]);
            if conn >= 1 << 24 {
                return Err(ARG0);
            }
            if ty == 0 || ty >= 1 << 31 {
                return Err(ARG1);
            }
            if size > 240 {
                return Err(ARG2);
            }
            let words = (size as usize).div_ceil(8);
            if mrs.len() < 3 + words {
                return Err(TRUNCATED);
            }
            if !allowed(cap, conn, true) {
                return Err(ILLEGAL);
            }
            let block = block_oracle(conn as u32, ty as u32, size as usize, &mrs[3..]);
            Ok((
                std::vec![u64::from(status)],
                Some(Hypercall::Post {
                    input: 0x005C,
                    block: std::boxed::Box::new(block),
                }),
            ))
        }
        0x81 => {
            if mrs.len() < 2 {
                return Err(TRUNCATED);
            }
            let (conn, flag) = (mrs[0], mrs[1]);
            if conn >= 1 << 24 {
                return Err(ARG0);
            }
            if flag >= 1 << 16 {
                return Err(ARG1);
            }
            if !allowed(cap, conn, false) {
                return Err(ILLEGAL);
            }
            Ok((
                std::vec![u64::from(status)],
                Some(Hypercall::Signal {
                    input: 1 << 16 | 0x005D,
                    rdx: conn | flag << 32,
                }),
            ))
        }
        0x82 if !restricted => Ok((Vec::new(), Some(Hypercall::Eom))),
        0x83 if !restricted => Ok((std::vec![vp], Some(Hypercall::VpIndex))),
        _ => Err(ILLEGAL),
    }
}

/// A small deterministic generator, as the user crates' tests use.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

// ---------------------------------------------------------------------------
// A3 and I7: the capability
// ---------------------------------------------------------------------------

/// Every kind of capability, made by Mint from the boot capability: each
/// invocation, with every argument edge, on its own connection, its
/// neighbours, connection 0 and `2^24 - 1`, and on connections at or past
/// `2^24` whose low bits are its own, against the oracle. A failed call
/// makes no hypercall and changes no slot; one that succeeds makes exactly
/// the oracle's.
#[test]
fn every_invocation_of_every_capability_follows_the_abi() {
    let kinds = [
        HypervisorCap::Unrestricted,
        restricted(C as u32, false, false),
        restricted(C as u32, true, false),
        restricted(C as u32, false, true),
        restricted(C as u32, true, true),
        restricted(0, false, true),
        restricted(0, true, false),
        restricted(0xFF_FFFF, true, true),
    ];
    let mut w = world();
    let mut slots = Vec::new();
    for (i, &k) in kinds.iter().enumerate() {
        let s = S_HV + 1 + i as u64;
        assert_eq!(mint(&mut w, s, S_HV, data_of(k)), ok(&[]));
        assert_eq!(hv(&w, s), Some(k), "{k:?}");
        slots.push((s, k));
    }
    let own = |k: HypervisorCap| match k {
        HypervisorCap::Unrestricted => C,
        HypervisorCap::Restricted { connection, .. } => u64::from(connection),
    };
    // Under Miri, a sample spread over every kind and label.
    let keep = if cfg!(miri) { 211 } else { 1 };
    let mut n = 0u64;
    let mut cases = 0u64;
    for &(s, k) in &slots {
        let c = own(k);
        let conns = [
            c,
            c.wrapping_sub(1) & 0xFF_FFFF,
            (c + 1) & 0xFF_FFFF,
            0,
            0xFF_FFFF,
            1 << 24,
            c | 1 << 24,
            c | 1 << 32,
            u64::MAX,
        ];
        let mut messages: Vec<(u64, Vec<u64>)> = Vec::new();
        for &conn in &conns {
            for ty in [1, 0, 0x7FFF_FFFF, 0x8000_0000, u64::MAX] {
                for size in [0, 1, 7, 8, 9, 239, 240, 241, 1 << 32] {
                    let words = (size as usize).min(240).div_ceil(8);
                    for len in [3 + words, (3 + words).saturating_sub(1), 3 + 30 + 2] {
                        let mut m = std::vec![conn, ty, size];
                        m.extend((0..len.saturating_sub(3)).map(|i| !(i as u64) << 8 | 0xA5));
                        m.truncate(len);
                        messages.push((label::POST_MESSAGE, m));
                    }
                }
            }
            for flag in [0, 1, 0xFFFF, 0x1_0000, 1 << 32, u64::MAX] {
                messages.push((label::SIGNAL_EVENT, std::vec![conn, flag]));
            }
        }
        for short in 0..3 {
            messages.push((label::POST_MESSAGE, std::vec![c; short]));
        }
        messages.push((label::SIGNAL_EVENT, std::vec![]));
        messages.push((label::SIGNAL_EVENT, std::vec![c]));
        for l in [label::EOM, label::VP_INDEX] {
            messages.push((l, std::vec![]));
            messages.push((l, std::vec![c, 0, 0, 0, 0]));
        }
        for l in (0x84..=0x8F).chain([0, 0x13, 0x7F, 0x90, u64::from(u32::MAX)]) {
            messages.push((l, std::vec![c, 1, 0]));
        }
        for (l, mrs) in messages {
            n += 1;
            if !n.is_multiple_of(keep) {
                continue;
            }
            cases += 1;
            w.k.dev.hypercalls.clear();
            w.k.dev.hv_status = (n % 0x19) as u16;
            let before: Vec<_> = (0..32).map(|i| w.k.load(rs(i))).collect();
            let got = call(&mut w, s, l, &mrs);
            let want = oracle(k, l, &mrs, w.k.dev.hv_status, 3);
            match want {
                Err(e) => {
                    assert_eq!(got, error(e), "{k:?} label {l:#x} {mrs:x?}");
                    assert!(w.k.dev.hypercalls.is_empty(), "{k:?} {l:#x} {mrs:x?}");
                    let after: Vec<_> = (0..32).map(|i| w.k.load(rs(i))).collect();
                    assert!(before == after, "{k:?} {l:#x} changed a slot");
                }
                Ok((words, h)) => {
                    assert_eq!(got, ok(&words), "{k:?} label {l:#x} {mrs:x?}");
                    assert_eq!(
                        w.k.dev.hypercalls,
                        h.into_iter().collect::<Vec<_>>(),
                        "{k:?} {l:#x} {mrs:x?}"
                    );
                }
            }
        }
    }
    assert!(cases > if cfg!(miri) { 30 } else { 3000 }, "{cases} cases");
    w.check();
}

/// Mint chains that try to widen (`docs/abi.md`, "Mint data word"): from
/// the boot capability to `(c, post | signal)`, to `(c, signal)`, back to
/// `(c, post)`, to another connection, and with each of bits 26 to 63
/// set; data 0 copies, keeping the fields; each narrowing is an original,
/// a child of its source. Mutate and Rotate with any non-zero data refuse
/// every Hypervisor capability and leave the source where it was; with 0
/// they move it, fields kept.
#[test]
fn mint_chains_narrow_and_never_widen() {
    let mut w = world();
    let (m1, m2, m3, x) = (21, 22, 23, 24);
    let both = C | MINT_POST | MINT_SIGNAL;
    assert_eq!(mint(&mut w, m1, S_HV, both), ok(&[]));
    assert_eq!(hv(&w, m1), Some(restricted(C as u32, true, true)));
    assert_eq!(mint(&mut w, m2, m1, C | MINT_SIGNAL), ok(&[]));
    assert_eq!(hv(&w, m2), Some(restricted(C as u32, false, true)));
    for (s, parent) in [(m1, S_HV), (m2, m1)] {
        assert!(w.k.load(slot(s)).node.original());
        assert_eq!(cdt::parent(&w.k, slot(s)), Some(slot(parent)));
    }
    // Back up, sideways, and with reserved bits: each refused, nothing
    // made.
    let widen: &[(u64, u64)] = &[
        (m2, C | MINT_POST),
        (m2, both),
        (m2, (C + 1) | MINT_SIGNAL),
        (m2, (C - 1) | MINT_SIGNAL),
        (m2, MINT_SIGNAL),
        (m1, (C + 1) | MINT_POST | MINT_SIGNAL),
        (m1, MINT_POST),
        (m1, 0xFF_FFFF | MINT_SIGNAL),
    ];
    for &(src, data) in widen {
        assert_eq!(mint(&mut w, x, src, data), error(ILLEGAL), "{data:#x}");
        assert!(w.cap(slot(x)).is_null());
    }
    for bit in 26..64 {
        for (src, data) in [
            (S_HV, C | MINT_SIGNAL | 1 << bit),
            (S_HV, 1 << bit),
            (m1, both | 1 << bit),
            (m2, C | MINT_SIGNAL | 1 << bit),
            (m2, 1 << bit),
        ] {
            assert_eq!(mint(&mut w, x, src, data), error(ILLEGAL), "bit {bit}");
            assert!(w.cap(slot(x)).is_null());
        }
    }
    // Down to no right at all, and never back up.
    assert_eq!(mint(&mut w, m3, m2, C), ok(&[]));
    assert_eq!(hv(&w, m3), Some(restricted(C as u32, false, false)));
    for data in [C | MINT_SIGNAL, C | MINT_POST, both] {
        assert_eq!(mint(&mut w, x, m3, data), error(ILLEGAL));
    }
    // Data 0 copies: the fields kept, not an original, a child of an
    // original source; from the boot capability, still unrestricted.
    assert_eq!(mint(&mut w, x, m2, 0), ok(&[]));
    assert_eq!(hv(&w, x), hv(&w, m2));
    assert!(!w.k.load(slot(x)).node.original());
    assert_eq!(cdt::parent(&w.k, slot(x)), Some(slot(m2)));
    // A narrowed copy's own connection 0 with signal is a data word of
    // 1 << 25, never 0: no Mint can turn a restricted capability back
    // into a copy of the unrestricted one.
    let z = 25;
    assert_eq!(mint(&mut w, z, S_HV, MINT_SIGNAL), ok(&[]));
    assert_eq!(hv(&w, z), Some(restricted(0, false, true)));
    assert_eq!(mint(&mut w, z + 1, z, 0), ok(&[]));
    assert_eq!(hv(&w, z + 1), Some(restricted(0, false, true)));
    // Mutate and Rotate: non-zero data refused for every kind, the source
    // in place; 0 moves it, fields kept.
    let (y, piv) = (27, 28);
    for src in [S_HV, m1, m2, m3, x] {
        let before = w.k.load(slot(src));
        for data in [1, C, C | MINT_SIGNAL, 1 << 26, u64::MAX] {
            assert_eq!(mutate(&mut w, y, src, data), error(ILLEGAL));
            assert_eq!(w.k.load(slot(src)), before);
            assert!(w.cap(slot(y)).is_null());
        }
    }
    let fields = hv(&w, m2);
    assert_eq!(mutate(&mut w, y, m2, 0), ok(&[]));
    assert_eq!(hv(&w, y), fields);
    assert!(w.cap(slot(m2)).is_null());
    // Rotate: y to piv (dest data), x to y (pivot data).
    let rotate = |w: &mut World, dd: u64, pd: u64| {
        call_caps(
            w,
            S_ROOT,
            cnode_label::CNODE_ROTATE,
            &[piv, 64, dd, y, 64, pd, x, 64],
            &[S_ROOT, S_ROOT],
        )
    };
    let (by, bx) = (w.k.load(slot(y)), w.k.load(slot(x)));
    for (dd, pd) in [(1, 0), (0, 1), (C | MINT_SIGNAL, 0), (0, u64::MAX)] {
        assert_eq!(rotate(&mut w, dd, pd), error(ILLEGAL), "{dd:#x} {pd:#x}");
        assert_eq!((w.k.load(slot(y)), w.k.load(slot(x))), (by, bx));
        assert!(w.cap(slot(piv)).is_null());
    }
    let (fy, fx) = (hv(&w, y), hv(&w, x));
    assert_eq!(rotate(&mut w, 0, 0), ok(&[]));
    assert_eq!((hv(&w, piv), hv(&w, y)), (fy, fx));
    // Nothing above made a hypercall or touched the SynIC.
    assert!(w.k.dev.hypercalls.is_empty());
    w.check();
}

/// IPC transfer keeps the fields: a restricted capability sent with Grant
/// arrives restricted, a child of its source that is not original, and a
/// revoke of the narrowed original takes it back.
#[test]
fn ipc_transfer_keeps_the_fields_and_a_revoke_takes_the_copy_back() {
    let mut w = world();
    let (n, sig) = (21, 22);
    assert_eq!(mint(&mut w, n, S_HV, C | MINT_POST | MINT_SIGNAL), ok(&[]));
    assert_eq!(mint(&mut w, sig, n, C | MINT_SIGNAL), ok(&[]));
    for (src, into) in [(sig, 30u64), (S_HV, 31)] {
        // B receives on endpoint 0 into root slot `into`.
        w.set_buf(B, word::RECEIVE_CNODE, S_ROOT);
        w.set_buf(B, word::RECEIVE_INDEX, into);
        w.set_buf(B, word::RECEIVE_DEPTH, 64);
        w.recv(B, S_EP0);
        w.set_buf(A, word::CAPS_OR_BADGES, src);
        let rsi = MessageInfo::new(9, 0, 1, 1).word();
        w.syscall(A, 3, S_EP0, rsi, Some([0x5EED, 0, 0, 0]));
        assert_eq!(hv(&w, into), hv(&w, src), "slot {src}");
        assert!(!w.k.load(rs(into)).node.original());
        assert_eq!(cdt::parent(&w.k, rs(into)), Some(rs(src)));
    }
    assert_eq!(hv(&w, 30), Some(restricted(C as u32, false, true)));
    assert_eq!(hv(&w, 31), Some(HypervisorCap::Unrestricted));
    // The transferred copy acts on its own connection alone.
    assert_eq!(
        call(&mut w, 30, label::SIGNAL_EVENT, &[C + 1, 0]),
        error(ILLEGAL)
    );
    assert_eq!(call(&mut w, 30, label::EOM, &[]), error(ILLEGAL));
    assert_eq!(call(&mut w, 30, label::SIGNAL_EVENT, &[C, 0]), ok(&[0]));
    // Revoking the narrowed original reaches its child's copy.
    assert_eq!(revoke(&mut w, n), ok(&[]));
    for s in [sig, 30] {
        assert!(w.cap(rs(s)).is_null(), "slot {s}");
    }
    assert!(hv(&w, n).is_some() && hv(&w, 31).is_some() && hv(&w, S_HV).is_some());
    w.check();
}

/// A revoke of vmbus's narrowed original reaches every capability made
/// from it, through any number of copies, narrowing Mints, Mints with data
/// 0, Moves and IPC transfers in any order, and nothing else: the boot
/// capability, another narrowed original and its copies stay.
#[test]
fn a_revoke_of_a_narrowed_original_reaches_every_copy_through_any_number_of_mints() {
    let seeds = if cfg!(miri) { 2 } else { 64 };
    for seed in 0..seeds {
        let mut rng = Rng::new(seed);
        let mut w = world();
        let (n0, other) = (21, 22);
        assert_eq!(mint(&mut w, n0, S_HV, C | MINT_POST | MINT_SIGNAL), ok(&[]));
        assert_eq!(mint(&mut w, other, S_HV, (C + 1) | MINT_SIGNAL), ok(&[]));
        let mut free: Vec<u64> = free_slots().into_iter().filter(|&s| s > other).collect();
        let mut live = std::vec![n0];
        let mut others = std::vec![other];
        let mut log = Vec::new();
        while let Some(dst) = free.pop() {
            // Now and then a copy of the other original, which must survive.
            if rng.below(6) == 0 {
                let src = others[rng.below(others.len() as u64) as usize];
                assert_eq!(copy(&mut w, dst, src), ok(&[]));
                others.push(dst);
                continue;
            }
            let i = rng.below(live.len() as u64) as usize;
            let src = live[i];
            let Some(HypervisorCap::Restricted { post, signal, .. }) = hv(&w, src) else {
                panic!("slot {src} lost its capability: {log:?}");
            };
            let op = rng.below(5);
            log.push((op, src, dst));
            match op {
                0 => assert_eq!(copy(&mut w, dst, src), ok(&[])),
                1 => {
                    // A narrowing: a subset of its own rights, its own
                    // connection.
                    let p = post && rng.below(2) == 0;
                    let s = signal && rng.below(2) == 0;
                    let data = data_of(restricted(C as u32, p, s));
                    assert_eq!(mint(&mut w, dst, src, data), ok(&[]));
                    assert_eq!(hv(&w, dst), Some(restricted(C as u32, p, s)));
                }
                2 => assert_eq!(mint(&mut w, dst, src, 0), ok(&[])),
                3 if src != n0 => {
                    assert_eq!(move_cap(&mut w, dst, src), ok(&[]));
                    live.remove(i);
                    free.push(src);
                }
                // An IPC transfer, for slots A can name by a CPtr: the root
                // CNode's.
                _ if dst < 32 && src < 32 => {
                    w.set_buf(B, word::RECEIVE_CNODE, S_ROOT);
                    w.set_buf(B, word::RECEIVE_INDEX, dst);
                    w.set_buf(B, word::RECEIVE_DEPTH, 64);
                    w.recv(B, S_EP0);
                    w.set_buf(A, word::CAPS_OR_BADGES, src);
                    let rsi = MessageInfo::new(9, 0, 1, 1).word();
                    w.syscall(A, 3, S_EP0, rsi, Some([0x5EED, 0, 0, 0]));
                }
                _ => assert_eq!(copy(&mut w, dst, src), ok(&[])),
            }
            assert!(hv(&w, dst).is_some(), "{log:?}");
            live.push(dst);
        }
        assert_eq!(revoke(&mut w, n0), ok(&[]));
        for &s in &live {
            if s == n0 {
                assert!(hv(&w, s).is_some());
            } else {
                assert!(w.cap(slot(s)).is_null(), "seed {seed}: slot {s} {log:?}");
            }
        }
        for &s in &others {
            assert!(hv(&w, s).is_some(), "seed {seed}: the other's {s}");
        }
        assert_eq!(hv(&w, S_HV), Some(HypervisorCap::Unrestricted));
        if !cfg!(miri) {
            w.check();
        }
    }
}

// ---------------------------------------------------------------------------
// M21: the hypercall input
// ---------------------------------------------------------------------------

/// The arguments at their edges (`docs/abi.md`, "`0x80`
/// `Hypervisor_PostMessage`", "`0x81` `Hypervisor_SignalEvent`"):
/// connection `2^24 - 1` and `2^24`, type 1, `2^31 - 1`, 0 and `2^31`,
/// every payload size from 0 to 241 with exactly `3 + ceil(size / 8)`
/// registers and with one fewer, flag `2^16 - 1` and `2^16`. Each edge
/// that passes reaches the hypervisor as the abi encodes it; none past it
/// does.
#[test]
fn every_argument_edge_of_post_message_and_signal_event() {
    let mut w = world();
    let step = if cfg!(miri) { 29 } else { 1 };
    for size in (0..=241u64).step_by(step).chain([240, 241]) {
        let words = size.div_ceil(8) as usize;
        let payload: Vec<u64> = (0..words as u64)
            .map(|i| 0x0101_0101_0101_0101 * (i + 1))
            .collect();
        for (conn, ty) in [(0xFF_FFFF, 0x7FFF_FFFF), (0, 1)] {
            let mut mrs = std::vec![conn, ty, size];
            mrs.extend(&payload);
            w.k.dev.hypercalls.clear();
            let got = call(&mut w, S_HV, label::POST_MESSAGE, &mrs);
            if size > 240 {
                assert_eq!(got, error(ARG2));
                assert!(w.k.dev.hypercalls.is_empty());
                continue;
            }
            assert_eq!(got, ok(&[0]), "size {size}");
            let Some(Hypercall::Post { input, block }) = w.k.dev.hypercalls.pop() else {
                panic!("size {size}: {:?}", w.k.dev.hypercalls)
            };
            assert_eq!(input, POST_MESSAGE_INPUT);
            assert_eq!(
                *block,
                block_oracle(conn as u32, ty as u32, size as usize, &payload)
            );
            // One register short.
            if size > 0 {
                mrs.pop();
                assert_eq!(
                    call(&mut w, S_HV, label::POST_MESSAGE, &mrs),
                    error(TRUNCATED)
                );
                assert!(w.k.dev.hypercalls.is_empty());
            }
        }
    }
    for (conn, ty, want) in [
        (1 << 24, 1, ARG0),
        (1 << 24 | 1, 1, ARG0),
        (1, 0, ARG1),
        (1, 1 << 31, ARG1),
        (1, 1 << 32 | 1, ARG1),
    ] {
        assert_eq!(
            call(&mut w, S_HV, label::POST_MESSAGE, &[conn, ty, 0]),
            error(want)
        );
    }
    for (conn, flag, want) in [
        (0xFF_FFFF, 0xFFFF, None),
        (0, 0, None),
        (1 << 24, 0, Some(ARG0)),
        (1, 1 << 16, Some(ARG1)),
        (1, 1 << 16 | 1, Some(ARG1)),
        (1, 1 << 48, Some(ARG1)),
    ] {
        w.k.dev.hypercalls.clear();
        let got = call(&mut w, S_HV, label::SIGNAL_EVENT, &[conn, flag]);
        match want {
            Some(e) => {
                assert_eq!(got, error(e));
                assert!(w.k.dev.hypercalls.is_empty());
            }
            None => {
                assert_eq!(got, ok(&[0]));
                assert_eq!(
                    w.k.dev.hypercalls,
                    [Hypercall::Signal {
                        input: SIGNAL_EVENT_INPUT,
                        rdx: conn | flag << 32,
                    }]
                );
                // Bits 48 to 63, reserved, are 0 whatever the edge.
                assert_eq!((conn | flag << 32) >> 48, 0);
            }
        }
    }
}

/// A short post after a long one: the kernel builds the whole 256-byte
/// block each call, so none of the earlier post's bytes, nor the bytes of
/// the last payload register past `payload_size`, nor registers past the
/// payload's, nor the IPC buffer's stale words, reaches the hypervisor.
/// Every size from 0 to 240, after a full post of `0xFF`s, with every
/// register and buffer word `0xFF`s too, gives exactly the oracle's block:
/// zeros past the payload.
#[test]
fn a_short_post_after_a_long_one_carries_nothing_of_it() {
    let mut w = world();
    let ones = std::vec![u64::MAX; 30];
    // The buffer's message words, every one of them `0xFF`s.
    for i in 4..120 {
        w.set_buf(A, word::MSG + i, u64::MAX);
    }
    let step = if cfg!(miri) { 17 } else { 1 };
    for size in (0..=240u64).step_by(step) {
        let mut long = std::vec![0xFF_FFFF, 0x7FFF_FFFF, 240];
        long.extend(&ones);
        assert_eq!(call(&mut w, S_HV, label::POST_MESSAGE, &long), ok(&[0]));
        for len in [3 + size.div_ceil(8) as usize, 3 + 30, 120] {
            let mut mrs = std::vec![7, 1, size];
            mrs.resize(len, u64::MAX);
            w.k.dev.hypercalls.clear();
            assert_eq!(call(&mut w, S_HV, label::POST_MESSAGE, &mrs), ok(&[0]));
            let [Hypercall::Post { block, .. }] = &w.k.dev.hypercalls[..] else {
                panic!("{:?}", w.k.dev.hypercalls)
            };
            let want = block_oracle(7, 1, size as usize, &ones);
            assert_eq!(**block, want, "size {size}, {len} registers");
            // Spelled out: the reserved word and every byte past the size.
            let bytes: Vec<u8> = block.iter().flat_map(|w| w.to_le_bytes()).collect();
            assert_eq!(&bytes[4..8], &[0; 4]);
            assert!(bytes[16 + size as usize..].iter().all(|&b| b == 0));
            assert!(bytes[16..16 + size as usize].iter().all(|&b| b == 0xFF));
        }
    }
}

/// The encoder alone, on any words: whatever the payload slice holds and
/// however long it is, the block is the oracle's for the size clamped to
/// 240, and nothing past the size or past word 30 is in it.
#[test]
fn the_block_encoder_takes_only_the_payload_bytes() {
    let mut rng = Rng::new(8);
    let runs = if cfg!(miri) { 200 } else { 20_000 };
    for _ in 0..runs {
        let conn = rng.next() as u32 & 0xFF_FFFF;
        let ty = (rng.next() as u32 & 0x7FFF_FFFF).max(1);
        let size = rng.below(300) as u32;
        let words: Vec<u64> = (0..rng.below(40)).map(|_| rng.next()).collect();
        let block = post_message_block(conn, ty, size, &words);
        let clamped = size.min(240) as usize;
        let mut padded = words.clone();
        padded.resize(30, 0);
        assert_eq!(
            block,
            block_oracle(conn, ty, clamped, &padded),
            "{size} {}",
            words.len()
        );
    }
}

// ---------------------------------------------------------------------------
// M18: the SynIC frames are never an IPC buffer
// ---------------------------------------------------------------------------

/// The SynIC frames as boot records them, and frames on either side.
const SIM: u64 = 0x1_0000_0000;
const SIEF: u64 = 0x1_0000_1000;

/// The frames in slots 13 and 14, and every copy of them a holder can
/// make (Copy with fewer rights, Mint, Move, Mutate, IPC transfer, a copy
/// of a copy), offered as `TCB_SetIPCBuffer`'s and `TCB_Configure`'s
/// frame: each is `InvalidCapability`, and the thread's buffer stays as it
/// was. The pages beside them are taken, so the check is exact.
#[test]
fn synic_frames_and_every_copy_of_them_are_refused_as_ipc_buffers() {
    let mut w = World::new();
    w.k.synic = [SIM, SIEF];
    let (sim, sief) = (21, 22);
    cdt::insert_root(&mut w.k, rs(sim), frame(SIM, RW));
    cdt::insert_root(&mut w.k, rs(sief), frame(SIEF, RW));
    let mut offered = std::vec![sim, sief];
    // Copy with fewer rights, Mint, Move and Mutate.
    let ro = |w: &mut World, dst: u64, src: u64| {
        call_caps(
            w,
            S_ROOT,
            cnode_label::CNODE_COPY,
            &[dst, 64, src, 64, u64::from(Rights::READ.0)],
            &[S_ROOT],
        )
    };
    assert_eq!(ro(&mut w, 23, sim), ok(&[]));
    assert_eq!(mint(&mut w, 24, sief, 0x55), ok(&[]));
    assert_eq!(copy(&mut w, 25, 23), ok(&[]));
    assert_eq!(move_cap(&mut w, 26, 25), ok(&[]));
    assert_eq!(mutate(&mut w, 27, 24, 0), ok(&[]));
    // A copy through the second CNode and back.
    assert_eq!(copy(&mut w, 33, sief), ok(&[]));
    assert_eq!(copy(&mut w, 28, 33), ok(&[]));
    // IPC transfer to B, into root slot 29.
    w.set_buf(B, word::RECEIVE_CNODE, S_ROOT);
    w.set_buf(B, word::RECEIVE_INDEX, 29);
    w.set_buf(B, word::RECEIVE_DEPTH, 64);
    w.recv(B, S_EP0);
    w.set_buf(A, word::CAPS_OR_BADGES, sim);
    w.syscall(
        A,
        3,
        S_EP0,
        MessageInfo::new(9, 0, 1, 1).word(),
        Some([0; 4]),
    );
    assert_eq!(w.cap(rs(29)).cap_type(), CapType::Frame);
    offered.extend([23, 26, 27, 28, 29]);
    let target = S_TCB + C_THREAD as u64;
    let buffer_slot = tcb(C_THREAD).slot(TCB_SLOT_IPC_BUFFER);
    let before = (w.k.load(buffer_slot), w.k.ipc_buffer(tcb(C_THREAD)));
    for &f in &offered {
        let base = w.cap(rs(f)).object();
        assert!(base == SIM || base == SIEF, "slot {f}");
        assert_eq!(
            call_caps(
                &mut w,
                target,
                tcb_label::SET_IPC_BUFFER,
                &[0x7000_0400],
                &[f]
            ),
            error(SyscallError::InvalidCapability(1)),
            "slot {f}"
        );
        assert_eq!(
            call_caps(
                &mut w,
                target,
                tcb_label::CONFIGURE,
                &[0, 0, 0x7000_0400],
                &[S_CNODE2, S_EP0, f]
            ),
            error(SyscallError::InvalidCapability(3)),
            "slot {f}"
        );
        assert_eq!(
            (w.k.load(buffer_slot), w.k.ipc_buffer(tcb(C_THREAD))),
            before
        );
    }
    // The pages on either side of the SynIC's are ordinary frames.
    for (s, base) in [(30, SIM - 0x1000), (31, SIEF + 0x1000)] {
        cdt::insert_root(&mut w.k, rs(s), frame(base, RW));
        assert_eq!(
            call_caps(
                &mut w,
                target,
                tcb_label::SET_IPC_BUFFER,
                &[0x7000_0400],
                &[s]
            ),
            ok(&[]),
            "{base:#x}"
        );
        assert_eq!(w.cap(buffer_slot), frame(base, RW));
    }
    w.check();
}

/// Thread C, whose buffer the SynIC test tries to replace.
const C_THREAD: usize = crate::ipc::tests::C;
