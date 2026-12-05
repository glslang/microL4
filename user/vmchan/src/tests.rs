//! The rings on their own (`docs/design.md`, "`vmchan`"): a ring looped
//! back on itself, the outbound side's writer and the inbound side's
//! reader over the same memory, so that every packet written comes back
//! as written, or skipped when longer than the reader takes; the request
//! for room; the indices and headers that break a ring; and the `Attach`
//! reply. netvsc's tests run the same rings against `hvmock`'s host.

use std::format;
use std::vec;
use std::vec::Vec;

use core::sync::atomic::Ordering::SeqCst;

use libsys::mem::{Memory, Ram};
use libsys::proto::{Refusal, VmbusAttach};
use proptest::prelude::*;

use crate::ring::{self, Broken, Header, Inbound, Outbound, Read, WriteError, kind};
use crate::{AttachError, attach_reply};

const PAGE: usize = 4096;

/// The outbound ring of a fresh `mem`, written full of 64-byte packets:
/// the ring and the room the next one needs.
fn full_outbound(mem: &Ram) -> (Outbound, usize) {
    let mut out = Outbound::new(mem);
    for xid in 0.. {
        match out.write(mem, kind::INBAND, 0, xid, &[], &[0x5A; 48]) {
            Ok(_) => {}
            Err(WriteError::Full { need, .. }) => return (out, need),
            Err(e) => panic!("{e:?}"),
        }
    }
    unreachable!()
}

/// The driver found the outbound ring full; the host read it all before
/// the request for room reached it, so it will never signal for that
/// room. Asking reads the room again after the request, and the write
/// goes ahead; with no room, the request stands and the driver waits.
/// (netvsc's test until M12 moved the rings here.)
#[test]
fn room_made_before_the_request_is_seen_at_once() {
    let mem = Ram::new(ring::CONTROL + PAGE);
    let (mut out, need) = full_outbound(&mem);
    assert_eq!(out.ask_room(&mem, need), Ok(false));
    assert_eq!(mem.load32(ring::PENDING_SEND_SIZE, SeqCst), need as u32);

    let mem = Ram::new(ring::CONTROL + PAGE);
    let (mut out, need) = full_outbound(&mem);
    mem.store32(ring::READ_INDEX, out.write_index(), SeqCst);
    assert_eq!(out.ask_room(&mem, need), Ok(true));
    assert!(
        out.write(&mem, kind::INBAND, 0, 0, &[], &[0x5A; 48])
            .is_ok()
    );
    // The write took the request back.
    assert_eq!(mem.load32(ring::PENDING_SEND_SIZE, SeqCst), 0);

    // A bad read index, found by the second look, breaks the ring.
    let mem = Ram::new(ring::CONTROL + PAGE);
    let (mut out, need) = full_outbound(&mem);
    mem.store32(ring::READ_INDEX, 3, SeqCst);
    assert_eq!(out.ask_room(&mem, need), Err(Broken::Index(3)));
    assert_eq!(out.broken(), Some(Broken::Index(3)));
}

/// What the reader should find for a packet written with `ext` and
/// `body`: its header, and its bytes padded to 8.
fn expected(kind: u16, flags: u16, xid: u64, ext: &[u8], body: &[u8]) -> (Header, Vec<u8>) {
    let header_len = ring::HEADER + ext.len();
    let total = header_len + body.len().div_ceil(8) * 8;
    let mut bytes = vec![0u8; total];
    bytes[0..2].copy_from_slice(&kind.to_le_bytes());
    bytes[2..4].copy_from_slice(&((header_len / 8) as u16).to_le_bytes());
    bytes[4..6].copy_from_slice(&((total / 8) as u16).to_le_bytes());
    bytes[6..8].copy_from_slice(&flags.to_le_bytes());
    bytes[8..16].copy_from_slice(&xid.to_le_bytes());
    bytes[ring::HEADER..header_len].copy_from_slice(ext);
    bytes[header_len..header_len + body.len()].copy_from_slice(body);
    (
        Header {
            kind,
            header_len,
            total,
            flags,
            xid,
        },
        bytes,
    )
}

#[derive(Clone, Debug)]
enum Op {
    /// A packet with `ext` 8-byte words of range and a body of this many
    /// bytes.
    Write { ext: usize, body: usize },
    /// Read everything there is with a buffer of this many bytes, then
    /// finish the batch.
    Read { buf: usize },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0usize..=2, 0usize..=72).prop_map(|(ext, body)| Op::Write { ext, body }),
        1 => prop_oneof![Just(64usize), Just(256), Just(1024), 16usize..=128]
            .prop_map(|buf| Op::Read { buf }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 4 } else { 256 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// A ring looped back on itself: whatever the writer wrote the reader
    /// finds in order, as written, or skipped with its header when longer
    /// than the reader's buffer, at every wrap of a one-page ring; the
    /// writer is refused only when the packet and its trailer need more
    /// than the free bytes, and nothing breaks.
    #[test]
    fn a_looped_ring_returns_every_packet_in_order(ops in prop::collection::vec(op(), 1..200)) {
        let mem = Ram::new(ring::CONTROL + PAGE);
        let mut out = Outbound::new(&mem);
        let mut inb = Inbound::new(&mem);
        let mut sent: std::collections::VecDeque<(Header, Vec<u8>)> = Default::default();
        let mut held = 0usize;
        let mut xid = 0u64;
        for o in ops {
            match o {
                Op::Write { ext, body } => {
                    xid += 1;
                    let ext: Vec<u8> = (0..8 * ext).map(|i| i as u8 ^ 0xA5).collect();
                    let body: Vec<u8> = (0..body).map(|i| (i as u64 * 7 + xid) as u8).collect();
                    let (h, bytes) = expected(kind::INBAND, 1, xid, &ext, &body);
                    let need = h.total + ring::TRAILER;
                    match out.write(&mem, h.kind, h.flags, xid, &ext, &body) {
                        Ok(signal) => {
                            prop_assert!(signal, "the reader's mask is 0");
                            prop_assert!(PAGE - held > need);
                            held += need;
                            sent.push_back((h, bytes));
                        }
                        Err(WriteError::Full { need: n, free }) => {
                            prop_assert_eq!(n, need);
                            prop_assert_eq!(free, PAGE - held);
                            prop_assert!(free <= need);
                        }
                        Err(e) => prop_assert!(false, "{:?}", e),
                    }
                }
                Op::Read { buf } => {
                    let mut b = vec![0u8; buf];
                    while let Some(r) = inb.next(&mem, &mut b).unwrap() {
                        let (h, bytes) = sent.pop_front().expect("a packet was written");
                        held -= h.total + ring::TRAILER;
                        match r {
                            Read::Packet(got) => {
                                prop_assert!(h.total <= buf);
                                prop_assert_eq!(got, h);
                                prop_assert_eq!(&b[..h.total], &bytes[..]);
                            }
                            Read::Skipped(got) => {
                                prop_assert!(h.total > buf);
                                prop_assert_eq!(got, h);
                            }
                        }
                    }
                    prop_assert!(sent.is_empty());
                    inb.finish(&mem);
                    prop_assert!(!inb.more(&mem));
                }
            }
            prop_assert_eq!(out.broken(), None);
            prop_assert_eq!(inb.broken(), None);
        }
    }
}

/// An index the host moved outside the data, or off 8 bytes, breaks the
/// ring for good, on either side; so does a header whose lengths do not
/// fit what is held.
#[test]
fn bad_indices_and_headers_break_the_ring_for_good() {
    let mem = Ram::new(ring::CONTROL + PAGE);
    let mut inb = Inbound::new(&mem);
    let mut b = [0u8; 256];
    mem.store32(ring::WRITE_INDEX, 12, SeqCst);
    assert_eq!(inb.next(&mem, &mut b), Err(Broken::Index(12)));
    mem.store32(ring::WRITE_INDEX, 0, SeqCst);
    assert_eq!(inb.next(&mem, &mut b), Err(Broken::Index(12)));
    assert_eq!(inb.broken(), Some(Broken::Index(12)));

    let mem = Ram::new(ring::CONTROL + PAGE);
    let mut out = Outbound::new(&mem);
    mem.store32(ring::READ_INDEX, PAGE as u32, SeqCst);
    assert_eq!(
        out.write(&mem, kind::INBAND, 0, 1, &[], &[1; 8]),
        Err(WriteError::Broken(Broken::Index(PAGE as u32)))
    );

    // A header claiming 8 bytes: under the 16 every header has.
    let mem = Ram::new(ring::CONTROL + PAGE);
    let mut inb = Inbound::new(&mem);
    mem.store64(
        ring::CONTROL,
        u64::from(kind::INBAND) | 1 << 16 | 2 << 32,
        SeqCst,
    );
    mem.store32(ring::WRITE_INDEX, 24, SeqCst);
    assert_eq!(
        inb.next(&mem, &mut b),
        Err(Broken::Header {
            header: 8,
            total: 16,
            held: 24
        })
    );
    // A packet longer than what is held.
    let mem = Ram::new(ring::CONTROL + PAGE);
    let mut inb = Inbound::new(&mem);
    mem.store64(
        ring::CONTROL,
        u64::from(kind::INBAND) | 2 << 16 | 4 << 32,
        SeqCst,
    );
    mem.store32(ring::WRITE_INDEX, 32, SeqCst);
    assert!(matches!(
        inb.next(&mem, &mut b),
        Err(Broken::Header { total: 32, .. })
    ));
    assert!(format!("{}", inb.broken().unwrap()).contains("32 bytes"));
}

/// `vmbus`'s `Attach` reply: refusals, replies it never sends, and a
/// missing capability (netvsc's checks, shared from M12).
#[test]
fn the_attach_reply_is_read_and_refused() {
    let a = VmbusAttach {
        channel: 9,
        connection: 0x1_0009,
        ..VmbusAttach::default()
    };
    let w = a.to_words();
    assert_eq!(attach_reply(0, &w, true), Ok(a));
    assert_eq!(attach_reply(0, &w, false), Err(AttachError::NoCapability));
    let un = attach_reply(Refusal::Unavailable.label(), &[], false);
    assert_eq!(un, Err(AttachError::Refused(Refusal::Unavailable)));
    assert_eq!(
        format!("{}", un.unwrap_err()),
        "vmbus has no such channel (Unavailable)"
    );
    assert!(matches!(
        attach_reply(0x99, &w, true),
        Err(AttachError::BadReply { label: 0x99, .. })
    ));
    assert!(matches!(
        attach_reply(0, &w[..w.len() - 1], true),
        Err(AttachError::BadReply { .. })
    ));
}
