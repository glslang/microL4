//! hvkbd's host tests: the codec against hand-written bytes, the
//! arguments and requests, the layout `vmbus` names to the host, and the
//! lines. The state machine's tests against `hvmock`'s keyboard, alone
//! and end to end with `vmbus`, are in `tests/`.

use std::format;
use std::vec;

use libsys::proto::{Refusal, label};
use vmchan::ring::{Broken, WriteError};

use crate::msg::{self, Msg};
use crate::{Note, Start, layout, request};

#[test]
fn the_request_is_protocol_1_0() {
    assert_eq!(msg::request(), [1, 0, 0, 0, 0, 0, 1, 0]);
    assert_eq!(msg::VERSION, 0x0001_0000);
}

#[test]
fn host_messages_decode_with_their_padding() {
    let response = |status: u32| {
        let mut b = vec![2, 0, 0, 0];
        b.extend_from_slice(&status.to_le_bytes());
        b
    };
    assert_eq!(msg::decode(&response(1)), Msg::Response(1));
    assert_eq!(msg::decode(&response(0)), Msg::Response(0));
    assert_eq!(
        msg::decode(&response(0xFFFF_FFFE)),
        Msg::Response(0xFFFF_FFFE)
    );

    // EVENT: 12 bytes, padded to 16.
    let event = [
        3, 0, 0, 0, 0x1E, 0x01, 0xAA, 0xBB, 0x06, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(
        msg::decode(&event),
        Msg::Event {
            code: 0x011E,
            info: msg::IS_BREAK | msg::IS_E0
        }
    );
    assert_eq!(
        msg::decode(&event[..12]),
        Msg::Event {
            code: 0x011E,
            info: 6
        }
    );
}

#[test]
fn bodies_too_short_for_their_type_are_short() {
    for n in 0..4 {
        assert_eq!(msg::decode(&vec![2; n]), Msg::Short);
    }
    let mut response = vec![2, 0, 0, 0, 1, 0, 0, 0];
    for n in 4..msg::RESPONSE_SIZE {
        assert_eq!(msg::decode(&response[..n]), Msg::Short);
    }
    response[0] = 3;
    response.extend_from_slice(&[0; 4]);
    for n in 4..msg::EVENT_SIZE {
        assert_eq!(msg::decode(&response[..n]), Msg::Short);
    }
    assert!(matches!(msg::decode(&response), Msg::Event { .. }));
}

#[test]
fn other_types_are_unknown() {
    for t in [0u32, 1, 4, 5, 0x100, u32::MAX] {
        let mut b = t.to_le_bytes().to_vec();
        b.extend_from_slice(&[0; 12]);
        assert_eq!(msg::decode(&b), Msg::Unknown(t));
    }
}

#[test]
fn start_words_round_trip_and_refusals() {
    let s = Start {
        channel: 0x1_0020_0000,
    };
    assert_eq!(s.to_words(), [0x1_0020_0000, 0, 0, 0]);
    assert_eq!(Start::from_words(s.to_words()), Some(s));
    let mb2 = layout::CHANNEL_SIZE as u64;
    for bad in [
        [0, 0, 0, 0],
        [0x1_0020_1000, 0, 0, 0],
        [Start::PHYSICAL, 0, 0, 0],
        [Start::PHYSICAL - mb2 / 2, 0, 0, 0],
        [mb2, 1, 0, 0],
        [mb2, 0, 1, 0],
        [mb2, 0, 0, 1],
    ] {
        assert_eq!(Start::from_words(bad), None, "{bad:x?}");
    }
    assert!(Start::from_words([Start::PHYSICAL - mb2, 0, 0, 0]).is_some());
}

#[test]
fn only_stats_is_served() {
    assert_eq!(request(label::HVKBD_STATS, 0), Ok(()));
    assert_eq!(request(label::HVKBD_STATS, 1), Err(Refusal::BadLength));
    for l in [
        0,
        label::HVKBD_STATS + 1,
        label::SYNTHVID_MODE,
        label::CONSOLE_TYPE,
    ] {
        assert_eq!(request(l, 0), Err(Refusal::BadLabel));
    }
}

#[test]
fn the_ring_pages_are_the_ones_vmbus_names() {
    let page = vmbus::layout::PAGE as usize;
    assert_eq!(layout::PAGE, page);
    assert_eq!(
        layout::CHANNEL_SIZE as u64,
        vmbus::layout::CHANNEL_PAGES * vmbus::layout::PAGE
    );
    assert_eq!(layout::OUTBOUND, vmbus::layout::RING.first as usize * page);
    assert_eq!(
        layout::OUTBOUND_PAGES,
        vmbus::layout::OUTBOUND_PAGES as usize
    );
    assert_eq!(
        layout::INBOUND + layout::INBOUND_PAGES * page,
        vmbus::layout::RING.end() as usize * page
    );
}

#[test]
fn the_lines_are_the_designs() {
    let lines = [
        (Note::Accepted, "hvkbd: protocol 1.0 accepted"),
        (
            Note::Refused(0),
            "hvkbd: the host refuses protocol 1.0 (status 0x0)",
        ),
        (
            Note::Unsent(WriteError::Full { need: 32, free: 24 }),
            "hvkbd: PROTOCOL_REQUEST not written: it needs 32 bytes, the ring has 24",
        ),
    ];
    for (n, text) in lines {
        assert_eq!(format!("{n}"), text);
    }
    assert_eq!(
        format!("{}", Note::Broken(Broken::Index(9))),
        "hvkbd: the inbound ring broke: the host's index 0x9"
    );
}
