//! synthvid's host tests: the codec against hand-written bytes, the
//! arguments and requests, and the layout `vmbus` names to the host. The
//! state machine's tests against `hvmock`'s video, alone and end to end
//! with `vmbus` and a term session, are in `tests/`.

use std::format;
use std::vec::Vec;

use libsys::proto::{Rect, Refusal, label};

use crate::msg::{self, Msg};
use crate::video::{Mode, Modes, Note};
use crate::{ROOT_BADGE, Request, Start, layout, request};

/// A host message's body as the host writes it: the two headers, sized
/// exactly, the payload, then the padding to 8 bytes.
fn body(kind: u32, payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut b = Vec::new();
    b.extend_from_slice(&msg::PIPE_DATA.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&kind.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(payload);
    b.resize(b.len().div_ceil(8) * 8, 0);
    b
}

/// The two headers synthvid writes before `payload`: both sizes the bytes
/// after the pipe header.
fn written(kind: u32, payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut b = Vec::new();
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&kind.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(payload);
    b
}

#[test]
fn the_messages_are_the_designs_bytes() {
    assert_eq!(
        msg::version_request().as_bytes(),
        written(1, &[0x03, 0x00, 0x05, 0x00])
    );
    assert_eq!(msg::resolution_request().as_bytes(), written(13, &[64]));
    let gpa = 0xF800_0000u64;
    let mut p = Vec::new();
    p.extend_from_slice(&gpa.to_le_bytes());
    p.push(1);
    p.extend_from_slice(&gpa.to_le_bytes());
    assert_eq!(msg::vram_location(gpa).as_bytes(), written(3, &p));

    let mut p = Vec::new();
    p.extend_from_slice(&0u64.to_le_bytes());
    p.extend_from_slice(&[1, 1, 0, 0, 0, 0, 32]);
    for x in [1280u32, 800, 5120] {
        p.extend_from_slice(&x.to_le_bytes());
    }
    assert_eq!(
        msg::situation_update(1280, 800, 5120).as_bytes(),
        written(5, &p)
    );

    assert_eq!(
        msg::pointer_position().as_bytes(),
        written(7, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    );
    let mut p = std::vec![0xFF, 1];
    for x in [1u32, 1, 0, 0] {
        p.extend_from_slice(&x.to_le_bytes());
    }
    p.extend_from_slice(&[0, 1, 1, 1]);
    assert_eq!(msg::pointer_shape().as_bytes(), written(8, &p));

    let r = Rect {
        x1: 8,
        y1: 16,
        x2: 1024,
        y2: 768,
    };
    let mut p = std::vec![0, 1];
    for x in [8u32, 16, 1024, 768] {
        p.extend_from_slice(&x.to_le_bytes());
    }
    assert_eq!(msg::dirt(r).as_bytes(), written(10, &p));
}

#[test]
fn each_message_has_its_payload_size_and_name() {
    let r = Rect::screen(1, 1);
    let cases = [
        (msg::version_request(), 4, "VERSION_REQUEST"),
        (msg::resolution_request(), 1, "RESOLUTION_REQUEST"),
        (msg::vram_location(0x1000), 17, "VRAM_LOCATION"),
        (msg::situation_update(1, 1, 4), 27, "SITUATION_UPDATE"),
        (msg::pointer_position(), 10, "POINTER_POSITION"),
        (msg::pointer_shape(), 22, "POINTER_SHAPE"),
        (msg::dirt(r), 18, "DIRT"),
    ];
    for (m, payload, name) in cases {
        assert_eq!(m.as_bytes().len(), msg::HEADERS + payload, "{name}");
        assert_eq!(m.name(), name);
    }
}

#[test]
fn host_messages_decode_with_their_padding() {
    let mut v = std::vec![];
    v.extend_from_slice(&msg::VERSION.to_le_bytes());
    v.extend_from_slice(&[1, 1]);
    let b = body(2, &v);
    assert_eq!(b.len(), 24, "VERSION_RESPONSE's 22 bytes arrive as 24");
    assert_eq!(
        msg::decode(&b),
        Msg::Version {
            version: msg::VERSION,
            accepted: true
        }
    );
    v[4] = 0;
    assert_eq!(
        msg::decode(&body(2, &v)),
        Msg::Version {
            version: msg::VERSION,
            accepted: false
        }
    );
    let ctx = 0xF800_0000u64.to_le_bytes();
    assert_eq!(msg::decode(&body(4, &ctx)), Msg::VramAck(0xF800_0000));
    assert_eq!(msg::decode(&body(6, &ctx)), Msg::SituationAck(0xF800_0000));
    assert_eq!(
        msg::decode(&body(9, &[1, 0, 0, 0])),
        Msg::Feature { dirt: true }
    );
    assert_eq!(
        msg::decode(&body(9, &[0, 1, 1, 1])),
        Msg::Feature { dirt: false }
    );

    let mut r = std::vec![0xEE; msg::EDID];
    r.extend_from_slice(&[2, 1, 0]);
    for (w, h) in [(1024u16, 768u16), (1920, 1080)] {
        r.extend_from_slice(&w.to_le_bytes());
        r.extend_from_slice(&h.to_le_bytes());
    }
    let b = body(14, &r);
    let Msg::Resolution {
        count,
        default,
        rest,
    } = msg::decode(&b)
    else {
        panic!("not a resolution response: {:?}", msg::decode(&b));
    };
    assert_eq!((count, default), (2, 1));
    let (d, modes) = msg::modes(count, default, rest).expect("well formed");
    assert_eq!(d, 1);
    assert_eq!(
        modes.collect::<Vec<_>>(),
        std::vec![(1024, 768), (1920, 1080)]
    );
}

#[test]
fn bodies_too_short_for_their_type_are_short() {
    let payloads = [
        (2u32, msg::VERSION_RESPONSE_SIZE),
        (4, msg::ACK_SIZE),
        (6, msg::ACK_SIZE),
        (9, msg::FEATURE_CHANGE_SIZE),
        (14, msg::RESOLUTION_FIXED),
    ];
    for (kind, size) in payloads {
        // Unpadded, one byte short of the payload.
        let mut b = body(kind, &std::vec![0; size]);
        b.truncate(msg::HEADERS + size - 1);
        assert_eq!(msg::decode(&b), Msg::Short, "type {kind}");
        b.push(0);
        assert_ne!(msg::decode(&b), Msg::Short, "type {kind}");
    }
    for n in 0..msg::HEADERS {
        assert_eq!(msg::decode(&std::vec![1; n]), Msg::Short);
    }
}

#[test]
fn the_pipe_type_is_checked_and_the_header_sizes_are_not() {
    let mut b = body(9, &[1, 0, 0, 0]);
    b[0] = 2;
    assert_eq!(msg::decode(&b), Msg::NotData(2));
    b[0] = 1;
    // Sizes that disagree with the packet, as a host may write them.
    for size in [0u32, 1, 0xFFFF_FFFF] {
        b[4..8].copy_from_slice(&size.to_le_bytes());
        b[12..16].copy_from_slice(&size.to_le_bytes());
        assert_eq!(msg::decode(&b), Msg::Feature { dirt: true });
    }
    for kind in [0u32, 1, 3, 5, 7, 8, 10, 11, 12, 13, 15, u32::MAX] {
        assert_eq!(msg::decode(&body(kind, &[0; 16])), Msg::Unknown(kind));
    }
}

#[test]
fn malformed_resolution_answers_are_refused() {
    let rest = |n: usize| std::vec![0x55u8; 4 * n];
    assert!(msg::modes(0, 0, &rest(1)).is_none(), "a count of 0");
    assert!(msg::modes(65, 0, &rest(65)).is_none(), "a count above 64");
    assert!(
        msg::modes(3, 3, &rest(3)).is_none(),
        "a default at the count"
    );
    assert!(msg::modes(3, 200, &rest(3)).is_none(), "a default past it");
    assert!(
        msg::modes(3, 0, &rest(3)[..11]).is_none(),
        "a packet shorter than its count needs"
    );
    assert!(msg::modes(64, 63, &rest(64)).is_some());
    assert!(msg::modes(1, 0, &rest(1)).is_some());
    // Padding past the count is not a mode.
    let two = rest(2);
    let (_, m) = msg::modes(1, 0, &two).expect("well formed");
    assert_eq!(m.count(), 1);
}

const START: Start = Start {
    base: 0xF800_0000,
    size: 8 << 20,
    stride: 1024,
    gop: (1024, 768),
    asked: None,
};

#[test]
fn start_words_round_trip() {
    let w = START.to_words();
    assert_eq!(w, [0xF800_0000, 8 << 20 | 1024 << 32, 1024 | 768 << 32, 0]);
    assert_eq!(Start::from_words(w), Some(START));
    let asked = Start {
        asked: Some((1280, 800)),
        ..START
    };
    assert_eq!(asked.to_words()[3], 1280 | 800 << 32);
    assert_eq!(Start::from_words(asked.to_words()), Some(asked));
}

#[test]
fn start_words_root_never_passes_are_refused() {
    let with = |f: &dyn Fn(&mut Start)| {
        let mut s = START;
        f(&mut s);
        Start::from_words(s.to_words())
    };
    assert_eq!(with(&|s| s.base = 0), None, "a base of 0");
    assert_eq!(with(&|s| s.base = 0xF800_0800), None, "not page-aligned");
    assert_eq!(with(&|s| s.size = 0), None, "a size of 0");
    assert_eq!(
        with(&|s| s.base = Start::PHYSICAL - 0x1000),
        None,
        "past 2^52"
    );
    assert!(with(&|s| s.base = Start::PHYSICAL - (8 << 20)).is_some());
    assert_eq!(with(&|s| s.stride = 1023), None, "a stride below the width");
    assert_eq!(with(&|s| s.gop = (0, 768)), None);
    assert_eq!(with(&|s| s.gop = (1024, 0)), None);
    assert_eq!(with(&|s| s.asked = Some((0, 768))), None);
    assert_eq!(with(&|s| s.asked = Some((1024, 0))), None);
    // The GOP's mode at its stride: 1024 × 4 × 768 is 3 MiB.
    assert_eq!(
        with(&|s| s.size = 3 << 20),
        Some(Start {
            size: 3 << 20,
            ..START
        })
    );
    assert_eq!(with(&|s| s.size = (3 << 20) - 1), None);
    assert_eq!(
        with(&|s| s.stride = 2731),
        None,
        "a stride the size cannot hold"
    );
    // An asked-for mode at its own width: 1920 × 4 × 1080 is over 7.9 MiB.
    assert!(with(&|s| s.asked = Some((1920, 1080))).is_some());
    assert_eq!(with(&|s| s.asked = Some((1920, 1200))), None, "8.8 MiB");
    assert_eq!(with(&|s| s.asked = Some((2560, 1600))), None, "16 MiB");
}

#[test]
fn requests_decode_by_label_then_length_then_badge() {
    assert_eq!(
        request(label::SYNTHVID_MODE, 0, ROOT_BADGE),
        Ok(Request::Mode)
    );
    assert_eq!(request(label::SYNTHVID_STATS, 0, 0), Ok(Request::Stats));
    assert_eq!(request(label::SYNTHVID_STATS, 0, 77), Ok(Request::Stats));
    for badge in [0, 1, 3, 8, u64::MAX] {
        assert_eq!(
            request(label::SYNTHVID_MODE, 0, badge),
            Err(Refusal::BadBadge)
        );
    }
    assert_eq!(request(label::SYNTHVID_MODE, 1, 0), Err(Refusal::BadLength));
    assert_eq!(
        request(label::SYNTHVID_STATS, 4, 2),
        Err(Refusal::BadLength)
    );
    for l in [
        0,
        label::SYNTHVID_MODE - 1,
        label::SYNTHVID_STATS + 1,
        label::HVKBD_STATS,
    ] {
        assert_eq!(request(l, 0, ROOT_BADGE), Err(Refusal::BadLabel));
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
        layout::INBOUND_PAGES,
        vmbus::layout::RING.count as usize - layout::OUTBOUND_PAGES
    );
    assert_eq!(
        layout::INBOUND + layout::INBOUND_PAGES * page,
        vmbus::layout::RING.end() as usize * page
    );
    assert_eq!(layout::DAMAGE_SIZE, page);
}

#[test]
fn the_lines_are_the_designs() {
    let modes = Modes::NONE;
    assert_eq!(format!("{modes}"), "");
    assert!(modes.is_empty());
    assert_eq!(modes.default_mode(), (0, 0));
    let mode = Mode {
        width: 1024,
        height: 768,
        pitch: 4096,
        geometry: fb::Geometry::new(1024, 768, 1024, fb::Format::Bgr).expect("fits"),
    };
    assert_eq!(mode.bytes(), 3 << 20);
    assert_eq!(mode.rect(), Rect::screen(1024, 768));
    let lines = [
        (Note::Refused, "synthvid: the host refuses version 3.5"),
        (Note::Malformed, "synthvid: the host's modes are malformed"),
        (
            Note::Version {
                modes: 16,
                default: (1024, 768),
            },
            "synthvid: version 3.5, 16 modes, the host's default 1024x768",
        ),
        (
            Note::NotListed {
                width: 1000,
                height: 700,
            },
            "synthvid: 1000x700 is not among the host's modes",
        ),
        (
            Note::TooBig {
                width: 2560,
                height: 1600,
                bytes: 16 << 20,
                vram: 8 << 20,
            },
            "synthvid: 2560x1600 needs 16777216 bytes; the VRAM has 8388608",
        ),
        (
            Note::VramRefused(0xF800_0000),
            "synthvid: the host did not take the VRAM at 0xf8000000",
        ),
        (
            Note::Set {
                mode,
                vram: 0xF800_0000,
            },
            "synthvid: mode 1024x768, pitch 4096, VRAM at 0xf8000000",
        ),
        (
            Note::Unsent(
                "DIRT",
                vmchan::ring::WriteError::Full { need: 48, free: 40 },
            ),
            "synthvid: DIRT not written: it needs 48 bytes, the ring has 40",
        ),
    ];
    for (n, text) in lines {
        assert_eq!(format!("{n}"), text);
    }
}
