//! The keyboard device's own round trips, with the test as the guest on
//! the rings: the handshake with its completion first, every switch, the
//! keystrokes' bytes by the design's table, unicode units, Pause, raw
//! packets in their place, a burst of 1,000 keys through a ring that
//! fills, and the faults the device records for a guest that breaks its
//! rules.

use super::*;
use crate::keyboard::{
    self, ACCEPTED, IS_BREAK, IS_E0, IS_E1, IS_UNICODE, Keyboard, KeyboardConfig, VERSION,
};
use crate::ring::{FLAG_COMPLETION, Packet, kind as pk};

/// What the host wrote, as the guest reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Got {
    Completion(u64),
    Response(u32),
    Event(u16, u32),
    Raw(u16, Vec<u8>),
}

use Got::{Completion as C, Event as E, Response as R};

/// Decodes what the host wrote by the design's table, checking the
/// packet's header fields, the reserved field and the padding; anything
/// else, a short EVENT included, is `Raw`.
fn got(p: &Packet) -> Got {
    let b = p.body();
    assert_eq!(p.header_len, 16, "{p:?}");
    if p.kind == pk::COMP && b.is_empty() && p.flags == 0 {
        return C(p.xid);
    }
    if (p.kind, p.flags, p.xid) != (pk::INBAND, 0, 0) {
        return Got::Raw(p.kind, b.to_vec());
    }
    match (b.len(), b.get(..4).map(|_| le32(b, 0))) {
        (8, Some(2)) => R(le32(b, 4)),
        (16, Some(3)) => {
            assert_eq!(&b[6..8], [0, 0], "reserved");
            assert_eq!(&b[12..], [0; 4], "padding");
            E(u16::from_le_bytes([b[4], b[5]]), le32(b, 8))
        }
        _ => Got::Raw(p.kind, b.to_vec()),
    }
}

fn gots(p: &[Packet]) -> Vec<Got> {
    p.iter().map(got).collect()
}

/// A keyboard on channel 9, open on a ring of `pages` pages in the
/// keyboard's channel frame.
fn kbd(m: &Machine, cfg: KeyboardConfig, pages: u64) -> (Host<'_>, Side<'_>, Keyboard) {
    let k = Keyboard::with(cfg);
    let (h, s) = Side::open(m, 9, machine::KEYBOARD_CHANNEL, pages, Box::new(k.clone()));
    (h, s, k)
}

/// The request as `hvkbd` writes it: completion asked, transaction ID 1.
fn request(s: &Side<'_>, h: &mut Host<'_>) {
    s.send(
        h,
        pk::INBAND,
        FLAG_COMPLETION,
        1,
        &keyboard::protocol_request(VERSION),
    );
}

#[test]
fn the_keyboard_completes_then_accepts_and_types_by_the_table() {
    let m = Machine::new();
    let (mut h, s, k) = kbd(&m, KeyboardConfig::default(), RING_PAGES);
    assert!(s.drain(&mut h).is_empty(), "nothing before the request");
    // The messages' bytes, by the table.
    assert_eq!(
        keyboard::protocol_request(VERSION),
        [1, 0, 0, 0, 0, 0, 1, 0]
    );
    assert_eq!(
        keyboard::protocol_response(ACCEPTED),
        [2, 0, 0, 0, 1, 0, 0, 0]
    );
    assert_eq!(
        keyboard::event(0x20AC, IS_UNICODE | IS_BREAK),
        [3, 0, 0, 0, 0xAC, 0x20, 0, 0, 3, 0, 0, 0]
    );
    request(&s, &mut h);
    let p = s.drain(&mut h);
    assert_eq!(gots(&p), [C(1), R(ACCEPTED)]);
    assert_eq!(p[1].body(), [2, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(
        k.requests(),
        [keyboard::Request {
            version: 0x0001_0000,
            flags: 1,
            xid: 1,
            len: 8,
        }]
    );
    assert!(k.responded());
    // The host signalled the guest: its ring was empty.
    assert!(m.take_interrupt());
    // A, then Up (E0 48), then Pause.
    k.press(0x1E, false);
    k.release(0x1E, false);
    k.press(0x48, true);
    k.release(0x48, true);
    k.pause();
    let p = s.drain(&mut h);
    assert_eq!(
        p[0].body(),
        [3, 0, 0, 0, 0x1E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&p[3].body()[..12], [3, 0, 0, 0, 0x48, 0, 0, 0, 6, 0, 0, 0]);
    assert_eq!(&p[4].body()[..12], [3, 0, 0, 0, 0x1D, 0, 0, 0, 8, 0, 0, 0]);
    assert_eq!(
        gots(&p),
        [
            E(0x1E, 0),
            E(0x1E, IS_BREAK),
            E(0x48, IS_E0),
            E(0x48, IS_E0 | IS_BREAK),
            E(0x1D, IS_E1),
            E(0x45, 0),
        ]
    );
    assert_eq!((k.sent(), k.waiting(), k.full()), (8, 0, 0));
    assert!(k.faults().is_empty(), "{:?}", k.faults());
}

#[test]
fn text_types_each_utf16_unit_make_then_break() {
    let m = Machine::new();
    let (mut h, s, k) = kbd(&m, KeyboardConfig::default(), RING_PAGES);
    request(&s, &mut h);
    assert_eq!(gots(&s.drain(&mut h)), [C(1), R(ACCEPTED)]);
    // é is one unit, € one, 😀 a surrogate pair; then a lone low
    // surrogate, a make with no break.
    k.text("é€😀");
    k.unicode(0xDC00, false);
    let (u, ub) = (IS_UNICODE, IS_UNICODE | IS_BREAK);
    assert_eq!(
        gots(&s.drain(&mut h)),
        [
            E(0xE9, u),
            E(0xE9, ub),
            E(0x20AC, u),
            E(0x20AC, ub),
            E(0xD83D, u),
            E(0xD83D, ub),
            E(0xDE00, u),
            E(0xDE00, ub),
            E(0xDC00, u),
        ]
    );
    assert!(k.faults().is_empty(), "{:?}", k.faults());
}

/// Each switch: what the guest reads before its request, and after it. A
/// key is typed once the channel is open and before the request.
#[test]
fn every_switch_changes_only_what_it_names() {
    let key = E(0x10, 0);
    let cases: [(KeyboardConfig, Vec<Got>, Vec<Got>); 6] = [
        (
            KeyboardConfig::default(),
            vec![],
            vec![C(1), R(ACCEPTED), key.clone()],
        ),
        (
            KeyboardConfig {
                accept: false,
                ..KeyboardConfig::default()
            },
            vec![],
            vec![C(1), R(0), key.clone()],
        ),
        (
            KeyboardConfig {
                completion: false,
                ..KeyboardConfig::default()
            },
            vec![],
            vec![R(ACCEPTED), key.clone()],
        ),
        (
            KeyboardConfig {
                early_responses: 2,
                ..KeyboardConfig::default()
            },
            vec![R(ACCEPTED), R(ACCEPTED)],
            vec![C(1), R(ACCEPTED), key.clone()],
        ),
        (
            KeyboardConfig {
                extra_responses: 2,
                ..KeyboardConfig::default()
            },
            vec![],
            vec![C(1), R(ACCEPTED), R(ACCEPTED), R(ACCEPTED), key.clone()],
        ),
        (
            KeyboardConfig {
                events_early: true,
                ..KeyboardConfig::default()
            },
            vec![key.clone()],
            vec![C(1), R(ACCEPTED)],
        ),
    ];
    for (cfg, before, after) in cases {
        let what = format!("{cfg:?}");
        let m = Machine::new();
        let (mut h, s, k) = kbd(&m, cfg, RING_PAGES);
        k.press(0x10, false);
        assert_eq!(gots(&s.drain(&mut h)), before, "{what}");
        assert!(!k.responded(), "{what}");
        let held = usize::from(!before.contains(&key));
        assert_eq!(k.waiting(), held, "{what}");
        request(&s, &mut h);
        assert_eq!(gots(&s.drain(&mut h)), after, "{what}");
        assert!(k.responded(), "{what}");
        assert_eq!(k.sent() as usize, before.len() + after.len(), "{what}");
        assert!(k.faults().is_empty(), "{what}: {:?}", k.faults());
    }
}

/// Raw packets keep their place among the events: behind the response
/// until it is queued, then in order, whatever they hold.
#[test]
fn raw_packets_go_in_order_with_the_events() {
    let m = Machine::new();
    let (mut h, s, k) = kbd(&m, KeyboardConfig::default(), RING_PAGES);
    k.raw(pk::INBAND, 0, 0, &[3, 0]);
    k.press(0x1E, false);
    assert!(s.drain(&mut h).is_empty());
    request(&s, &mut h);
    let p = s.drain(&mut h);
    // [3, 0] arrives padded to 8 bytes: an EVENT short of its 12.
    assert_eq!(
        gots(&p),
        [
            C(1),
            R(ACCEPTED),
            Got::Raw(pk::INBAND, vec![3, 0, 0, 0, 0, 0, 0, 0]),
            E(0x1E, 0),
        ]
    );
    // An unknown type, a packet over 256 bytes, a completion for nothing
    // with flags and a transaction ID, then a key.
    k.raw(pk::INBAND, 0, 0, &[99, 0, 0, 0, 1, 2, 3, 4]);
    k.raw(pk::INBAND, 0, 0, &[0x5A; 300]);
    k.raw(pk::COMP, 1, 77, &[]);
    k.release(0x1E, false);
    let p = s.drain(&mut h);
    assert_eq!(p.len(), 4);
    assert_eq!(
        (p[0].kind, p[0].body()),
        (pk::INBAND, &[99, 0, 0, 0, 1, 2, 3, 4][..])
    );
    assert_eq!(p[1].bytes.len(), 16 + 304);
    assert_eq!(&p[1].body()[..300], [0x5A; 300]);
    assert_eq!((p[2].kind, p[2].flags, p[2].xid), (pk::COMP, 1, 77));
    assert_eq!(got(&p[2]), Got::Raw(pk::COMP, vec![]));
    assert_eq!(got(&p[3]), E(0x1E, IS_BREAK));
    // With events early, a raw packet goes at once too.
    let m = Machine::new();
    let cfg = KeyboardConfig {
        events_early: true,
        ..KeyboardConfig::default()
    };
    let (mut h, s, k) = kbd(&m, cfg, RING_PAGES);
    k.raw(pk::INBAND, 0, 0, &keyboard::event(0x2C, 0)[..8]);
    assert_eq!(
        gots(&s.drain(&mut h)),
        [Got::Raw(pk::INBAND, vec![3, 0, 0, 0, 0x2C, 0, 0, 0])]
    );
    assert!(k.faults().is_empty(), "{:?}", k.faults());
}

/// 1,000 keys, make and break, through a ring of 4 KiB that takes 102
/// keystrokes at a time: the host waits for the guest's signal while the
/// ring is full, and every keystroke arrives once, in order.
#[test]
fn a_burst_of_a_thousand_keys_gets_through_a_ring_that_fills() {
    let m = Machine::new();
    let (mut h, s, k) = kbd(&m, KeyboardConfig::default(), 4);
    request(&s, &mut h);
    assert_eq!(gots(&s.drain(&mut h)), [C(1), R(ACCEPTED)]);
    let keys = if cfg!(miri) { 150 } else { 1000 };
    let key = |i: usize| ((i * 7) % 0x58 + 1) as u8;
    let e0 = |i: usize| i.is_multiple_of(5);
    let mut want = Vec::new();
    for i in 0..keys {
        k.press(key(i), e0(i));
        k.release(key(i), e0(i));
        let x = if e0(i) { IS_E0 } else { 0 };
        want.push(E(key(i).into(), x));
        want.push(E(key(i).into(), x | IS_BREAK));
    }
    while h.step() {}
    // 40 bytes a keystroke, trailer included: 102 fit in 4,096 bytes
    // and leave 16, too few for the next.
    assert_eq!(k.sent(), 2 + 102);
    assert_eq!(s.inb.free(), Ok(16));
    assert_eq!((k.full(), k.waiting()), (1, 2 * keys - 102));
    assert_ne!(s.inb.pending_send_size(), 0);
    // A guest that reads without signalling gets nothing more.
    let mut read = s.inb.read_all().unwrap();
    while h.step() {}
    assert_eq!(s.inb.read(), Ok(None));
    assert_eq!(k.sent(), 2 + 102);
    // Its signal lets the host go on; from here it reads by the rule.
    h.signal_event(9, 0);
    read.extend(s.drain(&mut h));
    assert_eq!(gots(&read), want);
    assert_eq!(k.waiting(), 0);
    assert_eq!(k.sent() as usize, 2 + 2 * keys);
    assert!(k.full() as usize >= 2 * keys / 102, "{}", k.full());
    assert!(k.faults().is_empty(), "{:?}", k.faults());
}

#[test]
fn the_keyboard_records_a_guest_that_breaks_its_rules() {
    let m = Machine::new();
    let (mut h, s, k) = kbd(&m, KeyboardConfig::default(), RING_PAGES);
    // Not inband; an empty body; LED_INDICATORS, which no guest sends;
    // then a request for version 2.0, which is refused.
    s.send(&mut h, pk::COMP, 0, 5, &[]);
    s.send(&mut h, pk::INBAND, FLAG_COMPLETION, 2, &[]);
    s.send(&mut h, pk::INBAND, 0, 0, &[4, 0, 0, 0, 1, 0, 0, 0]);
    s.send(
        &mut h,
        pk::INBAND,
        FLAG_COMPLETION,
        1,
        &keyboard::protocol_request(0x0002_0000),
    );
    assert_eq!(gots(&s.drain(&mut h)), [C(1), R(0)]);
    // A second request, without the completion flag: not answered.
    s.send(
        &mut h,
        pk::INBAND,
        0,
        3,
        &keyboard::protocol_request(VERSION),
    );
    assert!(s.drain(&mut h).is_empty());
    assert_eq!(k.requests().len(), 2);
    assert_eq!((k.requests()[1].flags, k.requests()[1].xid), (0, 3));
    // A broken outbound ring: one fault, and never read again.
    s.out.set_write_index(4);
    for _ in 0..2 {
        h.signal_event(9, 0);
        while h.step() {}
    }
    let faults = k.faults();
    for want in [
        "a packet of type 11 from the guest",
        "a message of 0 bytes",
        "a message of type 4 from the guest",
        "a PROTOCOL_REQUEST for version 0x20000",
        "a PROTOCOL_REQUEST without the completion flag (flags 0x0)",
        "a second PROTOCOL_REQUEST",
        "the keyboard's outbound ring broke",
    ] {
        assert!(
            faults.iter().any(|f| f.starts_with(want)),
            "{want:?} not in {faults:#?}"
        );
    }
    assert_eq!(faults.len(), 7, "{faults:#?}");
}
