//! The video device's own round trips, with the test as the guest on the
//! rings: the whole flow with every message's bytes written out by hand
//! from the design's table, each switch, messages that wait for room, and
//! each fault the device records for a guest that breaks its rules.

use super::*;
use crate::ring::{FLAG_COMPLETION, Packet, kind as pk};
use crate::video::{
    self, COMMON_MODES, DEFAULT_MODE, Guest, PIPE_DATA, Situation, VERSION_3_5, Video, VideoConfig,
};

fn w(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

fn q(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

/// A video device on channel 4, open on a ring of `pages` pages in the
/// video's channel frame.
fn vid(m: &Machine, cfg: VideoConfig, pages: u64) -> (Host<'_>, Side<'_>, Video) {
    let v = Video::with(cfg);
    let (h, s) = Side::open(m, 4, machine::VIDEO_CHANNEL, pages, Box::new(v.clone()));
    (h, s, v)
}

/// The guest says `g` as synthvid does: inband, flags 0, transaction 0.
fn say(s: &Side<'_>, h: &mut Host<'_>, g: &Guest) {
    s.send(h, pk::INBAND, 0, 0, &g.encode());
}

/// A host message as the guest reads it, its packet and both headers
/// checked exact: its type and payload.
fn heard(p: &Packet) -> (u32, Vec<u8>) {
    assert_eq!(
        (p.kind, p.flags, p.xid, p.header_len),
        (pk::INBAND, 0, 0, 16)
    );
    let b = p.body();
    let (size, own) = (le32(b, 4) as usize, le32(b, 12) as usize);
    assert_eq!((le32(b, 0), size), (PIPE_DATA, own), "{b:02x?}");
    assert_eq!(b.len(), (8 + size).div_ceil(8) * 8, "{b:02x?}");
    assert!(b[8 + size..].iter().all(|&x| x == 0), "padding");
    (le32(b, 8), b[16..8 + size].to_vec())
}

fn kinds(p: &[Packet]) -> Vec<u32> {
    p.iter().map(|p| heard(p).0).collect()
}

/// The guest's messages of the honest flow, as `synthvid` sends them.
const VRAM: u64 = 0xF800_0000;
const MODE: Situation = Situation {
    context: 0,
    outputs: 1,
    active: 1,
    offset: 0,
    depth: 32,
    width: 1024,
    height: 768,
    pitch: 4096,
};
const POSITION: Guest = Guest::Position {
    visible: 1,
    output: 0,
    x: 0,
    y: 0,
};

fn vram(context: u64) -> Guest {
    Guest::Vram {
        context,
        given: 1,
        gpa: context,
    }
}

fn shape() -> Guest {
    Guest::Shape {
        part: 0xFF,
        argb: 1,
        width: 1,
        height: 1,
        hot_x: 0,
        hot_y: 0,
        pixels: vec![0, 1, 1, 1],
    }
}

fn dirt(rects: &[[i32; 4]]) -> Guest {
    Guest::Dirt {
        output: 0,
        rects: rects.to_vec(),
    }
}

/// A device taken through the version, the modes and the VRAM.
fn up_to_situation(m: &Machine, cfg: VideoConfig) -> (Host<'_>, Side<'_>, Video) {
    let (mut h, s, v) = vid(m, cfg, RING_PAGES);
    for g in [
        Guest::Version(VERSION_3_5),
        Guest::Resolution(64),
        vram(VRAM),
    ] {
        say(&s, &mut h, &g);
        s.drain(&mut h);
    }
    (h, s, v)
}

#[test]
fn the_whole_flow_has_the_design_s_bytes() {
    let m = Machine::new();
    let (mut h, s, v) = vid(&m, VideoConfig::default(), RING_PAGES);
    // VERSION_REQUEST, 4 payload bytes: the pipe's size counts the
    // synthvid header's 8 and the payload, as does the synthvid size.
    let g = Guest::Version(VERSION_3_5).encode();
    assert_eq!(g, cat(&[&w(1), &w(12), &w(1), &w(12), &[3, 0, 5, 0]]));
    s.send(&mut h, pk::INBAND, 0, 0, &g);
    let p = s.drain(&mut h);
    assert_eq!(p.len(), 1);
    // VERSION_RESPONSE, 6: 3.5, accepted, one output; padded to 24.
    assert_eq!(
        p[0].body(),
        cat(&[&w(1), &w(14), &w(2), &w(14), &[3, 0, 5, 0, 1, 1], &[0, 0]])
    );
    // RESOLUTION_REQUEST, 1: 64 modes at most.
    let g = Guest::Resolution(64).encode();
    assert_eq!(g, cat(&[&w(1), &w(9), &w(13), &w(9), &[64]]));
    s.send(&mut h, pk::INBAND, 0, 0, &g);
    let p = s.drain(&mut h);
    // RESOLUTION_RESPONSE, 131 + 4 × 16 = 195.
    let b = p[0].body();
    assert_eq!(&b[..16], cat(&[&w(1), &w(203), &w(14), &w(203)]));
    assert_eq!(b.len(), 216);
    assert_eq!(&b[16..24], [0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]);
    assert_eq!(&b[144..147], [16, 2, 0]);
    assert_eq!(
        &b[147..151],
        cat(&[&640u16.to_le_bytes(), &480u16.to_le_bytes()])
    );
    assert_eq!(
        &b[155..159],
        cat(&[&1024u16.to_le_bytes(), &768u16.to_le_bytes()])
    );
    let modes: Vec<(u16, u16)> = b[147..211]
        .chunks(4)
        .map(|c| {
            (
                u16::from_le_bytes([c[0], c[1]]),
                u16::from_le_bytes([c[2], c[3]]),
            )
        })
        .collect();
    assert_eq!(modes, COMMON_MODES);
    assert_eq!(COMMON_MODES[usize::from(DEFAULT_MODE)], (1024, 768));
    // VRAM_LOCATION, 17: the context, GPA given, the GPA.
    let g = vram(VRAM).encode();
    assert_eq!(
        g,
        cat(&[&w(1), &w(25), &w(3), &w(25), &q(VRAM), &[1], &q(VRAM)])
    );
    s.send(&mut h, pk::INBAND, 0, 0, &g);
    let p = s.drain(&mut h);
    // VRAM_LOCATION_ACK, 8: the context.
    assert_eq!(p[0].body(), cat(&[&w(1), &w(16), &w(4), &w(16), &q(VRAM)]));
    // POINTER_POSITION, 10, and POINTER_SHAPE, 22: no answer.
    let g = POSITION.encode();
    assert_eq!(
        g,
        cat(&[&w(1), &w(18), &w(7), &w(18), &[1, 0], &w(0), &w(0)])
    );
    s.send(&mut h, pk::INBAND, 0, 0, &g);
    let g = shape().encode();
    let shape_bytes = cat(&[
        &w(1),
        &w(30),
        &w(8),
        &w(30),
        &[0xFF, 1],
        &w(1),
        &w(1),
        &w(0),
        &w(0),
        &[0, 1, 1, 1],
    ]);
    assert_eq!(g, shape_bytes);
    s.send(&mut h, pk::INBAND, 0, 0, &g);
    assert!(s.drain(&mut h).is_empty());
    // SITUATION_UPDATE, 27: one output, 1024 × 768 at 32 bits.
    let g = Guest::Situation(MODE).encode();
    let situation_bytes = cat(&[
        &w(1),
        &w(35),
        &w(5),
        &w(35),
        &q(0),
        &[1, 1],
        &w(0),
        &[32],
        &w(1024),
        &w(768),
        &w(4096),
    ]);
    assert_eq!(g, situation_bytes);
    s.send(&mut h, pk::INBAND, 0, 0, &g);
    let p = s.drain(&mut h);
    // SITUATION_UPDATE_ACK, 8.
    assert_eq!(p[0].body(), cat(&[&w(1), &w(16), &w(6), &w(16), &q(0)]));
    // FEATURE_CHANGE, 4: dirt, pointer position and shape, no situation.
    assert!(!v.dirt_needed());
    v.feature_change(true);
    assert!(v.dirt_needed());
    let p = s.drain(&mut h);
    assert_eq!(
        p[0].body(),
        cat(&[&w(1), &w(12), &w(9), &w(12), &[1, 1, 1, 0], &[0; 4]])
    );
    // DIRT, 18: output 0, one rectangle, the whole mode.
    let g = dirt(&[[0, 0, 1024, 768]]).encode();
    let dirt_bytes = cat(&[
        &w(1),
        &w(26),
        &w(10),
        &w(26),
        &[0, 1],
        &w(0),
        &w(0),
        &w(1024),
        &w(768),
    ]);
    assert_eq!(g, dirt_bytes);
    s.send(&mut h, pk::INBAND, 0, 0, &g);
    assert!(s.drain(&mut h).is_empty());
    // Every payload's size, by the table.
    let guest_sizes: Vec<usize> = [
        Guest::Version(VERSION_3_5),
        vram(VRAM),
        Guest::Situation(MODE),
        POSITION,
        shape(),
        dirt(&[[0, 0, 1, 1]]),
        Guest::Resolution(64),
    ]
    .iter()
    .map(|g| g.encode().len() - 16)
    .collect();
    assert_eq!(guest_sizes, [4, 17, 27, 10, 22, 18, 1]);
    let host_sizes: Vec<usize> = [
        video::version_response(VERSION_3_5, true, 1),
        video::vram_ack(0),
        video::situation_ack(0),
        video::feature_change(true, true, true, false),
        video::resolution_response(3, 0, &[(1, 1), (2, 2), (3, 3)]),
    ]
    .iter()
    .map(|b| b.len() - 16)
    .collect();
    assert_eq!(host_sizes, [6, 8, 8, 4, 131 + 4 * 3]);
    // What the device recorded.
    assert_eq!(
        v.guest(),
        [
            Guest::Version(VERSION_3_5),
            Guest::Resolution(64),
            vram(VRAM),
            POSITION,
            shape(),
            Guest::Situation(MODE),
            dirt(&[[0, 0, 1024, 768]]),
        ]
    );
    assert_eq!(v.situations(), [MODE]);
    assert_eq!(v.dirts(), [[0, 0, 1024, 768]]);
    assert_eq!((v.sent(), v.waiting(), v.full()), (5, 0, 0));
    assert!(v.faults().is_empty(), "{:?}", v.faults());
    // The host stops wanting dirt: a DIRT the guest wrote before it read
    // the change is late, not a fault; once it wants dirt again, none is.
    v.feature_change(false);
    say(&s, &mut h, &dirt(&[[8, 16, 24, 32]]));
    let p = s.drain(&mut h);
    assert_eq!(heard(&p[0]), (video::FEATURE_CHANGE, vec![0, 1, 1, 0]));
    assert!(!v.dirt_needed());
    v.feature_change(true);
    s.drain(&mut h);
    say(&s, &mut h, &dirt(&[[0, 0, 8, 16], [1016, 752, 1024, 768]]));
    s.drain(&mut h);
    assert_eq!(v.late_dirts(), 1);
    assert_eq!(
        v.dirts(),
        [
            [0, 0, 1024, 768],
            [8, 16, 24, 32],
            [0, 0, 8, 16],
            [1016, 752, 1024, 768],
        ]
    );
    assert!(v.faults().is_empty(), "{:?}", v.faults());
}

#[test]
fn every_switch_changes_only_what_it_names() {
    let version = Guest::Version(VERSION_3_5);
    // A refusal: 3.5 not accepted, and nothing after it is taken.
    let m = Machine::new();
    let cfg = VideoConfig {
        accept: false,
        ..VideoConfig::default()
    };
    let (mut h, s, v) = vid(&m, cfg, RING_PAGES);
    say(&s, &mut h, &version);
    let p = s.drain(&mut h);
    assert_eq!(
        heard(&p[0]),
        (video::VERSION_RESPONSE, vec![3, 0, 5, 0, 0, 1])
    );
    say(&s, &mut h, &Guest::Resolution(64));
    assert!(s.drain(&mut h).is_empty());
    assert_eq!(
        v.faults(),
        ["RESOLUTION_REQUEST before the host accepted a version"]
    );

    // The modes and the default, as configured.
    let m = Machine::new();
    let cfg = VideoConfig {
        modes: vec![(800, 600), (1280, 800)],
        default: 1,
        ..VideoConfig::default()
    };
    let (mut h, s, v) = vid(&m, cfg, RING_PAGES);
    say(&s, &mut h, &version);
    say(&s, &mut h, &Guest::Resolution(64));
    // The guest wrote both before reading: a fault, and no modes.
    let p = s.drain(&mut h);
    assert_eq!(kinds(&p), [video::VERSION_RESPONSE]);
    assert_eq!(v.faults().len(), 1);
    say(&s, &mut h, &Guest::Resolution(64));
    let (k, pl) = heard(&s.drain(&mut h)[0]);
    assert_eq!(k, video::RESOLUTION_RESPONSE);
    assert_eq!(&pl[..128], video::edid());
    assert_eq!(&pl[128..], [2, 1, 0, 0x20, 3, 0x58, 2, 0, 5, 0x20, 3]);

    // A wrong VRAM ACK, and a guest that carries on regardless.
    let m = Machine::new();
    let cfg = VideoConfig {
        wrong_vram_ack: true,
        ..VideoConfig::default()
    };
    let (mut h, s, v) = vid(&m, cfg, RING_PAGES);
    say(&s, &mut h, &version);
    s.drain(&mut h);
    say(&s, &mut h, &vram(VRAM));
    assert_eq!(
        heard(&s.drain(&mut h)[0]),
        (video::VRAM_LOCATION_ACK, q(VRAM + 1).to_vec())
    );
    say(&s, &mut h, &Guest::Situation(MODE));
    s.drain(&mut h);
    assert_eq!(v.faults(), ["SITUATION_UPDATE after a wrong VRAM ACK"]);

    // Wrong header sizes and another pipe type, in every message the
    // device builds; the payloads are unchanged.
    let m = Machine::new();
    let cfg = VideoConfig {
        bad_header_sizes: true,
        pipe_type: 2,
        ..VideoConfig::default()
    };
    let (mut h, s, _v) = vid(&m, cfg, RING_PAGES);
    say(&s, &mut h, &version);
    let p = s.drain(&mut h);
    assert_eq!(
        p[0].body(),
        cat(&[&w(2), &w(22), &w(2), &w(10), &[3, 0, 5, 0, 1, 1], &[0, 0]])
    );

    // A host that stops answering after two; a FEATURE_CHANGE before
    // every answer; no SITUATION_UPDATE_ACK.
    let m = Machine::new();
    let cfg = VideoConfig {
        answer: Some(2),
        feature_each_answer: Some(true),
        ..VideoConfig::default()
    };
    let (mut h, s, v) = vid(&m, cfg, RING_PAGES);
    let mut heard_kinds = Vec::new();
    for g in [version.clone(), Guest::Resolution(64), vram(VRAM)] {
        say(&s, &mut h, &g);
        heard_kinds.extend(kinds(&s.drain(&mut h)));
    }
    use video::{FEATURE_CHANGE as F, RESOLUTION_RESPONSE as RR, VERSION_RESPONSE as VR};
    assert_eq!(heard_kinds, [F, VR, F, RR]);
    assert!(v.dirt_needed());
    assert_eq!(v.guest().len(), 3);
    let cfg = VideoConfig {
        situation_ack: false,
        ..VideoConfig::default()
    };
    let m = Machine::new();
    let (mut h, s, v) = up_to_situation(&m, cfg);
    say(&s, &mut h, &Guest::Situation(MODE));
    assert!(s.drain(&mut h).is_empty());
    assert_eq!(v.situations(), [MODE]);
    assert!(v.faults().is_empty(), "{:?}", v.faults());

    // Raw packets go in order with the device's own: malformed modes, a
    // count above what follows, and an unasked answer.
    let m = Machine::new();
    let (mut h, s, v) = vid(&m, VideoConfig::default(), RING_PAGES);
    let short = video::resolution_response(5, 7, &[(640, 480)]);
    assert_eq!(short.len(), 16 + 131 + 4);
    assert_eq!(&short[144..151], [5, 7, 0, 0x80, 2, 0xE0, 1]);
    v.raw(pk::INBAND, 0, 0, &short);
    v.feature_change(false);
    v.raw(pk::INBAND, 0, 0, &video::vram_ack(9));
    let p = s.drain(&mut h);
    assert_eq!(p[0].body()[..short.len()], short);
    assert_eq!(kinds(&p[1..]), [F, video::VRAM_LOCATION_ACK]);
    assert!(v.faults().is_empty(), "{:?}", v.faults());
}

/// FEATURE_CHANGEs through a ring of 4 KiB that takes 85 at a time: the
/// host waits for the guest's signal while the ring is full, and every
/// one arrives once, in order.
#[test]
fn messages_wait_for_room_in_order() {
    let m = Machine::new();
    let (mut h, s, v) = vid(&m, VideoConfig::default(), 4);
    let n: usize = if cfg!(miri) { 120 } else { 300 };
    for i in 0..n {
        v.feature_change(i.is_multiple_of(3));
    }
    while h.step() {}
    // 48 bytes each, trailer included.
    assert_eq!((v.sent(), v.full()), (85, 1));
    let p = s.drain(&mut h);
    assert_eq!(p.len(), n);
    for (i, p) in p.iter().enumerate() {
        let dirt = u8::from(i.is_multiple_of(3));
        assert_eq!(
            heard(p),
            (video::FEATURE_CHANGE, vec![dirt, 1, 1, 0]),
            "{i}"
        );
    }
    assert!(v.full() as usize >= n / 85, "{}", v.full());
    assert_eq!(v.waiting(), 0);
}

#[test]
fn the_video_records_a_guest_that_breaks_its_rules() {
    let m = Machine::new();
    let (mut h, s, v) = vid(&m, VideoConfig::default(), RING_PAGES);
    let send = |h: &mut Host<'_>, b: &[u8]| s.send(h, pk::INBAND, 0, 0, b);
    // Before the version: refused, not answered.
    say(&s, &mut h, &Guest::Resolution(64));
    // Version 3.2, with flags and a transaction ID: refused; then 3.5.
    s.send(
        &mut h,
        pk::INBAND,
        FLAG_COMPLETION,
        7,
        &Guest::Version(0x0002_0003).encode(),
    );
    say(&s, &mut h, &Guest::Version(VERSION_3_5));
    let p = s.drain(&mut h);
    assert_eq!(
        heard(&p[0]),
        (video::VERSION_RESPONSE, vec![3, 0, 2, 0, 0, 1])
    );
    assert_eq!(
        heard(&p[1]),
        (video::VERSION_RESPONSE, vec![3, 0, 5, 0, 1, 1])
    );
    assert_eq!(p.len(), 2);
    // Not inband; under the headers; another pipe type; sizes that
    // disagree with each other, or with the body; a payload short of its
    // type's; a type no guest sends.
    s.send(&mut h, pk::COMP, 0, 0, &Guest::Resolution(64).encode());
    send(&mut h, &w(1));
    let mut b = Guest::Resolution(64).encode();
    b[..4].copy_from_slice(&w(2));
    send(&mut h, &b);
    let mut b = Guest::Version(VERSION_3_5).encode();
    b[4] = 13;
    send(&mut h, &b);
    let mut b = Guest::Resolution(64).encode();
    b.resize(32, 0);
    send(&mut h, &b);
    send(&mut h, &video::message(video::VRAM_LOCATION, &[0; 9]));
    send(&mut h, &video::message(video::VERSION_RESPONSE, &[0; 6]));
    // SITUATION_UPDATE before the VRAM's ACK; VRAM_LOCATION with GPA
    // given 0, which is ACKed.
    say(&s, &mut h, &Guest::Situation(MODE));
    say(
        &s,
        &mut h,
        &Guest::Vram {
            context: VRAM,
            given: 0,
            gpa: VRAM,
        },
    );
    let p = s.drain(&mut h);
    assert_eq!(
        kinds(&p),
        [video::SITUATION_UPDATE_ACK, video::VRAM_LOCATION_ACK]
    );
    // DIRT before any FEATURE_CHANGE; then, with dirt needed, a DIRT of
    // nothing, of an empty rectangle, and of two outside the mode.
    say(&s, &mut h, &dirt(&[[0, 0, 8, 8]]));
    v.feature_change(true);
    s.drain(&mut h);
    say(&s, &mut h, &dirt(&[]));
    say(&s, &mut h, &dirt(&[[5, 5, 5, 10]]));
    say(&s, &mut h, &dirt(&[[0, 0, 1025, 768], [-1, 0, 8, 8]]));
    s.drain(&mut h);
    // A broken outbound ring: one fault, and never read again.
    s.out.set_write_index(12);
    for _ in 0..2 {
        h.signal_event(4, 0);
        while h.step() {}
    }
    let faults = v.faults();
    let want = [
        "RESOLUTION_REQUEST before the host accepted a version",
        "a packet with flags 0x1 and transaction ID 0x7",
        "VERSION_REQUEST for 0x20003",
        "a packet of type 11 from the guest",
        "a body of 8 bytes, under the two headers' 16",
        "a pipe message of type 2",
        "a message of type 1 with header sizes 13 and 12 in a body of 24 bytes",
        "a message of type 13 with header sizes 9 and 9 in a body of 32 bytes",
        "a message of type 3 with 9 payload bytes, shorter than its 17",
        "a message of type 2, which the guest never sends",
        "SITUATION_UPDATE before the VRAM's ACK",
        "VRAM_LOCATION with GPA given 0",
        "DIRT while the host has never asked for dirt",
        "DIRT with no rectangles",
        "DIRT of an empty rectangle [5, 5, 5, 10]",
        "DIRT of [0, 0, 1025, 768], outside 1024x768",
        "DIRT of [-1, 0, 8, 8], outside 1024x768",
        "the video's outbound ring broke",
    ];
    for (i, want) in want.iter().enumerate() {
        assert!(
            faults.get(i).is_some_and(|f| f.starts_with(want)),
            "{want:?} is not fault {i} of {faults:#?}"
        );
    }
    assert_eq!(faults.len(), want.len(), "{faults:#?}");
    // What could not be decoded is recorded by its type and length.
    let g = v.guest();
    assert!(g.contains(&Guest::Other { kind: 13, len: 24 }), "{g:?}");
    assert!(g.contains(&Guest::Other { kind: 2, len: 24 }), "{g:?}");

    // A DIRT before any SITUATION_UPDATE.
    let m = Machine::new();
    let (mut h, s, v) = vid(&m, VideoConfig::default(), RING_PAGES);
    say(&s, &mut h, &Guest::Version(VERSION_3_5));
    v.feature_change(true);
    s.drain(&mut h);
    say(&s, &mut h, &dirt(&[[0, 0, 8, 8]]));
    s.drain(&mut h);
    assert_eq!(v.faults(), ["DIRT before any SITUATION_UPDATE"]);
}
