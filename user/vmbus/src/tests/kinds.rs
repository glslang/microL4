//! M12's kinds (`docs/design.md`, "`vmbus`'s channels"): netvsc's, the
//! keyboard's and the video's channels set up in that order, one at a
//! time, each in its own frame; a kind with no offer, a refusal or a
//! rescind stopping that kind alone; each kind's events, `Attach` and
//! capability its own.

use hvmock::wire::kind as w;
use hvmock::{OfferSpec, REFUSED, Restriction};
use libsys::proto::{Refusal, VmbusAttach};

use super::*;
use crate::gpadl::START as H0;
use crate::layout::{RECEIVE, RING, SEND};

/// The keyboard's and the video's channels in
/// [`Config::with_keyboard_and_video`].
const KEYBOARD: u32 = 9;
const VIDEO: u32 = 4;

/// `kind`'s frame's pages `p`, as vmbus names them to the host.
fn frame_pages(kind: Kind, p: crate::gpadl::Pages) -> Vec<u64> {
    (p.first..p.end())
        .map(|i| START.frame_page(kind, i))
        .collect()
}

/// The lines of the three kinds' bring-up with M12's offers.
fn all_lines() -> Vec<String> {
    vec![
        "vmbus: version 4.0".into(),
        "vmbus: offer 1: storvsc, connection 1, monitor trigger 1".into(),
        "vmbus: offer 4: synthetic video, connection 4".into(),
        "vmbus: offer 3: heartbeat, connection 3".into(),
        "vmbus: offer 9: keyboard, connection 9".into(),
        "vmbus: offer 14: netvsc, connection 14, monitor trigger 14".into(),
        format!(
            "vmbus: offer 17: {}, connection 17, monitor trigger 17",
            hvmock::wire::guid_text(&hvmock::OfferSpec::unknown(17, 17).kind)
        ),
        "vmbus: netvsc channel 14 open, connection 14".into(),
        "vmbus: keyboard channel 9 open, connection 9".into(),
        "vmbus: video channel 4 open, connection 4".into(),
    ]
}

#[test]
fn the_three_kinds_come_up_in_order_each_in_its_own_frame() {
    let m = Machine::new();
    let mut r = Rig::with(&m, Config::with_keyboard_and_video(), Kinds::ALL);
    r.start();
    r.honest();
    assert_eq!(r.lines(), all_lines());
    // netvsc's whole M9 sequence, then the keyboard's ring and open, then
    // the video's: one at a time.
    let mut posts = vec![w::CONNECT, w::CHREQUEST, w::GPADL_CONN, w::GPADL_SUBCONN];
    posts.push(w::CHOPEN);
    posts.push(w::GPADL_CONN);
    posts.extend([w::GPADL_SUBCONN; 9]);
    posts.push(w::GPADL_CONN);
    posts.extend([w::GPADL_SUBCONN; 6]);
    for _ in 0..2 {
        posts.extend([w::GPADL_CONN, w::GPADL_SUBCONN, w::CHOPEN]);
    }
    assert_eq!(r.kinds(), posts);

    // Every GPADL names its own kind's frame and nothing else.
    for (h, kind, channel, pages) in [
        (H0, Kind::Netvsc, NETVSC, RING),
        (H0 + 1, Kind::Netvsc, NETVSC, RECEIVE),
        (H0 + 2, Kind::Netvsc, NETVSC, SEND),
        (H0 + 3, Kind::Keyboard, KEYBOARD, RING),
        (H0 + 4, Kind::Video, VIDEO, RING),
    ] {
        let g = r.host.gpadl(h).unwrap();
        assert_eq!(g.channel, channel, "{h:#x}");
        assert_eq!(g.pages, frame_pages(kind, pages), "{h:#x}");
        let frame = START.frame(kind) / 4096..(START.frame(kind) + Start::CHANNEL_SIZE) / 4096;
        assert!(g.pages.iter().all(|p| frame.contains(p)), "{h:#x}");
    }
    assert_eq!(r.host.gpadls().len(), 5);
    for (channel, gpadl) in [(KEYBOARD, H0 + 3), (VIDEO, H0 + 4)] {
        let open = r.host.channel(channel).unwrap().open.unwrap();
        assert_eq!((open.gpadl, open.outbound_pages, open.vp), (gpadl, 16, 0));
    }

    // Each kind's capability names its own connection, signal only, in
    // its own minted slot.
    assert_eq!(r.sys.minted, Kind::ALL);
    assert_eq!(
        r.sys.mints,
        [
            Bus::<Page<'_>>::mint_data(NETVSC),
            Bus::<Page<'_>>::mint_data(KEYBOARD),
            Bus::<Page<'_>>::mint_data(VIDEO),
        ]
    );
    for (k, c) in [(0, NETVSC), (1, KEYBOARD), (2, VIDEO)] {
        assert_eq!(
            Restriction::from_data(r.sys.mints[k]),
            Some(Restriction::signal_only(c))
        );
    }
    assert_eq!(
        Kind::ALL.map(Kind::minted),
        [slot::MINTED, slot::KEYBOARD_MINTED, slot::VIDEO_MINTED]
    );

    // The keyboard's and video's words: no buffers' GPADLs; the video's
    // MMIO size.
    let kbd = VmbusAttach {
        channel: KEYBOARD,
        connection: KEYBOARD,
        ring_gpadl: H0 + 3,
        rx_gpadl: 0,
        tx_gpadl: 0,
        version: version(4, 0),
        flags1: 0,
        montrig: KEYBOARD as u8,
        flags2: 0,
        vp_index: 0,
        mmio: 0,
    };
    let vid = VmbusAttach {
        channel: VIDEO,
        connection: VIDEO,
        ring_gpadl: H0 + 4,
        mmio: OfferSpec::VIDEO_MMIO,
        montrig: VIDEO as u8,
        ..kbd
    };
    assert_eq!(r.bus.attached(Kind::Keyboard), Some(kbd));
    assert_eq!(r.bus.attached(Kind::Video), Some(vid));
    assert_eq!(r.bus.attached(Kind::Netvsc).unwrap().rx_gpadl, H0 + 1);
    assert_eq!(VmbusAttach::from_words(vid.to_words()), Some(vid));
    for (k, a) in [(Kind::Keyboard, kbd), (Kind::Video, vid)] {
        assert_eq!(
            r.bus.request(Request::Attach(k), |_| panic!("not saved")),
            Answer::Attach(k, a)
        );
    }
    assert!(r.bus.done());

    let s = r.bus.stats();
    assert_eq!(
        (s.netvsc_channel, s.keyboard_channel, s.video_channel),
        (14, 9, 4)
    );
    assert_eq!(
        format!("{s}"),
        format!(
            "version 4.0, 6 offers, netvsc channel 14, keyboard channel 9, video channel 4, {} messages, 0 events relayed, 0 stray events, {} Eoms, 0 post retries, 0 ignored messages",
            s.messages, s.eoms
        )
    );
}

#[test]
fn only_the_kinds_asked_for_come_up() {
    // The video alone: the keyboard's and netvsc's offers are left alone,
    // and their drivers' `Attach` is `Unavailable` at once.
    let m = Machine::new();
    let mut r = Rig::with(
        &m,
        Config::with_keyboard_and_video(),
        Kinds::NONE.with(Kind::Video),
    );
    assert_eq!(
        r.bus
            .request(Request::Attach(Kind::Netvsc), |_| panic!("saved")),
        Answer::Refused(Refusal::Unavailable)
    );
    assert_eq!(
        r.bus.request(Request::Attach(Kind::Video), |k| {
            assert_eq!(k, Kind::Video);
            true
        }),
        Answer::Saved
    );
    r.start();
    r.honest();
    assert_eq!(
        r.lines().last(),
        Some(&"vmbus: video channel 4 open, connection 4")
    );
    assert_eq!(r.host.gpadls().len(), 1);
    assert_eq!(
        r.host.gpadl(H0).unwrap().pages,
        frame_pages(Kind::Video, RING)
    );
    assert_eq!(r.sys.minted, [Kind::Video]);
    let vid = r.bus.attached(Kind::Video).unwrap();
    assert_eq!(
        r.bus.release(),
        Some((Kind::Video, Answer::Attach(Kind::Video, vid)))
    );
    assert_eq!(r.bus.release(), None);
    for k in [Kind::Netvsc, Kind::Keyboard] {
        assert!(r.bus.stopped(k));
        assert_eq!(
            r.bus.request(Request::Attach(k), |_| panic!("saved")),
            Answer::Refused(Refusal::Unavailable)
        );
    }
    let s = r.bus.stats();
    assert_eq!(
        (s.netvsc_channel, s.keyboard_channel, s.video_channel),
        (0, 0, 4)
    );
    // Their events are stray.
    r.host.signal_guest(NETVSC);
    r.host.signal_guest(KEYBOARD);
    r.run();
    assert_eq!(r.sys.signals, 0);
    assert_eq!(r.bus.stats().stray, 2);
}

#[test]
fn a_kind_with_no_offer_does_not_stop_the_next() {
    // M9's offers: no keyboard and no video. Each says so, and the last
    // kind done ends set-up.
    let m = Machine::new();
    let mut r = Rig::with(&m, Config::default(), Kinds::ALL);
    for k in [Kind::Keyboard, Kind::Video] {
        assert_eq!(r.bus.request(Request::Attach(k), |_| true), Answer::Saved);
    }
    r.start();
    r.honest();
    let mut lines = default_lines();
    lines.push("vmbus: no keyboard offer".into());
    lines.push("vmbus: no video offer".into());
    assert_eq!(r.lines(), lines);
    assert!(r.bus.done());
    assert_eq!(
        [r.bus.release(), r.bus.release(), r.bus.release()],
        [
            Some((Kind::Keyboard, Answer::Refused(Refusal::Unavailable))),
            Some((Kind::Video, Answer::Refused(Refusal::Unavailable))),
            None
        ]
    );

    // No netvsc offer: the keyboard and video still come up.
    let m = Machine::new();
    let mut cfg = Config::with_keyboard_and_video();
    cfg.offers.retain(|o| o.kind != hvmock::guid::NETVSC);
    let mut r = Rig::with(&m, cfg, Kinds::ALL);
    r.start();
    r.honest();
    let tail = &r.lines()[r.lines().len() - 3..];
    assert_eq!(
        tail,
        [
            "vmbus: no netvsc offer",
            "vmbus: keyboard channel 9 open, connection 9",
            "vmbus: video channel 4 open, connection 4",
        ]
    );
    // The first offer of each type is the one taken, in the order offered;
    // the keyboard's ring is H0, the first GPADL made.
    assert_eq!(r.host.gpadl(H0).unwrap().channel, KEYBOARD);
    assert!(r.bus.stopped(Kind::Netvsc));
}

#[test]
fn a_refusal_stops_its_kind_alone() {
    // The host refuses the keyboard's open: its ring's GPADL is torn
    // down, and then the video comes up.
    let m = Machine::new();
    let mut cfg = Config::with_keyboard_and_video();
    cfg.open_status_of = vec![(KEYBOARD, REFUSED)];
    let mut r = Rig::with(&m, cfg, Kinds::ALL);
    assert_eq!(
        r.bus.request(Request::Attach(Kind::Keyboard), |_| true),
        Answer::Saved
    );
    r.start();
    r.honest();
    let tail = &r.lines()[r.lines().len() - 4..];
    assert_eq!(
        tail,
        [
            "vmbus: netvsc channel 14 open, connection 14",
            "vmbus: keyboard channel 9: the host refused the open (status 0xc0000001); setup stopped",
            "vmbus: keyboard channel 9: its GPADLs torn down",
            "vmbus: video channel 4 open, connection 4",
        ]
    );
    assert!(r.host.gpadl(H0 + 3).is_none(), "the keyboard's ring");
    assert_eq!(r.host.gpadl(H0 + 4).unwrap().channel, VIDEO);
    assert_eq!(r.sys.minted, [Kind::Netvsc, Kind::Video]);
    assert_eq!(
        r.bus.release(),
        Some((Kind::Keyboard, Answer::Refused(Refusal::Unavailable)))
    );
    // Its events relay to nothing.
    r.host.signal_guest(KEYBOARD);
    r.run();
    assert_eq!((r.sys.signals, r.bus.stats().stray), (0, 1));

    // A refused ring GPADL: nothing to tear down, and the next goes on.
    // netvsc's three GPADLs are 0 to 2, the keyboard's ring the fourth.
    let m = Machine::new();
    let mut cfg = Config::with_keyboard_and_video();
    cfg.gpadl_status = vec![0, 0, 0, REFUSED];
    let mut r = Rig::with(&m, cfg, Kinds::ALL);
    r.start();
    r.honest();
    let tail = &r.lines()[r.lines().len() - 2..];
    assert_eq!(
        tail,
        [
            "vmbus: keyboard channel 9: the host refused the ring's GPADL (status 0xc0000001); setup stopped",
            "vmbus: video channel 4 open, connection 4",
        ]
    );
    assert!(r.bus.stopped(Kind::Keyboard));
    assert!(r.bus.attached(Kind::Video).is_some());
    assert!(r.bus.done());

    // netvsc's send buffer refused: M9's teardown, then the keyboard.
    let m = Machine::new();
    let mut cfg = Config::with_keyboard_and_video();
    cfg.gpadl_status = vec![0, 0, REFUSED];
    let mut r = Rig::with(&m, cfg, Kinds::ALL);
    r.start();
    r.honest();
    assert!(
        r.lines()
            .contains(&"vmbus: netvsc channel 14: its GPADLs torn down")
    );
    assert_eq!(r.sys.minted, [Kind::Keyboard, Kind::Video]);
    assert!(r.host.channel(NETVSC).unwrap().open.is_none());
}

#[test]
fn each_kind_s_events_reach_its_own_driver_alone() {
    let m = Machine::new();
    let mut r = Rig::with(&m, Config::with_keyboard_and_video(), Kinds::ALL);
    r.start();
    assert_eq!(
        Kind::ALL.map(Kind::notification),
        [slot::NETVSC_NTFN, slot::KEYBOARD_NTFN, slot::VIDEO_NTFN]
    );
    for (i, channel) in [NETVSC, KEYBOARD, VIDEO].into_iter().enumerate() {
        let before = r.sys.by_kind;
        r.host.signal_guest(channel);
        r.run();
        let mut want = before;
        want[i] += 1;
        assert_eq!(r.sys.by_kind, want, "channel {channel}");
    }
    // All three in one scan: one signal each, three events.
    for c in [VIDEO, KEYBOARD, NETVSC, 3] {
        r.host.signal_guest(c);
    }
    r.run();
    assert_eq!(r.sys.by_kind, [2, 2, 2]);
    let s = r.bus.stats();
    assert_eq!((s.events, s.stray), (6, 1));
}

#[test]
fn an_up_kind_s_rescind_revokes_its_capability_alone() {
    for (kind, channel) in [
        (Kind::Netvsc, NETVSC),
        (Kind::Keyboard, KEYBOARD),
        (Kind::Video, VIDEO),
    ] {
        let m = Machine::new();
        let mut r = Rig::with(&m, Config::with_keyboard_and_video(), Kinds::ALL);
        r.start();
        r.host.rescind(channel);
        r.run();
        r.honest();
        assert_eq!(r.sys.revoked, [kind], "{kind}");
        assert_eq!(
            r.lines().last().unwrap(),
            &format!("vmbus: {kind} channel {channel} rescinded")
        );
        for k in Kind::ALL {
            assert_eq!(r.bus.stopped(k), k == kind, "{kind}: {k}");
            assert_eq!(r.bus.attached(k).is_some(), k != kind, "{kind}: {k}");
        }
        assert_eq!(
            r.bus.request(Request::Attach(kind), |_| panic!("saved")),
            Answer::Refused(Refusal::Unavailable)
        );
        let s = r.bus.stats();
        let ids = [s.netvsc_channel, s.keyboard_channel, s.video_channel];
        assert_eq!(ids[kind.index()], 0);
        assert_eq!(ids.iter().filter(|&&id| id != 0).count(), 2);
        // Its events are stray; the others' still relay.
        r.host.signal_guest(channel);
        for c in [NETVSC, KEYBOARD, VIDEO] {
            if c != channel {
                r.host.signal_guest(c);
            }
        }
        r.run();
        let mut want = [1, 1, 1];
        want[kind.index()] = 0;
        assert_eq!(r.sys.by_kind, want, "{kind}");
        assert_eq!(r.bus.stats().stray, 1);
    }
}

#[test]
fn a_rescind_mid_set_up_moves_on_to_the_next_kind() {
    // With the keyboard and video alone, the posts are CONNECT (0),
    // CHREQUEST (1), the keyboard's ring (2, 3), its CHOPEN (4), the
    // video's ring (5, 6) and CHOPEN (7). The host holds its answer to
    // the keyboard's CHOPEN and rescinds the keyboard's channel.
    let kinds = Kinds::NONE.with(Kind::Keyboard).with(Kind::Video);
    let m = Machine::new();
    let cfg = Config {
        hold_from: Some(4),
        ..Config::with_keyboard_and_video()
    };
    let mut r = Rig::with(&m, cfg, kinds);
    assert_eq!(
        r.bus.request(Request::Attach(Kind::Keyboard), |_| true),
        Answer::Saved
    );
    r.start();
    assert_eq!(r.host.held(), 1);
    assert!(r.bus.attached(Kind::Keyboard).is_none() && !r.bus.stopped(Kind::Keyboard));
    r.host.rescind(KEYBOARD);
    r.run();
    assert!(r.bus.stopped(Kind::Keyboard));
    assert_eq!(
        r.bus.release(),
        Some((Kind::Keyboard, Answer::Refused(Refusal::Unavailable)))
    );
    // The video's set-up started at once and waits behind the hold; the
    // late answer to the keyboard's CHOPEN is ignored.
    assert_eq!(r.host.posts().len(), 7);
    r.host.resume();
    r.run();
    assert_eq!(
        r.lines()[r.lines().len() - 2..],
        [
            "vmbus: keyboard channel 9 rescinded",
            "vmbus: video channel 4 open, connection 4",
        ]
    );
    assert_eq!(r.bus.stats().ignored, 1);
    assert_eq!(r.sys.minted, [Kind::Video]);
    assert!(r.sys.revoked.is_empty());
    assert!(r.bus.done());

    // A rescind during a refused kind's teardown: the GPADL_DISCONNRESP
    // it waits for is ignored, and the next kind starts. The keyboard's
    // open is refused, and the host holds the answer to its ring's
    // teardown (post 5).
    let m = Machine::new();
    let mut cfg = Config {
        hold_from: Some(5),
        ..Config::with_keyboard_and_video()
    };
    cfg.open_status_of = vec![(KEYBOARD, REFUSED)];
    let mut r = Rig::with(&m, cfg, kinds);
    r.start();
    assert_eq!(r.kinds().last(), Some(&w::GPADL_DISCONN));
    r.host.rescind(KEYBOARD);
    r.run();
    r.host.resume();
    r.run();
    assert!(r.bus.attached(Kind::Video).is_some());
    assert!(
        !r.lines()
            .contains(&"vmbus: keyboard channel 9: its GPADLs torn down")
    );
    assert_eq!(r.bus.stats().ignored, 1);

    // A rescind of the video's offer before its turn: there is no video
    // offer when it comes.
    let m = Machine::new();
    let cfg = Config {
        hold_from: Some(4),
        ..Config::with_keyboard_and_video()
    };
    let mut r = Rig::with(&m, cfg, kinds);
    r.start();
    r.host.rescind(VIDEO);
    r.run();
    r.host.resume();
    r.run();
    assert_eq!(
        r.lines()[r.lines().len() - 3..],
        [
            "vmbus: offer 4 rescinded",
            "vmbus: keyboard channel 9 open, connection 9",
            "vmbus: no video offer",
        ]
    );
}

#[test]
fn a_second_offer_of_a_kind_is_not_taken() {
    // Two keyboards: the first offered is set up, the second only kept.
    let m = Machine::new();
    let mut cfg = Config::with_keyboard_and_video();
    cfg.offers.push(OfferSpec::keyboard(20, 20));
    let mut r = Rig::with(&m, cfg, Kinds::NONE.with(Kind::Keyboard));
    r.start();
    r.honest();
    assert_eq!(r.bus.attached(Kind::Keyboard).unwrap().channel, KEYBOARD);
    assert!(r.host.channel(20).unwrap().open.is_none());
    // Its events are stray.
    r.host.signal_guest(20);
    r.run();
    assert_eq!((r.sys.signals, r.bus.stats().stray), (0, 1));
}
