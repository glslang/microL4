//! synthvid against `hvmock`'s video (`docs/design.md`, "`hvmock`'s
//! keyboard and video"): `vmbus` opens the video's channel on the mock
//! host as it would on Hyper-V, synthvid runs on its frame through
//! preemption points at which the host may act, and the test plays term,
//! publishing damage in a page of host RAM; at the end a term `Session`
//! on a host surface publishes the damage of what it draws.

use std::boxed::Box;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;
use std::{format, vec};

use fb::{Format, Geometry};
use hvmock::video::{self as dev, Guest, Situation, VideoConfig};
use hvmock::{Config, Host, Machine, Page, Restriction, machine};
use libsys::mem::Ram;
use libsys::proto::{Rect, Refusal, publish_damage};
use proptest::prelude::*;
use vmbus::{Kind, Kinds};

use crate::{Answer, CHANNEL, DAMAGE, Request, Signal, Start, Status, Video, layout, msg};

#[path = "../../../net/src/tests/preempt.rs"]
mod preempt;

use preempt::{Hook, Preempt, Rng};

mod redteam;

/// The video's channel and connection in the mock's M12 offers.
const VIDEO: u32 = 4;
/// The VRAM: the GOP framebuffer's base on a Generation 2 VM.
const BASE: u64 = 0xF800_0000;

/// vmbus's hypercalls, on the shared host.
struct Hyp<'a, 'm>(&'a RefCell<Host<'m>>);

impl vmbus::Hypervisor for Hyp<'_, '_> {
    fn post_message(&mut self, connection: u32, message_type: u32, payload: &[u8]) -> Status {
        self.0
            .borrow_mut()
            .post_message(connection, message_type, payload)
    }
    fn signal_event(&mut self, connection: u32, flag: u16) -> Status {
        self.0.borrow_mut().signal_event(connection, flag)
    }
    fn eom(&mut self) {
        self.0.borrow_mut().eom()
    }
    fn vp_index(&mut self) -> u32 {
        self.0.borrow().vp_index()
    }
}

/// What vmbus does to the rest of the system.
#[derive(Default)]
struct Sys {
    lines: Vec<String>,
    signalled: bool,
    mints: Vec<u64>,
}

impl vmbus::System for Sys {
    fn say(&mut self, note: &vmbus::Note) {
        self.lines.push(note.to_string());
    }
    fn signal(&mut self, kind: Kind) {
        assert_eq!(kind, Kind::Video);
        self.signalled = true;
    }
    fn mint(&mut self, kind: Kind, data: u64) {
        assert_eq!(kind, Kind::Video);
        self.mints.push(data);
    }
    fn revoke(&mut self, kind: Kind) {
        panic!("vmbus revoked {kind}'s capability");
    }
    fn back_off(&mut self, _ms: u32) {}
}

/// synthvid's restricted capability on the mock host.
struct Cap<'a, 'm> {
    host: &'a RefCell<Host<'m>>,
    cap: Restriction,
    signals: &'a Cell<u64>,
}

impl Signal for Cap<'_, '_> {
    fn signal_event(&mut self, connection: u32) -> Result<Status, libsys::Error> {
        self.signals.set(self.signals.get() + 1);
        Ok(self
            .host
            .borrow_mut()
            .signal_restricted(self.cap, connection, 0))
    }
}

/// The video's frame, as root maps it, through preemption points.
type Window<'m> = Preempt<'m, Page<'m>>;

/// vmbus, the mock host and its video, synthvid, and term's damage page.
struct Rig<'m> {
    m: &'m Machine,
    host: Rc<RefCell<Host<'m>>>,
    bus: vmbus::Bus<Page<'m>>,
    sys: Sys,
    dev: hvmock::Video,
    v: Video<Window<'m>, &'m Ram>,
    hook: Rc<Hook<'m>>,
    cap: Restriction,
    damage: &'m Ram,
    /// term signalled `DAMAGE`.
    damaged: bool,
    lines: Vec<String>,
    signals: Cell<u64>,
}

/// The GOP's 1024 × 768 in an 8 MiB framebuffer.
const GOP: Start = Start {
    base: BASE,
    size: 8 << 20,
    stride: 1024,
    gop: (1024, 768),
    asked: None,
};

impl<'m> Rig<'m> {
    /// vmbus opens the video's channel, and answers `Attach`; synthvid is
    /// made but not started.
    fn new(m: &'m Machine, damage: &'m Ram, cfg: VideoConfig, start: Start) -> Rig<'m> {
        assert_eq!(Start::from_words(start.to_words()), Some(start));
        let dev = hvmock::Video::with(cfg);
        let mut host = Host::new(m, Config::with_keyboard_and_video());
        host.attach(VIDEO, Box::new(dev.clone()));
        let host = Rc::new(RefCell::new(host));
        let vstart = vmbus::Start {
            channel: machine::CHANNEL,
            kinds: Kinds::NONE.with(Kind::Video),
            monitor: machine::MONITOR,
            event_flags: machine::EVENT_FLAGS,
            tsc_hz: 2_000_000_000,
        };
        let mut bus = vmbus::Bus::new(vstart, m.sim(), m.sief());
        let mut sys = Sys::default();
        bus.start(&mut Hyp(&host), &mut sys);
        for _ in 0..1000 {
            let mut did = false;
            if m.take_interrupt() {
                bus.on_signal(&mut Hyp(&host), &mut sys);
                did = true;
            }
            if !(did | host.borrow_mut().step()) {
                break;
            }
        }
        let attach = bus
            .attached(Kind::Video)
            .expect("vmbus opened the video's channel");
        assert_eq!(attach.channel, VIDEO);
        assert_eq!(attach.mmio, hvmock::OfferSpec::VIDEO_MMIO);
        assert_eq!(vstart.frame(Kind::Video), machine::VIDEO_CHANNEL);
        let cap = Restriction::from_data(sys.mints[0]).expect("a restriction");
        let hook = Rc::new(Hook::new());
        let window = Preempt::new(
            m.window(machine::VIDEO_CHANNEL, layout::CHANNEL_SIZE as u64),
            hook.clone(),
        );
        Rig {
            m,
            host,
            bus,
            sys,
            dev,
            v: Video::new(attach, start, window, damage),
            hook,
            cap,
            damage,
            damaged: false,
            lines: Vec::new(),
            signals: Cell::new(0),
        }
    }

    /// A rig on an honest host, started and settled.
    fn up(m: &'m Machine, damage: &'m Ram, start: Start) -> Rig<'m> {
        let mut r = Rig::new(m, damage, VideoConfig::default(), start);
        r.start();
        assert!(r.v.mode().is_some(), "{:?}", r.lines);
        r
    }

    fn notes(&mut self) {
        while let Some(n) = self.v.note() {
            self.lines.push(n.to_string());
        }
    }

    fn start(&mut self) {
        let mut cap = Cap {
            host: &self.host,
            cap: self.cap,
            signals: &self.signals,
        };
        self.v.start(&mut cap);
        self.notes();
        self.run();
    }

    /// One turn of every party; whether anything happened.
    fn turn(&mut self) -> bool {
        let mut did = false;
        if self.m.take_interrupt() {
            self.bus.on_signal(&mut Hyp(&self.host), &mut self.sys);
            did = true;
        }
        let mut bits = 0;
        if std::mem::take(&mut self.sys.signalled) {
            bits |= CHANNEL;
        }
        if std::mem::take(&mut self.damaged) {
            bits |= DAMAGE;
        }
        if bits != 0 {
            self.signal(bits);
            did = true;
        }
        did | self.host.borrow_mut().step()
    }

    /// synthvid's notification, with `bits`.
    fn signal(&mut self, bits: u64) {
        let mut cap = Cap {
            host: &self.host,
            cap: self.cap,
            signals: &self.signals,
        };
        self.v.on_signal(bits, &mut cap);
        self.notes();
    }

    /// Turns until nothing happens and no interrupt waits.
    fn run(&mut self) {
        for _ in 0..1_000_000 {
            if !self.turn() && !self.m.interrupt_pending() {
                return;
            }
        }
        panic!("the rig never settled");
    }

    /// term: a frame's damage, published and signalled.
    fn publish(&mut self, r: Rect) {
        publish_damage(self.damage, r);
        self.damaged = true;
    }

    /// The host asks for dirt, or stops.
    fn feature(&mut self, dirt: bool) {
        self.dev.feature_change(dirt);
        self.run();
    }

    /// The device saw nothing a host would refuse.
    fn honest(&self) {
        assert_eq!(self.dev.faults(), Vec::<String>::new());
        assert_eq!(self.dev.late_dirts(), 0);
        assert!(
            self.host.borrow().log().is_empty(),
            "{:#?}",
            self.host.borrow().log()
        );
    }

    /// `Mode` from root, answered now or saved.
    fn mode(&mut self) -> Answer {
        self.v.request(Request::Mode, || true)
    }
}

/// A page of host RAM for term's damage word.
fn page() -> Ram {
    Ram::new(layout::DAMAGE_SIZE)
}

fn hidden_pointer() -> [Guest; 2] {
    [
        Guest::Position {
            visible: 1,
            output: 0,
            x: 0,
            y: 0,
        },
        Guest::Shape {
            part: 0xFF,
            argb: 1,
            width: 1,
            height: 1,
            hot_x: 0,
            hot_y: 0,
            pixels: vec![0, 1, 1, 1],
        },
    ]
}

fn situation(width: u32, height: u32, pitch: u32) -> Situation {
    Situation {
        context: 0,
        outputs: 1,
        active: 1,
        offset: 0,
        depth: 32,
        width,
        height,
        pitch,
    }
}

fn rect(x1: u16, y1: u16, x2: u16, y2: u16) -> Rect {
    Rect { x1, y1, x2, y2 }
}

#[test]
fn the_gops_1024x768_is_set_step_by_step() {
    let m = Machine::new();
    let d = page();
    let mut r = Rig::new(&m, &d, VideoConfig::default(), GOP);
    // root's Mode waits for the mode.
    assert_eq!(r.mode(), Answer::Saved);
    assert_eq!(r.mode(), Answer::Refused(Refusal::Busy));
    assert_eq!(r.v.release(), None);
    r.start();
    let modes = dev::COMMON_MODES
        .iter()
        .map(|(w, h)| format!("{w}x{h}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        r.lines,
        [
            format!(
                "synthvid: version 3.5, {} modes, the host's default 1024x768",
                dev::COMMON_MODES.len()
            ),
            format!("synthvid: modes {modes}"),
            "synthvid: mode 1024x768, pitch 4096, VRAM at 0xf8000000".to_string(),
        ]
    );
    let mut want = vec![
        Guest::Version(msg::VERSION),
        Guest::Resolution(64),
        Guest::Vram {
            context: BASE,
            given: 1,
            gpa: BASE,
        },
    ];
    want.extend(hidden_pointer());
    want.push(Guest::Situation(situation(1024, 768, 4096)));
    assert_eq!(r.dev.guest(), want);
    let g = Geometry::new(1024, 768, 1024, Format::Bgr).expect("fits");
    assert_eq!(r.v.release(), Some(Answer::Mode(g)));
    assert_eq!(r.v.release(), None);
    assert_eq!(r.mode(), Answer::Mode(g), "answered at once from now on");
    assert_eq!(g.to_words(), [1024 | 768 << 32, 1024 | 2 << 32, 0]);
    let s = r.v.stats();
    assert_eq!(s.version, u64::from(msg::VERSION));
    assert_eq!(s.modes, dev::COMMON_MODES.len() as u64);
    assert_eq!(s.mode, 1024 | 768 << 32);
    assert_eq!((s.dirts, s.dirt_needed, s.dropped), (0, 0, 0));
    assert!(r.dev.dirts().is_empty(), "no dirt asked for");
    r.honest();
}

#[test]
fn an_asked_for_1280x800_is_set_at_its_own_pitch() {
    let m = Machine::new();
    let d = page();
    let start = Start {
        asked: Some((1280, 800)),
        ..GOP
    };
    let mut r = Rig::up(&m, &d, start);
    assert_eq!(
        r.lines.last().map(String::as_str),
        Some("synthvid: mode 1280x800, pitch 5120, VRAM at 0xf8000000")
    );
    assert_eq!(r.dev.situations(), [situation(1280, 800, 5120)]);
    let g = Geometry::new(1280, 800, 1280, Format::Bgr).expect("fits");
    assert_eq!(r.mode(), Answer::Mode(g));
    r.honest();
}

#[test]
fn the_gops_stride_is_its_pitch() {
    let m = Machine::new();
    let d = page();
    let start = Start {
        stride: 1088,
        ..GOP
    };
    let r = Rig::up(&m, &d, start);
    assert_eq!(r.dev.situations(), [situation(1024, 768, 1088 * 4)]);
    assert_eq!(
        r.v.mode().map(|m| m.geometry),
        Geometry::new(1024, 768, 1088, Format::Bgr)
    );
}

/// The lines and answers of a set-up that stops.
fn stops(cfg: VideoConfig, start: Start, line: &str) {
    let m = Machine::new();
    let d = page();
    let mut r = Rig::new(&m, &d, cfg, start);
    assert_eq!(r.mode(), Answer::Saved);
    r.start();
    assert_eq!(
        r.lines.last().map(String::as_str),
        Some(line),
        "{:?}",
        r.lines
    );
    assert!(r.v.stopped());
    assert_eq!(r.v.release(), Some(Answer::Refused(Refusal::Unavailable)));
    assert_eq!(r.mode(), Answer::Refused(Refusal::Unavailable));
    assert!(r.dev.situations().is_empty());
    // Damage after the stop is refused, and nothing is sent.
    r.feature(true);
    r.publish(rect(0, 0, 8, 16));
    r.run();
    assert!(r.dev.dirts().is_empty());
    assert_eq!(r.v.stats().refused, 1);
    assert_eq!(r.dev.faults(), Vec::<String>::new());
}

#[test]
fn each_step_that_fails_stops_synthvid() {
    stops(
        VideoConfig {
            accept: false,
            ..VideoConfig::default()
        },
        GOP,
        "synthvid: the host refuses version 3.5",
    );
    stops(
        VideoConfig::default(),
        Start {
            asked: Some((1000, 704)),
            ..GOP
        },
        "synthvid: 1000x704 is not among the host's modes",
    );
    // 1920 × 1200 fits a 16 MiB framebuffer but not the offer's 8 MiB.
    stops(
        VideoConfig::default(),
        Start {
            size: 16 << 20,
            asked: Some((1920, 1200)),
            ..GOP
        },
        "synthvid: 1920x1200 needs 9216000 bytes; the VRAM has 8388608",
    );
    // The GOP's mode, listed or not, still needs its bytes.
    stops(
        VideoConfig::default(),
        Start {
            size: 16 << 20,
            stride: 3072,
            ..GOP
        },
        "synthvid: 1024x768 needs 9437184 bytes; the VRAM has 8388608",
    );
}

#[test]
fn a_vram_ack_with_another_context_stops_synthvid() {
    stops(
        VideoConfig {
            wrong_vram_ack: true,
            ..VideoConfig::default()
        },
        GOP,
        "synthvid: the host did not take the VRAM at 0xf8000000",
    );
}

/// A host that answers the version only, then the test's resolution
/// response.
fn with_resolution(response: Vec<u8>) -> (Vec<String>, bool) {
    let m = Machine::new();
    let d = page();
    let mut r = Rig::new(
        &m,
        &d,
        VideoConfig {
            answer: Some(1),
            ..VideoConfig::default()
        },
        GOP,
    );
    r.start();
    assert_eq!(r.dev.guest().last(), Some(&Guest::Resolution(64)));
    r.dev.raw(hvmock::ring::kind::INBAND, 0, 0, &response);
    r.run();
    (r.lines.clone(), r.v.stopped())
}

#[test]
fn malformed_modes_stop_synthvid() {
    let two = [(1024u16, 768u16), (1280, 800)];
    let many = [(640u16, 480u16); 65];
    for response in [
        dev::resolution_response(0, 0, &[]),
        dev::resolution_response(65, 0, &many),
        dev::resolution_response(2, 2, &two),
        dev::resolution_response(5, 0, &two),
    ] {
        let (lines, stopped) = with_resolution(response);
        assert!(stopped);
        assert_eq!(lines, ["synthvid: the host's modes are malformed"]);
    }
    let (lines, stopped) = with_resolution(dev::resolution_response(2, 1, &two));
    assert!(!stopped);
    assert_eq!(
        lines[..2],
        [
            "synthvid: version 3.5, 2 modes, the host's default 1280x800",
            "synthvid: modes 1024x768 1280x800",
        ]
    );
}

#[test]
fn dirt_follows_feature_changes() {
    let m = Machine::new();
    let d = page();
    let mut r = Rig::up(&m, &d, GOP);
    let before = r.dev.guest().len();
    // Without dirt needed, damage is merged and dropped.
    r.publish(rect(8, 16, 16, 32));
    r.run();
    assert!(r.dev.dirts().is_empty());
    assert_eq!(r.v.stats().merged, 1);

    // Dirt needed: the pointer hidden again and the whole mode.
    r.feature(true);
    let mut want: Vec<Guest> = hidden_pointer().to_vec();
    want.push(Guest::Dirt {
        output: 0,
        rects: vec![[0, 0, 1024, 768]],
    });
    assert_eq!(r.dev.guest()[before..], want);
    r.publish(rect(8, 16, 16, 32));
    r.run();
    r.publish(rect(1000, 700, 1024, 768));
    r.run();
    assert_eq!(
        r.dev.dirts(),
        [[0, 0, 1024, 768], [8, 16, 16, 32], [1000, 700, 1024, 768]]
    );
    // Outside the mode: refused.
    r.publish(rect(1000, 700, 1032, 768));
    r.run();
    assert_eq!(r.dev.dirts().len(), 3);
    // Two frames before synthvid looks: one DIRT of their union.
    publish_damage(&d, rect(8, 16, 16, 32));
    r.publish(rect(800, 0, 808, 16));
    r.run();
    assert_eq!(r.dev.dirts().last(), Some(&[8, 0, 808, 32]));

    // No dirt: nothing more.
    r.feature(false);
    r.publish(rect(0, 0, 8, 16));
    r.run();
    assert_eq!(r.dev.dirts().len(), 4);
    // Asked again: the whole mode again.
    r.feature(true);
    assert_eq!(r.dev.dirts().last(), Some(&[0, 0, 1024, 768]));
    let s = r.v.stats();
    assert_eq!(
        (
            s.merged,
            s.refused,
            s.dirts,
            s.full_dirts,
            s.feature_changes
        ),
        (5, 1, 5, 2, 3)
    );
    assert_eq!(s.dirt_needed, 1);
    r.honest();
}

#[test]
fn a_feature_change_at_every_step_waits_for_the_mode() {
    for dirt in [false, true] {
        let m = Machine::new();
        let d = page();
        let mut r = Rig::new(
            &m,
            &d,
            VideoConfig {
                feature_each_answer: Some(dirt),
                // No answer after the mode is set, so no FEATURE_CHANGE.
                situation_ack: false,
                ..VideoConfig::default()
            },
            GOP,
        );
        r.start();
        assert!(r.v.mode().is_some(), "{:?}", r.lines);
        // Nothing before the SITUATION_UPDATE but the set-up's own.
        let guest = r.dev.guest();
        let at = guest
            .iter()
            .position(|g| matches!(g, Guest::Situation(_)))
            .expect("the mode set");
        assert_eq!(guest[..at].len(), 5);
        if dirt {
            let mut want = hidden_pointer().to_vec();
            want.push(Guest::Dirt {
                output: 0,
                rects: vec![[0, 0, 1024, 768]],
            });
            assert_eq!(guest[at + 1..], want);
        } else {
            assert_eq!(guest.len(), at + 1);
        }
        r.honest();
    }
}

#[test]
fn the_hosts_header_sizes_are_ignored() {
    let m = Machine::new();
    let d = page();
    let mut r = Rig::new(
        &m,
        &d,
        VideoConfig {
            bad_header_sizes: true,
            ..VideoConfig::default()
        },
        GOP,
    );
    r.start();
    assert!(r.v.mode().is_some(), "{:?}", r.lines);
    r.feature(true);
    assert_eq!(r.dev.dirts(), [[0, 0, 1024, 768]]);
    r.honest();
}

#[test]
fn other_pipe_types_unasked_answers_and_bad_packets_are_dropped() {
    // Every message on another pipe: nothing is ever answered.
    let m = Machine::new();
    let d = page();
    let mut r = Rig::new(
        &m,
        &d,
        VideoConfig {
            pipe_type: 2,
            ..VideoConfig::default()
        },
        GOP,
    );
    assert_eq!(r.mode(), Answer::Saved);
    r.start();
    assert!(r.lines.is_empty());
    assert_eq!(r.v.stats().dropped, 1);
    assert_eq!(r.v.release(), None, "Mode still waits");

    let m = Machine::new();
    let d = page();
    let mut r = Rig::up(&m, &d, GOP);
    let inband = hvmock::ring::kind::INBAND;
    for body in [
        dev::version_response(msg::VERSION, true, 1),
        dev::vram_ack(BASE),
        dev::resolution_response(1, 0, &[(640, 480)]),
        dev::message(77, &[0; 8]),
        dev::message(dev::FEATURE_CHANGE, &[])[..16].to_vec(),
        vec![1, 0, 0, 0],
    ] {
        r.dev.raw(inband, 0, 0, &body);
    }
    r.dev.raw(hvmock::ring::kind::COMP, 0, 0, &[]);
    r.dev.raw(inband, 0, 0, &vec![0; 1100]);
    r.dev.raw(inband, 0, 0, &dev::situation_ack(0));
    r.run();
    assert_eq!(r.v.stats().dropped, 8, "all but the SITUATION_UPDATE_ACK");
    assert!(r.v.mode().is_some());
    assert!(r.lines.len() == 3, "{:?}", r.lines);
}

#[test]
fn a_host_that_stops_answering_leaves_mode_waiting() {
    for n in 0..3 {
        let m = Machine::new();
        let d = page();
        let mut r = Rig::new(
            &m,
            &d,
            VideoConfig {
                answer: Some(n),
                ..VideoConfig::default()
            },
            GOP,
        );
        assert_eq!(r.mode(), Answer::Saved);
        r.start();
        assert!(!r.v.stopped());
        assert_eq!(r.v.release(), None);
        assert_eq!(r.v.stats().mode, 0);
    }
}

#[test]
fn dirts_wait_for_room_and_none_is_lost() {
    let m = Machine::new();
    let d = page();
    let mut r = Rig::up(&m, &d, GOP);
    r.feature(true);
    // term draws far faster than the host reads: no host step between
    // the signals, until the ring is full.
    let mut want = Rect::NONE;
    for i in 0..1500u16 {
        let x = (i % 128) * 8;
        let y = (i % 48) * 16;
        let f = rect(x, y, x + 8, y + 16);
        want = want.union(f);
        publish_damage(&d, f);
        r.signal(DAMAGE);
    }
    assert_eq!(r.v.pending(), rect(0, 0, 1024, 768), "merged while full");
    r.run();
    assert_eq!(r.v.pending(), Rect::NONE);
    let sent = r.dev.dirts();
    assert!(sent.len() > 900 && sent.len() < 1500, "{}", sent.len());
    let last = sent.last().unwrap();
    assert_eq!(*last, [0, 0, 1024, 768], "what waited went out at once");
    let cover = sent.iter().fold(Rect::NONE, |u, d| {
        u.union(rect(d[0] as u16, d[1] as u16, d[2] as u16, d[3] as u16))
    });
    assert_eq!(cover.union(want), cover);
    r.honest();
}

/// A term session on a host surface at the mode synthvid set: every
/// write's changed pixels lie inside the DIRTs the device received after
/// it.
fn term_session_damage(start: Start, writes: &[Vec<u8>], preempt: bool) {
    let m = Machine::new();
    let d = page();
    let mut r = Rig::up(&m, &d, start);
    r.feature(true);
    if preempt {
        let host = r.host.clone();
        r.hook.set(move |_| {
            host.borrow_mut().step();
        });
    }
    let g = r.v.mode().expect("a mode").geometry;
    let mut pixels = vec![0x00AB_CDEFu32; g.pixels()];
    let mut state = vec![0u64; term::STATE_WORDS];
    let surface = fb::Surface::new(g, &mut pixels).expect("a surface");
    let mut session = term::Session::start(surface, &mut state);
    let first = session.take_damage();
    assert_eq!(first, Rect::screen(g.width() as u16, g.height() as u16));
    r.publish(first);
    r.run();
    // term's own tests show each frame's damage holds every pixel it
    // changed; here each frame's damage must reach the host inside the
    // DIRTs it receives after that frame.
    for w in writes {
        let n = r.dev.dirts().len();
        session.write(w, |_| {});
        let f = session.take_damage();
        r.publish(f);
        r.run();
        if !f.is_empty() {
            let new = &r.dev.dirts()[n..];
            let cover = new.iter().fold(Rect::NONE, |u, d| {
                u.union(rect(d[0] as u16, d[1] as u16, d[2] as u16, d[3] as u16))
            });
            assert_eq!(cover.union(f), cover, "{f} not covered by {new:?}");
        }
    }
    r.honest();
}

#[test]
fn a_term_session_at_1024x768_publishes_damage_the_host_receives() {
    let writes = vec![
        b"hello".to_vec(),
        b"\x1b[2J\x1b[H".to_vec(),
        b"\x1b[10;20Hmiddle\x1b[48;5;21m blue \x1b[0m".to_vec(),
        b"\r\n".repeat(60),
        b"\x1b[?1049h\x1b[Halt\x1b[?1049l".to_vec(),
    ];
    term_session_damage(GOP, &writes, false);
    term_session_damage(
        Start {
            asked: Some((1280, 800)),
            ..GOP
        },
        &writes,
        true,
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 2 } else { 32 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Random streams through a term session: every frame's damage
    /// reaches the host inside its DIRTs, with the host acting at random
    /// points inside synthvid.
    #[test]
    fn random_term_streams_reach_the_host(
        seed in any::<u64>(),
        writes in proptest::collection::vec(
            proptest::collection::vec(
                prop_oneof![
                    4 => 0x20u8..0x7F,
                    1 => Just(b'\n'),
                    1 => Just(0x1Bu8),
                    1 => Just(b'['),
                    1 => b'0'..=b'9',
                    1 => Just(b';'),
                    1 => prop_oneof![Just(b'H'), Just(b'J'), Just(b'K'), Just(b'm')],
                ],
                0..200,
            ),
            1..8,
        ),
    ) {
        let m = Machine::new();
        let d = page();
        let mut r = Rig::up(&m, &d, GOP);
        r.feature(true);
        let rng = Rc::new(RefCell::new(Rng::new(seed)));
        let host = r.host.clone();
        r.hook.set(move |_| {
            if rng.borrow_mut().chance(300) {
                host.borrow_mut().step();
            }
        });
        let g = r.v.mode().expect("a mode").geometry;
        let mut pixels = vec![0u32; g.pixels()];
        let mut state = vec![0u64; term::STATE_WORDS];
        let mut session =
            term::Session::start(fb::Surface::new(g, &mut pixels).expect("a surface"), &mut state);
        r.publish(session.take_damage());
        r.run();
        for w in &writes {
            let n = r.dev.dirts().len();
            session.write(w, |_| {});
            let f = session.take_damage();
            r.publish(f);
            r.run();
            if !f.is_empty() {
                let cover = r.dev.dirts()[n..].iter().fold(Rect::NONE, |u, d| {
                    u.union(rect(d[0] as u16, d[1] as u16, d[2] as u16, d[3] as u16))
                });
                prop_assert_eq!(cover.union(f), cover);
            }
        }
        prop_assert_eq!(r.dev.faults(), Vec::<String>::new());
        prop_assert_eq!(r.dev.late_dirts(), 0);
    }
}
