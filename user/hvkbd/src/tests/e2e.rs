//! hvkbd against `hvmock`'s keyboard (`docs/design.md`, "`hvmock`'s
//! keyboard and video"): `vmbus` opens the keyboard's channel on the mock
//! host as it would on Hyper-V, hvkbd runs on its frame through
//! preemption points at which the host may act, and a recording console
//! takes its `Type`s.

use std::boxed::Box;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec::Vec;
use std::{format, vec};

use hvmock::keyboard::KeyboardConfig;
use hvmock::{Config, Host, Machine, Page, Restriction, machine, ring::kind as wk};
use keymap::Keymap;
use libsys::console::{TYPE_MAX, Typist};
use proptest::prelude::*;
use vmbus::{Kind, Kinds};

use crate::{Keyboard, Signal, Status, layout, msg};

#[path = "../../../net/src/tests/preempt.rs"]
mod preempt;

use preempt::{Hook, Preempt, Rng};

/// The keyboard's channel and connection in the mock's M12 offers.
const KEYBOARD: u32 = 9;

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

/// What vmbus does to the rest of the system: its signals to hvkbd, its
/// Mint, and whether it revoked hvkbd's capability.
#[derive(Default)]
struct Sys {
    lines: Vec<String>,
    signalled: bool,
    mints: Vec<u64>,
    revoked: bool,
}

impl vmbus::System for Sys {
    fn say(&mut self, note: &vmbus::Note) {
        self.lines.push(note.to_string());
    }
    fn signal(&mut self, kind: Kind) {
        assert_eq!(kind, Kind::Keyboard);
        self.signalled = true;
    }
    fn mint(&mut self, kind: Kind, data: u64) {
        assert_eq!(kind, Kind::Keyboard);
        self.mints.push(data);
    }
    fn revoke(&mut self, kind: Kind) {
        assert_eq!(kind, Kind::Keyboard);
        self.revoked = true;
    }
    fn back_off(&mut self, _ms: u32) {}
}

/// The kernel's answer to an invocation of an empty slot.
const EMPTY_SLOT: libsys::Error = libsys::Error::Kernel(libsys::SyscallError::InvalidCapability(0));

/// hvkbd's restricted capability on the mock host, which refuses a
/// signal of another connection: `status` refuses every signal, and once
/// vmbus revoked it the slot is empty.
struct Cap<'a, 'm> {
    host: &'a RefCell<Host<'m>>,
    cap: Restriction,
    status: Status,
    revoked: bool,
    signals: &'a Cell<u64>,
}

impl Signal for Cap<'_, '_> {
    fn signal_event(&mut self, connection: u32) -> Result<Status, libsys::Error> {
        self.signals.set(self.signals.get() + 1);
        if self.revoked {
            return Err(EMPTY_SLOT);
        }
        if !self.status.is_success() {
            return Ok(self.status);
        }
        Ok(self
            .host
            .borrow_mut()
            .signal_restricted(self.cap, connection, 0))
    }
}

/// console, recording each `Type`.
#[derive(Default)]
struct Console(Vec<Vec<u8>>);

impl Typist for Console {
    fn type_bytes(&mut self, bytes: &[u8]) {
        assert!(
            !bytes.is_empty() && bytes.len() <= TYPE_MAX,
            "a Type of {} bytes",
            bytes.len()
        );
        self.0.push(bytes.to_vec());
    }
}

/// The keyboard's frame, as root maps it, through preemption points.
type Window<'m> = Preempt<'m, Page<'m>>;

/// vmbus, the mock host and its keyboard, hvkbd and console.
struct Rig<'m> {
    m: &'m Machine,
    host: Rc<RefCell<Host<'m>>>,
    bus: vmbus::Bus<Page<'m>>,
    sys: Sys,
    dev: hvmock::Keyboard,
    kb: Keyboard<Window<'m>>,
    hook: Rc<Hook<'m>>,
    cap: Restriction,
    console: Console,
    lines: Vec<String>,
    signals: Cell<u64>,
    status: Status,
}

impl<'m> Rig<'m> {
    /// vmbus opens the keyboard's channel alone, as in `test=keys`, and
    /// answers `Attach`; hvkbd is made but not started.
    fn new(m: &'m Machine, cfg: KeyboardConfig) -> Rig<'m> {
        let dev = hvmock::Keyboard::with(cfg);
        let mut host = Host::new(m, Config::with_keyboard_and_video());
        host.attach(KEYBOARD, Box::new(dev.clone()));
        let host = Rc::new(RefCell::new(host));
        let start = vmbus::Start {
            channel: machine::CHANNEL,
            kinds: Kinds::NONE.with(Kind::Keyboard),
            monitor: machine::MONITOR,
            event_flags: machine::EVENT_FLAGS,
            tsc_hz: 2_000_000_000,
        };
        let mut bus = vmbus::Bus::new(start, m.sim(), m.sief());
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
            .attached(Kind::Keyboard)
            .expect("vmbus opened the keyboard's channel");
        assert_eq!(attach.channel, KEYBOARD);
        assert_eq!(start.frame(Kind::Keyboard), machine::KEYBOARD_CHANNEL);
        let cap = Restriction::from_data(sys.mints[0]).expect("a restriction");
        // A signal vmbus sent before hvkbd ran stays pending in its
        // notification, as on the target.
        let hook = Rc::new(Hook::new());
        let window = Preempt::new(
            m.window(machine::KEYBOARD_CHANNEL, layout::CHANNEL_SIZE as u64),
            hook.clone(),
        );
        Rig {
            m,
            host,
            bus,
            sys,
            dev,
            kb: Keyboard::new(attach, window),
            hook,
            cap,
            console: Console::default(),
            lines: Vec::new(),
            signals: Cell::new(0),
            status: Status::SUCCESS,
        }
    }

    /// A rig with the honest host, started.
    fn up(m: &'m Machine) -> Rig<'m> {
        let mut r = Rig::new(m, KeyboardConfig::default());
        r.start();
        assert!(r.kb.accepted(), "{:?}", r.lines);
        r
    }

    fn notes(&mut self) {
        while let Some(n) = self.kb.note() {
            self.lines.push(n.to_string());
        }
    }

    fn start(&mut self) {
        let mut cap = Cap {
            host: &self.host,
            cap: self.cap,
            status: self.status,
            revoked: self.sys.revoked,
            signals: &self.signals,
        };
        self.kb.start(&mut cap);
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
        if std::mem::take(&mut self.sys.signalled) {
            let mut cap = Cap {
                host: &self.host,
                cap: self.cap,
                status: self.status,
                revoked: self.sys.revoked,
                signals: &self.signals,
            };
            self.kb.on_signal(&mut cap, &mut self.console);
            self.notes();
            did = true;
        }
        did | self.host.borrow_mut().step()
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

    fn typed(&self) -> Vec<u8> {
        self.console.0.concat()
    }

    /// The device saw nothing a host would refuse, and kept nothing back.
    fn honest(&self) {
        assert_eq!(self.dev.faults(), Vec::<String>::new());
        assert!(
            self.host.borrow().log().is_empty(),
            "{:#?}",
            self.host.borrow().log()
        );
        assert_eq!(self.dev.waiting(), 0, "events the device still holds");
    }
}

/// The bytes a keymap gives for `scancodes`, fed one by one.
fn keymap_of(scancodes: &[u8]) -> Vec<u8> {
    let mut k = Keymap::new();
    scancodes
        .iter()
        .flat_map(|&b| k.feed(b).as_bytes().to_vec())
        .collect()
}

/// A key's make and break as set-1 bytes.
fn stroke(code: u8, e0: bool) -> Vec<u8> {
    let mut v = Vec::new();
    for c in [code, code | 0x80] {
        if e0 {
            v.push(0xE0);
        }
        v.push(c);
    }
    v
}

#[test]
fn the_handshake_then_keys_type_what_keymap_gives() {
    let m = Machine::new();
    let mut r = Rig::new(&m, KeyboardConfig::default());
    r.start();
    assert_eq!(r.lines, ["hvkbd: protocol 1.0 accepted"]);
    let reqs = r.dev.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].version, msg::VERSION);
    assert_eq!(reqs[0].flags, 1, "the completion asked for");
    assert_eq!(reqs[0].xid, msg::REQUEST_XID);
    assert!(r.dev.responded());

    // a, shift-b, Up.
    r.dev.press(0x1E, false);
    r.dev.release(0x1E, false);
    r.dev.press(0x2A, false);
    r.dev.press(0x30, false);
    r.dev.release(0x30, false);
    r.dev.release(0x2A, false);
    r.dev.press(0x48, true);
    r.dev.release(0x48, true);
    r.run();
    assert_eq!(r.typed(), b"aB\x1b[A");
    r.honest();
    let s = r.kb.stats();
    assert_eq!(s.completions, 1, "the request's completion");
    assert_eq!(s.keystrokes, 8);
    assert_eq!(s.bytes, 5);
    assert_eq!(
        (s.short, s.early, s.unknown, s.oversized, s.surrogates),
        (0, 0, 0, 0, 0)
    );
    assert!(s.types >= 1 && s.types <= 4, "{s:?}");
}

#[test]
fn every_scancode_types_what_keymap_gives() {
    let m = Machine::new();
    let mut r = Rig::up(&m);
    let e0 = [
        0x1C, 0x1D, 0x35, 0x37, 0x38, 0x47, 0x48, 0x49, 0x4B, 0x4D, 0x4F, 0x50, 0x51, 0x52, 0x53,
        0x5B, 0x5C, 0x5D,
    ];
    let mut set1 = Vec::new();
    for code in 1..0x80u8 {
        r.dev.press(code, false);
        r.dev.release(code, false);
        set1.extend(stroke(code, false));
    }
    for code in e0 {
        r.dev.press(code, true);
        r.dev.release(code, true);
        set1.extend(stroke(code, true));
    }
    // Pause: E1 1D 45 E1 9D C5, which types nothing.
    r.dev.pause();
    set1.extend([0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5]);
    r.dev.press(0x1E, false);
    set1.push(0x1E);
    r.run();
    assert_eq!(r.typed(), keymap_of(&set1));
    // Caps Lock is on by now.
    assert!(r.typed().ends_with(b"A"), "Pause left the keymap whole");
    assert_eq!(r.kb.stats().unknown_codes, {
        let mut k = Keymap::new();
        for &b in &set1 {
            k.feed(b);
        }
        k.unknown()
    });
    r.honest();
}

#[test]
fn unicode_keystrokes_type_utf8() {
    let m = Machine::new();
    let mut r = Rig::up(&m);
    r.dev.text("é€😀");
    r.run();
    assert_eq!(r.typed(), "é€😀".as_bytes());
    let s = r.kb.stats();
    assert_eq!(s.unicode, 8, "four units, each a make and a break");
    assert_eq!(s.surrogates, 0);
    r.honest();
}

#[test]
fn lone_surrogates_are_dropped_and_counted() {
    let m = Machine::new();
    let mut r = Rig::up(&m);
    // A low one alone; a high one then a character; a high one then a
    // scancode; a high one then another high one and its low one.
    r.dev.unicode(0xDE00, false);
    r.dev.unicode(0xD83D, false);
    r.dev.unicode(u16::from(b'x'), false);
    r.dev.unicode(0xD83D, false);
    r.dev.press(0x1E, false);
    r.dev.unicode(0xD83D, false);
    r.dev.unicode(0xD83D, false);
    r.dev.unicode(0xDE00, false);
    r.run();
    assert_eq!(r.typed(), "xa😀".as_bytes());
    assert_eq!(r.kb.stats().surrogates, 4);
    r.honest();
}

#[test]
fn a_burst_of_1000_keys_fills_the_ring_and_none_is_lost_or_split() {
    let m = Machine::new();
    let mut r = Rig::up(&m);
    // Letters and arrows: one byte and three.
    let keys: Vec<(u8, bool)> = (0..1000)
        .map(|i| match i % 5 {
            0 => (0x48, true),
            1 => (0x50, true),
            n => (0x10 + n as u8, false),
        })
        .collect();
    let mut set1 = Vec::new();
    let mut whole = vec![0usize];
    for &(code, e0) in &keys {
        r.dev.press(code, e0);
        r.dev.release(code, e0);
        let s = stroke(code, e0);
        let n = keymap_of(&s).len();
        set1.extend(s);
        whole.push(whole.last().unwrap() + n);
    }
    r.run();
    assert!(r.dev.full() > 0, "the inbound ring never filled");
    assert_eq!(r.typed(), keymap_of(&set1));
    // Every Type ends on a key's end.
    let mut at = 0;
    for t in &r.console.0 {
        at += t.len();
        assert!(whole.contains(&at), "a Type ends inside a key, at {at}");
    }
    r.honest();
}

#[test]
fn preempted_at_every_access_loses_nothing() {
    let m = Machine::new();
    let mut r = Rig::up(&m);
    let host = r.host.clone();
    r.hook.set(move |_| {
        host.borrow_mut().step();
    });
    let mut set1 = Vec::new();
    for i in 0..300u32 {
        let (code, e0) = if i % 7 == 0 {
            (0x4B, true)
        } else {
            (0x1E + (i % 9) as u8, false)
        };
        r.dev.press(code, e0);
        r.dev.release(code, e0);
        set1.extend(stroke(code, e0));
    }
    r.dev.text("é€😀");
    r.run();
    let mut want = keymap_of(&set1);
    want.extend("é€😀".as_bytes());
    assert_eq!(r.typed(), want);
    assert!(r.hook.points.get() > 1000, "{}", r.hook.points.get());
    r.honest();
}

#[test]
fn a_refusal_stops_hvkbd() {
    let m = Machine::new();
    let mut r = Rig::new(
        &m,
        KeyboardConfig {
            accept: false,
            ..KeyboardConfig::default()
        },
    );
    r.start();
    assert_eq!(
        r.lines,
        ["hvkbd: the host refuses protocol 1.0 (status 0x0)"]
    );
    assert!(r.kb.stopped());
    r.dev.press(0x1E, false);
    r.run();
    assert!(r.typed().is_empty());
}

#[test]
fn responses_no_request_waits_for_are_early() {
    let m = Machine::new();
    let mut r = Rig::new(
        &m,
        KeyboardConfig {
            early_responses: 2,
            extra_responses: 3,
            ..KeyboardConfig::default()
        },
    );
    r.start();
    // The first early response is taken as the answer: hvkbd cannot tell
    // it from the real one, which is then early itself.
    assert!(r.kb.accepted());
    assert_eq!(r.kb.stats().early, 5);
    r.dev.press(0x1E, false);
    r.run();
    assert_eq!(r.typed(), b"a");
}

#[test]
fn events_before_the_response_are_dropped() {
    let m = Machine::new();
    let mut r = Rig::new(
        &m,
        KeyboardConfig {
            events_early: true,
            completion: false,
            ..KeyboardConfig::default()
        },
    );
    // Typed before the request: they arrive ahead of the response.
    r.dev.press(0x1E, false);
    r.dev.release(0x1E, false);
    r.start();
    assert!(r.kb.accepted());
    assert!(r.typed().is_empty());
    assert_eq!(r.kb.stats().early, 2);
    r.dev.press(0x30, false);
    r.run();
    assert_eq!(r.typed(), b"b");
}

#[test]
fn bad_packets_are_counted_and_dropped() {
    let m = Machine::new();
    let mut r = Rig::up(&m);
    let event = |code: u16| {
        let mut b = vec![3, 0, 0, 0];
        b.extend_from_slice(&code.to_le_bytes());
        b.extend_from_slice(&[0; 6]);
        b
    };
    // A body is padded to 8 bytes, so an EVENT of 9 to 11 bytes arrives
    // whole; one of 8 or fewer is short.
    r.dev.raw(wk::INBAND, 0, 0, &event(0x1E)[..8]);
    r.dev.raw(wk::INBAND, 0, 0, &[3, 0]);
    r.dev.raw(wk::INBAND, 0, 0, &[9, 0, 0, 0, 0, 0, 0, 0]);
    r.dev.raw(wk::INBAND, 0, 0, &vec![0; 300]);
    r.dev.raw(wk::COMP, 0, 7, &[]);
    r.dev.raw(7, 0, 0, &event(0x1E));
    r.dev.raw(wk::INBAND, 0, 0, &event(0x30));
    r.run();
    assert_eq!(r.typed(), b"b");
    let s = r.kb.stats();
    assert_eq!(s.short, 2);
    assert_eq!(s.unknown, 2, "a type 9 message and a packet of type 7");
    assert_eq!(s.oversized, 1);
    assert_eq!(s.completions, 2, "the request's and the raw one");
    assert!(!r.kb.stopped());
}

#[test]
fn a_signal_refused_ends_signalling_once() {
    let m = Machine::new();
    let mut r = Rig::new(&m, KeyboardConfig::default());
    r.status = Status(5);
    r.start();
    let gone: Vec<&String> = r
        .lines
        .iter()
        .filter(|l| l.contains("the channel is gone"))
        .collect();
    assert_eq!(gone.len(), 1, "{:?}", r.lines);
    assert_eq!(
        gone[0].as_str(),
        format!(
            "hvkbd: SignalEvent on connection {KEYBOARD}: {}; the channel is gone",
            Status(5)
        )
    );
    let before = r.signals.get();
    r.dev.press(0x1E, false);
    r.run();
    assert_eq!(
        r.signals.get(),
        before,
        "no SignalEvent after the first failed"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 2 } else { 48 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Whatever a host writes between real keystrokes, inside well-formed
    /// ring packets, hvkbd counts it and goes on, and the real keys still
    /// type in order around whatever the hostile events typed.
    #[test]
    fn hostile_packets_never_stop_hvkbd(
        seed in any::<u64>(),
        packets in proptest::collection::vec(
            (prop_oneof![Just(wk::INBAND), Just(wk::COMP), 0u16..16], 0usize..300),
            0..40,
        ),
    ) {
        let m = Machine::new();
        let mut r = Rig::up(&m);
        let mut rng = Rng::new(seed);
        for (kind, len) in packets {
            let mut body: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if len >= 4 && rng.chance(500) {
                body[0..4].copy_from_slice(&(1 + rng.below(4) as u32).to_le_bytes());
            }
            r.dev.raw(kind, 0, rng.next(), &body);
            r.dev.press(0x1E, false);
            r.dev.release(0x1E, false);
        }
        r.run();
        prop_assert!(!r.kb.stopped(), "{:?}", r.lines);
        prop_assert!(r.kb.accepted());
        prop_assert_eq!(r.dev.faults(), Vec::<String>::new());
        let s = r.kb.stats();
        prop_assert_eq!(
            s.packets,
            s.keystrokes + s.unicode + s.short + s.early + s.unknown + s.oversized + s.completions
                + 1,
            "{:?}", s
        );
    }
}
