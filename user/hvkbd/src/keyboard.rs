//! [`Keyboard`]: protocol 1.0's handshake and the keystrokes, as a state
//! machine driven by `vmbus`'s `CHANNEL` signals (`docs/design.md`,
//! "`hvkbd`", "Flow").
//!
//! | Packet | What `hvkbd` does |
//! | --- | --- |
//! | inband EVENT, at least 12 bytes, after acceptance | a scancode: `E0` if `IS_E0`, `E1` if `IS_E1`, then the make code's low byte, ORed with `0x80` if `IS_BREAK`, into `keymap`; a unicode unit: UTF-8, on its make |
//! | inband EVENT before acceptance | dropped, counted early |
//! | inband PROTOCOL_RESPONSE, at least 8 bytes, while waiting for it | accepted (status bit 0) or refused |
//! | a second PROTOCOL_RESPONSE | dropped, counted early |
//! | a body too short for its type, or under 4 bytes | dropped, counted short |
//! | any other message type, or packet type but a completion | dropped, counted unknown |
//! | a completion | dropped, counted apart |
//! | a packet whose total is over 256 bytes | skipped, counted oversized |

use core::fmt;

use keymap::Keymap;
use libsys::mem::{Memory, Part};
use libsys::proto::{HvkbdStats, MAX_BYTES, VmbusAttach};
use vmchan::SignalFailure;
use vmchan::ring::{self, Broken, Header, Inbound, Outbound, Read, WriteError, kind};

use crate::{Signal, layout, msg};

/// The most bytes one `Type` carries: console's limit.
pub const TYPE_MAX: usize = MAX_BYTES;

/// The most bytes one keystroke gives: an `E0` and an `E1` prefix, which
/// give none today, and the code, each at most `keymap::MAX_OUT`.
const KEY_MAX: usize = 3 * keymap::MAX_OUT;

/// Where the keyboard's bytes go: console's `Type` on the target, a
/// recorder in the tests. Each call carries at most [`TYPE_MAX`] bytes,
/// and never part of a key's.
pub trait Typist {
    fn type_bytes(&mut self, bytes: &[u8]);
}

/// A line hvkbd prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// `hvkbd: protocol 1.0 accepted`.
    Accepted,
    /// `hvkbd: the host refuses protocol 1.0 (status <s>)`: hvkbd stops
    /// reading the ring.
    Refused(u32),
    /// `hvkbd: the inbound ring broke: <why>`: hvkbd stops reading it.
    Broken(Broken),
    /// `hvkbd: PROTOCOL_REQUEST not written: <why>`: nothing will come.
    Unsent(WriteError),
    /// `hvkbd: SignalEvent on connection <c>: <why>; the channel is gone`:
    /// hvkbd signals no more (netvsc's R25).
    Gone { connection: u32, why: SignalFailure },
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Note::Accepted => f.write_str("hvkbd: protocol 1.0 accepted"),
            Note::Refused(s) => {
                write!(f, "hvkbd: the host refuses protocol 1.0 (status {s:#x})")
            }
            Note::Broken(b) => write!(f, "hvkbd: the inbound ring broke: {b}"),
            Note::Unsent(WriteError::Full { need, free }) => write!(
                f,
                "hvkbd: PROTOCOL_REQUEST not written: it needs {need} bytes, the ring has {free}"
            ),
            Note::Unsent(WriteError::Broken(b)) => write!(
                f,
                "hvkbd: PROTOCOL_REQUEST not written: the outbound ring broke: {b}"
            ),
            Note::Gone { connection, why } => write!(
                f,
                "hvkbd: SignalEvent on connection {connection}: {why}; the channel is gone"
            ),
        }
    }
}

/// The outbound ring's pages of the channel frame.
fn outbound<M: Memory>(channel: &M) -> Part<&M> {
    Part::memory(
        channel,
        layout::OUTBOUND,
        layout::OUTBOUND_PAGES * layout::PAGE,
    )
}

/// The inbound ring's.
fn inbound<M: Memory>(channel: &M) -> Part<&M> {
    Part::memory(
        channel,
        layout::INBOUND,
        layout::INBOUND_PAGES * layout::PAGE,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Before [`Keyboard::start`].
    Idle,
    /// PROTOCOL_REQUEST written; waiting for the response.
    Waiting,
    /// The host accepted protocol 1.0: keystrokes are taken.
    Accepted,
    /// Refused, a broken ring, or a request never written: the ring is
    /// read no more.
    Stopped,
}

/// The keyboard: its channel frame, rings and keymap, and the bytes one
/// signal's packets gave, until they go to console.
pub struct Keyboard<M> {
    channel: M,
    connection: u32,
    out: Outbound,
    inb: Inbound,
    phase: Phase,
    /// A `SignalEvent` failed: the channel is gone, and hvkbd signals no
    /// more.
    gone: bool,
    keymap: Keymap,
    /// A unicode high surrogate waiting for its low one.
    high: Option<u16>,
    typed: [u8; TYPE_MAX],
    len: usize,
    stats: HvkbdStats,
    notes: [Option<Note>; 4],
}

impl<M: Memory> Keyboard<M> {
    /// The keyboard over its channel frame, as `vmbus`'s `Attach` gave the
    /// channel. Panics if the window does not hold the two rings.
    pub fn new(attach: VmbusAttach, channel: M) -> Keyboard<M> {
        assert!(
            channel.len() >= layout::INBOUND + layout::INBOUND_PAGES * layout::PAGE,
            "hvkbd: a channel window of {:#x} bytes",
            channel.len()
        );
        let out = Outbound::new(&outbound(&channel));
        let inb = Inbound::new(&inbound(&channel));
        Keyboard {
            channel,
            connection: attach.connection,
            out,
            inb,
            phase: Phase::Idle,
            gone: false,
            keymap: Keymap::new(),
            high: None,
            typed: [0; TYPE_MAX],
            len: 0,
            stats: HvkbdStats::default(),
            notes: [None; 4],
        }
    }

    /// Writes PROTOCOL_REQUEST for protocol 1.0, with the completion
    /// requested and transaction ID 1, as FreeBSD and Linux do, and signals
    /// the host if the ring's rule asks. Panics if called twice.
    pub fn start(&mut self, host: &mut impl Signal) {
        assert_eq!(self.phase, Phase::Idle, "hvkbd: started twice");
        let out = outbound(&self.channel);
        let r = self.out.write(
            &out,
            kind::INBAND,
            ring::FLAG_COMPLETION,
            msg::REQUEST_XID,
            &[],
            &msg::request(),
        );
        match r {
            Ok(signal) => {
                self.phase = Phase::Waiting;
                if signal {
                    self.signal(host);
                }
            }
            Err(e) => {
                self.phase = Phase::Stopped;
                self.say(Note::Unsent(e));
            }
        }
    }

    /// A `CHANNEL` signal: reads every packet in the inbound ring, signals
    /// the host if it waits for room, and gives the bytes the keystrokes
    /// made to `typist`.
    pub fn on_signal(&mut self, host: &mut impl Signal, typist: &mut impl Typist) {
        self.stats.signals += 1;
        let mut buf = [0u8; msg::MAX_PACKET];
        while matches!(self.phase, Phase::Waiting | Phase::Accepted) {
            let r = self.inb.next(&inbound(&self.channel), &mut buf);
            match r {
                Ok(Some(Read::Packet(h))) => {
                    self.stats.packets += 1;
                    self.packet(h, &buf[..h.total], typist);
                }
                Ok(Some(Read::Skipped(_))) => {
                    self.stats.packets += 1;
                    self.stats.oversized += 1;
                }
                Ok(None) => {
                    if self.finish(host) {
                        break;
                    }
                }
                Err(b) => {
                    self.phase = Phase::Stopped;
                    self.say(Note::Broken(b));
                }
            }
        }
        // A refusal or a broken ring stops the reading: what was read is
        // still released to the host.
        if self.phase == Phase::Stopped && self.inb.broken().is_none() {
            self.finish(host);
        }
        self.flush(typist);
    }

    /// Ends a batch: the read index to the host, a signal if it waits for
    /// room. Whether the host wrote nothing more since.
    fn finish(&mut self, host: &mut impl Signal) -> bool {
        if self.inb.finish(&inbound(&self.channel)) {
            self.signal(host);
        }
        !self.inb.more(&inbound(&self.channel))
    }

    /// One packet, its `total` bytes.
    fn packet(&mut self, h: Header, bytes: &[u8], typist: &mut impl Typist) {
        if h.kind == kind::COMP {
            self.stats.completions += 1;
            return;
        }
        if h.kind != kind::INBAND {
            self.stats.unknown += 1;
            return;
        }
        match msg::decode(&bytes[h.header_len..]) {
            msg::Msg::Short => self.stats.short += 1,
            msg::Msg::Unknown(_) => self.stats.unknown += 1,
            msg::Msg::Response(status) if self.phase == Phase::Waiting => {
                if status & msg::ACCEPTED != 0 {
                    self.phase = Phase::Accepted;
                    self.say(Note::Accepted);
                } else {
                    self.phase = Phase::Stopped;
                    self.say(Note::Refused(status));
                }
            }
            msg::Msg::Response(_) => self.stats.early += 1,
            msg::Msg::Event { .. } if self.phase != Phase::Accepted => self.stats.early += 1,
            msg::Msg::Event { code, info } => self.key(code, info, typist),
        }
    }

    /// One keystroke.
    fn key(&mut self, code: u16, info: u32, typist: &mut impl Typist) {
        let brk = info & msg::IS_BREAK != 0;
        if info & msg::IS_UNICODE != 0 {
            self.stats.unicode += 1;
            if !brk {
                self.unicode(code, typist);
            }
            return;
        }
        self.stats.keystrokes += 1;
        // A make between a high surrogate and its low one ends the wait.
        if !brk && self.high.take().is_some() {
            self.stats.surrogates += 1;
        }
        let mut out = [0u8; KEY_MAX];
        let mut n = 0;
        let mut feed = |k: &mut Keymap, b: u8| {
            let o = k.feed(b);
            let o = o.as_bytes();
            out[n..n + o.len()].copy_from_slice(o);
            n += o.len();
        };
        if info & msg::IS_E0 != 0 {
            feed(&mut self.keymap, 0xE0);
        }
        if info & msg::IS_E1 != 0 {
            feed(&mut self.keymap, 0xE1);
        }
        feed(&mut self.keymap, code as u8 | if brk { 0x80 } else { 0 });
        self.emit(&out[..n], typist);
    }

    /// A unicode unit's make: its character as UTF-8, a high surrogate
    /// kept for the low one after it.
    fn unicode(&mut self, unit: u16, typist: &mut impl Typist) {
        let c = match unit {
            0xD800..=0xDBFF => {
                if self.high.replace(unit).is_some() {
                    self.stats.surrogates += 1;
                }
                return;
            }
            0xDC00..=0xDFFF => match self.high.take() {
                Some(h) => 0x1_0000 + ((u32::from(h) - 0xD800) << 10) + (u32::from(unit) - 0xDC00),
                None => {
                    self.stats.surrogates += 1;
                    return;
                }
            },
            u => {
                if self.high.take().is_some() {
                    self.stats.surrogates += 1;
                }
                u32::from(u)
            }
        };
        let c = char::from_u32(c).expect("a scalar value: surrogates are paired above");
        let mut b = [0u8; 4];
        let s = c.encode_utf8(&mut b);
        self.emit(s.as_bytes(), typist);
    }

    /// A key's bytes, whole, for the next `Type`.
    fn emit(&mut self, bytes: &[u8], typist: &mut impl Typist) {
        if self.len + bytes.len() > TYPE_MAX {
            self.flush(typist);
        }
        self.typed[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn flush(&mut self, typist: &mut impl Typist) {
        if self.len == 0 {
            return;
        }
        typist.type_bytes(&self.typed[..self.len]);
        self.stats.bytes += self.len as u64;
        self.stats.types += 1;
        self.len = 0;
    }

    fn signal(&mut self, host: &mut impl Signal) {
        if self.gone {
            return;
        }
        let Err(why) = vmchan::signal(host, self.connection) else {
            return;
        };
        self.gone = true;
        self.say(Note::Gone {
            connection: self.connection,
            why,
        });
    }

    fn say(&mut self, n: Note) {
        if let Some(slot) = self.notes.iter_mut().find(|s| s.is_none()) {
            *slot = Some(n);
        }
    }

    /// The next line to print, oldest first.
    pub fn note(&mut self) -> Option<Note> {
        let n = self.notes[0].take()?;
        self.notes.rotate_left(1);
        Some(n)
    }

    /// The counters.
    pub fn stats(&self) -> HvkbdStats {
        HvkbdStats {
            unknown_codes: self.keymap.unknown(),
            ..self.stats
        }
    }

    /// Whether the host accepted protocol 1.0.
    pub fn accepted(&self) -> bool {
        self.phase == Phase::Accepted
    }

    /// Whether hvkbd reads the ring no more.
    pub fn stopped(&self) -> bool {
        self.phase == Phase::Stopped
    }

    /// The keymap's state, for the tests.
    pub fn keymap(&self) -> &Keymap {
        &self.keymap
    }
}
