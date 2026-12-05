//! The synthetic keyboard's device (M12): the host's half of the keyboard
//! protocol on the keyboard's channel (`docs/design.md`, "`hvkbd`" and
//! "`hvmock`'s keyboard and video"), plugged in with
//! `Host::attach(channel, Box::new(kbd.clone()))`.
//!
//! It is written from the design's tables, which give FreeBSD's
//! `hv_kbdc.c` and `hv_kbdc.h` (read 2026-12-05) as cross-checked against
//! Linux's `hyperv-keyboard.c`, with its own codec: it shares no code with
//! `hvkbd`, so that a layout mistake on either side shows. Each message is
//! the body of an inband packet, every field little-endian:
//!
//! | Type | Message | Direction | Layout | Bytes |
//! | --- | --- | --- | --- | --- |
//! | 1 | PROTOCOL_REQUEST | guest to host | `u32` type, `u32` version [`VERSION`] | 8 |
//! | 2 | PROTOCOL_RESPONSE | host to guest | `u32` type, `u32` status: bit 0, accepted | 8 |
//! | 3 | EVENT | host to guest | `u32` type, `u16` make code, `u16` reserved, `u32` info: [`IS_UNICODE`], [`IS_BREAK`], [`IS_E0`], [`IS_E1`] | 12 |
//! | 4 | LED_INDICATORS | guest to host | never sent | |
//!
//! | Mock | Behaviour |
//! | --- | --- |
//! | handshake | PROTOCOL_REQUEST answered by a completion (type 11, the request's transaction ID, an empty body) if [`KeyboardConfig::completion`], then PROTOCOL_RESPONSE, [`ACCEPTED`] or 0 by [`KeyboardConfig::accept`] |
//! | typing | [`Keyboard::press`], [`Keyboard::release`], [`Keyboard::pause`], [`Keyboard::unicode`] and [`Keyboard::text`] queue EVENTs; until the response is queued they wait behind it, unless [`KeyboardConfig::events_early`] |
//! | sending | every packet in the order it was queued, inband with flags 0 and transaction ID 0 but the completion; a packet that finds the inbound ring full waits, with those behind it, for the guest's next signal (FreeBSD's rule, as netvsc's device), so a burst gets through a ring that fills, in order |
//! | hostility | a refusal; [`KeyboardConfig::early_responses`] before any request and [`KeyboardConfig::extra_responses`] after the real one; events before the response; lone surrogates through [`Keyboard::unicode`]; any packet through [`Keyboard::raw`]: short, of an unknown type, over 256 bytes |
//!
//! Whatever the guest does that the host would refuse is a fault
//! ([`Keyboard::faults`]), recorded, never a panic: a packet that is not
//! inband, an empty body, a type other than PROTOCOL_REQUEST, a request
//! for another version or without the completion-requested flag (packet
//! flag 1, which both FreeBSD and Linux set), a second request, and an
//! outbound ring that broke.
//!
//! Assumed, as neither driver says what the host does: the completion's
//! body is empty; a request for another version is refused (status 0);
//! a second request is not answered; the host's own packets carry flags 0
//! and transaction ID 0; the early and extra responses carry the same
//! status as the real one; and a [`Keyboard::raw`] packet keeps its place
//! among the typed events, so it too waits behind the response unless
//! [`KeyboardConfig::events_early`].

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::device::{Chan, Device, Outbox, Queued};
use crate::ring::{FLAG_COMPLETION, Packet, kind};

/// The message types.
pub const PROTOCOL_REQUEST: u32 = 1;
pub const PROTOCOL_RESPONSE: u32 = 2;
pub const EVENT: u32 = 3;
pub const LED_INDICATORS: u32 = 4;
/// Protocol 1.0, the major version in the high half.
pub const VERSION: u32 = 0x0001_0000;
/// PROTOCOL_RESPONSE's status bit 0.
pub const ACCEPTED: u32 = 1;
/// EVENT's info bits.
pub const IS_UNICODE: u32 = 1;
pub const IS_BREAK: u32 = 2;
pub const IS_E0: u32 = 4;
pub const IS_E1: u32 = 8;

/// A PROTOCOL_REQUEST for `version`, as the guest writes it: 8 bytes.
pub fn protocol_request(version: u32) -> Vec<u8> {
    let mut v = PROTOCOL_REQUEST.to_le_bytes().to_vec();
    v.extend_from_slice(&version.to_le_bytes());
    v
}

/// A PROTOCOL_RESPONSE with `status`: 8 bytes.
pub fn protocol_response(status: u32) -> Vec<u8> {
    let mut v = PROTOCOL_RESPONSE.to_le_bytes().to_vec();
    v.extend_from_slice(&status.to_le_bytes());
    v
}

/// An EVENT of make code (or UTF-16 unit) `code` with `info`: 12 bytes.
pub fn event(code: u16, info: u32) -> Vec<u8> {
    let mut v = EVENT.to_le_bytes().to_vec();
    v.extend_from_slice(&code.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&info.to_le_bytes());
    v
}

/// The device's configuration.
#[derive(Clone, Debug)]
pub struct KeyboardConfig {
    /// Accept protocol 1.0; else refuse it with status 0.
    pub accept: bool,
    /// Send a completion (type 11, the request's transaction ID, an empty
    /// body) before the response.
    pub completion: bool,
    /// PROTOCOL_RESPONSEs sent as soon as the channel opens, before any
    /// request.
    pub early_responses: u32,
    /// More PROTOCOL_RESPONSEs right after the real one.
    pub extra_responses: u32,
    /// Typed events go out at once, even before the response.
    pub events_early: bool,
}

impl Default for KeyboardConfig {
    /// An honest host: it accepts, completes the request first, sends one
    /// response, and holds typed events behind it.
    fn default() -> KeyboardConfig {
        KeyboardConfig {
            accept: true,
            completion: true,
            early_responses: 0,
            extra_responses: 0,
            events_early: false,
        }
    }
}

/// A PROTOCOL_REQUEST the guest wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub version: u32,
    /// The packet's flags: bit 0 asks for a completion.
    pub flags: u16,
    pub xid: u64,
    /// The body's length in bytes, padding included.
    pub len: usize,
}

/// What writing a packet means to the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    Plain,
    /// The response to the guest's request.
    Response,
}

struct Inner {
    cfg: KeyboardConfig,
    out: Outbox<Mark>,
    /// Typed before the response was queued: they go behind it.
    behind: VecDeque<Queued<Mark>>,
    requests: Vec<Request>,
    /// The request was taken and its response queued.
    answered: bool,
    /// The response was written.
    responded: bool,
    /// The outbound ring broke: the host reads it no more.
    broken: bool,
    faults: Vec<String>,
}

/// The keyboard device, a handle: clones share it, so a test keeps one
/// and gives the host another.
#[derive(Clone)]
pub struct Keyboard(Rc<RefCell<Inner>>);

impl Default for Keyboard {
    fn default() -> Keyboard {
        Keyboard::new()
    }
}

impl Keyboard {
    /// An honest keyboard ([`KeyboardConfig::default`]).
    pub fn new() -> Keyboard {
        Keyboard::with(KeyboardConfig::default())
    }

    pub fn with(cfg: KeyboardConfig) -> Keyboard {
        Keyboard(Rc::new(RefCell::new(Inner {
            cfg,
            out: Outbox::default(),
            behind: VecDeque::new(),
            requests: Vec::new(),
            answered: false,
            responded: false,
            broken: false,
            faults: Vec::new(),
        })))
    }

    pub fn config(&self) -> KeyboardConfig {
        self.0.borrow().cfg.clone()
    }

    /// Changes the configuration, for what the host does from now on.
    pub fn configure(&self, f: impl FnOnce(&mut KeyboardConfig)) {
        f(&mut self.0.borrow_mut().cfg);
    }

    /// A key's make: one EVENT of `code`, with [`IS_E0`] if `e0`.
    pub fn press(&self, code: u8, e0: bool) {
        self.typed(event(code.into(), if e0 { IS_E0 } else { 0 }));
    }

    /// A key's break: one EVENT of its make code `code`, with
    /// [`IS_BREAK`], and [`IS_E0`] if `e0`.
    pub fn release(&self, code: u8, e0: bool) {
        self.typed(event(code.into(), IS_BREAK | if e0 { IS_E0 } else { 0 }));
    }

    /// Pause: `(0x1D, IS_E1)` then `(0x45, 0)`, from which the guest
    /// feeds `E1 1D 45`.
    pub fn pause(&self) {
        self.typed(event(0x1D, IS_E1));
        self.typed(event(0x45, 0));
    }

    /// One unicode keystroke: the UTF-16 `unit` in the make code, with
    /// [`IS_UNICODE`], and [`IS_BREAK`] if `brk`. Any unit, a lone
    /// surrogate included.
    pub fn unicode(&self, unit: u16, brk: bool) {
        self.typed(event(unit, IS_UNICODE | if brk { IS_BREAK } else { 0 }));
    }

    /// `s` as unicode keystrokes: each UTF-16 unit's make, then its break.
    pub fn text(&self, s: &str) {
        for unit in s.encode_utf16() {
            self.unicode(unit, false);
            self.unicode(unit, true);
        }
    }

    /// Any packet, queued in order with the typed events (and, like them,
    /// behind the response until it is queued, unless
    /// [`KeyboardConfig::events_early`]).
    pub fn raw(&self, kind: u16, flags: u16, xid: u64, body: &[u8]) {
        self.0.borrow_mut().typed(Queued {
            kind,
            flags,
            xid,
            body: body.to_vec(),
            mark: Mark::Plain,
        });
    }

    /// Every PROTOCOL_REQUEST the guest wrote, in order.
    pub fn requests(&self) -> Vec<Request> {
        self.0.borrow().requests.clone()
    }

    /// Whether the response to the guest's request has been written.
    pub fn responded(&self) -> bool {
        self.0.borrow().responded
    }

    /// Packets queued and not yet in the ring.
    pub fn waiting(&self) -> usize {
        let i = self.0.borrow();
        i.out.waiting() + i.behind.len()
    }

    /// Packets written.
    pub fn sent(&self) -> u64 {
        self.0.borrow().out.sent()
    }

    /// Writes refused for want of room.
    pub fn full(&self) -> u64 {
        self.0.borrow().out.full()
    }

    /// What the guest did that a host would refuse.
    pub fn faults(&self) -> Vec<String> {
        self.0.borrow().faults.clone()
    }

    fn typed(&self, body: Vec<u8>) {
        self.0.borrow_mut().typed(Queued {
            kind: kind::INBAND,
            flags: 0,
            xid: 0,
            body,
            mark: Mark::Plain,
        });
    }
}

impl Device for Keyboard {
    fn opened(&mut self, _ch: &Chan<'_>) {
        let mut i = self.0.borrow_mut();
        for _ in 0..i.cfg.early_responses {
            let r = i.response(Mark::Plain);
            i.out.push(r);
        }
    }

    fn signalled(&mut self, ch: &Chan<'_>) {
        self.0.borrow_mut().signalled(ch);
    }

    fn poll(&mut self, ch: &Chan<'_>) -> bool {
        let mut i = self.0.borrow_mut();
        let marks = i.out.send(ch);
        if marks.contains(&Mark::Response) {
            i.responded = true;
        }
        !marks.is_empty()
    }
}

impl Inner {
    fn fault(&mut self, what: String) {
        self.faults.push(what);
    }

    fn typed(&mut self, q: Queued<Mark>) {
        if self.answered || self.cfg.events_early {
            self.out.push(q);
        } else {
            self.behind.push_back(q);
        }
    }

    fn response(&self, mark: Mark) -> Queued<Mark> {
        let status = if self.cfg.accept { ACCEPTED } else { 0 };
        Queued {
            kind: kind::INBAND,
            flags: 0,
            xid: 0,
            body: protocol_response(status),
            mark,
        }
    }

    fn signalled(&mut self, ch: &Chan<'_>) {
        self.out.signalled();
        while !self.broken {
            match ch.recv() {
                Ok(Some(p)) => self.packet(&p),
                Ok(None) => break,
                Err(e) => {
                    self.broken = true;
                    self.fault(format!("the keyboard's outbound ring broke: {e:?}"));
                }
            }
        }
    }

    fn packet(&mut self, p: &Packet) {
        if p.kind != kind::INBAND {
            self.fault(format!("a packet of type {} from the guest", p.kind));
            return;
        }
        let b = p.body();
        let (Some(t), Some(version)) = (u32_at(b, 0), u32_at(b, 4)) else {
            self.fault(format!("a message of {} bytes", b.len()));
            return;
        };
        if t != PROTOCOL_REQUEST {
            self.fault(format!("a message of type {t} from the guest"));
            return;
        }
        self.requests.push(Request {
            version,
            flags: p.flags,
            xid: p.xid,
            len: b.len(),
        });
        if p.flags & FLAG_COMPLETION == 0 {
            self.fault(format!(
                "a PROTOCOL_REQUEST without the completion flag (flags {:#x})",
                p.flags
            ));
        }
        if version != VERSION {
            self.fault(format!("a PROTOCOL_REQUEST for version {version:#x}"));
        }
        if self.answered {
            self.fault("a second PROTOCOL_REQUEST".into());
            return;
        }
        self.answered = true;
        if self.cfg.completion {
            self.out.push(Queued {
                kind: kind::COMP,
                flags: 0,
                xid: p.xid,
                body: Vec::new(),
                mark: Mark::Plain,
            });
        }
        let mut r = self.response(Mark::Response);
        if version != VERSION {
            r.body = protocol_response(0);
        }
        let status = r.body.clone();
        self.out.push(r);
        for _ in 0..self.cfg.extra_responses {
            self.out.push(Queued {
                kind: kind::INBAND,
                flags: 0,
                xid: 0,
                body: status.clone(),
                mark: Mark::Plain,
            });
        }
        while let Some(q) = self.behind.pop_front() {
            self.out.push(q);
        }
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
