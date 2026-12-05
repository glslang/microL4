//! [`Video`]: version 3.5, the host's modes, the mode, the VRAM, the
//! hidden pointer and the SITUATION_UPDATE, then term's damage as dirty
//! rectangles, as a state machine driven by `vmbus`'s `CHANNEL` signals
//! and term's `DAMAGE` (`docs/design.md`, "`synthvid`", "Flow" and
//! "Damage").
//!
//! | Packet | What `synthvid` does |
//! | --- | --- |
//! | VERSION_RESPONSE while waiting for it | accepted: RESOLUTION_REQUEST; refused: stop |
//! | RESOLUTION_RESPONSE while waiting for it | well formed: choose the mode, VRAM_LOCATION; malformed: stop |
//! | VRAM_LOCATION_ACK while waiting for it | our context: the pointer, SITUATION_UPDATE, `Mode`'s answer; another: stop |
//! | SITUATION_UPDATE_ACK once the mode is set | ignored |
//! | FEATURE_CHANGE once the version is accepted | `dirt_needed`; with dirt needed, the pointer hidden again and the whole mode as one DIRT, once the mode is set |
//! | any other answer, a pipe type but DATA, a body too short for its type, a type `synthvid` does not take, a packet type but inband | dropped, counted |
//! | a packet whose total is over 1,024 bytes | skipped, counted dropped |
//!
//! "Stop" prints its line, reads the ring no more and answers `Mode` with
//! `Unavailable`.

use core::fmt;

use fb::{Format, Geometry};
use libsys::mem::{Memory, Part};
use libsys::proto::{Rect, Refusal, SynthvidMode, SynthvidStats, VmbusAttach, take_damage};
use vmchan::SignalFailure;
use vmchan::ring::{Broken, Header, Inbound, Outbound, Read, WriteError, kind};

use crate::msg::{self, Msg, Out};
use crate::{CHANNEL, DAMAGE, Request, Signal, Start, layout};

/// A mode: its sides, its pitch in bytes, and the geometry term draws it
/// at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    /// The mode at offset 0, 32-bit B, G, R, unused, its stride the pitch
    /// in pixels: `Mode`'s answer.
    pub geometry: Geometry,
}

impl Mode {
    /// Its bytes of VRAM: pitch × height.
    pub const fn bytes(&self) -> u64 {
        self.pitch as u64 * self.height as u64
    }

    /// The whole mode as a rectangle; a side past 2^16 - 1, which no
    /// listed mode has, is cut there.
    pub fn rect(&self) -> Rect {
        let side = |x: u32| u16::try_from(x).unwrap_or(u16::MAX);
        Rect::screen(side(self.width), side(self.height))
    }
}

/// The host's modes, in its order, and its default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Modes {
    list: [(u16, u16); msg::MOST_MODES as usize],
    len: u8,
    default: u8,
}

impl Modes {
    /// None yet.
    pub const NONE: Modes = Modes {
        list: [(0, 0); msg::MOST_MODES as usize],
        len: 0,
        default: 0,
    };

    pub fn len(&self) -> usize {
        self.len.into()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The modes, width and height.
    pub fn iter(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.list[..self.len()].iter().copied()
    }

    /// The host's default, `(0, 0)` before the host listed any.
    pub fn default_mode(&self) -> (u16, u16) {
        self.list[usize::from(self.default)]
    }

    /// Whether the host listed `width` × `height`.
    pub fn contains(&self, width: u32, height: u32) -> bool {
        self.iter()
            .any(|(w, h)| u32::from(w) == width && u32::from(h) == height)
    }
}

impl fmt::Display for Modes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (w, h)) in self.iter().enumerate() {
            let sep = if i == 0 { "" } else { " " };
            write!(f, "{sep}{w}x{h}")?;
        }
        Ok(())
    }
}

/// A line synthvid prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// `synthvid: the host refuses version 3.5`: stop.
    Refused,
    /// `synthvid: the host's modes are malformed`: stop.
    Malformed,
    /// `synthvid: version 3.5, <n> modes, the host's default <w>x<h>`.
    Version { modes: usize, default: (u16, u16) },
    /// `synthvid: modes <w>x<h> ...`, every mode the host listed.
    Modes(Modes),
    /// `synthvid: <w>x<h> is not among the host's modes`: stop.
    NotListed { width: u32, height: u32 },
    /// `synthvid: <w>x<h> needs <b> bytes; the VRAM has <v>`: stop.
    TooBig {
        width: u32,
        height: u32,
        bytes: u64,
        vram: u64,
    },
    /// `synthvid: the host did not take the VRAM at <a>`: stop.
    VramRefused(u64),
    /// `synthvid: mode <w>x<h>, pitch <p>, VRAM at <a>`.
    Set { mode: Mode, vram: u64 },
    /// `synthvid: the inbound ring broke: <why>`: stop.
    Broken(Broken),
    /// `synthvid: <MESSAGE> not written: <why>`: stop.
    Unsent(&'static str, WriteError),
    /// `synthvid: SignalEvent on connection <c>: <why>; the channel is
    /// gone`: synthvid signals no more (netvsc's R25).
    Gone { connection: u32, why: SignalFailure },
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Note::Refused => f.write_str("synthvid: the host refuses version 3.5"),
            Note::Malformed => f.write_str("synthvid: the host's modes are malformed"),
            Note::Version {
                modes,
                default: (w, h),
            } => write!(
                f,
                "synthvid: version 3.5, {modes} modes, the host's default {w}x{h}"
            ),
            Note::Modes(m) => write!(f, "synthvid: modes {m}"),
            Note::NotListed { width, height } => {
                write!(
                    f,
                    "synthvid: {width}x{height} is not among the host's modes"
                )
            }
            Note::TooBig {
                width,
                height,
                bytes,
                vram,
            } => write!(
                f,
                "synthvid: {width}x{height} needs {bytes} bytes; the VRAM has {vram}"
            ),
            Note::VramRefused(a) => {
                write!(f, "synthvid: the host did not take the VRAM at {a:#x}")
            }
            Note::Set { mode, vram } => write!(
                f,
                "synthvid: mode {}x{}, pitch {}, VRAM at {vram:#x}",
                mode.width, mode.height, mode.pitch
            ),
            Note::Broken(b) => write!(f, "synthvid: the inbound ring broke: {b}"),
            Note::Unsent(m, WriteError::Full { need, free }) => write!(
                f,
                "synthvid: {m} not written: it needs {need} bytes, the ring has {free}"
            ),
            Note::Unsent(m, WriteError::Broken(b)) => {
                write!(f, "synthvid: {m} not written: the outbound ring broke: {b}")
            }
            Note::Gone { connection, why } => write!(
                f,
                "synthvid: SignalEvent on connection {connection}: {why}; the channel is gone"
            ),
        }
    }
}

/// A request's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// `Mode`'s three words: the mode's geometry.
    Mode(Geometry),
    /// `Stats`'s thirteen words.
    Stats(SynthvidStats),
    /// A refusal: the label, no words.
    Refused(Refusal),
    /// `Mode` is saved in slot 7 and [`Video::release`] answers it.
    Saved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Before [`Video::start`].
    Idle,
    /// VERSION_REQUEST written: step 2.
    Version,
    /// RESOLUTION_REQUEST written: step 3.
    Resolution,
    /// VRAM_LOCATION written for the chosen mode: step 5.
    Vram,
    /// SITUATION_UPDATE written: the mode is set, damage is served.
    Up,
    /// A step failed, or a ring broke: the ring is read no more.
    Stopped,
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

/// The most lines one signal can leave: the modes' two, a step's failure
/// or the mode's line, a broken ring and a lost channel, with room over.
const NOTES: usize = 8;

/// What a write did.
enum Wrote {
    Done,
    /// No room: the host is asked for a signal once there is.
    Wait,
    /// The ring broke, or a set-up message found it full: stopped.
    Failed,
}

/// The video: its channel frame and rings, term's damage page, root's
/// arguments, and the state of each step.
pub struct Video<M, D> {
    channel: M,
    damage: D,
    start: Start,
    /// The offer's `chm_mmio_sz`, in MiB.
    mmio: u16,
    connection: u32,
    out: Outbound,
    inb: Inbound,
    phase: Phase,
    /// A `SignalEvent` failed: the channel is gone, and synthvid signals
    /// no more.
    gone: bool,
    modes: Modes,
    /// The mode chosen in step 4, set in step 7.
    mode: Option<Mode>,
    /// The host's last FEATURE_CHANGE asked for dirty rectangles.
    dirt_needed: bool,
    /// A FEATURE_CHANGE with dirt needed asked for these, each still
    /// owed: POINTER_POSITION, POINTER_SHAPE, the whole mode's DIRT.
    owe_position: bool,
    owe_shape: bool,
    owe_full: bool,
    /// term's damage not yet sent.
    pending: Rect,
    /// Root's `Mode` waits in slot 7.
    saved: bool,
    stats: SynthvidStats,
    notes: [Option<Note>; NOTES],
}

impl<M: Memory, D: Memory> Video<M, D> {
    /// The video over its channel frame and term's damage page, as
    /// `vmbus`'s `Attach` gave the channel and root's words gave the
    /// framebuffer. Panics if the window does not hold the two rings, or
    /// the page not its word.
    pub fn new(attach: VmbusAttach, start: Start, channel: M, damage: D) -> Video<M, D> {
        assert!(
            channel.len() >= layout::INBOUND + layout::INBOUND_PAGES * layout::PAGE,
            "synthvid: a channel window of {:#x} bytes",
            channel.len()
        );
        assert!(
            damage.len() >= 8,
            "synthvid: a damage page of {} bytes",
            damage.len()
        );
        let out = Outbound::new(&outbound(&channel));
        let inb = Inbound::new(&inbound(&channel));
        Video {
            channel,
            damage,
            start,
            mmio: attach.mmio,
            connection: attach.connection,
            out,
            inb,
            phase: Phase::Idle,
            gone: false,
            modes: Modes::NONE,
            mode: None,
            dirt_needed: false,
            owe_position: false,
            owe_shape: false,
            owe_full: false,
            pending: Rect::NONE,
            saved: false,
            stats: SynthvidStats::default(),
            notes: [None; NOTES],
        }
    }

    /// Step 2: writes VERSION_REQUEST for 3.5. Panics if called twice.
    pub fn start(&mut self, host: &mut impl Signal) {
        assert_eq!(self.phase, Phase::Idle, "synthvid: started twice");
        self.phase = Phase::Version;
        self.set_up(msg::version_request(), host);
    }

    /// A signal on NSV, `bits` its word: with `CHANNEL`, reads every
    /// packet in the inbound ring and signals the host if it waits for
    /// room; with `DAMAGE`, takes term's damage. Then sends what is owed
    /// while the ring has room.
    pub fn on_signal(&mut self, bits: u64, host: &mut impl Signal) {
        if bits & CHANNEL != 0 {
            self.stats.signals += 1;
            self.read(host);
        }
        if bits & DAMAGE != 0 {
            self.stats.damage_signals += 1;
            self.take();
        }
        self.drain(host);
    }

    fn reading(&self) -> bool {
        matches!(
            self.phase,
            Phase::Version | Phase::Resolution | Phase::Vram | Phase::Up
        )
    }

    fn read(&mut self, host: &mut impl Signal) {
        let mut buf = [0u8; msg::MAX_PACKET];
        while self.reading() {
            let r = self.inb.next(&inbound(&self.channel), &mut buf);
            match r {
                Ok(Some(Read::Packet(h))) => {
                    self.stats.packets += 1;
                    self.packet(h, &buf[..h.total], host);
                }
                Ok(Some(Read::Skipped(_))) => {
                    self.stats.packets += 1;
                    self.stats.dropped += 1;
                }
                Ok(None) => {
                    if self.finish(host) {
                        break;
                    }
                }
                Err(b) => self.stop(Note::Broken(b)),
            }
        }
        // A failed step or a broken outbound ring stops the reading: what
        // was read is still released to the host.
        if self.phase == Phase::Stopped && self.inb.broken().is_none() {
            self.finish(host);
        }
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
    fn packet(&mut self, h: Header, bytes: &[u8], host: &mut impl Signal) {
        if h.kind != kind::INBAND {
            self.stats.dropped += 1;
            return;
        }
        match (msg::decode(&bytes[h.header_len..]), self.phase) {
            (Msg::Version { accepted, .. }, Phase::Version) => {
                if accepted {
                    self.stats.version = msg::VERSION.into();
                    self.phase = Phase::Resolution;
                    self.set_up(msg::resolution_request(), host);
                } else {
                    self.stop(Note::Refused);
                }
            }
            (
                Msg::Resolution {
                    count,
                    default,
                    rest,
                },
                Phase::Resolution,
            ) => self.modes(count, default, rest, host),
            (Msg::VramAck(ctx), Phase::Vram) => self.vram(ctx, host),
            (Msg::SituationAck(_), Phase::Up) => {}
            (Msg::Feature { dirt }, Phase::Resolution | Phase::Vram | Phase::Up) => {
                self.feature(dirt)
            }
            _ => self.stats.dropped += 1,
        }
    }

    /// Steps 3 and 4: the host's modes, then the mode.
    fn modes(&mut self, count: u8, default: u8, rest: &[u8], host: &mut impl Signal) {
        let Some((default, list)) = msg::modes(count, default, rest) else {
            self.stop(Note::Malformed);
            return;
        };
        let mut modes = Modes::NONE;
        for (i, m) in list.enumerate() {
            modes.list[i] = m;
        }
        modes.len = count;
        modes.default = default;
        self.modes = modes;
        self.stats.modes = count.into();
        self.say(Note::Version {
            modes: modes.len(),
            default: modes.default_mode(),
        });
        self.say(Note::Modes(modes));

        let s = self.start;
        let (width, height, pitch) = match s.asked {
            Some((w, h)) if !modes.contains(w, h) => {
                self.stop(Note::NotListed {
                    width: w,
                    height: h,
                });
                return;
            }
            Some((w, h)) => (w, h, w * 4),
            None => (s.gop.0, s.gop.1, s.stride * 4),
        };
        let vram = u64::from(s.size).min(u64::from(self.mmio) << 20);
        let bytes = u64::from(pitch) * u64::from(height);
        let geometry = Geometry::new(width, height, pitch / 4, Format::Bgr);
        let Some(geometry) = geometry.filter(|_| bytes <= vram) else {
            self.stop(Note::TooBig {
                width,
                height,
                bytes,
                vram,
            });
            return;
        };
        self.mode = Some(Mode {
            width,
            height,
            pitch,
            geometry,
        });
        self.phase = Phase::Vram;
        self.set_up(msg::vram_location(s.base), host);
    }

    /// Steps 5 to 7: the VRAM's ACK, then the pointer hidden and the mode
    /// set; then, if the host already wants dirt, what its FEATURE_CHANGE
    /// asked for.
    fn vram(&mut self, ctx: u64, host: &mut impl Signal) {
        let base = self.start.base;
        if ctx != base {
            self.stop(Note::VramRefused(base));
            return;
        }
        let mode = self.mode.expect("chosen in step 4");
        if !self.set_up(msg::pointer_position(), host)
            || !self.set_up(msg::pointer_shape(), host)
            || !self.set_up(
                msg::situation_update(mode.width, mode.height, mode.pitch),
                host,
            )
        {
            return;
        }
        self.phase = Phase::Up;
        self.stats.mode = SynthvidMode::new(mode.width, mode.height).0;
        self.say(Note::Set { mode, vram: base });
        if self.dirt_needed {
            self.owe_all();
        }
    }

    /// FEATURE_CHANGE: whether the host wants dirt. With dirt needed, the
    /// pointer is hidden again and the whole mode sent, once there is a
    /// mode; without, nothing pending is sent.
    fn feature(&mut self, dirt: bool) {
        self.stats.feature_changes += 1;
        self.dirt_needed = dirt;
        self.stats.dirt_needed = dirt.into();
        if !dirt {
            self.owe_full = false;
            self.pending = Rect::NONE;
        } else if self.phase == Phase::Up {
            self.owe_all();
        }
    }

    fn owe_all(&mut self) {
        self.owe_position = true;
        self.owe_shape = true;
        self.owe_full = true;
    }

    /// A `DAMAGE` signal: term's word, merged into the pending rectangle
    /// if it lies inside the mode, refused if not or if no mode is set.
    /// Without dirt needed what is pending is dropped.
    fn take(&mut self) {
        let r = take_damage(&self.damage);
        if r.is_empty() {
            return;
        }
        match self.mode().map(|m| m.rect()) {
            Some(screen) if r.inside(screen.x2, screen.y2) => {
                self.stats.merged += 1;
                if self.dirt_needed {
                    self.pending = self.pending.union(r);
                }
            }
            _ => self.stats.refused += 1,
        }
    }

    /// Sends what is owed, in order, while the ring has room and the host
    /// wants it: the pointer, then the whole mode's DIRT, which covers
    /// what is pending, or else the pending DIRT.
    fn drain(&mut self, host: &mut impl Signal) {
        if self.phase != Phase::Up {
            return;
        }
        let mode = self.mode.expect("set in step 7");
        if self.owe_position {
            match self.send(msg::pointer_position(), host) {
                Wrote::Done => self.owe_position = false,
                _ => return,
            }
        }
        if self.owe_shape {
            match self.send(msg::pointer_shape(), host) {
                Wrote::Done => self.owe_shape = false,
                _ => return,
            }
        }
        if !self.dirt_needed {
            return;
        }
        if self.owe_full {
            match self.send(msg::dirt(mode.rect()), host) {
                Wrote::Done => {
                    self.owe_full = false;
                    self.pending = Rect::NONE;
                    self.stats.dirts += 1;
                    self.stats.full_dirts += 1;
                }
                _ => return,
            }
        }
        if !self.pending.is_empty()
            && let Wrote::Done = self.send(msg::dirt(self.pending), host)
        {
            self.pending = Rect::NONE;
            self.stats.dirts += 1;
        }
    }

    /// A set-up message, which nothing else in the ring can delay: a ring
    /// without room or a broken one stops. Whether it was written.
    fn set_up(&mut self, m: Out, host: &mut impl Signal) -> bool {
        let out = outbound(&self.channel);
        match self.out.write(&out, kind::INBAND, 0, 0, &[], m.as_bytes()) {
            Ok(signal) => {
                if signal {
                    self.signal(host);
                }
                true
            }
            Err(e) => {
                self.stop(Note::Unsent(m.name(), e));
                false
            }
        }
    }

    /// A message once the mode is set: without room, the host is asked
    /// for a signal once there is, and the message waits for it. Twice at
    /// most, as netvsc writes: the second write follows a request for room
    /// that found the host had already made it.
    fn send(&mut self, m: Out, host: &mut impl Signal) -> Wrote {
        for _ in 0..2 {
            let out = outbound(&self.channel);
            let e = match self.out.write(&out, kind::INBAND, 0, 0, &[], m.as_bytes()) {
                Ok(signal) => {
                    if signal {
                        self.signal(host);
                    }
                    return Wrote::Done;
                }
                Err(e) => e,
            };
            let room = match e {
                WriteError::Full { need, .. } => self.out.ask_room(&out, need),
                WriteError::Broken(b) => Err(b),
            };
            match room {
                Ok(true) => continue,
                Ok(false) => return Wrote::Wait,
                Err(b) => {
                    self.stop(Note::Unsent(m.name(), WriteError::Broken(b)));
                    return Wrote::Failed;
                }
            }
        }
        // The room was there and then was not: only a host that moved its
        // read index back (docs/redteam/m12-synthvid-send-loop.md). Its
        // next signal brings synthvid back.
        Wrote::Wait
    }

    fn stop(&mut self, n: Note) {
        self.phase = Phase::Stopped;
        self.say(n);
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

    /// Answers a request; `save` saves root's reply capability in slot 7
    /// (`CNode_SaveCaller`), and says whether it did. `Mode` is answered
    /// at once once the mode is set or synthvid has stopped; a second
    /// `Mode` while one is saved is `Busy`.
    pub fn request(&mut self, req: Request, save: impl FnOnce() -> bool) -> Answer {
        match req {
            Request::Stats => Answer::Stats(self.stats),
            Request::Mode => match self.mode_answer() {
                Some(a) => a,
                None if self.saved => Answer::Refused(Refusal::Busy),
                None if save() => {
                    self.saved = true;
                    Answer::Saved
                }
                None => Answer::Refused(Refusal::Busy),
            },
        }
    }

    /// The saved `Mode`'s answer, once it is due: the geometry once the
    /// mode is set, `Unavailable` once synthvid has stopped. The caller
    /// sends it on slot 7.
    pub fn release(&mut self) -> Option<Answer> {
        if !self.saved {
            return None;
        }
        let a = self.mode_answer()?;
        self.saved = false;
        Some(a)
    }

    fn mode_answer(&self) -> Option<Answer> {
        match (self.phase, self.mode) {
            (Phase::Up, Some(m)) => Some(Answer::Mode(m.geometry)),
            (Phase::Stopped, _) => Some(Answer::Refused(Refusal::Unavailable)),
            _ => None,
        }
    }

    /// The counters.
    pub fn stats(&self) -> SynthvidStats {
        self.stats
    }

    /// The host's modes, once listed.
    pub fn modes_listed(&self) -> &Modes {
        &self.modes
    }

    /// The mode, once set.
    pub fn mode(&self) -> Option<Mode> {
        self.mode.filter(|_| self.phase == Phase::Up)
    }

    /// Whether the host wants dirty rectangles.
    pub fn dirt_needed(&self) -> bool {
        self.dirt_needed
    }

    /// The damage not yet sent.
    pub fn pending(&self) -> Rect {
        self.pending
    }

    /// Whether synthvid reads the ring no more.
    pub fn stopped(&self) -> bool {
        self.phase == Phase::Stopped
    }
}
