//! The synthetic video's device (M12): the host's half of the synthvid
//! protocol on the video's channel (`docs/design.md`, "`synthvid`" and
//! "`hvmock`'s keyboard and video"), plugged in with
//! `Host::attach(channel, Box::new(video.clone()))`.
//!
//! It is written from the design's tables, which give the facts of
//! Linux's `hyperv_drm_proto.c` (read 2026-12-05 for facts only), with its
//! own codec: it shares no code with `synthvid`, so that a layout mistake
//! on either side shows. Each message is the body of an inband packet: a
//! pipe header (`u32` type [`PIPE_DATA`], `u32` the bytes after it), a
//! synthvid header (`u32` type, `u32` its own 8 bytes and the payload),
//! then the payload, packed, every field little-endian:
//!
//! | Type | Message | Direction | Payload | Bytes |
//! | --- | --- | --- | --- | --- |
//! | 1 | VERSION_REQUEST | guest | `u32` version | 4 |
//! | 2 | VERSION_RESPONSE | host | `u32` version, `u8` accepted, `u8` max outputs | 6 |
//! | 3 | VRAM_LOCATION | guest | `u64` context, `u8` GPA given, `u64` GPA | 17 |
//! | 4 | VRAM_LOCATION_ACK | host | `u64` context | 8 |
//! | 5 | SITUATION_UPDATE | guest | `u64` context, `u8` outputs, then one output: `u8` active, `u32` VRAM offset, `u8` depth, `u32` width, `u32` height, `u32` pitch | 27 |
//! | 6 | SITUATION_UPDATE_ACK | host | `u64` context | 8 |
//! | 7 | POINTER_POSITION | guest | `u8` visible, `u8` output, `i32` x, `i32` y | 10 |
//! | 8 | POINTER_SHAPE | guest | `u8` part, `u8` ARGB, `u32` width, `u32` height, `u32` hot x, `u32` hot y, 4 bytes of pixel | 22 |
//! | 9 | FEATURE_CHANGE | host | `u8` each: dirt, pointer position, pointer shape, situation | 4 |
//! | 10 | DIRT | guest | `u8` output, `u8` count, then count × `i32` x1, y1, x2, y2 (exclusive) | 2 + 16 × count |
//! | 13 | RESOLUTION_REQUEST | guest | `u8` most modes wanted | 1 |
//! | 14 | RESOLUTION_RESPONSE | host | 128 bytes of EDID, `u8` count, `u8` default index, `u8` standard, then count × (`u16` width, `u16` height) | 131 + 4 × count |
//!
//! | Mock | Behaviour |
//! | --- | --- |
//! | answers | VERSION_REQUEST by VERSION_RESPONSE (3.5 accepted unless [`VideoConfig::accept`] is false, one output), RESOLUTION_REQUEST by [`VideoConfig::modes`] and [`VideoConfig::default`], VRAM_LOCATION by an ACK of its context (or, with [`VideoConfig::wrong_vram_ack`], that context + 1), SITUATION_UPDATE by an ACK of its context if [`VideoConfig::situation_ack`] |
//! | records | every guest message, decoded ([`Video::guest`]): the pointer messages, each SITUATION_UPDATE and each DIRT's rectangles |
//! | damage | [`Video::feature_change`] sends FEATURE_CHANGE and sets whether the host wants dirt |
//! | sending | in order, inband, flags 0, transaction ID 0; a packet that finds the inbound ring full waits, with those behind it, for the guest's next signal (FreeBSD's rule, as netvsc's device) |
//! | hostility | a refused version; malformed modes (through [`VideoConfig::modes`], [`VideoConfig::default`], or [`Video::raw`] with [`resolution_response`]'s count as given); a wrong VRAM ACK; answers whose two header sizes are wrong ([`VideoConfig::bad_header_sizes`]) or whose pipe type is not DATA ([`VideoConfig::pipe_type`]); a host that stops answering ([`VideoConfig::answer`]); FEATURE_CHANGE before every answer ([`VideoConfig::feature_each_answer`]); any packet ([`Video::raw`]) |
//!
//! The guest's packet bodies arrive padded to 8 bytes, so the device
//! parses by the headers' sizes, and it requires those sizes to be exact:
//! the guest writes them. Whatever the guest does that the host would
//! refuse is a fault ([`Video::faults`]), recorded, never a panic:
//!
//! - any message but VERSION_REQUEST before the host has written its
//!   acceptance, and a version other than 3.5;
//! - a packet that is not inband, or whose flags or transaction ID are
//!   not 0;
//! - a body under the two headers' 16 bytes, a pipe type other than DATA,
//!   header sizes that disagree with each other or with the body, a
//!   payload shorter than its type needs or longer;
//! - a message of a type the guest never sends;
//! - VRAM_LOCATION whose GPA-given byte is not 1;
//! - SITUATION_UPDATE before the VRAM's ACK was written, or after a wrong
//!   one;
//! - DIRT when the host has never written a FEATURE_CHANGE with dirt
//!   needed (one after a later FEATURE_CHANGE without it is only counted,
//!   [`Video::late_dirts`]: the guest may have written it before reading
//!   the change), DIRT with no rectangles, with an empty rectangle or one
//!   outside the last SITUATION_UPDATE's width × height, or before any;
//! - an outbound ring that broke.
//!
//! Assumed, as the design does not say: the EDID is a fixed pattern
//! ([`edid`]) behind EDID's 8-byte header; RESOLUTION_RESPONSE's count is
//! the number of modes configured, not cut to the request's maximum; a
//! message before the acceptance, or a malformed one, is recorded and not
//! answered; a version other than 3.5 is answered and refused;
//! VRAM_LOCATION is ACKed even when its GPA-given byte is wrong;
//! POINTER_SHAPE is the design's 22 bytes and SITUATION_UPDATE its 27
//! (one output), whatever their fields say; [`VideoConfig::answer`] counts
//! VERSION_REQUEST, RESOLUTION_REQUEST, VRAM_LOCATION and, while
//! [`VideoConfig::situation_ack`], SITUATION_UPDATE; and the configured
//! pipe type and header sizes apply to every message the device builds,
//! FEATURE_CHANGE included, but not to [`Video::raw`]'s.

use std::cell::RefCell;
use std::rc::Rc;

use crate::device::{Chan, Device, Outbox, Queued};
use crate::ring::{Packet, kind};

/// The pipe header's type for data.
pub const PIPE_DATA: u32 = 1;
/// The message types.
pub const VERSION_REQUEST: u32 = 1;
pub const VERSION_RESPONSE: u32 = 2;
pub const VRAM_LOCATION: u32 = 3;
pub const VRAM_LOCATION_ACK: u32 = 4;
pub const SITUATION_UPDATE: u32 = 5;
pub const SITUATION_UPDATE_ACK: u32 = 6;
pub const POINTER_POSITION: u32 = 7;
pub const POINTER_SHAPE: u32 = 8;
pub const FEATURE_CHANGE: u32 = 9;
pub const DIRT: u32 = 10;
pub const RESOLUTION_REQUEST: u32 = 13;
pub const RESOLUTION_RESPONSE: u32 = 14;
/// Version 3.5, `minor << 16 | major`.
pub const VERSION_3_5: u32 = 0x0005_0003;
/// The two headers.
pub const HEADERS: usize = 16;

/// Hyper-V's common modes, 640 × 480 to 1920 × 1200.
pub const COMMON_MODES: &[(u16, u16)] = &[
    (640, 480),
    (800, 600),
    (1024, 768),
    (1152, 864),
    (1280, 720),
    (1280, 768),
    (1280, 800),
    (1280, 960),
    (1280, 1024),
    (1366, 768),
    (1440, 900),
    (1600, 900),
    (1600, 1200),
    (1680, 1050),
    (1920, 1080),
    (1920, 1200),
];
/// The index of 1024 × 768 in [`COMMON_MODES`].
pub const DEFAULT_MODE: u8 = 2;

/// A whole message: the pipe header, the synthvid header and `payload`,
/// with both sizes exact.
pub fn message(kind: u32, payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut v = Vec::with_capacity(HEADERS + payload.len());
    v.extend_from_slice(&PIPE_DATA.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&kind.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// VERSION_RESPONSE: 22 bytes.
pub fn version_response(version: u32, accepted: bool, outputs: u8) -> Vec<u8> {
    let mut p = version.to_le_bytes().to_vec();
    p.push(accepted.into());
    p.push(outputs);
    message(VERSION_RESPONSE, &p)
}

/// The EDID RESOLUTION_RESPONSE carries: EDID's 8-byte header, then a
/// fixed pattern. Nothing reads it.
pub fn edid() -> [u8; 128] {
    let mut e = [0u8; 128];
    e[..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    for (i, b) in e.iter_mut().enumerate().skip(8) {
        *b = (i as u8).wrapping_mul(37) ^ 0x5A;
    }
    e
}

/// RESOLUTION_RESPONSE: the EDID, `count` as given (even when it
/// disagrees with `modes`), the default index, `standard` 0, then each
/// mode: 147 + 4 × `modes.len()` bytes.
pub fn resolution_response(count: u8, default: u8, modes: &[(u16, u16)]) -> Vec<u8> {
    let mut p = edid().to_vec();
    p.extend_from_slice(&[count, default, 0]);
    for &(w, h) in modes {
        p.extend_from_slice(&w.to_le_bytes());
        p.extend_from_slice(&h.to_le_bytes());
    }
    message(RESOLUTION_RESPONSE, &p)
}

/// VRAM_LOCATION_ACK of `context`: 24 bytes.
pub fn vram_ack(context: u64) -> Vec<u8> {
    message(VRAM_LOCATION_ACK, &context.to_le_bytes())
}

/// SITUATION_UPDATE_ACK of `context`: 24 bytes.
pub fn situation_ack(context: u64) -> Vec<u8> {
    message(SITUATION_UPDATE_ACK, &context.to_le_bytes())
}

/// FEATURE_CHANGE: 20 bytes.
pub fn feature_change(dirt: bool, position: bool, shape: bool, situation: bool) -> Vec<u8> {
    let p = [dirt, position, shape, situation].map(u8::from);
    message(FEATURE_CHANGE, &p)
}

/// SITUATION_UPDATE's fields, with its one output's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Situation {
    pub context: u64,
    pub outputs: u8,
    pub active: u8,
    pub offset: u32,
    pub depth: u8,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
}

/// A message the guest sent, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guest {
    Version(u32),
    /// RESOLUTION_REQUEST, with the most modes wanted.
    Resolution(u8),
    Vram {
        context: u64,
        given: u8,
        gpa: u64,
    },
    Situation(Situation),
    Position {
        visible: u8,
        output: u8,
        x: i32,
        y: i32,
    },
    Shape {
        part: u8,
        argb: u8,
        width: u32,
        height: u32,
        hot_x: u32,
        hot_y: u32,
        pixels: Vec<u8>,
    },
    /// DIRT's output and rectangles, x1 y1 x2 y2, x2 and y2 exclusive.
    Dirt {
        output: u8,
        rects: Vec<[i32; 4]>,
    },
    /// A message of a type the guest never sends, or one the device could
    /// not decode (a fault either way): the synthvid header's type and
    /// the body's length, both headers and the padding included.
    Other {
        kind: u32,
        len: usize,
    },
}

impl Guest {
    /// The message as the guest sends it, by the table: a test's guest
    /// and a cross-check of a driver's bytes. `Other` is `len` bytes of
    /// type `kind`, zeros after the headers.
    pub fn encode(&self) -> Vec<u8> {
        let mut p = Vec::new();
        let kind = match self {
            Guest::Version(v) => {
                p.extend_from_slice(&v.to_le_bytes());
                VERSION_REQUEST
            }
            Guest::Resolution(n) => {
                p.push(*n);
                RESOLUTION_REQUEST
            }
            Guest::Vram {
                context,
                given,
                gpa,
            } => {
                p.extend_from_slice(&context.to_le_bytes());
                p.push(*given);
                p.extend_from_slice(&gpa.to_le_bytes());
                VRAM_LOCATION
            }
            Guest::Situation(s) => {
                p.extend_from_slice(&s.context.to_le_bytes());
                p.extend_from_slice(&[s.outputs, s.active]);
                p.extend_from_slice(&s.offset.to_le_bytes());
                p.push(s.depth);
                for w in [s.width, s.height, s.pitch] {
                    p.extend_from_slice(&w.to_le_bytes());
                }
                SITUATION_UPDATE
            }
            Guest::Position {
                visible,
                output,
                x,
                y,
            } => {
                p.extend_from_slice(&[*visible, *output]);
                p.extend_from_slice(&x.to_le_bytes());
                p.extend_from_slice(&y.to_le_bytes());
                POINTER_POSITION
            }
            Guest::Shape {
                part,
                argb,
                width,
                height,
                hot_x,
                hot_y,
                pixels,
            } => {
                p.extend_from_slice(&[*part, *argb]);
                for w in [width, height, hot_x, hot_y] {
                    p.extend_from_slice(&w.to_le_bytes());
                }
                p.extend_from_slice(pixels);
                POINTER_SHAPE
            }
            Guest::Dirt { output, rects } => {
                p.extend_from_slice(&[*output, rects.len() as u8]);
                for r in rects {
                    for c in r {
                        p.extend_from_slice(&c.to_le_bytes());
                    }
                }
                DIRT
            }
            Guest::Other { kind, len } => {
                p.resize(len.saturating_sub(HEADERS), 0);
                *kind
            }
        };
        message(kind, &p)
    }

    fn name(&self) -> String {
        match self {
            Guest::Version(_) => "VERSION_REQUEST".into(),
            Guest::Resolution(_) => "RESOLUTION_REQUEST".into(),
            Guest::Vram { .. } => "VRAM_LOCATION".into(),
            Guest::Situation(_) => "SITUATION_UPDATE".into(),
            Guest::Position { .. } => "POINTER_POSITION".into(),
            Guest::Shape { .. } => "POINTER_SHAPE".into(),
            Guest::Dirt { .. } => "DIRT".into(),
            Guest::Other { kind, .. } => format!("a message of type {kind}"),
        }
    }
}

/// The payload's length a guest message of type `kind` needs, from its
/// first bytes (DIRT's count); `None` for a type the guest never sends.
fn needs(kind: u32, payload: &[u8]) -> Option<usize> {
    Some(match kind {
        VERSION_REQUEST => 4,
        VRAM_LOCATION => 17,
        SITUATION_UPDATE => 27,
        POINTER_POSITION => 10,
        POINTER_SHAPE => 22,
        DIRT => 2 + 16 * usize::from(payload.get(1).copied().unwrap_or(0)),
        RESOLUTION_REQUEST => 1,
        _ => return None,
    })
}

/// Decodes a guest packet's body by its headers' sizes, which must be
/// exact; the error says what is wrong.
fn decode(b: &[u8]) -> Result<Guest, String> {
    let Some(h) = b.get(..HEADERS) else {
        return Err(format!(
            "a body of {} bytes, under the two headers' 16",
            b.len()
        ));
    };
    let w = |at: usize| u32::from_le_bytes(h[at..at + 4].try_into().expect("4 bytes"));
    let (pipe, psize, kind, ssize) = (w(0), w(4), w(8), w(12));
    if pipe != PIPE_DATA {
        return Err(format!("a pipe message of type {pipe}"));
    }
    let exact = ssize >= 8 && psize == ssize && (8 + psize as usize).div_ceil(8) * 8 == b.len();
    if !exact {
        return Err(format!(
            "a message of type {kind} with header sizes {psize} and {ssize} in a body of {} bytes",
            b.len()
        ));
    }
    let p = &b[HEADERS..8 + psize as usize];
    let Some(need) = needs(kind, p) else {
        return Ok(Guest::Other { kind, len: b.len() });
    };
    if p.len() != need {
        let what = if p.len() < need { "shorter" } else { "longer" };
        return Err(format!(
            "a message of type {kind} with {} payload bytes, {what} than its {need}",
            p.len()
        ));
    }
    let u8_ = |at: usize| p[at];
    let u32_ = |at: usize| u32::from_le_bytes(p[at..at + 4].try_into().expect("4 bytes"));
    let i32_ = |at: usize| u32_(at) as i32;
    let u64_ = |at: usize| u64::from_le_bytes(p[at..at + 8].try_into().expect("8 bytes"));
    Ok(match kind {
        VERSION_REQUEST => Guest::Version(u32_(0)),
        RESOLUTION_REQUEST => Guest::Resolution(u8_(0)),
        VRAM_LOCATION => Guest::Vram {
            context: u64_(0),
            given: u8_(8),
            gpa: u64_(9),
        },
        SITUATION_UPDATE => Guest::Situation(Situation {
            context: u64_(0),
            outputs: u8_(8),
            active: u8_(9),
            offset: u32_(10),
            depth: u8_(14),
            width: u32_(15),
            height: u32_(19),
            pitch: u32_(23),
        }),
        POINTER_POSITION => Guest::Position {
            visible: u8_(0),
            output: u8_(1),
            x: i32_(2),
            y: i32_(6),
        },
        POINTER_SHAPE => Guest::Shape {
            part: u8_(0),
            argb: u8_(1),
            width: u32_(2),
            height: u32_(6),
            hot_x: u32_(10),
            hot_y: u32_(14),
            pixels: p[18..].to_vec(),
        },
        DIRT => Guest::Dirt {
            output: u8_(0),
            rects: p[2..]
                .as_chunks::<16>()
                .0
                .iter()
                .map(|r| {
                    [0, 4, 8, 12]
                        .map(|at| i32::from_le_bytes(r[at..at + 4].try_into().expect("4 bytes")))
                })
                .collect(),
        },
        _ => unreachable!("a type with a length"),
    })
}

/// The device's configuration.
#[derive(Clone, Debug)]
pub struct VideoConfig {
    /// Accept version 3.5; else refuse it.
    pub accept: bool,
    /// RESOLUTION_RESPONSE's modes, its count their number.
    pub modes: Vec<(u16, u16)>,
    /// RESOLUTION_RESPONSE's default index.
    pub default: u8,
    /// ACK VRAM_LOCATION with its context + 1 instead of its context.
    pub wrong_vram_ack: bool,
    /// Write both header sizes wrong (the pipe's 8 too many, synthvid's 4
    /// too few) in every message the device builds: the guest must ignore
    /// them.
    pub bad_header_sizes: bool,
    /// The pipe type of every message the device builds.
    pub pipe_type: u32,
    /// Answer only the first `n` requests that want an answer, then never
    /// again: a host that stops answering.
    pub answer: Option<usize>,
    /// A FEATURE_CHANGE with this dirt flag before every answer.
    pub feature_each_answer: Option<bool>,
    /// ACK each SITUATION_UPDATE.
    pub situation_ack: bool,
}

impl Default for VideoConfig {
    /// An honest host: 3.5 accepted, the common modes with 1024 × 768 the
    /// default, the right ACKs, exact headers, every request answered, no
    /// FEATURE_CHANGE but the test's.
    fn default() -> VideoConfig {
        VideoConfig {
            accept: true,
            modes: COMMON_MODES.to_vec(),
            default: DEFAULT_MODE,
            wrong_vram_ack: false,
            bad_header_sizes: false,
            pipe_type: PIPE_DATA,
            answer: None,
            feature_each_answer: None,
            situation_ack: true,
        }
    }
}

/// What writing a packet means to the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    Plain,
    /// VERSION_RESPONSE's acceptance.
    Accept,
    /// The VRAM's ACK, right or wrong.
    Vram(bool),
    /// A FEATURE_CHANGE, with its dirt flag.
    Feature(bool),
}

struct Inner {
    cfg: VideoConfig,
    out: Outbox<Mark>,
    guest: Vec<Guest>,
    /// Requests that wanted an answer.
    asked: usize,
    /// The acceptance was written.
    accepted: bool,
    /// The VRAM's last ACK was written: right or wrong.
    vram: Option<bool>,
    /// A FEATURE_CHANGE with dirt needed was written.
    dirt_sent: bool,
    /// The last FEATURE_CHANGE queued wants dirt.
    dirt_needed: bool,
    late: u64,
    broken: bool,
    faults: Vec<String>,
}

/// The video device, a handle: clones share it, so a test keeps one and
/// gives the host another.
#[derive(Clone)]
pub struct Video(Rc<RefCell<Inner>>);

impl Default for Video {
    fn default() -> Video {
        Video::new()
    }
}

impl Video {
    /// An honest video host ([`VideoConfig::default`]).
    pub fn new() -> Video {
        Video::with(VideoConfig::default())
    }

    pub fn with(cfg: VideoConfig) -> Video {
        Video(Rc::new(RefCell::new(Inner {
            cfg,
            out: Outbox::default(),
            guest: Vec::new(),
            asked: 0,
            accepted: false,
            vram: None,
            dirt_sent: false,
            dirt_needed: false,
            late: 0,
            broken: false,
            faults: Vec::new(),
        })))
    }

    pub fn config(&self) -> VideoConfig {
        self.0.borrow().cfg.clone()
    }

    /// Changes the configuration, for what the host does from now on.
    pub fn configure(&self, f: impl FnOnce(&mut VideoConfig)) {
        f(&mut self.0.borrow_mut().cfg);
    }

    /// Queues a FEATURE_CHANGE now: `dirt` as given, pointer position 1,
    /// pointer shape 1, situation 0; `dirt` is the host's wish from now
    /// on.
    pub fn feature_change(&self, dirt: bool) {
        self.0.borrow_mut().feature(dirt);
    }

    /// Queues any packet, in order with the device's own.
    pub fn raw(&self, kind: u16, flags: u16, xid: u64, body: &[u8]) {
        self.0.borrow_mut().out.push(Queued {
            kind,
            flags,
            xid,
            body: body.to_vec(),
            mark: Mark::Plain,
        });
    }

    /// Every message the guest sent, decoded, in order.
    pub fn guest(&self) -> Vec<Guest> {
        self.0.borrow().guest.clone()
    }

    /// Every DIRT's rectangles, in order.
    pub fn dirts(&self) -> Vec<[i32; 4]> {
        let i = self.0.borrow();
        i.guest
            .iter()
            .filter_map(|g| match g {
                Guest::Dirt { rects, .. } => Some(rects.iter().copied()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// Every SITUATION_UPDATE, in order.
    pub fn situations(&self) -> Vec<Situation> {
        self.0.borrow().situations().collect()
    }

    /// Whether the host wants dirt: the last FEATURE_CHANGE queued.
    pub fn dirt_needed(&self) -> bool {
        self.0.borrow().dirt_needed
    }

    /// DIRTs that came after a FEATURE_CHANGE without dirt needed.
    pub fn late_dirts(&self) -> u64 {
        self.0.borrow().late
    }

    /// Packets queued and not yet in the ring.
    pub fn waiting(&self) -> usize {
        self.0.borrow().out.waiting()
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
}

impl Device for Video {
    fn signalled(&mut self, ch: &Chan<'_>) {
        self.0.borrow_mut().signalled(ch);
    }

    fn poll(&mut self, ch: &Chan<'_>) -> bool {
        let mut i = self.0.borrow_mut();
        let marks = i.out.send(ch);
        for &m in &marks {
            match m {
                Mark::Plain => {}
                Mark::Accept => i.accepted = true,
                Mark::Vram(right) => i.vram = Some(right),
                Mark::Feature(dirt) => i.dirt_sent |= dirt,
            }
        }
        !marks.is_empty()
    }
}

impl Inner {
    fn fault(&mut self, what: String) {
        self.faults.push(what);
    }

    fn situations(&self) -> impl Iterator<Item = Situation> + '_ {
        self.guest.iter().filter_map(|g| match g {
            Guest::Situation(s) => Some(*s),
            _ => None,
        })
    }

    /// Queues a message the device builds, as the configuration dresses
    /// it.
    fn queue(&mut self, mut body: Vec<u8>, mark: Mark) {
        body[..4].copy_from_slice(&self.cfg.pipe_type.to_le_bytes());
        if self.cfg.bad_header_sizes {
            let size =
                |at: usize| u32::from_le_bytes(body[at..at + 4].try_into().expect("4 bytes"));
            let (pipe, own) = (size(4).wrapping_add(8), size(12).wrapping_sub(4));
            body[4..8].copy_from_slice(&pipe.to_le_bytes());
            body[12..16].copy_from_slice(&own.to_le_bytes());
        }
        self.out.push(Queued {
            kind: kind::INBAND,
            flags: 0,
            xid: 0,
            body,
            mark,
        });
    }

    fn feature(&mut self, dirt: bool) {
        self.dirt_needed = dirt;
        self.queue(feature_change(dirt, true, true, false), Mark::Feature(dirt));
    }

    /// An answer, unless the host has stopped answering; after a
    /// FEATURE_CHANGE if configured.
    fn answer(&mut self, body: Vec<u8>, mark: Mark) {
        self.asked += 1;
        if self.cfg.answer.is_some_and(|n| self.asked > n) {
            return;
        }
        if let Some(dirt) = self.cfg.feature_each_answer {
            self.feature(dirt);
        }
        self.queue(body, mark);
    }

    fn signalled(&mut self, ch: &Chan<'_>) {
        self.out.signalled();
        while !self.broken {
            match ch.recv() {
                Ok(Some(p)) => self.packet(&p),
                Ok(None) => break,
                Err(e) => {
                    self.broken = true;
                    self.fault(format!("the video's outbound ring broke: {e:?}"));
                }
            }
        }
    }

    fn packet(&mut self, p: &Packet) {
        if p.kind != kind::INBAND {
            self.fault(format!("a packet of type {} from the guest", p.kind));
            return;
        }
        if p.flags != 0 || p.xid != 0 {
            self.fault(format!(
                "a packet with flags {:#x} and transaction ID {:#x}",
                p.flags, p.xid
            ));
        }
        let b = p.body();
        let g = match decode(b) {
            Ok(g) => g,
            Err(e) => {
                self.fault(e);
                if b.len() >= HEADERS {
                    let kind = u32::from_le_bytes(b[8..12].try_into().expect("4 bytes"));
                    self.guest.push(Guest::Other { kind, len: b.len() });
                }
                return;
            }
        };
        self.guest.push(g.clone());
        if !self.accepted && !matches!(g, Guest::Version(_)) {
            self.fault(format!("{} before the host accepted a version", g.name()));
            return;
        }
        match g {
            Guest::Version(v) => {
                if v != VERSION_3_5 {
                    self.fault(format!("VERSION_REQUEST for {v:#x}"));
                }
                let ok = self.cfg.accept && v == VERSION_3_5;
                let mark = if ok { Mark::Accept } else { Mark::Plain };
                self.answer(version_response(v, ok, 1), mark);
            }
            Guest::Resolution(_) => {
                let modes = self.cfg.modes.clone();
                let count = modes.len().min(255) as u8;
                let body = resolution_response(count, self.cfg.default, &modes);
                self.answer(body, Mark::Plain);
            }
            Guest::Vram { context, given, .. } => {
                if given != 1 {
                    self.fault(format!("VRAM_LOCATION with GPA given {given}"));
                }
                let wrong = self.cfg.wrong_vram_ack;
                let ack = if wrong {
                    context.wrapping_add(1)
                } else {
                    context
                };
                self.answer(vram_ack(ack), Mark::Vram(!wrong));
            }
            Guest::Situation(s) => {
                match self.vram {
                    None => self.fault("SITUATION_UPDATE before the VRAM's ACK".into()),
                    Some(false) => {
                        self.fault("SITUATION_UPDATE after a wrong VRAM ACK".into());
                    }
                    Some(true) => {}
                }
                if self.cfg.situation_ack {
                    self.answer(situation_ack(s.context), Mark::Plain);
                }
            }
            Guest::Position { .. } | Guest::Shape { .. } => {}
            Guest::Dirt { rects, .. } => self.dirt(&rects),
            Guest::Other { kind, .. } => {
                self.fault(format!(
                    "a message of type {kind}, which the guest never sends"
                ));
            }
        }
    }

    fn dirt(&mut self, rects: &[[i32; 4]]) {
        if !self.dirt_sent {
            self.fault("DIRT while the host has never asked for dirt".into());
        } else if !self.dirt_needed {
            self.late += 1;
        }
        if rects.is_empty() {
            self.fault("DIRT with no rectangles".into());
        }
        let Some(s) = self.situations().last() else {
            self.fault("DIRT before any SITUATION_UPDATE".into());
            return;
        };
        let (w, h) = (i64::from(s.width), i64::from(s.height));
        for &r in rects {
            let [x1, y1, x2, y2] = r.map(i64::from);
            if x1 >= x2 || y1 >= y2 {
                self.fault(format!("DIRT of an empty rectangle {r:?}"));
            } else if x1 < 0 || y1 < 0 || x2 > w || y2 > h {
                self.fault(format!("DIRT of {r:?}, outside {w}x{h}"));
            }
        }
    }
}
