//! The synthetic video's messages (`docs/design.md`, "`synthvid`",
//! "Messages"): each is the body of an inband packet, sent with flags 0
//! and transaction ID 0. It starts with a pipe header, `u32` type (1,
//! DATA) and `u32` size, the bytes after the pipe header; then a synthvid
//! header, `u32` type and `u32` size, the synthvid header and its payload;
//! then the payload, packed. Little-endian throughout.
//!
//! | Type | Message | Direction | Payload bytes |
//! | --- | --- | --- | --- |
//! | 1 | VERSION_REQUEST | guest | 4 |
//! | 2 | VERSION_RESPONSE | host | 6 |
//! | 3 | VRAM_LOCATION | guest | 17 |
//! | 4 | VRAM_LOCATION_ACK | host | 8 |
//! | 5 | SITUATION_UPDATE | guest | 27 |
//! | 6 | SITUATION_UPDATE_ACK | host | 8 |
//! | 7 | POINTER_POSITION | guest | 10 |
//! | 8 | POINTER_SHAPE | guest | 22 |
//! | 9 | FEATURE_CHANGE | host | 4 |
//! | 10 | DIRT | guest | 18 |
//! | 13 | RESOLUTION_REQUEST | guest | 1 |
//! | 14 | RESOLUTION_RESPONSE | host | 131 + 4 × count |
//!
//! The host's bodies arrive padded to 8 bytes, so a body is checked to
//! hold the two headers and its type's payload, and the headers' sizes are
//! not compared with it, as Linux does not.

use libsys::proto::Rect;

/// The pipe header's type for every message.
pub const PIPE_DATA: u32 = 1;
/// The two headers' bytes.
pub const HEADERS: usize = 16;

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

/// Version 3.5, `minor << 16 | major`: the only one synthvid asks for, as
/// Linux's driver does.
pub const VERSION: u32 = 0x0005_0003;
/// RESOLUTION_REQUEST's most modes wanted, and the most a response may
/// list.
pub const MOST_MODES: u8 = 64;
/// RESOLUTION_RESPONSE's EDID.
pub const EDID: usize = 128;
/// The payloads the host's messages need.
pub const VERSION_RESPONSE_SIZE: usize = 6;
pub const ACK_SIZE: usize = 8;
pub const FEATURE_CHANGE_SIZE: usize = 4;
/// RESOLUTION_RESPONSE's before its modes: the EDID, the count, the
/// default index and `standard`.
pub const RESOLUTION_FIXED: usize = EDID + 3;

/// The longest packet synthvid reads, header and padding included; a
/// longer one is skipped. 64 modes take 16 + 16 + 131 + 256 bytes.
pub const MAX_PACKET: usize = 1024;

/// The depth of the one output synthvid sets: 32 bits a pixel.
pub const DEPTH: u8 = 32;

/// A message synthvid writes: the body of its packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Out {
    bytes: [u8; 48],
    len: usize,
}

impl Out {
    /// `payload` behind the two headers, whose sizes it gives exactly.
    fn new(kind: u32, payload: &[u8]) -> Out {
        let mut bytes = [0u8; 48];
        let len = HEADERS + payload.len();
        bytes[0..4].copy_from_slice(&PIPE_DATA.to_le_bytes());
        bytes[4..8].copy_from_slice(&((len - 8) as u32).to_le_bytes());
        bytes[8..12].copy_from_slice(&kind.to_le_bytes());
        bytes[12..16].copy_from_slice(&((len - 8) as u32).to_le_bytes());
        bytes[HEADERS..len].copy_from_slice(payload);
        Out { bytes, len }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Its type, for its line if it cannot be written.
    pub fn name(&self) -> &'static str {
        match u32::from_le_bytes(self.bytes[8..12].try_into().expect("4 bytes")) {
            VERSION_REQUEST => "VERSION_REQUEST",
            VRAM_LOCATION => "VRAM_LOCATION",
            SITUATION_UPDATE => "SITUATION_UPDATE",
            POINTER_POSITION => "POINTER_POSITION",
            POINTER_SHAPE => "POINTER_SHAPE",
            DIRT => "DIRT",
            RESOLUTION_REQUEST => "RESOLUTION_REQUEST",
            _ => "a message",
        }
    }
}

/// A packed payload being built.
struct Payload {
    b: [u8; 32],
    n: usize,
}

impl Payload {
    fn new() -> Payload {
        Payload { b: [0; 32], n: 0 }
    }
    fn bytes(mut self, x: &[u8]) -> Payload {
        self.b[self.n..self.n + x.len()].copy_from_slice(x);
        self.n += x.len();
        self
    }
    fn u8(self, x: u8) -> Payload {
        self.bytes(&[x])
    }
    fn u32(self, x: u32) -> Payload {
        self.bytes(&x.to_le_bytes())
    }
    fn i32(self, x: i32) -> Payload {
        self.bytes(&x.to_le_bytes())
    }
    fn u64(self, x: u64) -> Payload {
        self.bytes(&x.to_le_bytes())
    }
    fn out(self, kind: u32) -> Out {
        Out::new(kind, &self.b[..self.n])
    }
}

/// VERSION_REQUEST for 3.5.
pub fn version_request() -> Out {
    Payload::new().u32(VERSION).out(VERSION_REQUEST)
}

/// RESOLUTION_REQUEST for up to 64 modes.
pub fn resolution_request() -> Out {
    Payload::new().u8(MOST_MODES).out(RESOLUTION_REQUEST)
}

/// VRAM_LOCATION: the VRAM at `gpa`, which is also the user context the
/// ACK must carry.
pub fn vram_location(gpa: u64) -> Out {
    Payload::new().u64(gpa).u8(1).u64(gpa).out(VRAM_LOCATION)
}

/// SITUATION_UPDATE: user context 0, one output, active, at VRAM offset
/// 0, 32 bits deep, `width` × `height` with `pitch` bytes a row.
pub fn situation_update(width: u32, height: u32, pitch: u32) -> Out {
    Payload::new()
        .u64(0)
        .u8(1)
        .u8(1)
        .u32(0)
        .u8(DEPTH)
        .u32(width)
        .u32(height)
        .u32(pitch)
        .out(SITUATION_UPDATE)
}

/// POINTER_POSITION: visible, output 0, at 0,0; with the shape after it,
/// what hides the host's pointer, as Linux does.
pub fn pointer_position() -> Out {
    Payload::new()
        .u8(1)
        .u8(0)
        .i32(0)
        .i32(0)
        .out(POINTER_POSITION)
}

/// POINTER_SHAPE: the whole shape (`0xFF`), ARGB, 1 × 1 with its hot spot
/// at 0,0, one pixel `00 01 01 01`.
pub fn pointer_shape() -> Out {
    Payload::new()
        .u8(0xFF)
        .u8(1)
        .u32(1)
        .u32(1)
        .u32(0)
        .u32(0)
        .bytes(&[0, 1, 1, 1])
        .out(POINTER_SHAPE)
}

/// DIRT: output 0, one rectangle, `x2` and `y2` exclusive.
pub fn dirt(r: Rect) -> Out {
    Payload::new()
        .u8(0)
        .u8(1)
        .i32(r.x1.into())
        .i32(r.y1.into())
        .i32(r.x2.into())
        .i32(r.y2.into())
        .out(DIRT)
}

/// A message read from a packet's body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg<'a> {
    Version {
        version: u32,
        accepted: bool,
    },
    /// RESOLUTION_RESPONSE: its count, its default index, and the bytes
    /// after its fixed part, which [`Msg::modes`] checks.
    Resolution {
        count: u8,
        default: u8,
        rest: &'a [u8],
    },
    VramAck(u64),
    SituationAck(u64),
    Feature {
        dirt: bool,
    },
    /// A pipe type other than DATA.
    NotData(u32),
    /// A body too short for its type, or for the two headers.
    Short,
    /// A type synthvid does not take.
    Unknown(u32),
}

/// Reads an inband packet's body.
pub fn decode(body: &[u8]) -> Msg<'_> {
    if body.len() < HEADERS {
        return Msg::Short;
    }
    let u32_at = |o: usize| u32::from_le_bytes(body[o..o + 4].try_into().expect("4 bytes"));
    let u64_at = |o: usize| u64::from_le_bytes(body[o..o + 8].try_into().expect("8 bytes"));
    let pipe = u32_at(0);
    if pipe != PIPE_DATA {
        return Msg::NotData(pipe);
    }
    let p = &body[HEADERS..];
    let need = |n: usize| p.len() >= n;
    match u32_at(8) {
        VERSION_RESPONSE if need(VERSION_RESPONSE_SIZE) => Msg::Version {
            version: u32_at(HEADERS),
            accepted: p[4] != 0,
        },
        VRAM_LOCATION_ACK if need(ACK_SIZE) => Msg::VramAck(u64_at(HEADERS)),
        SITUATION_UPDATE_ACK if need(ACK_SIZE) => Msg::SituationAck(u64_at(HEADERS)),
        FEATURE_CHANGE if need(FEATURE_CHANGE_SIZE) => Msg::Feature { dirt: p[0] != 0 },
        RESOLUTION_RESPONSE if need(RESOLUTION_FIXED) => Msg::Resolution {
            count: p[EDID],
            default: p[EDID + 1],
            rest: &p[RESOLUTION_FIXED..],
        },
        VERSION_RESPONSE | VRAM_LOCATION_ACK | SITUATION_UPDATE_ACK | FEATURE_CHANGE
        | RESOLUTION_RESPONSE => Msg::Short,
        t => Msg::Unknown(t),
    }
}

/// A RESOLUTION_RESPONSE's modes, checked: a count from 1 to 64, a
/// default index below it, and the bytes the count needs. `None` for a
/// malformed answer.
pub fn modes(
    count: u8,
    default: u8,
    rest: &[u8],
) -> Option<(u8, impl Iterator<Item = (u16, u16)>)> {
    let n = usize::from(count);
    let ok = (1..=MOST_MODES).contains(&count) && default < count && rest.len() >= 4 * n;
    ok.then(|| {
        let it = rest[..4 * n].as_chunks::<4>().0.iter().map(|c| {
            (
                u16::from_le_bytes([c[0], c[1]]),
                u16::from_le_bytes([c[2], c[3]]),
            )
        });
        (default, it)
    })
}
