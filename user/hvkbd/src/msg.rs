//! The keyboard's messages (`docs/design.md`, "`hvkbd`", "Messages"):
//! each is the body of an inband packet, little-endian, as FreeBSD's
//! `hv_kbdc.h` lays them out.
//!
//! | Type | Message | Direction | Layout | Size |
//! | --- | --- | --- | --- | --- |
//! | 1 | PROTOCOL_REQUEST | guest | `u32` type, `u32` version | 8 |
//! | 2 | PROTOCOL_RESPONSE | host | `u32` type, `u32` status: bit 0 accepted | 8 |
//! | 3 | EVENT | host | `u32` type, `u16` make code, `u16` reserved, `u32` info | 12 |
//! | 4 | LED_INDICATORS | guest | not sent | |

/// The message types.
pub const PROTOCOL_REQUEST: u32 = 1;
pub const PROTOCOL_RESPONSE: u32 = 2;
pub const EVENT: u32 = 3;
pub const LED_INDICATORS: u32 = 4;

/// Protocol 1.0: the major version in the high half.
pub const VERSION: u32 = 0x0001_0000;
/// PROTOCOL_RESPONSE's status: the host accepted the version.
pub const ACCEPTED: u32 = 1;

/// EVENT's info bits.
pub const IS_UNICODE: u32 = 1;
pub const IS_BREAK: u32 = 2;
pub const IS_E0: u32 = 4;
pub const IS_E1: u32 = 8;

/// The bytes of each message.
pub const REQUEST_SIZE: usize = 8;
pub const RESPONSE_SIZE: usize = 8;
pub const EVENT_SIZE: usize = 12;

/// The transaction ID hvkbd's one request carries.
pub const REQUEST_XID: u64 = 1;

/// The longest packet hvkbd reads, header and padding included
/// (`vmchan`'s `Header::total`): Linux's `HK_MAXIMUM_MESSAGE_SIZE`. A
/// longer one is skipped.
pub const MAX_PACKET: usize = 256;

/// PROTOCOL_REQUEST's body.
pub fn request() -> [u8; REQUEST_SIZE] {
    let mut b = [0u8; REQUEST_SIZE];
    b[0..4].copy_from_slice(&PROTOCOL_REQUEST.to_le_bytes());
    b[4..8].copy_from_slice(&VERSION.to_le_bytes());
    b
}

/// A message read from a packet's body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msg {
    /// PROTOCOL_RESPONSE with its status.
    Response(u32),
    /// EVENT: the make code and the info bits.
    Event { code: u16, info: u32 },
    /// A body too short for its type, or under 4 bytes.
    Short,
    /// Any other type.
    Unknown(u32),
}

/// Reads an inband packet's body, which may hold padding past the message.
pub fn decode(body: &[u8]) -> Msg {
    let u32_at = |o: usize| u32::from_le_bytes(body[o..o + 4].try_into().expect("4 bytes"));
    if body.len() < 4 {
        return Msg::Short;
    }
    match u32_at(0) {
        PROTOCOL_RESPONSE if body.len() < RESPONSE_SIZE => Msg::Short,
        PROTOCOL_RESPONSE => Msg::Response(u32_at(4)),
        EVENT if body.len() < EVENT_SIZE => Msg::Short,
        EVENT => Msg::Event {
            code: u16::from_le_bytes([body[4], body[5]]),
            info: u32_at(8),
        },
        t => Msg::Unknown(t),
    }
}
