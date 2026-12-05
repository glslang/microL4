//! The channel's two rings: `vmchan::ring`, where M12 moved them so that
//! `hvkbd` and `synthvid` share them (`docs/design.md`, "`vmchan`"), with
//! what is netvsc's own: the longest packet it reads and the transaction
//! IDs that pair a request with its completion.

pub use vmchan::ring::*;

/// The longest packet netvsc reads: longer ones are skipped and counted.
pub const MAX_PACKET: usize = 4096;

/// Transaction IDs: what a completion names to say which packet it
/// completes. netvsc's control requests (NVS requests and RNDIS control
/// packets) count up from 1, below 2^32; a data packet in send section
/// `s` is 2^32 + `s`. The host's receive-buffer packets carry its own,
/// which netvsc's acknowledgement repeats.
pub mod xid {
    /// The first data packet's.
    pub const SEND: u64 = 1 << 32;

    /// A data packet's in section `section`.
    pub const fn send(section: u32) -> u64 {
        SEND + section as u64
    }

    /// The section a data packet's ID names, if it is one.
    pub const fn section(xid: u64) -> Option<u32> {
        if xid >= SEND && xid - SEND <= u32::MAX as u64 {
            Some((xid - SEND) as u32)
        } else {
            None
        }
    }
}
