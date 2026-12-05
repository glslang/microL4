//! `vmchan`: what every driver of a VMBus channel shares (`docs/design.md`,
//! "`vmchan`" under "Keyboard and video (M12)"). M9 wrote it inside
//! `netvsc`; M12's `hvkbd` and `synthvid` need the same pieces, so they
//! moved here unchanged but for the longest packet each driver reads.
//!
//! - [`ring`]: the channel's two rings in its channel frame, FreeBSD's
//!   `vmbus_bufring`, and their packets.
//! - [`attach_reply`]: the check of `vmbus`'s answer to `Attach`, which
//!   hands a driver its channel and the restricted Hypervisor capability
//!   that may signal only that channel's connection.
//! - [`Signal`]: that one hypercall, `SignalEvent`, behind a trait so that
//!   the host tests run it against `hvmock`.
//!
//! Nothing the host writes is taken on trust: an index or a header that
//! cannot be followed breaks its ring, which is then neither read nor
//! written again.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod ring;
#[cfg(test)]
mod tests;

use core::fmt;

pub use libsys::hyperv::Status;
use libsys::proto::{Refusal, VmbusAttach};

/// The hypercall a driver's restricted Hypervisor capability allows: on
/// the target `libsys::hyperv::signal_event`, in the tests the mock
/// host's, which fails a test that signals another connection.
pub trait Signal {
    /// `Hypervisor_SignalEvent(connection, 0)`: the host's status, or the
    /// invocation's error. A driver signals only the connection its
    /// capability names, so an error means `vmbus` revoked the capability
    /// on a rescind of the channel (netvsc's `Failure::Revoked`).
    fn signal_event(&mut self, connection: u32) -> Result<Status, libsys::Error>;
}

/// Why `vmbus`'s answer to `Attach` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachError {
    /// vmbus refused: `Unavailable` with no channel of the driver's kind.
    Refused(Refusal),
    /// A reply whose label, length or words vmbus never sends.
    BadReply { label: u64, length: u64 },
    /// The reply carried no capability into the driver's receive slot.
    NoCapability,
}

impl fmt::Display for AttachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttachError::Refused(Refusal::Unavailable) => {
                f.write_str("vmbus has no such channel (Unavailable)")
            }
            AttachError::Refused(r) => write!(f, "vmbus refused Attach: {r}"),
            AttachError::BadReply { label, length } => write!(
                f,
                "vmbus answered Attach with label {label:#x} and length {length}"
            ),
            AttachError::NoCapability => f.write_str("vmbus's Attach reply carried no capability"),
        }
    }
}

/// Reads `vmbus`'s answer to `Attach`: its label, its words, and whether a
/// capability was copied into the driver's receive slot. A success has
/// label 0, the words [`VmbusAttach::from_words`] takes, and the
/// capability.
pub fn attach_reply(label: u64, words: &[u64], copied: bool) -> Result<VmbusAttach, AttachError> {
    if let Some(r) = Refusal::from_label(label) {
        return Err(AttachError::Refused(r));
    }
    let bad = AttachError::BadReply {
        label,
        length: words.len() as u64,
    };
    if label != 0 {
        return Err(bad);
    }
    let w: [u64; VmbusAttach::WORDS] = words.try_into().map_err(|_| bad)?;
    let a = VmbusAttach::from_words(w).ok_or(bad)?;
    if !copied {
        return Err(AttachError::NoCapability);
    }
    Ok(a)
}
