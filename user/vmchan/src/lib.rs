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

/// Why a `SignalEvent` failed: the host's status, or the invocation's
/// error once `vmbus` revoked the capability on a rescind. Either way the
/// channel is gone, and a driver signals no more (netvsc's R25).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalFailure {
    Status(Status),
    Error(libsys::Error),
}

impl fmt::Display for SignalFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignalFailure::Status(s) => write!(f, "{s}"),
            SignalFailure::Error(e) => write!(f, "{e}"),
        }
    }
}

/// Signals `connection`: `Ok` on the host's success, else why not.
pub fn signal(host: &mut impl Signal, connection: u32) -> Result<(), SignalFailure> {
    match host.signal_event(connection) {
        Ok(s) if s.is_success() => Ok(()),
        Ok(s) => Err(SignalFailure::Status(s)),
        Err(e) => Err(SignalFailure::Error(e)),
    }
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

/// `Attach` on the target: calls `vmbus` through `vmbus`, the driver's
/// badged capability to endpoint VB, which says whose channel it wants;
/// the reply's capability lands in `receive`. Blocks until vmbus answers:
/// once the channel is open, or its setup has stopped. The reply is read
/// up to one word past [`VmbusAttach::WORDS`], so that a longer one is
/// refused, and checked by [`attach_reply`].
#[cfg(target_os = "none")]
pub fn attach(
    ipc: libsys::Ipc,
    vmbus: libsys::CPtr,
    receive: libsys::Slot,
) -> Result<VmbusAttach, AttachError> {
    use libsys::proto::label;
    use libsys::transfer::ReceivedCaps;
    use libsys::{Message, MessageInfo, call};

    const MOST: usize = VmbusAttach::WORDS + 1;
    ipc.set_receive_slot(Some(receive));
    let reply = call(
        vmbus,
        &Message::new(MessageInfo::new(label::VMBUS_ATTACH, 0, 0, 0), [0; 4]),
    );
    ipc.set_receive_slot(None);
    let info = reply.info;
    let n = (info.length() as usize).min(MOST);
    let words: [u64; MOST] = core::array::from_fn(|i| {
        if i < n {
            ipc.received_word(&reply, i)
        } else {
            0
        }
    });
    let copied = ReceivedCaps::read(info, ipc).copied().is_some();
    attach_reply(info.label(), &words[..n], copied)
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
