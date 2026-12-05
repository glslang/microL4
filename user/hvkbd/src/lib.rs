//! `hvkbd`: the driver of Hyper-V's synthetic keyboard (`docs/design.md`,
//! "`hvkbd`" under "Keyboard and video (M12)").
//!
//! On Hyper-V, root starts `hvkbd` with the keyboard's channel frame mapped
//! at [`layout::CHANNEL`] and its notification bound to `vmbus`'s `CHANNEL`
//! signal. `hvkbd` asks `vmbus` for the channel (`Attach`, badge 3), writes
//! PROTOCOL_REQUEST for protocol 1.0, and once the host accepts it turns
//! every keystroke the host sends into the bytes a VT terminal sends: a
//! scancode through `keymap`, a unicode keystroke as UTF-8. The bytes of one
//! signal go to console in one `Type` (split at 952 bytes, never inside a
//! key's). The protocol is FreeBSD's (`sys/dev/hyperv/input/hv_kbdc.c` and
//! `hv_kbdc.h`, read 2026-12-05), cross-checked against Linux's
//! `hyperv-keyboard.c`.
//!
//! Everything that decides is here, generic over `libsys::mem`'s
//! [`Memory`] (the channel frame), [`Signal`] (the one hypercall its
//! restricted capability allows) and [`Typist`] (console's `Type`), and
//! host-tested against `hvmock`'s keyboard; [`run`], the server loop,
//! exists only on the user target.
//!
//! Nothing the host writes is taken on trust: every index, packet length
//! and type is checked before use, and what fails is counted and dropped,
//! never followed ([`Keyboard`]).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

mod keyboard;
pub mod msg;
#[cfg(target_os = "none")]
mod run;
#[cfg(test)]
mod tests;

pub use keyboard::{Keyboard, Note};
pub use libsys::console::{TYPE_MAX, Typist};
pub use libsys::mem::Memory;
use libsys::proto::{Refusal, label};
#[cfg(target_os = "none")]
pub use run::run;
pub use vmchan::{AttachError, Signal, Status, attach_reply};

/// The bit `vmbus` signals hvkbd's notification NK with: an event on its
/// channel.
pub use libsys::proto::CHANNEL;

/// hvkbd's CSpace: a 16-slot CNode with guard 0 of size 60, so `CPtr` `n`
/// is slot `n` (`docs/design.md`, "Capabilities" under "Keyboard and video
/// (M12)").
pub mod slot {
    /// Slots in hvkbd's CNode, and its radix and guard.
    pub const RADIX: u64 = 4;
    pub const GUARD_BITS: u64 = 64 - RADIX;
    /// Its own CNode, with the same guard, to name its receive slot.
    pub const CNODE: u64 = 1;
    /// Endpoint KB, hvkbd's requests, with Read: root's `Stats`.
    pub const ENDPOINT: u64 = 2;
    /// Endpoint VB, with Write and GrantReply, badge 3: `vmbus`'s keyboard
    /// client.
    pub const VMBUS: u64 = 3;
    /// Endpoint F, hvkbd's fault endpoint, badge `HVKBD` (8).
    pub const FAULT: u64 = 4;
    /// Endpoint C, console's, badge 7: hvkbd's lines and its `Type`.
    pub const CONSOLE: u64 = 5;
    /// Empty at start: receives the restricted Hypervisor capability in
    /// `Attach`'s reply, which may only signal the keyboard's connection.
    pub const HYPERVISOR: u64 = 6;
}

/// Where things are: hvkbd's window, and its channel frame by page.
/// `vmbus::layout` names the same ring pages to the host in its GPADL; a
/// test checks the two agree.
pub mod layout {
    /// A page.
    pub const PAGE: usize = 4096;
    /// The channel frame's window: one 2 MiB RAM frame, read-write,
    /// write-back. Only its first 32 pages are used.
    pub const CHANNEL: u64 = 0x0800_0000;
    pub const CHANNEL_SIZE: usize = 512 * PAGE;
    /// The outbound ring, guest to host: pages 0 to 15.
    pub const OUTBOUND: usize = 0;
    pub const OUTBOUND_PAGES: usize = 16;
    /// The inbound ring, host to guest: pages 16 to 31.
    pub const INBOUND: usize = 16 * PAGE;
    pub const INBOUND_PAGES: usize = 16;

    const _: () = assert!(INBOUND == OUTBOUND + OUTBOUND_PAGES * PAGE);
}

/// Root's arguments (`docs/design.md`, "Arguments"): `rdi` the keyboard's
/// channel frame's physical base; `rsi`, `rdx` and `rcx` 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// The channel frame's physical base, 2 MiB-aligned. hvkbd names no
    /// page to the host; root checks its frame is the one vmbus named.
    pub channel: u64,
}

impl Start {
    /// Physical addresses lie below 2^52.
    pub const PHYSICAL: u64 = 1 << 52;

    pub const fn to_words(&self) -> [u64; 4] {
        [self.channel, 0, 0, 0]
    }

    /// The arguments in `w`, or `None` for words root never passes: a
    /// channel base of 0, not 2 MiB-aligned or whose frame reaches 2^52;
    /// any other word not 0.
    pub fn from_words(w: [u64; 4]) -> Option<Start> {
        let [channel, rsi, rdx, rcx] = w;
        let size = layout::CHANNEL_SIZE as u64;
        let frame_ok = channel != 0
            && channel % size == 0
            && channel
                .checked_add(size)
                .is_some_and(|end| end <= Self::PHYSICAL);
        (frame_ok && rsi == 0 && rdx == 0 && rcx == 0).then_some(Start { channel })
    }
}

/// A request on endpoint KB: only `Stats` (`0x190`), with no words, from
/// any badge.
pub fn request(label: u64, length: usize) -> Result<(), Refusal> {
    match (label, length) {
        (label::HVKBD_STATS, 0) => Ok(()),
        (label::HVKBD_STATS, _) => Err(Refusal::BadLength),
        _ => Err(Refusal::BadLabel),
    }
}
