//! `synthvid`: the driver of Hyper-V's synthetic video (`docs/design.md`,
//! "`synthvid`" under "Keyboard and video (M12)").
//!
//! On Hyper-V, root starts `synthvid` with the video's channel frame mapped
//! at [`layout::CHANNEL`], term's damage page at [`layout::DAMAGE`], and its
//! notification bound to `vmbus`'s `CHANNEL` signal and term's `DAMAGE`.
//! `synthvid` asks `vmbus` for the channel (`Attach`, badge 4), then, each
//! step waiting for its answer as Linux's driver does: version 3.5, the
//! host's modes, the mode (the one `video=` asked for, or the GOP's), the
//! VRAM at the GOP framebuffer, the pointer hidden, and the
//! SITUATION_UPDATE that sets the mode. It answers root's saved `Mode`
//! with the mode's geometry, and from then on turns term's damage into
//! dirty rectangles while the host asks for them. The video facts are
//! Linux's (`drivers/gpu/drm/hyperv/hyperv_drm_proto.c`, read 2026-12-05,
//! for facts only); FreeBSD has no synthetic video driver.
//!
//! Everything that decides is here, generic over `libsys::mem`'s
//! [`Memory`] (the channel frame and the damage page) and [`Signal`] (the
//! one hypercall its restricted capability allows), and host-tested
//! against `hvmock`'s video; [`run`], the server loop, exists only on the
//! user target.
//!
//! `synthvid` names one address to the host, the framebuffer's physical
//! base, which root passes; it holds no capability to the framebuffer and
//! maps none of it. Nothing the host writes is taken on trust: every
//! index, packet length and type is checked before use, and what fails is
//! counted and dropped, never followed ([`Video`]).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod msg;
#[cfg(target_os = "none")]
mod run;
#[cfg(test)]
mod tests;
mod video;

pub use libsys::mem::Memory;
use libsys::proto::{Refusal, label};
#[cfg(target_os = "none")]
pub use run::run;
pub use video::{Answer, Mode, Modes, Note, Video};
pub use vmchan::{AttachError, Signal, Status, attach_reply};

/// The bits synthvid's notification NSV is signalled with: `CHANNEL` (bit
/// 32) by `vmbus` for an event on its channel, `DAMAGE` (bit 33) by term
/// after a frame it published in the damage page.
pub use libsys::proto::{CHANNEL, DAMAGE};

/// Root's badge on endpoint SV: `Mode` is root's alone.
pub const ROOT_BADGE: u64 = 2;

/// synthvid's CSpace: a 16-slot CNode with guard 0 of size 60, so `CPtr`
/// `n` is slot `n` (`docs/design.md`, "Capabilities" under "Keyboard and
/// video (M12)").
pub mod slot {
    /// Slots in synthvid's CNode, and its radix and guard.
    pub const RADIX: u64 = 4;
    pub const GUARD_BITS: u64 = 64 - RADIX;
    /// Its own CNode, with the same guard, for `CNode_SaveCaller` and its
    /// receive slot.
    pub const CNODE: u64 = 1;
    /// Endpoint SV, synthvid's requests, with Read: root's `Mode` and
    /// `Stats`.
    pub const ENDPOINT: u64 = 2;
    /// Endpoint VB, with Write and GrantReply, badge 4: `vmbus`'s video
    /// client.
    pub const VMBUS: u64 = 3;
    /// Endpoint F, synthvid's fault endpoint, badge `SYNTHVID` (9).
    pub const FAULT: u64 = 4;
    /// Endpoint C, console's, badge 8: synthvid's lines.
    pub const CONSOLE: u64 = 5;
    /// Empty at start: receives the restricted Hypervisor capability in
    /// `Attach`'s reply, which may only signal the video's connection.
    pub const HYPERVISOR: u64 = 6;
    /// Empty at start: root's saved `Mode`, a reply capability.
    pub const SAVED: u64 = 7;
}

/// Where things are: synthvid's windows, and its channel frame by page.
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
    /// term's damage page, the original: one page, read-write, write-back,
    /// its word at offset 0.
    pub const DAMAGE: u64 = 0x0C00_0000;
    pub const DAMAGE_SIZE: usize = PAGE;

    const _: () = assert!(INBOUND == OUTBOUND + OUTBOUND_PAGES * PAGE);
}

/// Root's arguments (`docs/design.md`, "Arguments"): the framebuffer's
/// physical base in `rdi`; its size in bytes (bits 0 to 31) and the GOP's
/// stride in pixels (bits 32 to 63) in `rsi`; the GOP's mode, width (bits
/// 0 to 31) and height (32 to 63), in `rdx`; the mode `video=<w>x<h>`
/// asked for, the same way, or 0 for the GOP's, in `rcx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// BootInfo's framebuffer base: the VRAM's address for the host.
    pub base: u64,
    /// The framebuffer's size in bytes.
    pub size: u32,
    /// The GOP's stride, in pixels.
    pub stride: u32,
    /// The GOP's mode.
    pub gop: (u32, u32),
    /// The mode `video=` asked for, if any.
    pub asked: Option<(u32, u32)>,
}

impl Start {
    /// Physical addresses lie below 2^52.
    pub const PHYSICAL: u64 = 1 << 52;

    const fn pair(p: (u32, u32)) -> u64 {
        p.0 as u64 | (p.1 as u64) << 32
    }

    pub const fn to_words(&self) -> [u64; 4] {
        [
            self.base,
            Self::pair((self.size, self.stride)),
            Self::pair(self.gop),
            match self.asked {
                Some(m) => Self::pair(m),
                None => 0,
            },
        ]
    }

    /// The arguments in `w`, or `None` for words root never passes: a base
    /// of 0 or not page-aligned; a size of 0, or one that takes the
    /// framebuffer past 2^52; a stride below the GOP's width; a GOP mode
    /// with a zero side, or a mode asked for with one; a mode whose pitch
    /// (its width × 4, or the GOP's stride × 4 for the GOP's) times its
    /// height exceeds the size.
    pub fn from_words(w: [u64; 4]) -> Option<Start> {
        let [base, rsi, rdx, rcx] = w;
        let split = |x: u64| (x as u32, (x >> 32) as u32);
        let (size, stride) = split(rsi);
        let gop = split(rdx);
        let asked = (rcx != 0).then(|| split(rcx));
        let fits =
            |pitch: u32, height: u32| u64::from(pitch) * 4 * u64::from(height) <= size.into();
        let ok = base != 0
            && base.is_multiple_of(layout::PAGE as u64)
            && size != 0
            && base
                .checked_add(size.into())
                .is_some_and(|end| end <= Self::PHYSICAL)
            && gop.0 != 0
            && gop.1 != 0
            && stride >= gop.0
            && fits(stride, gop.1)
            && asked.is_none_or(|(w, h)| w != 0 && h != 0 && fits(w, h));
        ok.then_some(Start {
            base,
            size,
            stride,
            gop,
            asked,
        })
    }
}

/// A request on endpoint SV.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// `Mode` (`0x1A0`), root's alone: the mode, once set.
    Mode,
    /// `Stats` (`0x1A1`), any badge.
    Stats,
}

/// Decodes a request: its label, its length (neither takes words), then
/// its badge.
pub fn request(label: u64, length: usize, badge: u64) -> Result<Request, Refusal> {
    let req = match label {
        label::SYNTHVID_MODE => Request::Mode,
        label::SYNTHVID_STATS => Request::Stats,
        _ => return Err(Refusal::BadLabel),
    };
    if length != 0 {
        return Err(Refusal::BadLength);
    }
    if req == Request::Mode && badge != ROOT_BADGE {
        return Err(Refusal::BadBadge);
    }
    Ok(req)
}
