//! The keyboard and video servers' setup decisions that need no kernel
//! (`docs/design.md`, "Where the new servers run" and "Root" under
//! "Keyboard and video (M12)"): which keyboard driver runs where, its
//! console client, the drivers' priorities, the windows root maps in
//! `hvkbd`'s, `synthvid`'s and term's VSpaces, and the words root passes
//! `hvkbd` and `synthvid`, checked as their entry stubs check them. The
//! root task's `servers.rs` does the invocations.

use core::fmt;

use libsys::BootInfo;

use crate::network::{Platform, Window};
use crate::process::{PAGE, PT_SPAN};

/// Console's client for the keyboard driver, `ps2` or `hvkbd`: the badge
/// whose `Type` console takes, named in console's `rdi` whenever a
/// keyboard driver will run (`test=tui`, `term_fault`, `tui_fault`,
/// `keys` and `damage`), 0 otherwise. On Hyper-V `test=net` runs no
/// keyboard, and its netvsc keeps client 7.
pub const KEYBOARD_CLIENT: u64 = 7;
/// Console's client for `synthvid`.
pub const SYNTHVID_CLIENT: u64 = 8;

/// Priorities and MCPs (`docs/design.md`, "Where the new servers run"):
/// below console (150), whose clients they are; `hvkbd` and `synthvid`
/// below `vmbus` (145); `synthvid` above term (125), so it takes a
/// frame's damage as soon as term signals.
pub const PS2_PRIORITY: u64 = 140;
pub const HVKBD_PRIORITY: u64 = 140;
pub const SYNTHVID_PRIORITY: u64 = 135;

/// The badge of root's own capabilities to endpoints PS, KB and SV:
/// `Stats`, and `synthvid`'s `Mode`, which only this badge may ask.
pub const STATS_BADGE: u64 = 2;

/// The i8042's keyboard IRQ, an ISA IRQ.
pub const PS2_IRQ: u64 = 1;

const _: () = {
    assert!(STATS_BADGE == synthvid::ROOT_BADGE);
    assert!(KEYBOARD_CLIENT == crate::network::NETVSC_CLIENT);
    assert!(SYNTHVID_CLIENT == crate::network::NET_CLIENT);
    assert!(SYNTHVID_PRIORITY > 125 && HVKBD_PRIORITY < crate::network::VMBUS_PRIORITY);
    assert!(hvkbd::layout::CHANNEL_SIZE as u64 == vmbus::Start::CHANNEL_SIZE);
    assert!(synthvid::layout::CHANNEL_SIZE as u64 == vmbus::Start::CHANNEL_SIZE);
    assert!(synthvid::layout::DAMAGE_SIZE as u64 == PAGE);
    assert!(term::layout::PAGE == PAGE);
    assert!(term::layout::STATE.is_multiple_of(PT_SPAN));
};

/// The keyboard driver on a platform: the i8042's on QEMU, the synthetic
/// keyboard on Hyper-V, which has no i8042.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keyboard {
    Ps2,
    Hvkbd,
}

impl Keyboard {
    pub const fn of(platform: Platform) -> Keyboard {
        match platform {
            Platform::Qemu => Keyboard::Ps2,
            Platform::HyperV => Keyboard::Hvkbd,
        }
    }

    /// Its name, as its lines and the priorities line give it.
    pub const fn name(self) -> &'static str {
        match self {
            Keyboard::Ps2 => "ps2",
            Keyboard::Hvkbd => "hvkbd",
        }
    }

    pub const fn priority(self) -> u64 {
        match self {
            Keyboard::Ps2 => PS2_PRIORITY,
            Keyboard::Hvkbd => HVKBD_PRIORITY,
        }
    }
}

/// `hvkbd`'s one window: the keyboard's channel frame.
pub const HVKBD_WINDOWS: [Window; 1] = [Window {
    name: "the keyboard's channel frame",
    start: hvkbd::layout::CHANNEL,
    bytes: hvkbd::layout::CHANNEL_SIZE as u64,
    huge: true,
}];

/// `synthvid`'s windows: the video's channel frame and the damage page's
/// original.
pub const SYNTHVID_WINDOWS: [Window; 2] = [
    Window {
        name: "the video's channel frame",
        start: synthvid::layout::CHANNEL,
        bytes: synthvid::layout::CHANNEL_SIZE as u64,
        huge: true,
    },
    Window {
        name: "the damage page",
        start: synthvid::layout::DAMAGE,
        bytes: synthvid::layout::DAMAGE_SIZE as u64,
        huge: false,
    },
];

/// term's windows below `fb::WINDOW`: its state, and the damage page's
/// copy beside `synthvid` (or, in `test=damage`, root's).
pub const TERM_WINDOWS: [Window; 2] = [
    Window {
        name: "term's state",
        start: term::layout::STATE,
        bytes: term::layout::STATE_PAGES * PAGE,
        huge: false,
    },
    Window {
        name: "term's damage page",
        start: term::layout::DAMAGE,
        bytes: PAGE,
        huge: false,
    },
];

/// Why root's words for `hvkbd` or `synthvid` would be refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    /// Words `hvkbd::Start::from_words` refuses.
    Hvkbd([u64; 4]),
    /// Words `synthvid::Start::from_words` refuses.
    Synthvid([u64; 4]),
    /// BootInfo's framebuffer is larger than `synthvid`'s 32-bit size
    /// word, or has a side, or a stride, past 32 bits.
    Framebuffer,
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            DeviceError::Hvkbd([a, b, c, d]) => {
                write!(f, "hvkbd would refuse {a:#x} {b:#x} {c:#x} {d:#x}")
            }
            DeviceError::Synthvid([a, b, c, d]) => {
                write!(f, "synthvid would refuse {a:#x} {b:#x} {c:#x} {d:#x}")
            }
            DeviceError::Framebuffer => {
                f.write_str("BootInfo's framebuffer does not fit synthvid's words")
            }
        }
    }
}

/// `hvkbd`'s arguments for the keyboard's channel frame at physical
/// `channel` (`vmbus::Start::frame(Kind::Keyboard)`), checked as its entry
/// stub checks them.
pub fn hvkbd_start(channel: u64) -> Result<hvkbd::Start, DeviceError> {
    let words = hvkbd::Start { channel }.to_words();
    hvkbd::Start::from_words(words).ok_or(DeviceError::Hvkbd(words))
}

/// `synthvid`'s arguments: BootInfo's framebuffer, where the host is told
/// the VRAM lies, its size and the GOP's stride and mode; and the mode
/// `video=` asked for, if any. Checked as its entry stub checks them.
pub fn synthvid_start(
    bi: &BootInfo,
    asked: Option<(u32, u32)>,
) -> Result<synthvid::Start, DeviceError> {
    let f = bi.framebuffer;
    let size = u32::try_from(f.size).map_err(|_| DeviceError::Framebuffer)?;
    let words = synthvid::Start {
        base: f.base,
        size,
        stride: f.stride,
        gop: (f.width, f.height),
        asked,
    }
    .to_words();
    synthvid::Start::from_words(words).ok_or(DeviceError::Synthvid(words))
}

/// The framebuffer's fields with the geometry `synthvid` set in place of
/// the GOP's: its width, height, stride and format. The base and size
/// stay BootInfo's, since synthvid told the host the VRAM is there.
pub fn with_mode(fields: fb::Fields, mode: fb::Geometry) -> fb::Fields {
    fb::Fields {
        width: mode.width(),
        height: mode.height(),
        stride: mode.stride(),
        format: mode.format().number(),
        ..fields
    }
}

/// `servers: synthvid set <w>x<h>, pitch <p>; term draws at it`, or for
/// the line root prints when synthvid set none and none was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeLine {
    /// The geometry `Mode` answered.
    Set(fb::Geometry),
    /// `Mode` answered `Unavailable` and no mode was asked for.
    Unavailable,
}

impl fmt::Display for ModeLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModeLine::Set(g) => write!(
                f,
                "servers: synthvid set {}x{}, pitch {}; term draws at it",
                g.width(),
                g.height(),
                4 * u64::from(g.stride())
            ),
            ModeLine::Unavailable => {
                f.write_str("servers: synthvid unavailable; term draws on the GOP framebuffer")
            }
        }
    }
}

/// `servers: synthvid did not set <w>x<h>`: `Mode` answered
/// `Unavailable` for a mode `video=` asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotSet(pub u32, pub u32);

impl fmt::Display for NotSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "servers: synthvid did not set {}x{}", self.0, self.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::check_windows;
    use std::string::ToString;

    /// Hyper-V's BootInfo framebuffer: 8 MiB at 0xF800_0000, the GOP at
    /// 1024 x 768.
    fn hyperv() -> BootInfo {
        let mut bi = BootInfo::ZERO;
        bi.framebuffer.base = 0xF800_0000;
        bi.framebuffer.size = 8 << 20;
        bi.framebuffer.width = 1024;
        bi.framebuffer.height = 768;
        bi.framebuffer.stride = 1024;
        bi.framebuffer.format.0 = 2;
        bi
    }

    #[test]
    fn which_keyboard() {
        assert_eq!(Keyboard::of(Platform::Qemu), Keyboard::Ps2);
        assert_eq!(Keyboard::of(Platform::HyperV), Keyboard::Hvkbd);
        assert_eq!(Keyboard::Ps2.name(), "ps2");
        assert_eq!(Keyboard::Hvkbd.name(), "hvkbd");
        assert_eq!(Keyboard::Ps2.priority(), 140);
        assert_eq!(Keyboard::Hvkbd.priority(), 140);
    }

    /// Each VSpace's windows against the root image's end, as root checks
    /// them before it maps anything: the image ends well below 2 MiB
    /// past `0x40_0000` in every build.
    #[test]
    fn the_windows() {
        let end = 0x60_0000;
        check_windows(end, &HVKBD_WINDOWS).unwrap();
        check_windows(end, &SYNTHVID_WINDOWS).unwrap();
        check_windows(end, &TERM_WINDOWS).unwrap();
        // term's damage page is the address synthvid maps its own at: one
        // page, the page root shares between them.
        assert_eq!(TERM_WINDOWS[1].start, SYNTHVID_WINDOWS[1].start);
        // Each below fb::WINDOW, which term maps too.
        for w in TERM_WINDOWS {
            assert!(w.start + w.bytes <= fb::WINDOW, "{}", w.name);
        }
    }

    #[test]
    fn hvkbds_words() {
        let channel = 0x1_4000_0000 + vmbus::Start::CHANNEL_SIZE;
        let s = hvkbd_start(channel).unwrap();
        assert_eq!(s.to_words(), [channel, 0, 0, 0]);
        for bad in [0, channel + PAGE, 1 << 52] {
            assert_eq!(
                hvkbd_start(bad),
                Err(DeviceError::Hvkbd([bad, 0, 0, 0])),
                "{bad:#x}"
            );
        }
    }

    #[test]
    fn synthvids_words() {
        let bi = hyperv();
        let s = synthvid_start(&bi, None).unwrap();
        assert_eq!(
            s.to_words(),
            [0xF800_0000, 8 << 20 | 1024 << 32, 1024 | 768 << 32, 0]
        );
        let s = synthvid_start(&bi, Some((1280, 800))).unwrap();
        assert_eq!(s.to_words()[3], 1280 | 800 << 32);
        assert_eq!(s.asked, Some((1280, 800)));
        // A mode the framebuffer cannot hold, which root's video= check
        // refuses first.
        assert!(matches!(
            synthvid_start(&bi, Some((1920, 1200))),
            Err(DeviceError::Synthvid(_))
        ));
        // No framebuffer: refused.
        assert!(matches!(
            synthvid_start(&BootInfo::ZERO, None),
            Err(DeviceError::Synthvid(_))
        ));
        let mut big = bi;
        big.framebuffer.size = 1 << 32;
        assert_eq!(synthvid_start(&big, None), Err(DeviceError::Framebuffer));
        assert_eq!(
            DeviceError::Synthvid([0, 1, 2, 3]).to_string(),
            "synthvid would refuse 0x0 0x1 0x2 0x3"
        );
        assert_eq!(
            DeviceError::Hvkbd([0x1000, 0, 0, 0]).to_string(),
            "hvkbd would refuse 0x1000 0x0 0x0 0x0"
        );
    }

    /// synthvid's geometry replaces the GOP's, and `fb::Plan` then maps
    /// the frames the mode covers at the base BootInfo gave.
    #[test]
    fn the_mode_replaces_the_gops_geometry() {
        let bi = hyperv();
        let fields = fb::Fields {
            base: bi.framebuffer.base,
            size: bi.framebuffer.size,
            width: bi.framebuffer.width,
            height: bi.framebuffer.height,
            stride: bi.framebuffer.stride,
            format: bi.framebuffer.format.0,
        };
        let mode = fb::Geometry::new(1280, 800, 1280, fb::Format::Bgr).unwrap();
        let f = with_mode(fields, mode);
        assert_eq!((f.width, f.height, f.stride), (1280, 800, 1280));
        assert_eq!((f.base, f.size), (0xF800_0000, 8 << 20));
        let untyped = [fb::Untyped::new(0xF800_0000, 23, true)];
        let plan = fb::Plan::new(&f, &untyped).unwrap();
        let g = plan.geometry();
        assert_eq!((g.width(), g.height(), g.stride()), (1280, 800, 1280));
        assert_eq!(g.format(), fb::Format::Bgr);
    }

    #[test]
    fn the_lines() {
        let g = fb::Geometry::new(1280, 800, 1280, fb::Format::Bgr).unwrap();
        assert_eq!(
            ModeLine::Set(g).to_string(),
            "servers: synthvid set 1280x800, pitch 5120; term draws at it"
        );
        assert_eq!(
            ModeLine::Unavailable.to_string(),
            "servers: synthvid unavailable; term draws on the GOP framebuffer"
        );
        assert_eq!(
            NotSet(1280, 800).to_string(),
            "servers: synthvid did not set 1280x800"
        );
    }
}
