//! The command line's `video=` word (`docs/design.md`, "Root" under
//! "Keyboard and video (M12)"): whether root starts `synthvid` on Hyper-V
//! beside the keyboard, and at which mode.
//!
//! - no word: `synthvid` at the GOP's mode;
//! - `gop`: no `synthvid`, term on the GOP framebuffer as in M8;
//! - `<w>x<h>`: `synthvid`, asking the host for that mode. `w` and `h` are
//!   decimal, `w` from 640 to 1,920 in steps of 8 and `h` from 384 to
//!   1,200 in steps of 16, so each side is a whole number of term's
//!   8 × 16 cells, the screen fits term's 240 × 75 and `fb` takes it; and
//!   `w × h × 4` must fit the framebuffer BootInfo describes, where the
//!   host is told the VRAM lies.
//!
//! Any other value fails the test, as does any `video=` on QEMU, which has
//! no synthetic video: as `netvsc.mnf=` refuses a value it does not know,
//! so that a command line written by hand cannot run another way
//! unnoticed.

use core::fmt;

/// What `video=` asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Video {
    /// No `video=`: `synthvid` at the GOP's mode.
    Absent,
    /// `video=gop`: no `synthvid`.
    Gop,
    /// `video=<w>x<h>`: `synthvid`, asking for that mode.
    Mode { width: u32, height: u32 },
}

impl Video {
    /// The word's key.
    pub const KEY: &'static str = "video";
    /// The narrowest and widest mode, and the width's step: term's cell.
    pub const MIN_WIDTH: u32 = fb::MIN_WIDTH;
    pub const MAX_WIDTH: u32 = term::MAX_COLS as u32 * 8;
    pub const WIDTH_STEP: u32 = 8;
    /// The shortest and tallest mode, and the height's step.
    pub const MIN_HEIGHT: u32 = fb::MIN_HEIGHT;
    pub const MAX_HEIGHT: u32 = term::MAX_ROWS as u32 * 16;
    pub const HEIGHT_STEP: u32 = 16;

    /// Whether root starts `synthvid`.
    pub const fn synthvid(self) -> bool {
        !matches!(self, Video::Gop)
    }

    /// The mode asked for, `None` for the GOP's.
    pub const fn asked(self) -> Option<(u32, u32)> {
        match self {
            Video::Mode { width, height } => Some((width, height)),
            Video::Absent | Video::Gop => None,
        }
    }
}

/// Why `video=` fails the test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadVideo<'a> {
    /// Neither `gop` nor a `<w>x<h>` in range.
    Value(&'a str),
    /// A mode in range whose `w × h × 4` bytes the framebuffer cannot
    /// hold.
    TooBig {
        value: &'a str,
        bytes: u64,
        size: u64,
    },
    /// Any `video=` on QEMU.
    NeedsHyperV,
}

impl fmt::Display for BadVideo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            BadVideo::Value(v) => write!(
                f,
                "servers: {}={v:?}: not gop or <w>x<h>, w {} to {} in steps of {}, h {} to {} in steps of {}",
                Video::KEY,
                Video::MIN_WIDTH,
                Video::MAX_WIDTH,
                Video::WIDTH_STEP,
                Video::MIN_HEIGHT,
                Video::MAX_HEIGHT,
                Video::HEIGHT_STEP
            ),
            BadVideo::TooBig { value, bytes, size } => write!(
                f,
                "servers: {}={value:?}: the mode needs {bytes} bytes; the framebuffer has {size}",
                Video::KEY
            ),
            BadVideo::NeedsHyperV => write!(f, "servers: {}= needs Hyper-V", Video::KEY),
        }
    }
}

/// `cmdline`'s `video=` word on Hyper-V if `hyperv`, else on QEMU, with
/// a framebuffer of `size` bytes (BootInfo's).
pub fn parse(cmdline: &str, hyperv: bool, size: u64) -> Result<Video, BadVideo<'_>> {
    let Some(v) = libsys::cmdline::value(cmdline, Video::KEY) else {
        return Ok(Video::Absent);
    };
    if !hyperv {
        return Err(BadVideo::NeedsHyperV);
    }
    if v == "gop" {
        return Ok(Video::Gop);
    }
    let (width, height) = v
        .split_once('x')
        .and_then(|(w, h)| Some((decimal(w)?, decimal(h)?)))
        .filter(|&(w, h)| {
            (Video::MIN_WIDTH..=Video::MAX_WIDTH).contains(&w)
                && w.is_multiple_of(Video::WIDTH_STEP)
                && (Video::MIN_HEIGHT..=Video::MAX_HEIGHT).contains(&h)
                && h.is_multiple_of(Video::HEIGHT_STEP)
        })
        .ok_or(BadVideo::Value(v))?;
    let bytes = u64::from(width) * u64::from(height) * 4;
    if bytes > size {
        return Err(BadVideo::TooBig {
            value: v,
            bytes,
            size,
        });
    }
    Ok(Video::Mode { width, height })
}

/// `s` as a decimal number of at most four digits, nothing else.
fn decimal(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.bytes()
        .try_fold(0u32, |n, b| Some(n * 10 + u32::from(b - b'0')))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    /// Hyper-V's framebuffer: 8 MiB.
    const SIZE: u64 = 8 << 20;

    #[test]
    fn the_values_taken() {
        let p = |c| parse(c, true, SIZE);
        assert_eq!(p("test=tui"), Ok(Video::Absent));
        assert_eq!(p("test=tui video=gop"), Ok(Video::Gop));
        assert_eq!(
            p("test=tui video=1280x800"),
            Ok(Video::Mode {
                width: 1280,
                height: 800
            })
        );
        for (c, w, h) in [
            ("video=640x384", 640, 384),
            ("video=1024x768", 1024, 768),
            ("video=1600x1200", 1600, 1200),
            ("video=1920x1072", 1920, 1072),
            ("video=0640x0384", 640, 384),
        ] {
            assert_eq!(
                p(c),
                Ok(Video::Mode {
                    width: w,
                    height: h
                }),
                "{c}"
            );
        }
        assert!(Video::Absent.synthvid() && !Video::Gop.synthvid());
        assert_eq!(Video::Absent.asked(), None);
        assert_eq!(
            Video::Mode {
                width: 1280,
                height: 800
            }
            .asked(),
            Some((1280, 800))
        );
        // The bounds are fb's minimum and term's maximum, in its cells.
        assert_eq!((Video::MAX_WIDTH, Video::MAX_HEIGHT), (1920, 1200));
    }

    #[test]
    fn the_values_refused() {
        for v in [
            "",
            "GOP",
            "1280",
            "1280x",
            "x800",
            "1280X800",
            "1280x800x32",
            "+1280x800",
            "1280x+800",
            "-640x384",
            "12800x800",
            "632x384",
            "644x384",
            "1928x800",
            "640x368",
            "640x392",
            "640x1216",
            "00640x384",
            "4294967296x800",
            "1280x800\u{0}",
        ] {
            let c = std::format!("test=tui video={v}");
            assert_eq!(parse(&c, true, SIZE), Err(BadVideo::Value(v)), "{v:?}");
        }
        // A bare key has the empty value.
        assert_eq!(parse("video", true, SIZE), Err(BadVideo::Value("")));
    }

    #[test]
    fn a_mode_must_fit_the_framebuffer() {
        // 1920 x 1200 x 4 is 9,216,000 bytes: more than 8 MiB.
        assert_eq!(
            parse("video=1920x1200", true, SIZE),
            Err(BadVideo::TooBig {
                value: "1920x1200",
                bytes: 9_216_000,
                size: SIZE
            })
        );
        assert_eq!(
            parse("video=1024x768", true, 1024 * 768 * 4),
            Ok(Video::Mode {
                width: 1024,
                height: 768
            })
        );
        assert!(matches!(
            parse("video=1024x768", true, 1024 * 768 * 4 - 1),
            Err(BadVideo::TooBig { .. })
        ));
        // No framebuffer: no mode fits, but gop and no word still parse.
        assert!(matches!(
            parse("video=640x384", true, 0),
            Err(BadVideo::TooBig { .. })
        ));
        assert_eq!(parse("video=gop", true, 0), Ok(Video::Gop));
    }

    #[test]
    fn qemu_takes_no_video_word() {
        for c in ["video=gop", "video=1280x800", "video=nonsense", "video"] {
            assert_eq!(parse(c, false, SIZE), Err(BadVideo::NeedsHyperV), "{c}");
        }
        assert_eq!(parse("test=tui", false, SIZE), Ok(Video::Absent));
    }

    #[test]
    fn the_lines() {
        assert_eq!(
            BadVideo::Value("800x601").to_string(),
            "servers: video=\"800x601\": not gop or <w>x<h>, w 640 to 1920 in steps of 8, h 384 to 1200 in steps of 16"
        );
        assert_eq!(
            BadVideo::TooBig {
                value: "1920x1200",
                bytes: 9_216_000,
                size: SIZE
            }
            .to_string(),
            "servers: video=\"1920x1200\": the mode needs 9216000 bytes; the framebuffer has 8388608"
        );
        assert_eq!(
            BadVideo::NeedsHyperV.to_string(),
            "servers: video= needs Hyper-V"
        );
    }
}
