//! The verdicts of M12's `test=keys` and `test=damage` (`docs/design.md`,
//! "Root" under "Keyboard and video (M12)"): the bytes root reads as
//! console's raw client until Ctrl-D, and the line it prints of them; and
//! the rectangles root takes from term's damage page, playing `synthvid`,
//! with what they must hold.

use core::fmt;

use libsys::proto::Rect;

/// What `test=keys` prints before it reads.
pub const PROMPT: &str = "keys: type; Ctrl-D ends";

/// Ctrl-D, which ends `test=keys`'s bytes.
pub const END: u8 = 0x04;

/// The most bytes `test=keys` keeps: the `keys` scenario types about 200.
pub const MAX_KEYS: usize = 1024;

/// The bytes `test=keys` has read so far.
#[derive(Clone, Debug)]
pub struct Transcript {
    bytes: [u8; MAX_KEYS],
    len: usize,
}

/// More than [`MAX_KEYS`] bytes came before Ctrl-D.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMany;

impl fmt::Display for TooMany {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "keys: more than {MAX_KEYS} bytes before Ctrl-D")
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcript {
    pub const fn new() -> Transcript {
        Transcript {
            bytes: [0; MAX_KEYS],
            len: 0,
        }
    }

    /// Appends the bytes of one `ReadRaw`.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), TooMany> {
        let end = self.len + bytes.len();
        let dest = self.bytes.get_mut(self.len..end).ok_or(TooMany)?;
        dest.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Whether the bytes end in Ctrl-D: then the test prints them. A
    /// Ctrl-D inside a `ReadRaw`'s bytes, not at their end, ends nothing,
    /// so that the line shows what came after it too.
    pub fn ended(&self) -> bool {
        self.bytes().last() == Some(&END)
    }
}

/// `keys: read <n> bytes: <the bytes>`, escaped as tui's report is.
pub struct ReadLine<'a>(pub &'a [u8]);

impl fmt::Display for ReadLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "keys: read {} bytes: ", self.0.len())?;
        tui::escaped(self.0, f)
    }
}

/// The rectangles `test=damage` takes from term's damage page, as
/// `synthvid` would: a take that finds nothing is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damage {
    width: u16,
    height: u16,
    count: u64,
    first: Rect,
    rest: Rect,
}

/// Why `test=damage` fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DamageError {
    /// The first rectangle is not the whole screen.
    First { rect: Rect, screen: Rect },
    /// Rectangle `n` (from 1) leaves the screen.
    Outside { n: u64, rect: Rect, screen: Rect },
    /// term published nothing.
    Nothing,
}

impl fmt::Display for DamageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DamageError::First { rect, screen } => write!(
                f,
                "damage: the first rectangle is {rect}, not the screen, {screen}"
            ),
            DamageError::Outside { n, rect, screen } => {
                write!(
                    f,
                    "damage: rectangle {n}, {rect}, leaves the screen, {screen}"
                )
            }
            DamageError::Nothing => f.write_str("damage: term published no rectangle"),
        }
    }
}

impl Damage {
    /// For a screen of `width` by `height` pixels, the mode term draws.
    pub const fn new(width: u16, height: u16) -> Damage {
        Damage {
            width,
            height,
            count: 0,
            first: Rect::NONE,
            rest: Rect::NONE,
        }
    }

    const fn screen(&self) -> Rect {
        Rect::screen(self.width, self.height)
    }

    /// One take of the page's word, already decoded: nothing, the first
    /// rectangle, which must be the whole screen (term's first frame
    /// fills it), or a later one, which must lie inside it.
    pub fn take(&mut self, r: Rect) -> Result<(), DamageError> {
        if r.is_empty() {
            return Ok(());
        }
        let screen = self.screen();
        self.count += 1;
        if self.count == 1 {
            if r != screen {
                return Err(DamageError::First { rect: r, screen });
            }
            self.first = r;
        } else {
            if !r.inside(self.width, self.height) {
                return Err(DamageError::Outside {
                    n: self.count,
                    rect: r,
                    screen,
                });
            }
            self.rest = self.rest.union(r);
        }
        Ok(())
    }

    pub const fn count(&self) -> u64 {
        self.count
    }

    /// The union of every rectangle after the first; empty if none came.
    pub const fn rest(&self) -> Rect {
        self.rest
    }

    /// The test's line, once tui has reported: at least the first
    /// rectangle must have come.
    pub fn line(&self) -> Result<DamageLine, DamageError> {
        if self.count == 0 {
            return Err(DamageError::Nothing);
        }
        Ok(DamageLine(*self))
    }
}

/// `damage: <n> rectangles; the first <r>; the rest's union <r>` (or
/// `the rest: none`).
pub struct DamageLine(Damage);

impl fmt::Display for DamageLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = &self.0;
        write!(f, "damage: {} rectangles; the first {}; ", d.count, d.first)?;
        if d.rest.is_empty() {
            f.write_str("the rest: none")
        } else {
            write!(f, "the rest's union {}", d.rest)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn the_transcript() {
        let mut t = Transcript::new();
        assert!(!t.ended());
        t.push(b"ab\x1b[A").unwrap();
        assert!(!t.ended());
        // A Ctrl-D inside a read ends nothing.
        t.push(b"\x04c").unwrap();
        assert!(!t.ended());
        t.push(b"\r\x04").unwrap();
        assert!(t.ended());
        assert_eq!(t.bytes(), b"ab\x1b[A\x04c\r\x04");
        assert_eq!(
            ReadLine(t.bytes()).to_string(),
            "keys: read 9 bytes: ab\\e[A\\x04c\\r\\x04"
        );
        let mut full = Transcript::new();
        full.push(&[b'x'; MAX_KEYS]).unwrap();
        assert_eq!(full.push(b"y"), Err(TooMany));
        assert_eq!(full.bytes().len(), MAX_KEYS);
        assert_eq!(
            TooMany.to_string(),
            "keys: more than 1024 bytes before Ctrl-D"
        );
    }

    fn rect(x1: u16, y1: u16, x2: u16, y2: u16) -> Rect {
        Rect { x1, y1, x2, y2 }
    }

    #[test]
    fn the_damage_taken() {
        let mut d = Damage::new(1280, 800);
        assert_eq!(d.line().err(), Some(DamageError::Nothing));
        // Nothing found is not a rectangle.
        d.take(Rect::NONE).unwrap();
        assert_eq!(d.count(), 0);
        d.take(Rect::screen(1280, 800)).unwrap();
        assert_eq!(
            d.line().unwrap().to_string(),
            "damage: 1 rectangles; the first 0,0 to 1280,800; the rest: none"
        );
        d.take(rect(8, 16, 64, 32)).unwrap();
        d.take(Rect::NONE).unwrap();
        d.take(rect(0, 784, 1280, 800)).unwrap();
        assert_eq!(d.count(), 3);
        assert_eq!(d.rest(), rect(0, 16, 1280, 800));
        assert_eq!(
            d.line().unwrap().to_string(),
            "damage: 3 rectangles; the first 0,0 to 1280,800; the rest's union 0,16 to 1280,800"
        );
        // A later one may be the whole screen too.
        d.take(Rect::screen(1280, 800)).unwrap();
        assert_eq!(d.rest(), Rect::screen(1280, 800));
    }

    #[test]
    fn the_damage_refused() {
        let mut d = Damage::new(1280, 800);
        assert_eq!(
            d.take(rect(0, 0, 8, 16)),
            Err(DamageError::First {
                rect: rect(0, 0, 8, 16),
                screen: Rect::screen(1280, 800)
            })
        );
        let mut d = Damage::new(1280, 800);
        d.take(Rect::screen(1280, 800)).unwrap();
        let out = rect(1272, 0, 1288, 16);
        assert_eq!(
            d.take(out),
            Err(DamageError::Outside {
                n: 2,
                rect: out,
                screen: Rect::screen(1280, 800)
            })
        );
        assert!(d.take(rect(0, 0, 8, 801)).is_err());
        assert_eq!(
            DamageError::First {
                rect: rect(0, 0, 8, 16),
                screen: Rect::screen(1280, 800)
            }
            .to_string(),
            "damage: the first rectangle is 0,0 to 8,16, not the screen, 0,0 to 1280,800"
        );
        assert_eq!(
            DamageError::Outside {
                n: 2,
                rect: out,
                screen: Rect::screen(1280, 800)
            }
            .to_string(),
            "damage: rectangle 2, 1272,0 to 1288,16, leaves the screen, 0,0 to 1280,800"
        );
        assert_eq!(
            DamageError::Nothing.to_string(),
            "damage: term published no rectangle"
        );
    }
}
