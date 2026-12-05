//! `keymap`: PC set-1 scancodes to the bytes an xterm-like VT terminal
//! sends, for the US layout (`docs/design.md`, "The keymap" under
//! "Keyboard and video (M12)").
//!
//! Both keyboard drivers feed it one scancode byte at a time
//! ([`Keymap::feed`]): `ps2` the bytes it reads from the i8042's port
//! `0x60`, which translates the keyboard's set 2 into set 1, and `hvkbd`
//! the bytes it makes of each synthetic keystroke (`E0` or `E1` first,
//! then the make code, ORed with `0x80` for a break). Each byte gives at
//! most [`MAX_OUT`] bytes for the terminal ([`Out`]).
//!
//! | Keys | Bytes |
//! | --- | --- |
//! | the printing keys | the US character; Shift gives the shifted one; letters shift with Caps Lock xor Shift |
//! | Enter, keypad Enter | CR |
//! | Backspace | DEL |
//! | Tab, Shift-Tab | HT, `ESC [ Z` |
//! | Esc | ESC |
//! | the arrows | `ESC [ A` to `D` |
//! | Home, End | `ESC [ H`, `ESC [ F` |
//! | Insert, Delete, Page Up, Page Down | `ESC [ 2 ~`, `3 ~`, `5 ~`, `6 ~` |
//! | F1 to F4 | `ESC O P` to `S` |
//! | F5 to F12 | `ESC [ 15 ~`, `17 ~`, `18 ~`, `19 ~`, `20 ~`, `21 ~`, `23 ~`, `24 ~` |
//! | the keypad | digits and `.` with Num Lock on (it starts on), else the navigation keys; `*`, `-`, `+`, `/` always |
//!
//! Ctrl turns a letter into its control byte, Space and `2` into NUL,
//! `[` into ESC, `\` into `0x1C`, `]` into `0x1D`, `6` into `0x1E`, and `-`
//! and `/` into `0x1F`; other keys ignore it. Alt puts ESC before a key
//! that gives one byte. A break gives nothing; a make with no break
//! before it (typematic repeat) gives its bytes again. The modifier keys,
//! the locks, Scroll Lock, the Windows and Menu keys, Print Screen, the
//! fake shifts around it, and Pause give nothing; any other code gives
//! nothing and is counted ([`Keymap::unknown`]).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests;

/// The most bytes one scancode byte gives: `ESC [ 1 5 ~`.
pub const MAX_OUT: usize = 5;

/// The bytes one scancode byte gives, possibly none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Out {
    bytes: [u8; MAX_OUT],
    len: u8,
}

impl Out {
    /// Nothing.
    pub const NONE: Out = Out {
        bytes: [0; MAX_OUT],
        len: 0,
    };

    const fn of(s: &[u8]) -> Out {
        assert!(s.len() <= MAX_OUT);
        let mut bytes = [0; MAX_OUT];
        let mut i = 0;
        while i < s.len() {
            bytes[i] = s[i];
            i += 1;
        }
        Out {
            bytes,
            len: s.len() as u8,
        }
    }

    const fn one(b: u8) -> Out {
        Out::of(&[b])
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

const ESC: u8 = 0x1B;

/// The prefix being read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Prefix {
    #[default]
    None,
    /// `E0`: the next byte is an extended key.
    E0,
    /// `E1`: Pause; this many bytes still to skip.
    E1(u8),
}

/// A modifier key, by its bit in [`Keymap`]'s set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Modifier {
    LeftShift = 1 << 0,
    RightShift = 1 << 1,
    LeftCtrl = 1 << 2,
    RightCtrl = 1 << 3,
    LeftAlt = 1 << 4,
    RightAlt = 1 << 5,
}

/// The keymap's state: the prefix being read, the modifiers held, the
/// locks, and the unknown codes seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keymap {
    prefix: Prefix,
    held: u8,
    caps: bool,
    num: bool,
    /// The lock keys held down: [`CAPS_KEY`] and [`NUM_KEY`].
    locks_held: u8,
    unknown: u64,
}

/// Caps Lock's key, held, in [`Keymap`]'s `locks_held`.
const CAPS_KEY: u8 = 1;
/// Num Lock's.
const NUM_KEY: u8 = 2;

impl Default for Keymap {
    fn default() -> Keymap {
        Keymap::new()
    }
}

impl Keymap {
    /// No modifier held, Caps Lock off, Num Lock on.
    pub const fn new() -> Keymap {
        Keymap {
            prefix: Prefix::None,
            held: 0,
            caps: false,
            num: true,
            locks_held: 0,
            unknown: 0,
        }
    }

    /// One scancode byte.
    pub fn feed(&mut self, b: u8) -> Out {
        match self.prefix {
            Prefix::E1(n) => {
                self.prefix = if n > 1 {
                    Prefix::E1(n - 1)
                } else {
                    Prefix::None
                };
                return Out::NONE;
            }
            Prefix::None | Prefix::E0 => {}
        }
        match b {
            0xE0 => {
                self.prefix = Prefix::E0;
                return Out::NONE;
            }
            0xE1 => {
                self.prefix = Prefix::E1(2);
                return Out::NONE;
            }
            _ => {}
        }
        let extended = core::mem::take(&mut self.prefix) == Prefix::E0;
        let (code, make) = (b & 0x7F, b & 0x80 == 0);
        if extended {
            self.extended(code, make)
        } else {
            self.plain(code, make)
        }
    }

    /// Unknown make codes seen.
    pub const fn unknown(&self) -> u64 {
        self.unknown
    }

    /// Whether `m` is held.
    pub const fn held(&self, m: Modifier) -> bool {
        self.held & m as u8 != 0
    }

    pub const fn caps_lock(&self) -> bool {
        self.caps
    }

    pub const fn num_lock(&self) -> bool {
        self.num
    }

    const fn shift(&self) -> bool {
        self.held(Modifier::LeftShift) || self.held(Modifier::RightShift)
    }

    const fn ctrl(&self) -> bool {
        self.held(Modifier::LeftCtrl) || self.held(Modifier::RightCtrl)
    }

    const fn alt(&self) -> bool {
        self.held(Modifier::LeftAlt) || self.held(Modifier::RightAlt)
    }

    fn hold(&mut self, m: Modifier, make: bool) -> Out {
        if make {
            self.held |= m as u8;
        } else {
            self.held &= !(m as u8);
        }
        Out::NONE
    }

    /// A lock key's make or break: a make toggles its lock only while the
    /// key is not already held, so the keyboard's typematic repeat of a
    /// held Caps Lock does not toggle it again.
    fn lock(&mut self, key: u8, make: bool) -> Out {
        if make && self.locks_held & key == 0 {
            match key {
                CAPS_KEY => self.caps = !self.caps,
                _ => self.num = !self.num,
            }
        }
        if make {
            self.locks_held |= key;
        } else {
            self.locks_held &= !key;
        }
        Out::NONE
    }

    fn plain(&mut self, code: u8, make: bool) -> Out {
        match code {
            0x3A => return self.lock(CAPS_KEY, make),
            0x45 => return self.lock(NUM_KEY, make),
            0x2A => return self.hold(Modifier::LeftShift, make),
            0x36 => return self.hold(Modifier::RightShift, make),
            0x1D => return self.hold(Modifier::LeftCtrl, make),
            0x38 => return self.hold(Modifier::LeftAlt, make),
            _ => {}
        }
        if !make {
            return Out::NONE;
        }
        let out = match code {
            0x46 => Out::NONE,
            0x01 => Out::one(ESC),
            0x0E => Out::one(0x7F),
            0x0F if self.shift() => Out::of(b"\x1b[Z"),
            0x0F => Out::one(b'\t'),
            0x1C => Out::one(b'\r'),
            0x37 => Out::one(b'*'),
            0x3B..=0x44 | 0x57 | 0x58 => function(code),
            0x4A => Out::one(b'-'),
            0x4E => Out::one(b'+'),
            0x47..=0x53 if self.num => Out::one(KEYPAD[(code - 0x47) as usize]),
            0x4C => Out::NONE,
            0x47..=0x53 => navigation(code),
            _ => match printing(code) {
                Some((normal, shifted)) => {
                    let letter = normal.is_ascii_lowercase();
                    let upper = if letter {
                        self.shift() != self.caps
                    } else {
                        self.shift()
                    };
                    let c = if upper { shifted } else { normal };
                    Out::one(if self.ctrl() { control(normal, c) } else { c })
                }
                None => {
                    self.unknown += 1;
                    return Out::NONE;
                }
            },
        };
        self.meta(out)
    }

    fn extended(&mut self, code: u8, make: bool) -> Out {
        match code {
            0x1D => return self.hold(Modifier::RightCtrl, make),
            0x38 => return self.hold(Modifier::RightAlt, make),
            // The fake shifts around Print Screen and the navigation keys.
            0x2A | 0x36 => return Out::NONE,
            _ => {}
        }
        if !make {
            return Out::NONE;
        }
        let out = match code {
            0x1C => Out::one(b'\r'),
            0x35 => Out::one(b'/'),
            0x47..=0x49 | 0x4B | 0x4D | 0x4F..=0x53 => navigation(code),
            // The Windows keys, Menu and Print Screen.
            0x5B | 0x5C | 0x5D | 0x37 => Out::NONE,
            _ => {
                self.unknown += 1;
                return Out::NONE;
            }
        };
        self.meta(out)
    }

    /// Alt: ESC before a key that gives one byte.
    fn meta(&self, out: Out) -> Out {
        match out.as_bytes() {
            &[b] if self.alt() => Out::of(&[ESC, b]),
            _ => out,
        }
    }
}

/// The keypad's characters with Num Lock on, from `0x47`.
const KEYPAD: [u8; 13] = *b"789-456+1230.";

/// The navigation keys: the extended codes, and the keypad's with Num Lock
/// off. `0x4C` (keypad 5) is not one.
const fn navigation(code: u8) -> Out {
    match code {
        0x47 => Out::of(b"\x1b[H"),
        0x48 => Out::of(b"\x1b[A"),
        0x49 => Out::of(b"\x1b[5~"),
        0x4B => Out::of(b"\x1b[D"),
        0x4D => Out::of(b"\x1b[C"),
        0x4F => Out::of(b"\x1b[F"),
        0x50 => Out::of(b"\x1b[B"),
        0x51 => Out::of(b"\x1b[6~"),
        0x52 => Out::of(b"\x1b[2~"),
        0x53 => Out::of(b"\x1b[3~"),
        _ => Out::NONE,
    }
}

/// F1 to F10 (`0x3B` to `0x44`), F11 (`0x57`) and F12 (`0x58`).
const fn function(code: u8) -> Out {
    match code {
        0x3B => Out::of(b"\x1bOP"),
        0x3C => Out::of(b"\x1bOQ"),
        0x3D => Out::of(b"\x1bOR"),
        0x3E => Out::of(b"\x1bOS"),
        0x3F => Out::of(b"\x1b[15~"),
        0x40 => Out::of(b"\x1b[17~"),
        0x41 => Out::of(b"\x1b[18~"),
        0x42 => Out::of(b"\x1b[19~"),
        0x43 => Out::of(b"\x1b[20~"),
        0x44 => Out::of(b"\x1b[21~"),
        0x57 => Out::of(b"\x1b[23~"),
        0x58 => Out::of(b"\x1b[24~"),
        _ => Out::NONE,
    }
}

/// A printing key's character and its shifted one, by make code.
pub const fn printing(code: u8) -> Option<(u8, u8)> {
    let row: (&[u8; 12], &[u8; 12], u8) = match code {
        0x02..=0x0D => (b"1234567890-=", b"!@#$%^&*()_+", 0x02),
        0x10..=0x1B => (b"qwertyuiop[]", b"QWERTYUIOP{}", 0x10),
        0x1E..=0x29 => (b"asdfghjkl;'`", b"ASDFGHJKL:\"~", 0x1E),
        0x2B..=0x35 => (b"\\zxcvbnm,./ ", b"|ZXCVBNM<>? ", 0x2B),
        0x39 => return Some((b' ', b' ')),
        _ => return None,
    };
    let i = (code - row.2) as usize;
    Some((row.0[i], row.1[i]))
}

/// Ctrl with the key whose unshifted character is `normal`, which gives
/// `c` without Ctrl.
const fn control(normal: u8, c: u8) -> u8 {
    match normal {
        b'a'..=b'z' => normal & 0x1F,
        b' ' | b'2' => 0,
        b'[' => ESC,
        b'\\' => 0x1C,
        b']' => 0x1D,
        b'6' => 0x1E,
        b'-' | b'/' => 0x1F,
        _ => c,
    }
}
