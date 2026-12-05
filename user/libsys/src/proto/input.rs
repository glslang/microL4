//! The keyboard and video drivers' `Stats` replies and texts
//! (`docs/design.md`, "Keyboard and video (M12)"): `hvkbd`'s, `synthvid`'s
//! and `ps2`'s. Each reply's words go MR0 first; each text is what root
//! prints after `<server>: stats: `, every counter as `<n> <what>` between
//! commas, as the network drivers' are.

use core::fmt;

stats! {
    /// `hvkbd`'s counters, the reply to `Stats` (`0x190`).
    pub struct HvkbdStats {
        /// MR0: `CHANNEL` signals taken.
        signals,
        /// MR1: packets read from the inbound ring, dropped or not.
        packets,
        /// MR2: scancode keystrokes fed to `keymap`.
        keystrokes,
        /// MR3: unicode keystrokes (one UTF-16 unit each), makes and
        /// breaks.
        unicode,
        /// MR4: bytes given to console.
        bytes,
        /// MR5: console `Type` calls.
        types,
        /// MR6: packets dropped as too short for their type, or under 4
        /// bytes.
        short,
        /// MR7: EVENTs before the protocol's acceptance, and responses no
        /// request waits for.
        early,
        /// MR8: packets of a message or packet type `hvkbd` does not take.
        unknown,
        /// MR9: packets over 256 bytes, skipped.
        oversized,
        /// MR10: completion packets, dropped.
        completions,
        /// MR11: unicode units dropped: a lone low surrogate, or a high one
        /// with no low one after it.
        surrogates,
        /// MR12: `keymap`'s unknown codes.
        unknown_codes,
    }
}

impl fmt::Display for HvkbdStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} signals, {} packets, {} keystrokes, {} unicode units, {} bytes typed, {} Type calls, {} short packets, {} early packets, {} packets of unknown type, {} oversized packets, {} completions, {} surrogates dropped, {} unknown codes",
            self.signals,
            self.packets,
            self.keystrokes,
            self.unicode,
            self.bytes,
            self.types,
            self.short,
            self.early,
            self.unknown,
            self.oversized,
            self.completions,
            self.surrogates,
            self.unknown_codes
        )
    }
}

stats! {
    /// `synthvid`'s counters, the reply to `Stats` (`0x1A1`).
    pub struct SynthvidStats {
        /// MR0: the version the host accepted, `minor << 16 | major`, 0
        /// before ([`SynthvidVersion`]).
        version,
        /// MR1: the modes the host listed.
        modes,
        /// MR2: the mode set, `width | height << 32`, 0 before
        /// ([`SynthvidMode`]).
        mode,
        /// MR3: `CHANNEL` signals taken.
        signals,
        /// MR4: packets read from the inbound ring, dropped or not.
        packets,
        /// MR5: `DAMAGE` signals taken.
        damage_signals,
        /// MR6: rectangles taken from term's damage page and merged.
        merged,
        /// MR7: rectangles refused: outside the mode.
        refused,
        /// MR8: DIRTs sent.
        dirts,
        /// MR9: of those, the whole mode's, after a FEATURE_CHANGE.
        full_dirts,
        /// MR10: 1 while the host wants dirty rectangles.
        dirt_needed,
        /// MR11: FEATURE_CHANGEs taken.
        feature_changes,
        /// MR12: packets dropped: a pipe type other than DATA, a body too
        /// short for its type, a type `synthvid` does not take, an answer
        /// no step waits for, or a packet over 1,024 bytes.
        dropped,
    }
}

impl fmt::Display for SynthvidStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "version {}, {} modes, {}, {} signals, {} packets, {} damage signals, {} rectangles merged, {} rectangles refused, {} DIRTs sent, {} full-screen DIRTs, dirt {}needed, {} feature changes, {} dropped packets",
            SynthvidVersion(self.version as u32),
            self.modes,
            SynthvidMode(self.mode),
            self.signals,
            self.packets,
            self.damage_signals,
            self.merged,
            self.refused,
            self.dirts,
            self.full_dirts,
            if self.dirt_needed == 0 { "not " } else { "" },
            self.feature_changes,
            self.dropped
        )
    }
}

/// A synthetic video version word, `minor << 16 | major`: `3.5`, or
/// `none` for 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynthvidVersion(pub u32);

impl fmt::Display for SynthvidVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => f.write_str("none"),
            v => write!(f, "{}.{}", v & 0xFFFF, v >> 16),
        }
    }
}

/// A mode word, `width | height << 32`: `mode 1024x768`, or `no mode` for
/// 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynthvidMode(pub u64);

impl SynthvidMode {
    pub const fn new(width: u32, height: u32) -> SynthvidMode {
        SynthvidMode(width as u64 | (height as u64) << 32)
    }

    pub const fn width(self) -> u32 {
        self.0 as u32
    }

    pub const fn height(self) -> u32 {
        (self.0 >> 32) as u32
    }
}

impl fmt::Display for SynthvidMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => f.write_str("no mode"),
            _ => write!(f, "mode {}x{}", self.width(), self.height()),
        }
    }
}

stats! {
    /// `ps2`'s counters, the reply to `Stats` (`0x1B0`).
    pub struct Ps2Stats {
        /// MR0: IRQ 1 signals taken.
        signals,
        /// MR1: bytes read from port `0x60`.
        bytes,
        /// MR2: of those, bytes from the mouse port (status bit 5),
        /// dropped.
        mouse,
        /// MR3: bytes given to console.
        typed,
        /// MR4: console `Type` calls.
        types,
        /// MR5: `keymap`'s unknown codes.
        unknown_codes,
    }
}

impl fmt::Display for Ps2Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} signals, {} bytes read, {} mouse bytes dropped, {} bytes typed, {} Type calls, {} unknown codes",
            self.signals, self.bytes, self.mouse, self.typed, self.types, self.unknown_codes
        )
    }
}
