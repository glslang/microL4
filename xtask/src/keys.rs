//! The key names a scenario's `keys:` types (`docs/design.md`, "The
//! harness: `keys:`" under "Keyboard and video (M12)").
//!
//! Each name is QEMU's QKeyCode for the key (`qapi/ui.json`), which xtask
//! sends through QMP's `send-key`, and comes with the PC set-1 scancodes a
//! keyboard sends for it, prefixes included ([`Code`]): `1E` and `9E` for
//! `a`, `E0 48` and `E0 C8` for `up`, and for `pause` the whole `E1 1D 45
//! E1 9D C5` on the press and nothing on the release, as QEMU's keyboard
//! sends it. The Hyper-V script types the same scancodes through
//! `Msvm_Keyboard.TypeScancodes` from `tools/hyperv/L4Keys.psd1`, which
//! `hyperv_table` renders from this table and the test
//! `the_hyperv_key_table_is_xtasks` keeps equal to it. Each name also
//! holds the bytes `keymap` gives for it on a fresh keymap (Num Lock on,
//! Caps Lock off): alone, with Shift held and with Ctrl held, which the
//! test `the_key_names_type_what_the_keymap_says` checks against `keymap`
//! itself, so the table and the keymap cannot drift.
//!
//! A key in a scenario ([`Chord`]) is one or more names joined by `-`,
//! pressed in order and released in reverse: `ctrl-t`, `shift-a`,
//! `ctrl-alt-x`. xtask sends each as one `send-key` with `hold-time`
//! [`HOLD`]: QEMU follows each press and each release with that delay, so
//! a chord of `n` names takes `2n` holds to type ([`Chord::duration`]).

use std::fmt;
use std::time::Duration;

/// The `hold-time` of every `send-key`: QEMU waits this long after each
/// press and each release.
pub const HOLD: Duration = Duration::from_millis(50);

/// A key's PC set-1 scancodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// One byte: make `c`, break `c | 0x80`.
    Plain(u8),
    /// `E0` and a byte: make `E0 c`, break `E0 c|0x80`.
    Extended(u8),
    /// Pause: make `E1 1D 45 E1 9D C5`, the press and the release at once
    /// as a PC keyboard sends them, and no break.
    Pause,
}

// The scancodes are the Hyper-V script's and the host tests': QEMU takes
// the names.
#[cfg(test)]
impl Code {
    /// The bytes the key's press sends.
    pub fn make(self) -> Vec<u8> {
        match self {
            Code::Plain(c) => vec![c],
            Code::Extended(c) => vec![0xE0, c],
            Code::Pause => vec![0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5],
        }
    }

    /// The bytes the key's release sends.
    pub fn brk(self) -> Vec<u8> {
        match self {
            Code::Plain(c) => vec![c | 0x80],
            Code::Extended(c) => vec![0xE0, c | 0x80],
            Code::Pause => vec![],
        }
    }
}

/// A key name: its QKeyCode, its scancodes, and what `keymap` gives for it
/// on a fresh keymap alone, with Shift held and with Ctrl held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub name: &'static str,
    pub code: Code,
    pub alone: &'static [u8],
    pub shift: &'static [u8],
    pub ctrl: &'static [u8],
}

const fn key(
    name: &'static str,
    code: Code,
    alone: &'static [u8],
    shift: &'static [u8],
    ctrl: &'static [u8],
) -> Key {
    Key {
        name,
        code,
        alone,
        shift,
        ctrl,
    }
}

/// A key that gives the same bytes whatever Shift or Ctrl does.
const fn same(name: &'static str, code: Code, bytes: &'static [u8]) -> Key {
    key(name, code, bytes, bytes, bytes)
}

use Code::{Extended as E, Plain as P};

/// Every name a scenario's `keys:` may use.
pub const KEYS: &[Key] = &[
    // The letters: Shift gives the capital, Ctrl the control byte.
    key("a", P(0x1E), b"a", b"A", b"\x01"),
    key("b", P(0x30), b"b", b"B", b"\x02"),
    key("c", P(0x2E), b"c", b"C", b"\x03"),
    key("d", P(0x20), b"d", b"D", b"\x04"),
    key("e", P(0x12), b"e", b"E", b"\x05"),
    key("f", P(0x21), b"f", b"F", b"\x06"),
    key("g", P(0x22), b"g", b"G", b"\x07"),
    key("h", P(0x23), b"h", b"H", b"\x08"),
    key("i", P(0x17), b"i", b"I", b"\x09"),
    key("j", P(0x24), b"j", b"J", b"\x0a"),
    key("k", P(0x25), b"k", b"K", b"\x0b"),
    key("l", P(0x26), b"l", b"L", b"\x0c"),
    key("m", P(0x32), b"m", b"M", b"\x0d"),
    key("n", P(0x31), b"n", b"N", b"\x0e"),
    key("o", P(0x18), b"o", b"O", b"\x0f"),
    key("p", P(0x19), b"p", b"P", b"\x10"),
    key("q", P(0x10), b"q", b"Q", b"\x11"),
    key("r", P(0x13), b"r", b"R", b"\x12"),
    key("s", P(0x1F), b"s", b"S", b"\x13"),
    key("t", P(0x14), b"t", b"T", b"\x14"),
    key("u", P(0x16), b"u", b"U", b"\x15"),
    key("v", P(0x2F), b"v", b"V", b"\x16"),
    key("w", P(0x11), b"w", b"W", b"\x17"),
    key("x", P(0x2D), b"x", b"X", b"\x18"),
    key("y", P(0x15), b"y", b"Y", b"\x19"),
    key("z", P(0x2C), b"z", b"Z", b"\x1a"),
    // The digit row: Ctrl turns 2 into NUL and 6 into 0x1E, and leaves
    // the others as they are.
    key("1", P(0x02), b"1", b"!", b"1"),
    key("2", P(0x03), b"2", b"@", b"\x00"),
    key("3", P(0x04), b"3", b"#", b"3"),
    key("4", P(0x05), b"4", b"$", b"4"),
    key("5", P(0x06), b"5", b"%", b"5"),
    key("6", P(0x07), b"6", b"^", b"\x1e"),
    key("7", P(0x08), b"7", b"&", b"7"),
    key("8", P(0x09), b"8", b"*", b"8"),
    key("9", P(0x0A), b"9", b"(", b"9"),
    key("0", P(0x0B), b"0", b")", b"0"),
    key("minus", P(0x0C), b"-", b"_", b"\x1f"),
    key("equal", P(0x0D), b"=", b"+", b"="),
    // The punctuation.
    key("bracket_left", P(0x1A), b"[", b"{", b"\x1b"),
    key("bracket_right", P(0x1B), b"]", b"}", b"\x1d"),
    key("semicolon", P(0x27), b";", b":", b";"),
    key("apostrophe", P(0x28), b"'", b"\"", b"'"),
    key("grave_accent", P(0x29), b"`", b"~", b"`"),
    key("backslash", P(0x2B), b"\\", b"|", b"\x1c"),
    key("comma", P(0x33), b",", b"<", b","),
    key("dot", P(0x34), b".", b">", b"."),
    key("slash", P(0x35), b"/", b"?", b"\x1f"),
    key("spc", P(0x39), b" ", b" ", b"\x00"),
    // Editing keys.
    same("esc", P(0x01), b"\x1b"),
    same("backspace", P(0x0E), b"\x7f"),
    key("tab", P(0x0F), b"\t", b"\x1b[Z", b"\t"),
    same("ret", P(0x1C), b"\r"),
    // The modifiers and the locks give nothing.
    same("shift", P(0x2A), b""),
    same("shift_r", P(0x36), b""),
    same("ctrl", P(0x1D), b""),
    same("ctrl_r", E(0x1D), b""),
    same("alt", P(0x38), b""),
    same("alt_r", E(0x38), b""),
    same("caps_lock", P(0x3A), b""),
    same("num_lock", P(0x45), b""),
    same("scroll_lock", P(0x46), b""),
    // The Windows keys give nothing either.
    same("meta_l", E(0x5B), b""),
    same("meta_r", E(0x5C), b""),
    // The function keys.
    same("f1", P(0x3B), b"\x1bOP"),
    same("f2", P(0x3C), b"\x1bOQ"),
    same("f3", P(0x3D), b"\x1bOR"),
    same("f4", P(0x3E), b"\x1bOS"),
    same("f5", P(0x3F), b"\x1b[15~"),
    same("f6", P(0x40), b"\x1b[17~"),
    same("f7", P(0x41), b"\x1b[18~"),
    same("f8", P(0x42), b"\x1b[19~"),
    same("f9", P(0x43), b"\x1b[20~"),
    same("f10", P(0x44), b"\x1b[21~"),
    same("f11", P(0x57), b"\x1b[23~"),
    same("f12", P(0x58), b"\x1b[24~"),
    // The navigation keys.
    same("up", E(0x48), b"\x1b[A"),
    same("down", E(0x50), b"\x1b[B"),
    same("right", E(0x4D), b"\x1b[C"),
    same("left", E(0x4B), b"\x1b[D"),
    same("home", E(0x47), b"\x1b[H"),
    same("end", E(0x4F), b"\x1b[F"),
    same("insert", E(0x52), b"\x1b[2~"),
    same("delete", E(0x53), b"\x1b[3~"),
    same("pgup", E(0x49), b"\x1b[5~"),
    same("pgdn", E(0x51), b"\x1b[6~"),
    // The keypad, with Num Lock on, as it starts.
    same("kp_7", P(0x47), b"7"),
    same("kp_8", P(0x48), b"8"),
    same("kp_9", P(0x49), b"9"),
    same("kp_subtract", P(0x4A), b"-"),
    same("kp_4", P(0x4B), b"4"),
    same("kp_5", P(0x4C), b"5"),
    same("kp_6", P(0x4D), b"6"),
    same("kp_add", P(0x4E), b"+"),
    same("kp_1", P(0x4F), b"1"),
    same("kp_2", P(0x50), b"2"),
    same("kp_3", P(0x51), b"3"),
    same("kp_0", P(0x52), b"0"),
    same("kp_decimal", P(0x53), b"."),
    same("kp_multiply", P(0x37), b"*"),
    same("kp_divide", E(0x35), b"/"),
    same("kp_enter", E(0x1C), b"\r"),
    // Pause gives nothing.
    same("pause", Code::Pause, b""),
];

/// The key named `name`, if `keys:` knows it.
pub fn find(name: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.name == name)
}

/// One key of a `keys:` line: names joined by `-`, pressed in order and
/// released in reverse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chord(Vec<&'static Key>);

impl Chord {
    /// `spec`'s names, each one [`KEYS`] knows, none twice.
    pub fn parse(spec: &str) -> Result<Chord, String> {
        let mut keys: Vec<&'static Key> = Vec::new();
        for name in spec.split('-') {
            if name.is_empty() {
                return Err(format!(
                    "{spec:?}: a key is names joined by `-`, none of them empty"
                ));
            }
            let key = find(name).ok_or_else(|| {
                format!("unknown key name {name:?} in {spec:?}; xtask/src/keys.rs lists the names")
            })?;
            if keys.iter().any(|k| k.name == name) {
                return Err(format!("{spec:?} presses {name:?} twice"));
            }
            keys.push(key);
        }
        Ok(Chord(keys))
    }

    /// Its keys, in the order they are pressed.
    pub fn keys(&self) -> &[&'static Key] {
        &self.0
    }

    /// The scancodes a keyboard sends for it: each key's make in order,
    /// then each key's break in reverse.
    #[cfg(test)]
    pub fn scancodes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for k in &self.0 {
            out.extend(k.code.make());
        }
        for k in self.0.iter().rev() {
            out.extend(k.code.brk());
        }
        out
    }

    /// How long QEMU takes to type it: [`HOLD`] after each press and each
    /// release.
    pub fn duration(&self) -> Duration {
        HOLD * 2 * self.0.len() as u32
    }
}

/// The names joined by `-`, as a scenario writes it.
impl fmt::Display for Chord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, k) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("-")?;
            }
            f.write_str(k.name)?;
        }
        Ok(())
    }
}

/// `tools/hyperv/L4Keys.psd1`: a PowerShell data file of every name, sorted,
/// each with its make and break scancodes, which `Test-L4Vhdx.ps1`'s
/// `keys:` types through `Msvm_Keyboard.TypeScancodes`.
#[cfg(test)]
pub fn hyperv_table() -> String {
    let mut keys: Vec<&Key> = KEYS.iter().collect();
    keys.sort_by_key(|k| k.name);
    let width = keys.iter().map(|k| k.name.len()).max().unwrap_or(0) + 2;
    let bytes = |b: Vec<u8>| {
        let hex: Vec<String> = b.iter().map(|b| format!("0x{b:02X}")).collect();
        format!("@({})", hex.join(", "))
    };
    let mut out = String::from(
        "\
# The key names a scenario's keys: may use, each with the PC set-1 scancodes
# a keyboard sends for it, prefixes included: Make for the press, Break for
# the release. Test-L4Vhdx.ps1's keys: types a key's names' Make sequences in
# order, then their Break sequences in reverse, through
# Msvm_Keyboard.TypeScancodes (docs/design.md, \"The M12 Hyper-V check\").
#
# Generated from xtask's table (xtask/src/keys.rs), which the QEMU harness's
# keys: uses too, by its host test the_hyperv_key_table_is_xtasks, which
# fails when this file differs from the table. Do not edit it:
# MICROL4_BLESS=1 cargo test -p xtask the_hyperv_key_table_is_xtasks
# rewrites it.
@{
",
    );
    for k in keys {
        let quoted = format!("'{}'", k.name);
        out.push_str(&format!(
            "    {quoted:<width$} = @{{ Make = {}; Break = {} }}\n",
            bytes(k.code.make()),
            bytes(k.code.brk())
        ));
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::{self, Platform, Scenario, Step};
    use std::fs;

    /// What a fresh keymap gives for `bytes`, and the keymap after them.
    fn typed(bytes: &[u8]) -> (Vec<u8>, keymap::Keymap) {
        let mut k = keymap::Keymap::new();
        let mut out = Vec::new();
        for &b in bytes {
            out.extend_from_slice(k.feed(b).as_bytes());
        }
        (out, k)
    }

    /// The modifier key `name`'s scancodes around `chord`'s.
    fn held(name: &str, chord: Vec<u8>) -> Vec<u8> {
        let m = find(name).unwrap().code;
        let mut v = m.make();
        v.extend(chord);
        v.extend(m.brk());
        v
    }

    /// Each name, typed on a fresh keymap alone, with Shift and with Ctrl,
    /// gives the table's bytes, counts no unknown code and leaves no
    /// modifier held.
    #[test]
    fn the_key_names_type_what_the_keymap_says() {
        use keymap::Modifier::*;
        for k in KEYS {
            let alone = Chord(vec![k]).scancodes();
            for (with, bytes, want) in [
                ("alone", alone.clone(), k.alone),
                ("with Shift", held("shift", alone.clone()), k.shift),
                ("with Ctrl", held("ctrl", alone.clone()), k.ctrl),
            ] {
                let (got, map) = typed(&bytes);
                assert_eq!(
                    got.escape_ascii().to_string(),
                    want.escape_ascii().to_string(),
                    "{} {with}: scancodes {bytes:02X?}",
                    k.name
                );
                assert_eq!(map.unknown(), 0, "{} {with}", k.name);
                for m in [
                    LeftShift, RightShift, LeftCtrl, RightCtrl, LeftAlt, RightAlt,
                ] {
                    assert!(!map.held(m), "{} {with} leaves {m:?} held", k.name);
                }
            }
        }
        // The locks toggle; Num Lock turns the keypad to navigation.
        let lock = |name: &str| Chord::parse(name).unwrap().scancodes();
        let (_, map) = typed(&lock("caps_lock"));
        assert!(map.caps_lock() && map.num_lock());
        let (_, map) = typed(&lock("num_lock"));
        assert!(!map.caps_lock() && !map.num_lock());
        let mut bytes = lock("num_lock");
        bytes.extend(lock("kp_8"));
        assert_eq!(typed(&bytes).0, b"\x1b[A");
    }

    /// The names are QEMU's QKeyCodes, each once, and no two keys send the
    /// same make code.
    #[test]
    fn the_key_names_are_unique_qkeycodes() {
        for (i, k) in KEYS.iter().enumerate() {
            assert!(
                !k.name.is_empty()
                    && k.name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{:?}",
                k.name
            );
            for other in &KEYS[..i] {
                assert_ne!(k.name, other.name);
                assert_ne!(k.code, other.code, "{} and {}", k.name, other.name);
            }
            assert_eq!(find(k.name), Some(k));
        }
        assert_eq!(find("Up"), None);
        assert_eq!(find("kp-7"), None);
    }

    #[test]
    fn chords_press_in_order_and_release_in_reverse() {
        let c = Chord::parse("ctrl-t").unwrap();
        assert_eq!(c.scancodes(), [0x1D, 0x14, 0x94, 0x9D]);
        assert_eq!(c.to_string(), "ctrl-t");
        assert_eq!(c.duration(), Duration::from_millis(200));
        let c = Chord::parse("ctrl_r-alt-delete").unwrap();
        assert_eq!(
            c.scancodes(),
            [0xE0, 0x1D, 0x38, 0xE0, 0x53, 0xE0, 0xD3, 0xB8, 0xE0, 0x9D]
        );
        assert_eq!(c.keys().len(), 3);
        assert_eq!(c.to_string(), "ctrl_r-alt-delete");
        let c = Chord::parse("up").unwrap();
        assert_eq!(c.scancodes(), [0xE0, 0x48, 0xE0, 0xC8]);
        assert_eq!(c.duration(), Duration::from_millis(100));
        let c = Chord::parse("pause").unwrap();
        assert_eq!(c.scancodes(), [0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5]);
        assert_eq!(Chord::parse("a").unwrap().scancodes(), [0x1E, 0x9E]);
        for (spec, why) in [
            ("", "none of them empty"),
            ("ctrl-", "none of them empty"),
            ("-a", "none of them empty"),
            ("ctrl--a", "none of them empty"),
            ("A", "unknown key name \"A\" in \"A\""),
            ("ctrl-T", "unknown key name \"T\" in \"ctrl-T\""),
            ("enter", "unknown key name \"enter\""),
            ("shift-a-shift", "\"shift-a-shift\" presses \"shift\" twice"),
        ] {
            let e = Chord::parse(spec).unwrap_err();
            assert!(e.contains(why), "{spec:?} gave {e:?}, wanted {why:?}");
        }
    }

    /// `tools/hyperv/L4Keys.psd1` is [`hyperv_table`]: every name with its
    /// scancodes, sorted. `MICROL4_BLESS=1` rewrites a file that differs.
    #[test]
    fn the_hyperv_key_table_is_xtasks() {
        let table = hyperv_table();
        // Every name, once, in order, with its bytes.
        let lines: Vec<&str> = table.lines().filter(|l| l.starts_with("    '")).collect();
        assert_eq!(lines.len(), KEYS.len());
        let names: Vec<&str> = lines
            .iter()
            .map(|l| l[5..].split('\'').next().unwrap())
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        let up = lines.iter().find(|l| l.starts_with("    'up'")).unwrap();
        assert!(
            up.ends_with("= @{ Make = @(0xE0, 0x48); Break = @(0xE0, 0xC8) }"),
            "{up}"
        );
        let pause = lines.iter().find(|l| l.starts_with("    'pause'")).unwrap();
        assert!(
            pause.ends_with("= @{ Make = @(0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5); Break = @() }"),
            "{pause}"
        );
        assert!(table.ends_with("}\n") && table.contains("\n@{\n"));

        let path = crate::root().join("tools/hyperv/L4Keys.psd1");
        let on_disk = fs::read_to_string(&path).unwrap_or_default();
        if on_disk == table {
            return;
        }
        if std::env::var_os("MICROL4_BLESS").is_some_and(|v| v == "1") {
            fs::write(&path, &table).unwrap();
            println!("blessed {}, {} bytes", crate::rel(&path), table.len());
            return;
        }
        panic!(
            "{} is not xtask's key table; if the table is right, \
             MICROL4_BLESS=1 cargo test -p xtask the_hyperv_key_table_is_xtasks rewrites it",
            crate::rel(&path)
        );
    }

    fn load(dir: &str, name: &str, platform: Platform) -> Scenario {
        let path = crate::root().join(dir).join(format!("{name}.scenario"));
        scenario::parse_on(name, &fs::read_to_string(path).unwrap(), platform).unwrap()
    }

    /// The bytes each `keys:` and `type:` step of `sc` types, in order,
    /// through one keymap, as the keyboard driver feeds it; a `type:`'s
    /// text arrives as its own bytes, as `TypeText` must deliver it.
    fn typed_by_step(sc: &Scenario) -> Vec<(String, Vec<u8>)> {
        let mut k = keymap::Keymap::new();
        let mut steps = Vec::new();
        for s in &sc.steps {
            match s {
                Step::Keys(chords) => {
                    let mut out = Vec::new();
                    for c in chords {
                        for b in c.scancodes() {
                            out.extend_from_slice(k.feed(b).as_bytes());
                        }
                    }
                    let shown: Vec<String> = chords.iter().map(|c| c.to_string()).collect();
                    steps.push((shown.join(" "), out));
                }
                Step::Type(text) => steps.push((format!("type {text}"), text.as_bytes().to_vec())),
                _ => {}
            }
        }
        assert_eq!(k.unknown(), 0, "{}", sc.name);
        steps
    }

    fn escaped(bytes: &[u8]) -> String {
        let mut s = String::new();
        tui::escaped(bytes, &mut s).unwrap();
        s
    }

    /// `test=keys`' scenarios, QEMU's `keys` and Hyper-V's `m12-keys`:
    /// Ctrl-T 4 first, which focuses root's raw client 4; then keys that
    /// cover the design's list, ending with Ctrl-D, the only `0x04`, and
    /// no Ctrl-T among them, which console would take for a focus key.
    /// Root's `keys: read` line is exactly what the keymap gives for those
    /// keys, escaped as tui's report is, and the driver's `Stats` counts
    /// every byte the keymap gave, the focus keys' included. `m12-keys`
    /// types QEMU's keys, then `Hi!` through `TypeText` before Ctrl-D.
    #[test]
    fn the_keys_scenarios_read_what_the_keymap_types() {
        let qemu = load("tests/qemu", "keys", Platform::Qemu);
        let hyperv = load("tools/hyperv", "m12-keys", Platform::HyperV);
        assert_eq!(qemu.cmdline, "test=keys");
        assert_eq!(hyperv.cmdline, "test=keys");
        let keys_of = |sc: &Scenario| -> Vec<Step> {
            sc.steps
                .iter()
                .filter(|s| matches!(s, Step::Keys(_) | Step::Type(_)))
                .cloned()
                .collect()
        };
        let mut want = keys_of(&qemu);
        let last = want.pop().unwrap();
        want.push(Step::Type("Hi!".into()));
        want.push(last);
        assert_eq!(
            keys_of(&hyperv),
            want,
            "m12-keys types QEMU's keys, then Hi!"
        );
        assert!(!hyperv.steps.iter().any(|s| matches!(s, Step::Send(_))));

        // On QEMU the keys follow root's prompt. On Hyper-V they follow
        // hvkbd's handshake, which ends after the host's answers, so after
        // root's prompt or before it: console keeps what is typed for
        // client 4 until root reads it.
        for (sc, ready, stats) in [
            (&qemu, "keys: type; Ctrl-D ends", "ps2: stats:"),
            (&hyperv, "hvkbd: protocol 1.0 accepted", "hvkbd: stats:"),
        ] {
            let name = &sc.name;
            let steps = typed_by_step(sc);
            assert_eq!(steps[0], ("ctrl-t 4".into(), b"\x144".to_vec()), "{name}");
            let focus = Step::Keys(vec![
                Chord::parse("ctrl-t").unwrap(),
                Chord::parse("4").unwrap(),
            ]);
            let at = sc.steps.iter().position(|s| *s == focus).unwrap();
            assert_eq!(
                sc.steps[at - 1..=at + 1],
                [
                    Step::Expect(ready.into()),
                    focus,
                    Step::Expect("[console] focus 4".into()),
                ],
                "{name}"
            );
            let read: Vec<u8> = steps[1..].iter().flat_map(|(_, b)| b.clone()).collect();
            assert_eq!(read.last(), Some(&0x04), "{name}: Ctrl-D ends it");
            assert_eq!(
                read.iter().filter(|&&b| b == 0x04).count(),
                1,
                "{name}: Ctrl-D only at the end"
            );
            assert!(
                !read.contains(&0x14),
                "{name}: no Ctrl-T but the focus keys'"
            );
            let line = format!("keys: read {} bytes: {}", read.len(), escaped(&read));
            // A console line is at most 512 bytes before console breaks it.
            assert!(line.len() < 480, "{name}: {} bytes", line.len());
            let at = sc
                .steps
                .iter()
                .position(|s| matches!(s, Step::Expect(t) if t.starts_with("keys: read ")))
                .unwrap_or_else(|| panic!("{name}: no keys: read line"));
            assert_eq!(
                sc.steps[at..at + 2],
                [Step::Expect(line), Step::Expect(stats.into())],
                "{name}: the read line, then the driver's Stats"
            );
            assert_eq!(
                sc.steps[at - 1],
                Step::Keys(vec![Chord::parse("ctrl-d").unwrap()]),
                "{name}: Ctrl-D right above the read line"
            );
            // The driver typed every byte the keymap gave, the focus keys'
            // included, before TEST PASS.
            let typed = Step::Expect(format!(", {} bytes typed,", read.len() + 2));
            let pass = Step::Expect("TEST PASS".into());
            let end = sc.steps.iter().position(|s| *s == pass).unwrap();
            assert!(
                sc.steps[at + 2..end].contains(&typed),
                "{name}: no {typed:?}"
            );
        }
        // QEMU's ps2 drops no mouse byte and meets no unknown code; Pause
        // gives nothing and counts as none.
        let rest: Vec<&Step> = qemu
            .steps
            .iter()
            .skip_while(|s| **s != Step::Expect("ps2: stats:".into()))
            .collect();
        for t in [", 0 mouse bytes dropped,", ", 0 unknown codes", "TEST PASS"] {
            assert!(rest.contains(&&Step::Expect(t.into())), "keys: no {t:?}");
        }

        // The keys cover the design's list ("Scenarios" under M12).
        let used: Vec<String> = typed_by_step(&qemu).into_iter().map(|(s, _)| s).collect();
        let used = used.join(" ");
        let chords: Vec<&str> = used.split(' ').collect();
        for want in [
            "shift-a",
            "caps_lock",
            "1",
            "shift-1",
            "minus",
            "shift-minus",
            "bracket_left",
            "shift-bracket_left",
            "ctrl-a",
            "ctrl-bracket_left",
            "ctrl-spc",
            "alt-x",
            "tab",
            "shift-tab",
            "backspace",
            "esc",
            "ret",
            "up",
            "down",
            "left",
            "right",
            "home",
            "end",
            "insert",
            "delete",
            "pgup",
            "pgdn",
            "f1",
            "f5",
            "f12",
            "num_lock",
            "kp_7",
            "kp_decimal",
            "kp_enter",
            "pause",
        ] {
            assert!(chords.contains(&want), "keys types no {want:?}");
        }
        // Num Lock goes off and comes back on, the keypad typed both ways;
        // Caps Lock goes on and off.
        assert_eq!(chords.iter().filter(|c| **c == "num_lock").count(), 2);
        assert_eq!(chords.iter().filter(|c| **c == "caps_lock").count(), 2);
    }

    /// `tui-keys` is `tui` with each `send:` a `keys:` that types the same
    /// bytes, and the screendumps, the expects but the keyboard's and
    /// uart's, and the pinned 1280x800 the same; the Hyper-V M12 tui runs
    /// type the same keys.
    #[test]
    fn tui_keys_types_what_tui_sends() {
        let tui = load("tests/qemu", "tui", Platform::Qemu);
        let keys = load("tests/qemu", "tui-keys", Platform::Qemu);
        assert_eq!(
            (&keys.cmdline, &keys.qemu_args, keys.exit, &keys.forbid),
            (&tui.cmdline, &tui.qemu_args, tui.exit, &tui.forbid)
        );
        assert!(!keys.steps.iter().any(|s| matches!(s, Step::Send(_))));
        let sends: Vec<Vec<u8>> = tui
            .steps
            .iter()
            .filter_map(|s| match s {
                Step::Send(b) => Some(b.clone()),
                _ => None,
            })
            .collect();
        let typed: Vec<Vec<u8>> = typed_by_step(&keys).into_iter().map(|(_, b)| b).collect();
        assert_eq!(typed, sends, "tui-keys' keys type tui's sends");
        // The rest is tui's, each keys: where its send: was, with ps2's
        // priority and the Stats lines that show the keys came through it
        // and nothing over COM1.
        let added = [
            Step::Expect("; ps2 140, 140".into()),
            Step::Expect("uart: stats:".into()),
            Step::Expect(", 0 bytes received".into()),
            Step::Expect("ps2: stats:".into()),
        ];
        let mut typed = typed.into_iter();
        let as_tui: Vec<Step> = keys
            .steps
            .iter()
            .filter(|s| !added.contains(s))
            .map(|s| match s {
                Step::Keys(_) => Step::Send(typed.next().unwrap()),
                s => s.clone(),
            })
            .collect();
        assert_eq!(as_tui, tui.steps);
        let found: Vec<&Step> = keys.steps.iter().filter(|s| added.contains(s)).collect();
        assert_eq!(
            found,
            added.iter().collect::<Vec<_>>(),
            "each added once, in order"
        );

        for name in ["m12-tui", "m12-tui-1280"] {
            let sc = load("tools/hyperv", name, Platform::HyperV);
            let keys_of = |sc: &Scenario| -> Vec<Step> {
                sc.steps
                    .iter()
                    .filter(|s| matches!(s, Step::Keys(_) | Step::Type(_) | Step::Send(_)))
                    .cloned()
                    .collect()
            };
            assert_eq!(keys_of(&sc), keys_of(&keys), "{name} types tui-keys' keys");
        }
    }
}
