//! The keymap's host tests: every make code against the design's table,
//! the modifiers and locks, the prefixes, and random streams.

use std::vec::Vec;

use proptest::prelude::*;

use super::*;

fn typed(k: &mut Keymap, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in bytes {
        let o = k.feed(b);
        assert!(o.as_bytes().len() <= MAX_OUT);
        out.extend_from_slice(o.as_bytes());
    }
    out
}

/// A key pressed and released, with `E0` for an extended one.
fn key(code: u8, extended: bool) -> Vec<u8> {
    let mut v = Vec::new();
    if extended {
        v.push(0xE0);
    }
    v.push(code);
    if extended {
        v.push(0xE0);
    }
    v.push(code | 0x80);
    v
}

/// `key` with modifier keys held around it, pressed in order and released
/// in reverse.
fn chord(mods: &[(u8, bool)], code: u8, extended: bool) -> Vec<u8> {
    let mut v = Vec::new();
    for &(m, e) in mods {
        if e {
            v.push(0xE0);
        }
        v.push(m);
    }
    v.extend(key(code, extended));
    for &(m, e) in mods.iter().rev() {
        if e {
            v.push(0xE0);
        }
        v.push(m | 0x80);
    }
    v
}

const LSHIFT: (u8, bool) = (0x2A, false);
const RSHIFT: (u8, bool) = (0x36, false);
const LCTRL: (u8, bool) = (0x1D, false);
const RCTRL: (u8, bool) = (0x1D, true);
const LALT: (u8, bool) = (0x38, false);
const RALT: (u8, bool) = (0x38, true);

fn press(code: u8, extended: bool) -> Vec<u8> {
    typed(&mut Keymap::new(), &key(code, extended))
}

/// The design's table, a make code at a time, no modifier held, Num Lock
/// on, Caps Lock off: (code, extended, bytes).
const TABLE: &[(u8, bool, &[u8])] = &[
    (0x01, false, b"\x1b"),
    (0x02, false, b"1"),
    (0x03, false, b"2"),
    (0x04, false, b"3"),
    (0x05, false, b"4"),
    (0x06, false, b"5"),
    (0x07, false, b"6"),
    (0x08, false, b"7"),
    (0x09, false, b"8"),
    (0x0A, false, b"9"),
    (0x0B, false, b"0"),
    (0x0C, false, b"-"),
    (0x0D, false, b"="),
    (0x0E, false, b"\x7f"),
    (0x0F, false, b"\t"),
    (0x10, false, b"q"),
    (0x11, false, b"w"),
    (0x12, false, b"e"),
    (0x13, false, b"r"),
    (0x14, false, b"t"),
    (0x15, false, b"y"),
    (0x16, false, b"u"),
    (0x17, false, b"i"),
    (0x18, false, b"o"),
    (0x19, false, b"p"),
    (0x1A, false, b"["),
    (0x1B, false, b"]"),
    (0x1C, false, b"\r"),
    (0x1D, false, b""),
    (0x1E, false, b"a"),
    (0x1F, false, b"s"),
    (0x20, false, b"d"),
    (0x21, false, b"f"),
    (0x22, false, b"g"),
    (0x23, false, b"h"),
    (0x24, false, b"j"),
    (0x25, false, b"k"),
    (0x26, false, b"l"),
    (0x27, false, b";"),
    (0x28, false, b"'"),
    (0x29, false, b"`"),
    (0x2A, false, b""),
    (0x2B, false, b"\\"),
    (0x2C, false, b"z"),
    (0x2D, false, b"x"),
    (0x2E, false, b"c"),
    (0x2F, false, b"v"),
    (0x30, false, b"b"),
    (0x31, false, b"n"),
    (0x32, false, b"m"),
    (0x33, false, b","),
    (0x34, false, b"."),
    (0x35, false, b"/"),
    (0x36, false, b""),
    (0x37, false, b"*"),
    (0x38, false, b""),
    (0x39, false, b" "),
    (0x3A, false, b""),
    (0x3B, false, b"\x1bOP"),
    (0x3C, false, b"\x1bOQ"),
    (0x3D, false, b"\x1bOR"),
    (0x3E, false, b"\x1bOS"),
    (0x3F, false, b"\x1b[15~"),
    (0x40, false, b"\x1b[17~"),
    (0x41, false, b"\x1b[18~"),
    (0x42, false, b"\x1b[19~"),
    (0x43, false, b"\x1b[20~"),
    (0x44, false, b"\x1b[21~"),
    (0x45, false, b""),
    (0x46, false, b""),
    (0x47, false, b"7"),
    (0x48, false, b"8"),
    (0x49, false, b"9"),
    (0x4A, false, b"-"),
    (0x4B, false, b"4"),
    (0x4C, false, b"5"),
    (0x4D, false, b"6"),
    (0x4E, false, b"+"),
    (0x4F, false, b"1"),
    (0x50, false, b"2"),
    (0x51, false, b"3"),
    (0x52, false, b"0"),
    (0x53, false, b"."),
    (0x57, false, b"\x1b[23~"),
    (0x58, false, b"\x1b[24~"),
    (0x1C, true, b"\r"),
    (0x1D, true, b""),
    (0x35, true, b"/"),
    (0x37, true, b""),
    (0x38, true, b""),
    (0x47, true, b"\x1b[H"),
    (0x48, true, b"\x1b[A"),
    (0x49, true, b"\x1b[5~"),
    (0x4B, true, b"\x1b[D"),
    (0x4D, true, b"\x1b[C"),
    (0x4F, true, b"\x1b[F"),
    (0x50, true, b"\x1b[B"),
    (0x51, true, b"\x1b[6~"),
    (0x52, true, b"\x1b[2~"),
    (0x53, true, b"\x1b[3~"),
    (0x5B, true, b""),
    (0x5C, true, b""),
    (0x5D, true, b""),
];

#[test]
fn every_make_code_gives_the_tables_bytes() {
    for &(code, extended, want) in TABLE {
        assert_eq!(
            press(code, extended),
            want,
            "code {code:#04x}, extended {extended}"
        );
    }
}

#[test]
fn every_other_make_code_gives_nothing_and_is_counted() {
    for extended in [false, true] {
        for code in 0..0x80u8 {
            if TABLE.iter().any(|&(c, e, _)| c == code && e == extended)
                || (extended && matches!(code, 0x2A | 0x36))
            {
                continue;
            }
            let mut k = Keymap::new();
            assert_eq!(
                typed(&mut k, &key(code, extended)),
                b"",
                "code {code:#04x}, extended {extended}"
            );
            assert_eq!(k.unknown(), 1, "code {code:#04x}, extended {extended}");
        }
    }
}

#[test]
fn known_codes_are_not_counted() {
    for &(code, extended, _) in TABLE {
        let mut k = Keymap::new();
        typed(&mut k, &key(code, extended));
        assert_eq!(k.unknown(), 0, "code {code:#04x}, extended {extended}");
    }
}

#[test]
fn shift_gives_the_shifted_characters() {
    let shifted = b"!@#$%^&*()_+";
    for (i, &c) in shifted.iter().enumerate() {
        for s in [LSHIFT, RSHIFT] {
            assert_eq!(
                typed(&mut Keymap::new(), &chord(&[s], 0x02 + i as u8, false)),
                [c]
            );
        }
    }
    for (code, c) in [
        (0x10, b'Q'),
        (0x1A, b'{'),
        (0x1B, b'}'),
        (0x1E, b'A'),
        (0x27, b':'),
        (0x28, b'"'),
        (0x29, b'~'),
        (0x2B, b'|'),
        (0x2C, b'Z'),
        (0x33, b'<'),
        (0x34, b'>'),
        (0x35, b'?'),
        (0x39, b' '),
    ] {
        assert_eq!(
            typed(&mut Keymap::new(), &chord(&[LSHIFT], code, false)),
            [c]
        );
    }
}

#[test]
fn caps_lock_shifts_letters_alone_and_shift_undoes_it() {
    let mut k = Keymap::new();
    typed(&mut k, &key(0x3A, false));
    assert!(k.caps_lock());
    assert_eq!(typed(&mut k, &key(0x1E, false)), b"A");
    assert_eq!(typed(&mut k, &key(0x02, false)), b"1");
    assert_eq!(typed(&mut k, &key(0x1A, false)), b"[");
    assert_eq!(typed(&mut k, &chord(&[LSHIFT], 0x1E, false)), b"a");
    assert_eq!(typed(&mut k, &chord(&[LSHIFT], 0x02, false)), b"!");
    // Its break changes nothing; its next make turns it off.
    typed(&mut k, &key(0x3A, false));
    assert!(!k.caps_lock());
    assert_eq!(typed(&mut k, &key(0x1E, false)), b"a");
}

#[test]
fn ctrl_gives_control_bytes() {
    for c in 0..26u8 {
        let code = printing_code(b'a' + c);
        for ctrl in [LCTRL, RCTRL] {
            assert_eq!(
                typed(&mut Keymap::new(), &chord(&[ctrl], code, false)),
                [c + 1]
            );
            assert_eq!(
                typed(&mut Keymap::new(), &chord(&[ctrl, LSHIFT], code, false)),
                [c + 1]
            );
        }
    }
    for (normal, want) in [
        (b' ', 0x00),
        (b'2', 0x00),
        (b'[', 0x1B),
        (b'\\', 0x1C),
        (b']', 0x1D),
        (b'6', 0x1E),
        (b'-', 0x1F),
        (b'/', 0x1F),
        (b'1', b'1'),
        (b'=', b'='),
        (b';', b';'),
    ] {
        assert_eq!(
            typed(
                &mut Keymap::new(),
                &chord(&[LCTRL], printing_code(normal), false)
            ),
            [want],
            "Ctrl-{}",
            normal as char
        );
    }
    // Ctrl-Shift-2 is Ctrl-@: NUL too.
    assert_eq!(
        typed(&mut Keymap::new(), &chord(&[LCTRL, LSHIFT], 0x03, false)),
        [0]
    );
    // Other keys ignore Ctrl.
    assert_eq!(
        typed(&mut Keymap::new(), &chord(&[LCTRL], 0x1C, false)),
        b"\r"
    );
    assert_eq!(
        typed(&mut Keymap::new(), &chord(&[LCTRL], 0x48, true)),
        b"\x1b[A"
    );
    // The keypad's 2 is not the main row's.
    assert_eq!(
        typed(&mut Keymap::new(), &chord(&[LCTRL], 0x50, false)),
        b"2"
    );
}

#[test]
fn ctrl_t_is_consoles_focus_key() {
    assert_eq!(
        typed(&mut Keymap::new(), &chord(&[LCTRL], 0x14, false)),
        [0x14]
    );
}

#[test]
fn alt_puts_esc_before_one_byte_and_leaves_sequences_alone() {
    for alt in [LALT, RALT] {
        assert_eq!(
            typed(&mut Keymap::new(), &chord(&[alt], 0x2D, false)),
            b"\x1bx"
        );
        assert_eq!(
            typed(&mut Keymap::new(), &chord(&[alt, LCTRL], 0x2D, false)),
            b"\x1b\x18"
        );
        assert_eq!(
            typed(&mut Keymap::new(), &chord(&[alt], 0x1C, false)),
            b"\x1b\r"
        );
        assert_eq!(
            typed(&mut Keymap::new(), &chord(&[alt], 0x48, true)),
            b"\x1b[A"
        );
        assert_eq!(
            typed(&mut Keymap::new(), &chord(&[alt], 0x3B, false)),
            b"\x1bOP"
        );
    }
}

#[test]
fn shift_tab_is_a_back_tab() {
    assert_eq!(
        typed(&mut Keymap::new(), &chord(&[LSHIFT], 0x0F, false)),
        b"\x1b[Z"
    );
    assert_eq!(
        typed(&mut Keymap::new(), &chord(&[RSHIFT], 0x0F, false)),
        b"\x1b[Z"
    );
}

/// A held lock key repeats its make, as the keyboard's typematic repeat
/// does; only the first make toggles, and the next press after its break
/// toggles again (the spec check's finding 10).
#[test]
fn a_held_lock_key_toggles_once() {
    let mut k = Keymap::new();
    for _ in 0..5 {
        assert!(k.feed(0x3A).is_empty());
    }
    assert!(k.caps_lock());
    k.feed(0xBA);
    assert!(k.caps_lock());
    k.feed(0x3A);
    k.feed(0x3A);
    k.feed(0xBA);
    assert!(!k.caps_lock());
    for _ in 0..4 {
        k.feed(0x45);
    }
    assert!(!k.num_lock());
    k.feed(0xC5);
    k.feed(0x45);
    assert!(k.num_lock());
    k.feed(0xC5);
    // Caps Lock held across Num Lock's press: each keeps its own state.
    k.feed(0x3A);
    k.feed(0x45);
    k.feed(0x3A);
    k.feed(0xC5);
    assert!(k.caps_lock() && !k.num_lock());
}

#[test]
fn num_lock_off_makes_the_keypad_navigate() {
    let mut k = Keymap::new();
    assert!(k.num_lock());
    typed(&mut k, &key(0x45, false));
    assert!(!k.num_lock());
    for (code, want) in [
        (0x47, &b"\x1b[H"[..]),
        (0x48, b"\x1b[A"),
        (0x49, b"\x1b[5~"),
        (0x4A, b"-"),
        (0x4B, b"\x1b[D"),
        (0x4C, b""),
        (0x4D, b"\x1b[C"),
        (0x4E, b"+"),
        (0x4F, b"\x1b[F"),
        (0x50, b"\x1b[B"),
        (0x51, b"\x1b[6~"),
        (0x52, b"\x1b[2~"),
        (0x53, b"\x1b[3~"),
        (0x37, b"*"),
    ] {
        assert_eq!(typed(&mut k, &key(code, false)), want, "code {code:#04x}");
    }
    // Keypad Enter and / are unchanged.
    assert_eq!(typed(&mut k, &key(0x1C, true)), b"\r");
    assert_eq!(typed(&mut k, &key(0x35, true)), b"/");
    assert_eq!(k.unknown(), 0);
    typed(&mut k, &key(0x45, false));
    assert_eq!(typed(&mut k, &key(0x48, false)), b"8");
}

#[test]
fn a_make_repeated_without_a_break_types_again() {
    let mut k = Keymap::new();
    assert_eq!(typed(&mut k, &[0x1E, 0x1E, 0x1E, 0x9E]), b"aaa");
    assert_eq!(
        typed(&mut k, &[0xE0, 0x48, 0xE0, 0x48, 0xE0, 0xC8]),
        b"\x1b[A\x1b[A"
    );
}

#[test]
fn breaks_give_nothing() {
    let mut k = Keymap::new();
    // Not 0x60 or 0x61, whose breaks are the prefixes E0 and E1.
    for code in (0..0x80u8).filter(|c| !matches!(c, 0x60 | 0x61)) {
        assert_eq!(typed(&mut k, &[code | 0x80]), b"");
        assert_eq!(typed(&mut k, &[0xE0, code | 0x80]), b"");
    }
    assert_eq!(k.unknown(), 0);
}

#[test]
fn pause_gives_nothing_and_swallows_two_bytes() {
    let mut k = Keymap::new();
    assert_eq!(typed(&mut k, &[0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5]), b"");
    assert!(!k.held(Modifier::LeftCtrl));
    assert!(k.num_lock(), "Pause's 0x45 is not Num Lock");
    assert_eq!(k.unknown(), 0);
    assert_eq!(typed(&mut k, &key(0x1E, false)), b"a");
}

#[test]
fn the_fake_shifts_change_nothing() {
    let mut k = Keymap::new();
    // Print Screen with its fake shift, and an arrow with Num Lock's.
    assert_eq!(
        typed(
            &mut k,
            &[
                0xE0, 0x2A, 0xE0, 0x37, 0xE0, 0xB7, 0xE0, 0xAA, 0xE0, 0x2A, 0xE0, 0x48, 0xE0, 0xC8,
                0xE0, 0xAA
            ]
        ),
        b"\x1b[A"
    );
    assert!(!k.held(Modifier::LeftShift));
    // A real shift held stays held through a fake shift's break.
    typed(&mut k, &[0x2A, 0xE0, 0xAA]);
    assert!(k.held(Modifier::LeftShift));
    assert_eq!(typed(&mut k, &key(0x1E, false)), b"A");
    assert_eq!(k.unknown(), 0);
}

#[test]
fn a_second_prefix_replaces_the_first() {
    let mut k = Keymap::new();
    assert_eq!(typed(&mut k, &[0xE0, 0xE0, 0x48]), b"\x1b[A");
    assert_eq!(typed(&mut k, &[0xE0, 0xE1, 0x1D, 0x45, 0x1E]), b"a");
}

#[test]
fn each_modifier_is_held_from_its_make_to_its_break() {
    let mods = [
        (LSHIFT, Modifier::LeftShift),
        (RSHIFT, Modifier::RightShift),
        (LCTRL, Modifier::LeftCtrl),
        (RCTRL, Modifier::RightCtrl),
        (LALT, Modifier::LeftAlt),
        (RALT, Modifier::RightAlt),
    ];
    for &((code, e), m) in &mods {
        let mut k = Keymap::new();
        let prefix: &[u8] = if e { &[0xE0] } else { &[] };
        typed(&mut k, prefix);
        typed(&mut k, &[code]);
        assert!(k.held(m));
        for &(_, other) in &mods {
            assert_eq!(k.held(other), other == m);
        }
        typed(&mut k, prefix);
        typed(&mut k, &[code | 0x80]);
        assert!(!k.held(m));
    }
    // The left and right keys of one modifier are separate.
    let mut k = Keymap::new();
    typed(&mut k, &[0x1D, 0xE0, 0x1D, 0x9D]);
    assert!(k.held(Modifier::RightCtrl) && !k.held(Modifier::LeftCtrl));
    assert_eq!(typed(&mut k, &key(0x1E, false)), [0x01]);
    typed(&mut k, &[0xE0, 0x9D]);
    assert_eq!(typed(&mut k, &key(0x1E, false)), b"a");
}

/// The make code of the printing key whose unshifted character is `c`.
fn printing_code(c: u8) -> u8 {
    (0..0x80)
        .find(|&code| printing(code).is_some_and(|(n, _)| n == c))
        .unwrap_or_else(|| panic!("no key types {:?}", c as char))
}

proptest! {
    #[test]
    fn no_stream_panics_and_no_byte_gives_more_than_five(stream in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut k = Keymap::new();
        for b in stream {
            prop_assert!(k.feed(b).as_bytes().len() <= MAX_OUT);
        }
    }

    #[test]
    fn modifiers_follow_their_last_make_or_break(
        events in proptest::collection::vec((0usize..6, any::<bool>()), 0..64),
    ) {
        let mods = [
            (0x2A, false, Modifier::LeftShift),
            (0x36, false, Modifier::RightShift),
            (0x1D, false, Modifier::LeftCtrl),
            (0x1D, true, Modifier::RightCtrl),
            (0x38, false, Modifier::LeftAlt),
            (0x38, true, Modifier::RightAlt),
        ];
        let mut k = Keymap::new();
        let mut model = [false; 6];
        for (i, make) in events {
            let (code, e, _) = mods[i];
            if e {
                prop_assert!(k.feed(0xE0).is_empty());
            }
            let b = if make { code } else { code | 0x80 };
            prop_assert!(k.feed(b).is_empty());
            model[i] = make;
            for (j, &(_, _, m)) in mods.iter().enumerate() {
                prop_assert_eq!(k.held(m), model[j]);
            }
        }
    }
}
