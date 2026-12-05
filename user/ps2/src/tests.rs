//! ps2's host tests, against a model i8042 and keyboard: set-up's
//! commands and configuration byte, its failures, the interrupt's `Ack`
//! before the reads, mouse bytes, one `Type` per signal, and random
//! scancode streams split across signals.

use std::collections::VecDeque;
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use keymap::Keymap;
use libsys::proto::{Ps2Stats, Refusal, label};
use proptest::prelude::*;

use crate::{
    ACK, Controller, ENABLE_SCANNING, Irq, KEYS_BEFORE_ACK, POLLS, Ports, READS, SetupError, Step,
    TYPE_MAX, Typist, command, config, request, setup, status,
};

/// What the model saw, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ev {
    Command(u8),
    Data(u8),
    Read(u8),
    Ack,
}

/// The i8042 and its keyboard, as the PC/AT documents them and QEMU
/// models them: one output buffer queue, the configuration byte, the two
/// ports' enables, and scanning.
struct Model {
    config: u8,
    out: VecDeque<(u8, bool)>,
    keyboard_port: bool,
    mouse_port: bool,
    scanning: bool,
    /// The next data byte is the configuration byte.
    writing_config: bool,
    /// Status reads that still say the input buffer is full.
    busy: u32,
    /// What each write leaves `busy` at.
    busy_after_write: u32,
    /// The input buffer never empties.
    stuck: bool,
    /// The controller ignores `0x20`.
    mute: bool,
    /// The keyboard's answer to `0xF4`.
    answer: u8,
    /// Set-1 bytes of keys pressed once the keyboard port is enabled,
    /// before the keyboard takes `0xF4`: the firmware left scanning on.
    typed_on_enable: Vec<u8>,
    log: Vec<Ev>,
    faults: Vec<String>,
}

impl Model {
    fn new(config: u8) -> Model {
        Model {
            config,
            out: VecDeque::new(),
            keyboard_port: true,
            mouse_port: true,
            scanning: false,
            writing_config: false,
            busy: 0,
            busy_after_write: 3,
            stuck: false,
            mute: false,
            answer: ACK,
            typed_on_enable: Vec::new(),
            log: Vec::new(),
            faults: Vec::new(),
        }
    }

    /// The keyboard sends set-1 bytes, as translation gives them, if it
    /// may.
    fn key(&mut self, bytes: &[u8]) {
        if self.scanning && self.keyboard_port && self.config & config::TRANSLATE != 0 {
            self.out.extend(bytes.iter().map(|&b| (b, false)));
        }
    }

    fn mouse(&mut self, b: u8) {
        self.out.push_back((b, true));
    }

    fn write(&mut self, what: &str) {
        if self.busy > 0 || self.stuck {
            self.faults
                .push(format!("{what} written while the input buffer was full"));
        }
        self.busy = self.busy_after_write;
    }

    fn commands(&self) -> Vec<u8> {
        self.log
            .iter()
            .filter_map(|e| match e {
                Ev::Command(c) => Some(*c),
                _ => None,
            })
            .collect()
    }
}

impl Ports for Model {
    fn status(&mut self) -> u8 {
        let mut s = 0;
        if self.busy > 0 || self.stuck {
            self.busy = self.busy.saturating_sub(1);
            s |= status::INPUT_FULL;
        }
        if let Some(&(_, mouse)) = self.out.front() {
            s |= status::OUTPUT_FULL;
            if mouse {
                s |= status::MOUSE;
            }
        }
        s
    }

    fn read_data(&mut self) -> u8 {
        match self.out.pop_front() {
            Some((b, _)) => {
                self.log.push(Ev::Read(b));
                b
            }
            None => {
                self.faults
                    .push(String::from("a read with the output buffer empty"));
                0
            }
        }
    }

    fn command(&mut self, c: u8) {
        self.write("a command");
        self.log.push(Ev::Command(c));
        match c {
            command::DISABLE_KEYBOARD => self.keyboard_port = false,
            command::DISABLE_MOUSE => self.mouse_port = false,
            command::ENABLE_KEYBOARD => {
                self.keyboard_port = true;
                let typed = core::mem::take(&mut self.typed_on_enable);
                self.out.extend(typed.into_iter().map(|b| (b, false)));
            }
            command::READ_CONFIG if !self.mute => self.out.push_back((self.config, false)),
            command::READ_CONFIG => {}
            command::WRITE_CONFIG => self.writing_config = true,
            c => self.faults.push(format!("command {c:#x}")),
        }
    }

    fn write_data(&mut self, b: u8) {
        self.write("a data byte");
        self.log.push(Ev::Data(b));
        if self.writing_config {
            self.writing_config = false;
            self.config = b;
        } else if b == ENABLE_SCANNING && self.keyboard_port {
            self.scanning = true;
            self.out.push_back((self.answer, false));
        } else {
            self.faults.push(format!("a byte {b:#x} for the keyboard"));
        }
    }
}

impl Irq for Model {
    fn ack(&mut self) {
        self.log.push(Ev::Ack);
    }
}

/// console's `Type`, recorded.
#[derive(Default)]
struct Typed(Vec<Vec<u8>>);

impl Typist for Typed {
    fn type_bytes(&mut self, bytes: &[u8]) {
        assert!(bytes.len() <= TYPE_MAX);
        self.0.push(bytes.to_vec());
    }
}

/// A controller set up on a model with bytes left over from the firmware.
fn started() -> (Controller, Model, Typed) {
    let mut m = Model::new(0x47);
    m.out.extend([(0x1E, false), (0x9E, false), (0x01, true)]);
    let mut t = Typed::default();
    let c = Controller::start(&mut m, &mut t).expect("set-up");
    assert!(m.faults.is_empty(), "{:?}", m.faults);
    m.log.clear();
    (c, m, t)
}

#[test]
fn the_configuration_byte_sets_the_designs_bits_and_keeps_the_rest() {
    for read in 0..=255u8 {
        let w = config::set(read);
        assert_eq!(
            w & 0b0111_0011,
            0b0110_0001,
            "{read:#x}: on 0, 5, 6; off 1, 4"
        );
        assert_eq!(
            w & 0b1000_1100,
            read & 0b1000_1100,
            "{read:#x}: 2, 3 and 7 kept"
        );
    }
}

#[test]
fn set_up_disables_flushes_configures_and_enables() {
    let mut m = Model::new(0x03 | config::MOUSE_IRQ | config::KEYBOARD_OFF);
    m.out.extend([(0xAA, false), (0x00, true)]);
    let r = setup(&mut m);
    assert!(m.faults.is_empty(), "{:?}", m.faults);
    let read = 0x03 | config::MOUSE_IRQ | config::KEYBOARD_OFF;
    assert_eq!(r, Ok((read, config::set(read))));
    assert_eq!(
        m.log,
        [
            Ev::Command(command::DISABLE_KEYBOARD),
            Ev::Command(command::DISABLE_MOUSE),
            Ev::Read(0xAA),
            Ev::Read(0x00),
            Ev::Command(command::READ_CONFIG),
            Ev::Read(read),
            Ev::Command(command::WRITE_CONFIG),
            Ev::Data(config::set(read)),
            Ev::Command(command::ENABLE_KEYBOARD),
            Ev::Data(ENABLE_SCANNING),
            Ev::Read(ACK),
        ]
    );
    assert_eq!(m.config, config::set(read));
    assert!(m.keyboard_port && !m.mouse_port && m.scanning);
    assert!(m.out.is_empty());
    assert!(!m.commands().contains(&0xAA), "no self-test");
}

#[test]
fn set_up_fails_naming_its_step() {
    let mut m = Model::new(0);
    m.stuck = true;
    assert_eq!(
        setup(&mut m),
        Err(SetupError::Timeout(Step::DisableKeyboard))
    );
    assert!(m.log.is_empty(), "nothing written to a full input buffer");

    let mut m = Model::new(0);
    m.mute = true;
    assert_eq!(setup(&mut m), Err(SetupError::Timeout(Step::ReadConfig)));

    let mut m = Model::new(0);
    m.answer = 0xFE;
    assert_eq!(setup(&mut m), Err(SetupError::NoAck(0xFE)));

    // Keys pressed once the port is enabled come before the 0xFA, and
    // are dropped; the keyboard's failure after them still stops set-up.
    let mut m = Model::new(0);
    m.typed_on_enable = vec![0x1E, 0x9E, 0xE0, 0x48, 0xE0, 0xC8];
    assert!(setup(&mut m).is_ok());
    assert!(m.out.is_empty(), "the keys and the 0xFA were read");
    let mut m = Model::new(0);
    m.typed_on_enable = vec![0x1E, 0x9E];
    m.answer = 0xFC;
    assert_eq!(setup(&mut m), Err(SetupError::NoAck(0xFC)));
    // As many as set-up drops, then the 0xFA; one more, and it fails.
    let mut m = Model::new(0);
    m.typed_on_enable = vec![0x1E; KEYS_BEFORE_ACK as usize];
    assert!(setup(&mut m).is_ok());
    let mut m = Model::new(0);
    m.typed_on_enable = vec![0x1E; KEYS_BEFORE_ACK as usize + 1];
    assert_eq!(setup(&mut m), Err(SetupError::KeysBeforeAck));

    // An output buffer that never empties.
    let mut m = Model::new(0);
    m.out.extend((0..POLLS + 1).map(|i| (i as u8, false)));
    assert_eq!(setup(&mut m), Err(SetupError::Timeout(Step::Flush)));

    let lines = [
        (
            SetupError::Timeout(Step::EnableScanning),
            "ps2: enabling scanning (0xF4): the controller did not answer in 100000 polls",
        ),
        (
            SetupError::NoAck(0xFE),
            "ps2: the keyboard answered 0xF4 with 0xfe, not 0xFA",
        ),
        (
            SetupError::KeysBeforeAck,
            "ps2: more than 256 bytes came before the keyboard's 0xFA",
        ),
    ];
    for (e, text) in lines {
        assert_eq!(format!("{e}"), text);
    }
}

#[test]
fn start_acks_and_reads_once_without_counting_a_signal() {
    let mut m = Model::new(0x47);
    let mut t = Typed::default();
    let c = Controller::start(&mut m, &mut t).expect("set-up");
    assert_eq!(m.log.last(), Some(&Ev::Ack));
    assert_eq!(c.stats(), Ps2Stats::default());
    assert!(t.0.is_empty());
}

#[test]
fn a_signal_acks_first_then_types_its_keys_in_one_type() {
    let (mut c, mut m, mut t) = started();
    // a, shift-b, Up: 1E 9E, 2A 30 B0 AA, E0 48 E0 C8.
    m.key(&[0x1E, 0x9E, 0x2A, 0x30, 0xB0, 0xAA, 0xE0, 0x48, 0xE0, 0xC8]);
    c.on_interrupt(&mut m, &mut t);
    assert_eq!(m.log[0], Ev::Ack, "Ack before any read: {:?}", m.log);
    assert_eq!(t.0, [b"aB\x1b[A".to_vec()]);
    assert!(m.faults.is_empty(), "{:?}", m.faults);
    assert_eq!(
        c.stats(),
        Ps2Stats {
            signals: 1,
            bytes: 10,
            mouse: 0,
            typed: 5,
            types: 1,
            unknown_codes: 0,
        }
    );
    // A signal with the buffer already empty types nothing.
    c.on_interrupt(&mut m, &mut t);
    assert_eq!(t.0.len(), 1);
    assert_eq!(c.stats().signals, 2);
}

#[test]
fn mouse_bytes_are_dropped_and_counted() {
    let (mut c, mut m, mut t) = started();
    m.key(&[0x1E]);
    m.mouse(0x08);
    m.mouse(0x1E);
    m.key(&[0x9E, 0x30]);
    c.on_interrupt(&mut m, &mut t);
    assert_eq!(t.0, [b"ab".to_vec()]);
    let s = c.stats();
    assert_eq!((s.bytes, s.mouse, s.typed), (5, 2, 2));
}

#[test]
fn a_signal_reads_at_most_its_limit() {
    let (mut c, mut m, mut t) = started();
    for _ in 0..300 {
        m.key(&[0x39]);
    }
    c.on_interrupt(&mut m, &mut t);
    assert_eq!(c.stats().bytes, u64::from(READS));
    assert_eq!(t.0.concat().len(), READS as usize);
    c.on_interrupt(&mut m, &mut t);
    assert_eq!(c.stats().bytes, 300);
    assert!(m.out.is_empty());
}

#[test]
fn only_stats_is_served() {
    assert_eq!(request(label::PS2_STATS, 0), Ok(()));
    assert_eq!(request(label::PS2_STATS, 2), Err(Refusal::BadLength));
    for l in [0, label::PS2_STATS + 1, label::HVKBD_STATS] {
        assert_eq!(request(l, 0), Err(Refusal::BadLabel));
    }
    assert_eq!(
        format!("{}", Ps2Stats::default()),
        "0 signals, 0 bytes read, 0 mouse bytes dropped, 0 bytes typed, 0 Type calls, 0 unknown codes"
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// However a scancode stream is split across signals, what reaches
    /// console is what `keymap` gives for the whole stream, each signal's
    /// in one `Type`.
    #[test]
    fn split_streams_type_what_keymap_gives(
        bytes in proptest::collection::vec(any::<u8>(), 0..400),
        cuts in proptest::collection::vec(0usize..400, 0..8),
    ) {
        let (mut c, mut m, mut t) = started();
        let mut cuts: Vec<usize> = cuts.into_iter().map(|x| x.min(bytes.len())).collect();
        cuts.push(0);
        cuts.push(bytes.len());
        cuts.sort_unstable();
        for w in cuts.windows(2) {
            m.key(&bytes[w[0]..w[1]]);
            let before = t.0.len();
            c.on_interrupt(&mut m, &mut t);
            prop_assert!(t.0.len() - before <= 1);
        }
        // Bytes past a signal's limit raise their own edges.
        while !m.out.is_empty() {
            c.on_interrupt(&mut m, &mut t);
        }
        let mut k = Keymap::new();
        let want: Vec<u8> = bytes.iter().flat_map(|&b| k.feed(b).as_bytes().to_vec()).collect();
        prop_assert_eq!(t.0.concat(), want);
        prop_assert_eq!(c.stats().unknown_codes, k.unknown());
        prop_assert!(m.faults.is_empty());
    }
}
