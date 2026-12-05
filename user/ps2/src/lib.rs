//! `ps2`: the keyboard of QEMU's q35 i8042 (`docs/design.md`, "`ps2`"
//! under "Keyboard and video (M12)").
//!
//! Root starts `ps2` on QEMU alone, Hyper-V Generation 2 having no i8042,
//! with IOPorts `0x60` and `0x64` and IRQ 1's handler bound to its
//! notification NP. [`Controller::start`] sets the controller up: both
//! ports off, the output buffer emptied, the configuration byte with the
//! keyboard's interrupt and translation to set 1 on and the mouse off, the
//! keyboard port on, then scanning on. [`Controller::on_interrupt`] runs
//! for each signal: `Ack` first, uart's rule for an edge pin (ADR 0028),
//! then every byte the output buffer holds, through `keymap`, to console
//! in one `Type`. The i8042's commands and status bits are the
//! long-documented IBM PC/AT interface.
//!
//! Everything that decides is here, generic over [`Ports`] (the two I/O
//! ports), [`Irq`] (the handler's `Ack`) and [`Typist`] (console's
//! `Type`), and host-tested against a model controller and keyboard;
//! [`run`], the server loop, exists only on the user target.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

#[cfg(target_os = "none")]
mod run;
#[cfg(test)]
mod tests;

use core::fmt;

use keymap::Keymap;
pub use libsys::console::{Keys, TYPE_MAX, Typist};
use libsys::proto::{Ps2Stats, Refusal, label};
#[cfg(target_os = "none")]
pub use run::run;

/// ps2's CSpace: a 16-slot CNode with guard 0 of size 60, so `CPtr` `n` is
/// slot `n` (`docs/design.md`, "Capabilities" under "Keyboard and video
/// (M12)").
pub mod slot {
    /// Slots in ps2's CNode, and its radix and guard.
    pub const RADIX: u64 = 4;
    pub const GUARD_BITS: u64 = 64 - RADIX;
    /// Its own CNode.
    pub const CNODE: u64 = 1;
    /// Endpoint PS, ps2's requests, with Read: root's `Stats`.
    pub const ENDPOINT: u64 = 2;
    /// IOPort `0x60`, the data port, alone.
    pub const DATA: u64 = 3;
    /// IOPort `0x64`, the status and command port, alone.
    pub const STATUS: u64 = 4;
    /// The IRQHandler of ISA IRQ 1, bound to notification NP with `IRQ`.
    pub const IRQ: u64 = 5;
    /// Endpoint F, ps2's fault endpoint, badge `PS2` (10).
    pub const FAULT: u64 = 6;
    /// Endpoint C, console's, badge 7: ps2's `Type`.
    pub const CONSOLE: u64 = 7;
}

/// The data port: bytes from the keyboard, the configuration byte, and
/// bytes to the keyboard.
pub const DATA: u16 = 0x60;
/// The status port to read, the command port to write.
pub const STATUS: u16 = 0x64;

/// Status bits.
pub mod status {
    /// The output buffer holds a byte for port `0x60`.
    pub const OUTPUT_FULL: u8 = 1 << 0;
    /// The controller has not yet taken the last byte written.
    pub const INPUT_FULL: u8 = 1 << 1;
    /// The byte in the output buffer is from the mouse port.
    pub const MOUSE: u8 = 1 << 5;
}

/// The controller's commands, written to port `0x64`.
pub mod command {
    pub const READ_CONFIG: u8 = 0x20;
    pub const WRITE_CONFIG: u8 = 0x60;
    pub const DISABLE_MOUSE: u8 = 0xA7;
    pub const DISABLE_KEYBOARD: u8 = 0xAD;
    pub const ENABLE_KEYBOARD: u8 = 0xAE;
}

/// The configuration byte's bits.
pub mod config {
    /// The keyboard port's interrupt, IRQ 1.
    pub const KEYBOARD_IRQ: u8 = 1 << 0;
    /// The mouse port's interrupt, IRQ 12.
    pub const MOUSE_IRQ: u8 = 1 << 1;
    /// The keyboard port's clock disabled.
    pub const KEYBOARD_OFF: u8 = 1 << 4;
    /// The mouse port's clock disabled.
    pub const MOUSE_OFF: u8 = 1 << 5;
    /// The keyboard's set-2 codes translated to set 1.
    pub const TRANSLATE: u8 = 1 << 6;

    /// The byte ps2 writes for the one it read: the keyboard's interrupt,
    /// translation and the mouse's disabled clock on; the mouse's
    /// interrupt and the keyboard's disabled clock off; the other bits as
    /// they were.
    pub const fn set(read: u8) -> u8 {
        (read | KEYBOARD_IRQ | TRANSLATE | MOUSE_OFF) & !(MOUSE_IRQ | KEYBOARD_OFF)
    }
}

/// The keyboard's command that turns scanning on, and its acknowledgement.
pub const ENABLE_SCANNING: u8 = 0xF4;
pub const ACK: u8 = 0xFA;

/// The keyboard's other answers to a command: resend, and its two
/// failures. Any other byte before the `0xFA` is a key.
pub const NOT_ACKS: [u8; 3] = [0xFE, 0xFC, 0xFD];

/// The most key bytes set-up drops while it waits for the `0xFA`: keys
/// pressed once the keyboard port was enabled (the firmware left scanning
/// on), which come before the keyboard's answer.
pub const KEYS_BEFORE_ACK: u32 = 256;

/// The most status reads one wait makes before set-up fails.
pub const POLLS: u32 = 100_000;

/// The most bytes one signal reads. QEMU's queue holds 16; a byte after
/// these raised its own edge, so its signal comes.
pub const READS: u32 = 256;

/// The controller's two ports, through ps2's IOPort capabilities.
pub trait Ports {
    /// Port `0x64`, read: the status.
    fn status(&mut self) -> u8;
    /// Port `0x60`, read: the output buffer's byte.
    fn read_data(&mut self) -> u8;
    /// Port `0x64`, written: a command.
    fn command(&mut self, c: u8);
    /// Port `0x60`, written: a command's argument, or a byte for the
    /// keyboard.
    fn write_data(&mut self, b: u8);
}

/// IRQ 1's handler.
pub trait Irq {
    /// `IRQHandler_Ack`: the pin is open again.
    fn ack(&mut self);
}

/// A set-up step, for the line that names the one that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    DisableKeyboard,
    DisableMouse,
    Flush,
    ReadConfig,
    WriteConfig,
    EnableKeyboard,
    EnableScanning,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Step::DisableKeyboard => "disabling the keyboard port (0xAD)",
            Step::DisableMouse => "disabling the mouse port (0xA7)",
            Step::Flush => "emptying the output buffer",
            Step::ReadConfig => "reading the configuration byte (0x20)",
            Step::WriteConfig => "writing the configuration byte (0x60)",
            Step::EnableKeyboard => "enabling the keyboard port (0xAE)",
            Step::EnableScanning => "enabling scanning (0xF4)",
        })
    }
}

/// Why set-up failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    /// A wait passed [`POLLS`] status reads.
    Timeout(Step),
    /// The keyboard answered `0xF4` with this byte, not `0xFA`.
    NoAck(u8),
    /// More than [`KEYS_BEFORE_ACK`] bytes came before the `0xFA`.
    KeysBeforeAck,
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SetupError::Timeout(s) => {
                write!(
                    f,
                    "ps2: {s}: the controller did not answer in {POLLS} polls"
                )
            }
            SetupError::NoAck(b) => {
                write!(f, "ps2: the keyboard answered 0xF4 with {b:#04x}, not 0xFA")
            }
            SetupError::KeysBeforeAck => write!(
                f,
                "ps2: more than {KEYS_BEFORE_ACK} bytes came before the keyboard's 0xFA"
            ),
        }
    }
}

/// Waits for the input buffer to empty, so a byte may be written.
fn ready<P: Ports>(p: &mut P, step: Step) -> Result<(), SetupError> {
    for _ in 0..POLLS {
        if p.status() & status::INPUT_FULL == 0 {
            return Ok(());
        }
    }
    Err(SetupError::Timeout(step))
}

/// Waits for the output buffer to fill, then reads it.
fn read<P: Ports>(p: &mut P, step: Step) -> Result<u8, SetupError> {
    for _ in 0..POLLS {
        if p.status() & status::OUTPUT_FULL != 0 {
            return Ok(p.read_data());
        }
    }
    Err(SetupError::Timeout(step))
}

fn command<P: Ports>(p: &mut P, c: u8, step: Step) -> Result<(), SetupError> {
    ready(p, step)?;
    p.command(c);
    Ok(())
}

/// Sets the controller up (`docs/design.md`, "`ps2`", step 1), and
/// returns the configuration byte it read and the one it wrote. No
/// self-test (`0xAA`) runs, since some controllers reset the
/// configuration after it.
pub fn setup<P: Ports>(p: &mut P) -> Result<(u8, u8), SetupError> {
    command(p, command::DISABLE_KEYBOARD, Step::DisableKeyboard)?;
    command(p, command::DISABLE_MOUSE, Step::DisableMouse)?;
    let mut flushed = 0;
    while p.status() & status::OUTPUT_FULL != 0 {
        if flushed == POLLS {
            return Err(SetupError::Timeout(Step::Flush));
        }
        p.read_data();
        flushed += 1;
    }
    command(p, command::READ_CONFIG, Step::ReadConfig)?;
    let read_config = read(p, Step::ReadConfig)?;
    let written = config::set(read_config);
    command(p, command::WRITE_CONFIG, Step::WriteConfig)?;
    ready(p, Step::WriteConfig)?;
    p.write_data(written);
    command(p, command::ENABLE_KEYBOARD, Step::EnableKeyboard)?;
    ready(p, Step::EnableScanning)?;
    p.write_data(ENABLE_SCANNING);
    // A key typed since the port was enabled comes first: dropped, as a
    // key typed before set-up is. KEYS_BEFORE_ACK of them, and one more
    // read for the 0xFA.
    for _ in 0..=KEYS_BEFORE_ACK {
        match read(p, Step::EnableScanning)? {
            ACK => return Ok((read_config, written)),
            b if NOT_ACKS.contains(&b) => return Err(SetupError::NoAck(b)),
            _ => {}
        }
    }
    Err(SetupError::KeysBeforeAck)
}

/// The keyboard once set up: its keymap and counters.
pub struct Controller {
    keymap: Keymap,
    keys: Keys,
    stats: Ps2Stats,
}

impl Controller {
    /// Sets the controller up ([`setup`]), then `Ack`s and reads once, as
    /// uart's start does: an interrupt between root's `GetISA` and its
    /// binding of the handler signalled nothing and left the pin waiting
    /// for an `Ack`.
    pub fn start<D: Ports + Irq>(
        dev: &mut D,
        typist: &mut impl Typist,
    ) -> Result<Controller, SetupError> {
        setup(dev)?;
        let mut c = Controller {
            keymap: Keymap::new(),
            keys: Keys::new(),
            stats: Ps2Stats::default(),
        };
        c.service(dev, typist);
        Ok(c)
    }

    /// A signal on NP (`docs/design.md`, "`ps2`", step 2).
    pub fn on_interrupt<D: Ports + Irq>(&mut self, dev: &mut D, typist: &mut impl Typist) {
        self.stats.signals += 1;
        self.service(dev, typist);
    }

    /// `Ack`, then each byte while the status says the output buffer is
    /// full, at most [`READS`]: a mouse byte is dropped, every other one
    /// goes to `keymap`, and the bytes it gives go to `typist` in one
    /// `Type`.
    fn service<D: Ports + Irq>(&mut self, dev: &mut D, typist: &mut impl Typist) {
        dev.ack();
        for _ in 0..READS {
            let s = dev.status();
            if s & status::OUTPUT_FULL == 0 {
                break;
            }
            let b = dev.read_data();
            self.stats.bytes += 1;
            if s & status::MOUSE != 0 {
                self.stats.mouse += 1;
                continue;
            }
            let out = self.keymap.feed(b);
            self.keys.key(out.as_bytes(), typist);
        }
        self.keys.flush(typist);
    }

    /// The counters.
    pub fn stats(&self) -> Ps2Stats {
        Ps2Stats {
            typed: self.keys.bytes(),
            types: self.keys.types(),
            unknown_codes: self.keymap.unknown(),
            ..self.stats
        }
    }

    /// The keymap's state, for the tests.
    pub fn keymap(&self) -> &Keymap {
        &self.keymap
    }
}

/// A request on endpoint PS: only `Stats` (`0x1B0`), with no words, from
/// any badge.
pub fn request(label: u64, length: usize) -> Result<(), Refusal> {
    match (label, length) {
        (label::PS2_STATS, 0) => Ok(()),
        (label::PS2_STATS, _) => Err(Refusal::BadLength),
        _ => Err(Refusal::BadLabel),
    }
}
