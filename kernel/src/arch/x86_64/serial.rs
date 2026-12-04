//! A polled 16550 UART on COM1, for kernel debug output.
//!
//! COM1 is at the same I/O ports on QEMU's q35 and on Hyper-V Generation 2.
//! Hyper-V connects it to a named pipe on the host.
//!
//! Only a kernel built with `debug` has this module, and it is the only
//! file that names ports `0x3F8` to `0x3FF` (ADR 0021). Without `debug`,
//! COM1 belongs to the `uart` server, which reaches it through an IOPort
//! capability; `cargo xtask test` checks that kernel's disassembly for
//! UART code (`docs/design.md`, "A release kernel without UART code").
//!
//! From M11 every core prints: [`print`] takes a spin lock of its own
//! around each line, so lines from two cores never interleave, and
//! [`put_byte`] takes it around each byte (`docs/design.md`, "Panics and
//! the debug output").

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use super::io::{inb, outb};
use super::{cpu, smp};

const COM1: u16 = 0x3F8;
const DATA: u16 = COM1;
const IER: u16 = COM1 + 1;
const FCR: u16 = COM1 + 2;
const LCR: u16 = COM1 + 3;
const MCR: u16 = COM1 + 4;
const LSR: u16 = COM1 + 5;

const LCR_DLAB: u8 = 0x80;
const LCR_8N1: u8 = 0x03;
const LSR_THR_EMPTY: u8 = 0x20;
const LSR_TX_IDLE: u8 = 0x40;

/// Polls before giving up on one byte, so a missing or stuck UART cannot hang
/// the kernel. At 115200 baud a byte takes about 87 µs; this is far longer.
const MAX_SPINS: u32 = 100_000;

/// Sets COM1 to 115200 baud, 8N1, FIFOs on, interrupts off.
pub fn init() {
    // Let the loader's last bytes leave before the FIFO is reset.
    wait_for(LSR_TX_IDLE);
    // SAFETY: these are the standard 16550 registers at COM1, which both
    // supported platforms provide, and programming them has no effect on
    // memory.
    unsafe {
        outb(IER, 0x00);
        outb(LCR, LCR_DLAB);
        outb(DATA, 0x01); // divisor 1: 115200 baud
        outb(IER, 0x00); // divisor high byte
        outb(LCR, LCR_8N1);
        outb(FCR, 0xC7); // enable and clear FIFOs, 14-byte threshold
        outb(MCR, 0x03); // DTR and RTS; OUT2 stays off, so no IRQs
    }
}

/// Polls the line status register until `bit` is set, or gives up.
fn wait_for(bit: u8) {
    for _ in 0..MAX_SPINS {
        // SAFETY: reading the line status register has no side effects.
        if unsafe { inb(LSR) } & bit != 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

fn write_byte(b: u8) {
    wait_for(LSR_THR_EMPTY);
    // SAFETY: writing the transmit register only sends the byte.
    unsafe { outb(DATA, b) };
}

/// Writes one byte to COM1, `\n` as `\r\n`, under the print lock:
/// `DebugPutChar`, whose byte need not be UTF-8. Two threads' characters
/// can still interleave.
pub fn put_byte(b: u8) {
    let locked = lock();
    if b == b'\n' {
        write_byte(b'\r');
    }
    write_byte(b);
    unlock(locked);
}

/// Writes `args`, one line of kernel output, to COM1 under the print lock.
pub fn print(args: fmt::Arguments<'_>) {
    let locked = lock();
    // The writer never fails, so there is nothing to report.
    let _ = fmt::Write::write_fmt(&mut Writer, args);
    unlock(locked);
}

/// The print lock (M11).
static PRINTING: AtomicBool = AtomicBool::new(false);

/// How long a print waits for the lock once the run is ending, by the TSC:
/// a core stopped by NMI may hold it for good.
const PANIC_WAIT_US: u64 = 10_000;

/// Takes the print lock and returns true; once the run is ending
/// (`smp::stopping`), gives up after 10 ms and returns false, and the
/// caller prints anyway.
fn lock() -> bool {
    let start = cpu::rdtsc();
    loop {
        if PRINTING
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return true;
        }
        if smp::stopping() && cpu::rdtsc().wrapping_sub(start) >= smp::tsc_ticks(PANIC_WAIT_US) {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Releases the print lock if [`lock`] took it.
fn unlock(locked: bool) {
    if locked {
        PRINTING.store(false, Ordering::Release);
    }
}

/// Writes to COM1, turning `\n` into `\r\n`, with no lock: [`print`]'s.
struct Writer;

impl fmt::Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                write_byte(b'\r');
            }
            write_byte(b);
        }
        Ok(())
    }
}
