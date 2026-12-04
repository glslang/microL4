//! `no_std` logic shared by the loader and the kernel.
//!
//! Everything here is plain, safe Rust with no hardware access, so it also
//! builds for the host and runs under `cargo test` and Miri. It holds the boot
//! handoff ABI, the ELF parser and the command-line parser (M0), the
//! capability core (M2): capabilities and slots, the derivation list, capability
//! addressing, the slot operations and untyped retype; from M3 the CPU
//! feature check and the kernel device window; from M7 interrupts
//! ([`irq`]) and I/O ports ([`ioport`]); and from M11 the multi-core pieces
//! ([`smp`], [`trampoline`]).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

#[cfg(any(test, feature = "testing"))]
extern crate alloc;

pub mod abi;
pub mod acpi;
pub mod apic;
pub mod boot;
pub mod bootinfo;
pub mod calibration;
pub mod cap;
pub mod cdt;
pub mod cmdline;
pub mod cnode;
pub mod cpu;
pub mod cspace;
pub mod elf;
pub mod entry;
pub mod error;
pub mod fpu;
pub mod handoff;
pub mod hpet;
pub mod hyperv;
pub mod invoke;
pub mod ioport;
pub mod ipc;
pub mod irq;
pub mod kernel;
pub mod objmem;
pub mod regs;
pub mod sched;
pub mod slot;
pub mod smp;
pub mod syscall;
pub mod tcb;
pub mod timer;
pub mod trampoline;
pub mod trap;
pub mod untyped;
pub mod vspace;
pub mod window;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod review_tests;
