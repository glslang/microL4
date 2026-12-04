//! Kernel debug output on COM1, in a kernel built with `debug` only.
//!
//! Kernel code runs with interrupts off except in the idle loop, which
//! prints nothing. From M11 every core prints, and each line goes out under
//! the serial writer's print lock, so lines from two cores never
//! interleave; a panic waits for the lock at most 10 ms, then prints
//! anyway, since a core stopped by NMI may hold it.
//!
//! Without `debug`, COM1 belongs to the `uart` server and the kernel has
//! no writer: `kprintln!` expands to `if false { let _ = format_args!(..); }`,
//! which type-checks its arguments, so every `cfg` compiles both ways, and
//! emits no code (ADR 0021).

#[cfg(feature = "debug")]
macro_rules! kprintln {
    () => { $crate::debug::print(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::debug::print(format_args!("{}\n", format_args!($($arg)*))) };
}

#[cfg(not(feature = "debug"))]
macro_rules! kprintln {
    () => { () };
    ($($arg:tt)*) => {
        if false {
            let _ = format_args!($($arg)*);
        }
    };
}

#[cfg(feature = "debug")]
pub fn print(args: core::fmt::Arguments<'_>) {
    crate::arch::serial::print(args);
}
