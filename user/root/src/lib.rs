//! The root task's logic that needs no kernel: the verdicts of its tests,
//! the plan of a server's address space and, from M9, `test=release`'s
//! flood and the network servers' setup decisions, and from M12 the
//! keyboard and video servers' and the `video=` word, built for the host as
//! well, where `cargo test -p root --lib` runs them. The program itself is
//! `main.rs`.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod check;
pub mod devices;
pub mod flood;
pub mod fuzz;
pub mod network;
pub mod process;
pub mod video;
