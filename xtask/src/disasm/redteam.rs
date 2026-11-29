//! M10 red team, brief 7, attack 9 (`docs/redteam/briefs/7-interrupts-ports-dma.md`):
//! ways a release kernel could name COM1 past the disassembly check (A21),
//! on the listing of [`super::tests`]. The call-site rule catches each
//! from any function but the three callers io.rs allows; inside those
//! three, whose code a reader checks once, the port rules are a second
//! line that a computed port passes, as the design says; and a function
//! pointer computed from another symbol's address is not seen at all.
//! Neither is a mistake a developer makes by accident: both are recorded
//! under R14 (`docs/redteam/m10-brief-7.md`).

use super::tests::{planted, with_function};

const OUTB: &str = "call\t0xffffffff80009080 <kernel::arch::x86_64::io::outb>";

/// `lines`, each an instruction, at consecutive addresses from `at`.
fn at(at: u64, lines: &[&str]) -> String {
    lines
        .iter()
        .enumerate()
        .map(|(i, l)| format!("{:x}:      \t{l}", at + 8 * i as u64))
        .collect::<Vec<_>>()
        .join("\n")
}

const WRITER: &str = "kernel::arch::x86_64::console_writer";

#[test]
fn a_port_from_a_read_only_table_is_caught_outside_the_three_callers() {
    let lines = [
        "movzx\tedi, word ptr [rip + 0x69ff8]      # 0xffffffff80070000 <PORTS>",
        "mov\tesi, 0x41",
        OUTB,
    ];
    let s = with_function(WRITER, &at(0xffffffff80006000, &lines));
    assert_eq!(s.findings.len(), 1, "{:?}", s.findings);
    assert!(
        s.findings[0].starts_with("io.rs's function called from a function that may not call it"),
        "{:?}",
        s.findings
    );
    // In pic::init the port rules alone stand, and a loaded port passes
    // them: what the three callers do is the reader's to check.
    let s = planted(&at(0xffffffff80005210, &lines));
    assert_eq!(s.findings, Vec::<String>::new());
}

#[test]
fn a_port_built_across_a_call_is_caught_outside_the_three_callers() {
    let lines = [
        "mov\tedi, 0x3f0",
        "call\t0xffffffff800029b0 <<l4core::cap::Cap as core::fmt::Debug>::fmt (.llvm.7137323558937314377)>",
        "add\tedi, 0x8",
        "mov\tesi, 0x41",
        OUTB,
    ];
    let s = with_function(WRITER, &at(0xffffffff80006000, &lines));
    assert_eq!(s.findings.len(), 1, "{:?}", s.findings);
    assert!(
        s.findings[0].starts_with("io.rs's function called from a function that may not call it")
    );
    let s = planted(&at(0xffffffff80005200, &lines));
    assert_eq!(
        s.findings,
        Vec::<String>::new(),
        "the port rules lose a port across a call"
    );
}

#[test]
fn a_function_pointer_to_io_rs_is_caught_wherever_it_is_taken() {
    let lines = [
        "lea\trax, [rip + 0x3078]      # 0xffffffff80009080 <kernel::arch::x86_64::io::outb>",
        "mov\tedi, 0x3fd",
        "call\trax",
    ];
    for s in [
        with_function(WRITER, &at(0xffffffff80006000, &lines)),
        planted(&at(0xffffffff80005210, &lines)),
    ] {
        assert_eq!(s.findings.len(), 1, "{:?}", s.findings);
        assert!(s.findings[0].starts_with("io.rs's address 0xffffffff80009080 other than"));
    }
}

/// What the check cannot see: a pointer to io.rs computed from another
/// symbol's address. Only deliberate code makes one; recorded under R14.
#[test]
fn a_function_pointer_computed_from_another_symbol_is_not_seen() {
    let lines = [
        "lea\trax, [rip - 0xed0]      # 0xffffffff80005130 <kernel::arch::x86_64::pic::init>",
        "add\trax, 0x3f50",
        "mov\tedi, 0x3fd",
        "call\trax",
    ];
    let s = with_function(WRITER, &at(0xffffffff80006000, &lines));
    assert_eq!(s.findings, Vec::<String>::new());
}
