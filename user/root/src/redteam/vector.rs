//! The ring-3 half of `test=redteam-vector-<v>-user` and
//! `test=redteam-vector-<v>-user-cf` (M10 red team, brief 7, attack 4;
//! `kernel/src/arch/x86_64/redteam_vectors.rs` arms the HPET to send one
//! MSI on exception vector `v` two seconds after boot, then starts the
//! root task): a thread spins in ring 3 with CF clear, or set with `-cf`,
//! the root task its fault handler, so that the message lands while it
//! runs. On an error-code vector the stub EOIs the message and the thread
//! runs on (R24's hardening), and the kernel's tick hook ends the run once
//! it has seen that. Any fault that reaches root is the kernel blaming the
//! thread for an interrupt, as it did before the hardening
//! (`docs/redteam/m10-msi-exception-vectors.md`): root prints it with the
//! thread's registers and fails.

use core::arch::global_asm;

use libsys::invoke::tcb_read_registers;
use libsys::{BootInfo, Ipc, ObjectAlloc, ObjectType, UserReg, println};

use super::{FAULT_BADGE, USER_REGS, prober, start};
use crate::fail;
use crate::spawn::STACKS;

global_asm!(
    ".pushsection .text.rtv_spin, \"ax\", @progbits",
    ".global rtv_spin_cf0, rtv_spin_cf1",
    "rtv_spin_cf0:",
    "    clc",
    "    jmp rtv_spin_cf0",
    "rtv_spin_cf1:",
    "    stc",
    "    jmp rtv_spin_cf1",
    ".popsection",
);

// SAFETY: the `global_asm!` above defines both as code labels, whose
// addresses are all that is used; neither is called.
unsafe extern "C" {
    fn rtv_spin_cf0();
    fn rtv_spin_cf1();
}

pub fn run(bi: &BootInfo, name: &str) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let ep = objects
        .retype(ipc, ObjectType::Endpoint, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: vector: retyping the endpoint: {e}"));
    let tcb = prober(ipc, &mut objects, ep);
    let cf = name.ends_with("-cf");
    let entry = if cf {
        rtv_spin_cf1 as *const () as u64
    } else {
        rtv_spin_cf0 as *const () as u64
    };
    println!(
        "redteam: vector: thread {tcb} spins in ring 3 at {entry:#x} with CF {}, the root task its fault handler; the kernel ends the run",
        u8::from(cf)
    );
    start(ipc, tcb, entry, STACKS[0].top() - 72, [0; 3]);
    let r = libsys::recv(ep);
    if r.badge != FAULT_BADGE {
        fail!("redteam: vector: a message with badge {:#x}", r.badge);
    }
    let [a, b, c, d] = r.msg.mr;
    let e = if r.msg.info.length() > 4 {
        ipc.mr(4)
    } else {
        0
    };
    let regs = tcb_read_registers(Some(ipc), tcb, true, USER_REGS)
        .unwrap_or_else(|e| fail!("redteam: vector: reading the spinner's registers: {e}"));
    fail!(
        "redteam: vector: the spinner got fault label {}: MR0 to MR4 {a:#x} {b:#x} {c:#x} {d:#x} {e:#x}; its rip {:#x}, rsp {:#x}, rflags {:#x}: the kernel blamed it for an interrupt",
        r.msg.info.label(),
        regs.get(UserReg::Rip),
        regs.get(UserReg::Rsp),
        regs.get(UserReg::Rflags)
    )
}
