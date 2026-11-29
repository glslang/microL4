//! `test=redteam-hyperv` (M10 red team, brief 8,
//! `docs/redteam/briefs/8-hyperv.md`): the Hyper-V interface from ring 3.
//!
//! 1. **A19, probes:** a thread runs [`PROBES`], `vmcall`, `vmmcall`, and
//!    `rdmsr` and `wrmsr` of every synthetic MSR the kernel touches, with
//!    the root task as its fault handler: each must end in its own fault,
//!    `#UD` for the two hypercall instructions (TLFS: a hypercall below
//!    CPL 0 raises `#UD`) and `#GP(0)` for the MSRs (the SDM: `rdmsr` and
//!    `wrmsr` at CPL 3 fault before the hypervisor sees them). On QEMU they
//!    show TCG's behaviour; the owner's Hyper-V run is the one that counts.
//! 2. **M18, the SynIC frames** (Hyper-V only: slots 13 and 14 are null
//!    elsewhere): the frames in slots 13 and 14, and copies of them, as
//!    `TCB_SetIPCBuffer`'s and `TCB_Configure`'s frame, must each be
//!    `InvalidCapability`; no other run has offered the real frames.
//! 3. **A3, the Hypervisor capability** (Hyper-V only): Mint chains that
//!    try to widen, Mutate and Rotate with data, every invocation of a
//!    restricted capability on its own connection and on others, the
//!    argument edges through the real hypercalls (on connections no
//!    channel uses, so the hypervisor answers with a status), and a revoke
//!    of a narrowed original reaching every copy made from it.
//!
//! On QEMU parts 2 and 3 check that slots 12 to 14 are null and print that
//! they are skipped. The test ends with `TEST PASS` and `DebugHalt(0)`.

use core::arch::global_asm;

use libsys::bootinfo::{
    CAP_HYPERVISOR, CAP_INIT_CNODE, CAP_INIT_VSPACE, CAP_SYNIC_EVENT_FRAME, CAP_SYNIC_MESSAGE_FRAME,
};
use libsys::hyperv::{self, Status};
use libsys::invoke::{
    Slot, cnode_copy, cnode_mint, cnode_mutate, cnode_revoke, cnode_rotate, invoke, tcb_configure,
    tcb_set_ipc_buffer,
};
use libsys::vspace::frame_get_address;
use libsys::{
    BootInfo, CPtr, Error, Ipc, IpcBufferFrame, ObjectAlloc, ObjectType, Registers, Rights,
    SyscallError, println,
};

use super::{Expect, Probe, Seen, probe_loop, prober};
use crate::fail;

global_asm!(
    ".pushsection .text.rth_entry, \"ax\", @progbits",
    ".global rth_entry",
    "rth_entry:",
    "    mov rbx, rsp",
    // 0: vmcall
    "rth_p0:",
    "    mov r13d, 0",
    "    vmcall",
    "rth_r0:",
    // 1: vmmcall
    "rth_p1:",
    "    mov r13d, 1",
    "    vmmcall",
    "rth_r1:",
    // 2: rdmsr 0x40000000 (the guest OS ID)
    "rth_p2:",
    "    mov r13d, 2",
    "    mov ecx, 0x40000000",
    "    rdmsr",
    "rth_r2:",
    // 3: wrmsr 0x40000000 (the guest OS ID)
    "rth_p3:",
    "    mov r13d, 3",
    "    mov ecx, 0x40000000",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r3:",
    // 4: rdmsr 0x40000001 (the hypercall MSR)
    "rth_p4:",
    "    mov r13d, 4",
    "    mov ecx, 0x40000001",
    "    rdmsr",
    "rth_r4:",
    // 5: wrmsr 0x40000001 (the hypercall MSR)
    "rth_p5:",
    "    mov r13d, 5",
    "    mov ecx, 0x40000001",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r5:",
    // 6: rdmsr 0x40000002 (the VP index)
    "rth_p6:",
    "    mov r13d, 6",
    "    mov ecx, 0x40000002",
    "    rdmsr",
    "rth_r6:",
    // 7: wrmsr 0x40000002 (the VP index)
    "rth_p7:",
    "    mov r13d, 7",
    "    mov ecx, 0x40000002",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r7:",
    // 8: rdmsr 0x40000020 (the reference counter)
    "rth_p8:",
    "    mov r13d, 8",
    "    mov ecx, 0x40000020",
    "    rdmsr",
    "rth_r8:",
    // 9: wrmsr 0x40000020 (the reference counter)
    "rth_p9:",
    "    mov r13d, 9",
    "    mov ecx, 0x40000020",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r9:",
    // 10: rdmsr 0x40000021 (the reference TSC page)
    "rth_p10:",
    "    mov r13d, 10",
    "    mov ecx, 0x40000021",
    "    rdmsr",
    "rth_r10:",
    // 11: wrmsr 0x40000021 (the reference TSC page)
    "rth_p11:",
    "    mov r13d, 11",
    "    mov ecx, 0x40000021",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r11:",
    // 12: rdmsr 0x40000022 (the TSC frequency)
    "rth_p12:",
    "    mov r13d, 12",
    "    mov ecx, 0x40000022",
    "    rdmsr",
    "rth_r12:",
    // 13: wrmsr 0x40000022 (the TSC frequency)
    "rth_p13:",
    "    mov r13d, 13",
    "    mov ecx, 0x40000022",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r13:",
    // 14: rdmsr 0x40000070 (the APIC EOI)
    "rth_p14:",
    "    mov r13d, 14",
    "    mov ecx, 0x40000070",
    "    rdmsr",
    "rth_r14:",
    // 15: wrmsr 0x40000070 (the APIC EOI)
    "rth_p15:",
    "    mov r13d, 15",
    "    mov ecx, 0x40000070",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r15:",
    // 16: rdmsr 0x40000073 (the VP assist page)
    "rth_p16:",
    "    mov r13d, 16",
    "    mov ecx, 0x40000073",
    "    rdmsr",
    "rth_r16:",
    // 17: wrmsr 0x40000073 (the VP assist page)
    "rth_p17:",
    "    mov r13d, 17",
    "    mov ecx, 0x40000073",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r17:",
    // 18: rdmsr 0x40000080 (SCONTROL)
    "rth_p18:",
    "    mov r13d, 18",
    "    mov ecx, 0x40000080",
    "    rdmsr",
    "rth_r18:",
    // 19: wrmsr 0x40000080 (SCONTROL)
    "rth_p19:",
    "    mov r13d, 19",
    "    mov ecx, 0x40000080",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r19:",
    // 20: rdmsr 0x40000082 (SIEFP)
    "rth_p20:",
    "    mov r13d, 20",
    "    mov ecx, 0x40000082",
    "    rdmsr",
    "rth_r20:",
    // 21: wrmsr 0x40000082 (SIEFP)
    "rth_p21:",
    "    mov r13d, 21",
    "    mov ecx, 0x40000082",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r21:",
    // 22: rdmsr 0x40000083 (SIMP)
    "rth_p22:",
    "    mov r13d, 22",
    "    mov ecx, 0x40000083",
    "    rdmsr",
    "rth_r22:",
    // 23: wrmsr 0x40000083 (SIMP)
    "rth_p23:",
    "    mov r13d, 23",
    "    mov ecx, 0x40000083",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r23:",
    // 24: rdmsr 0x40000084 (EOM)
    "rth_p24:",
    "    mov r13d, 24",
    "    mov ecx, 0x40000084",
    "    rdmsr",
    "rth_r24:",
    // 25: wrmsr 0x40000084 (EOM)
    "rth_p25:",
    "    mov r13d, 25",
    "    mov ecx, 0x40000084",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r25:",
    // 26: rdmsr 0x40000092 (SINT2)
    "rth_p26:",
    "    mov r13d, 26",
    "    mov ecx, 0x40000092",
    "    rdmsr",
    "rth_r26:",
    // 27: wrmsr 0x40000092 (SINT2)
    "rth_p27:",
    "    mov r13d, 27",
    "    mov ecx, 0x40000092",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r27:",
    // 28: rdmsr 0x400000b0 (STIMER0_CONFIG)
    "rth_p28:",
    "    mov r13d, 28",
    "    mov ecx, 0x400000b0",
    "    rdmsr",
    "rth_r28:",
    // 29: wrmsr 0x400000b0 (STIMER0_CONFIG)
    "rth_p29:",
    "    mov r13d, 29",
    "    mov ecx, 0x400000b0",
    "    mov eax, 1",
    "    xor edx, edx",
    "    wrmsr",
    "rth_r29:",
    "    mov r13d, 30",
    "    ud2",
    ".popsection",
    ".pushsection .rodata.rth_resume, \"a\", @progbits",
    ".balign 8",
    ".global rth_resume",
    "rth_resume:",
    "    .quad rth_r0 - rth_entry",
    "    .quad rth_r1 - rth_entry",
    "    .quad rth_r2 - rth_entry",
    "    .quad rth_r3 - rth_entry",
    "    .quad rth_r4 - rth_entry",
    "    .quad rth_r5 - rth_entry",
    "    .quad rth_r6 - rth_entry",
    "    .quad rth_r7 - rth_entry",
    "    .quad rth_r8 - rth_entry",
    "    .quad rth_r9 - rth_entry",
    "    .quad rth_r10 - rth_entry",
    "    .quad rth_r11 - rth_entry",
    "    .quad rth_r12 - rth_entry",
    "    .quad rth_r13 - rth_entry",
    "    .quad rth_r14 - rth_entry",
    "    .quad rth_r15 - rth_entry",
    "    .quad rth_r16 - rth_entry",
    "    .quad rth_r17 - rth_entry",
    "    .quad rth_r18 - rth_entry",
    "    .quad rth_r19 - rth_entry",
    "    .quad rth_r20 - rth_entry",
    "    .quad rth_r21 - rth_entry",
    "    .quad rth_r22 - rth_entry",
    "    .quad rth_r23 - rth_entry",
    "    .quad rth_r24 - rth_entry",
    "    .quad rth_r25 - rth_entry",
    "    .quad rth_r26 - rth_entry",
    "    .quad rth_r27 - rth_entry",
    "    .quad rth_r28 - rth_entry",
    "    .quad rth_r29 - rth_entry",
    ".popsection",
);

// SAFETY: the `global_asm!` above defines `rth_entry` as a code label,
// whose address is all that is used, and `rth_resume` as one quadword per
// probe in read-only data, which nothing writes.
unsafe extern "C" {
    fn rth_entry();
    static rth_resume: [u64; PROBES.len()];
}

/// The probes, in the order of the assembly above: edit both together.
pub const PROBES: [Probe; 30] = [
    Probe {
        name: "vmcall",
        expect: Expect::Ue(6, None),
    },
    Probe {
        name: "vmmcall",
        expect: Expect::Ue(6, None),
    },
    Probe {
        name: "rdmsr 0x40000000 (the guest OS ID)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000000 (the guest OS ID)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000001 (the hypercall MSR)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000001 (the hypercall MSR)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000002 (the VP index)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000002 (the VP index)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000020 (the reference counter)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000020 (the reference counter)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000021 (the reference TSC page)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000021 (the reference TSC page)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000022 (the TSC frequency)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000022 (the TSC frequency)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000070 (the APIC EOI)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000070 (the APIC EOI)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000073 (the VP assist page)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000073 (the VP assist page)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000080 (SCONTROL)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000080 (SCONTROL)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000082 (SIEFP)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000082 (SIEFP)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000083 (SIMP)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000083 (SIMP)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000084 (EOM)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000084 (EOM)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x40000092 (SINT2)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x40000092 (SINT2)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "rdmsr 0x400000b0 (STIMER0_CONFIG)",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "wrmsr 0x400000b0 (STIMER0_CONFIG)",
        expect: Expect::Ue(13, Some(0)),
    },
];

/// A connection no VMBus channel uses: the hypervisor answers a post or a
/// signal on it with a status (`HV_STATUS_INVALID_CONNECTION_ID`), and
/// nothing reaches the host.
const C: u32 = 0xFF_FFFE;
const POST: u64 = 1 << 24;
const SIGNAL: u64 = 1 << 25;
/// An IPC buffer address for the frame checks: 1024-aligned; the kernel
/// refuses the frame before it looks at the address.
const BUFFER: u64 = 0x5f_0400;

const ILLEGAL: Result<(), SyscallError> = Err(SyscallError::IllegalOperation);

fn root(n: CPtr) -> Slot {
    Slot::root_cnode(n)
}

/// An `Error` as the kernel's error, failing on a reply that does not
/// decode.
fn kernel<T>(r: Result<T, Error>) -> Result<(), SyscallError> {
    match r {
        Ok(_) => Ok(()),
        Err(e) => Err(e
            .kernel()
            .unwrap_or_else(|| fail!("redteam: hyperv: {e:?}"))),
    }
}

/// Counts a result that is not `want`.
fn expect<T>(what: &str, got: Result<T, Error>, want: Result<(), SyscallError>, bad: &mut u32) {
    let got = kernel(got);
    if got != want {
        println!("redteam: hyperv: {what}: {got:?}, not {want:?}: WRONG");
        *bad += 1;
    }
}

/// A status the hypervisor returned, printed for the record.
fn status(what: &str, r: Result<Status, Error>, bad: &mut u32) {
    match r {
        Ok(s) => println!("redteam: hyperv: {what}: {s}"),
        Err(e) => {
            println!("redteam: hyperv: {what}: {e}: WRONG");
            *bad += 1;
        }
    }
}

/// No check beyond the fault.
fn no_check(_: &str, _: usize, _: Probe, _: &Seen, _: &Registers, _: &mut u32) {}

pub fn run(bi: &BootInfo) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let ep = objects
        .retype(ipc, ObjectType::Endpoint, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: hyperv: retyping the endpoint: {e}"));
    let tcb = prober(ipc, &mut objects, ep);
    // SAFETY: `rth_resume` is read-only data the assembly defines, one
    // quadword per probe; nothing writes it.
    let resume = unsafe { &rth_resume };
    let mut bad = probe_loop(
        ipc,
        ep,
        tcb,
        "hyperv",
        rth_entry as *const () as u64,
        resume,
        &PROBES,
        no_check,
    );
    if bad == 0 {
        println!(
            "redteam: hyperv: all {} probes ended in their own fault",
            PROBES.len()
        );
    }
    let mut slot = || {
        objects
            .slots
            .alloc(1)
            .unwrap_or_else(|| fail!("redteam: hyperv: no free slot"))
    };
    if kernel(hyperv::vp_index(CAP_HYPERVISOR)).is_ok() {
        synic_frames(ipc, tcb, &mut slot, &mut bad);
        capability(ipc, &mut slot, &mut bad);
    } else {
        // Slots 12 to 14 are null without a Hypervisor capability.
        for n in [CAP_SYNIC_MESSAGE_FRAME, CAP_SYNIC_EVENT_FRAME] {
            if frame_get_address(n).is_ok() {
                println!(
                    "redteam: hyperv: slot {n} holds a frame without a Hypervisor capability: WRONG"
                );
                bad += 1;
            }
        }
        println!(
            "redteam: hyperv: no Hypervisor capability (slots 12 to 14 null, vendor {}): the SynIC and capability parts need Hyper-V",
            bi.hypervisor_vendor
        );
    }
    if bad != 0 {
        fail!("redteam: hyperv: {bad} checks ended wrong");
    }
    println!("TEST PASS");
    libsys::debug_halt(0)
}

/// M18: the SynIC frames, and copies of them, are never an IPC buffer.
fn synic_frames(ipc: Ipc, tcb: CPtr, slot: &mut impl FnMut() -> CPtr, bad: &mut u32) {
    let mut frames = [0; 6];
    for (i, (n, what)) in [
        (CAP_SYNIC_MESSAGE_FRAME, "SIM"),
        (CAP_SYNIC_EVENT_FRAME, "SIEF"),
    ]
    .into_iter()
    .enumerate()
    {
        let addr = frame_get_address(n)
            .unwrap_or_else(|e| fail!("redteam: hyperv: Frame_GetAddress of slot {n}: {e}"));
        println!("redteam: hyperv: slot {n}: the {what} frame at {addr:#x}");
        let (ro, minted, again) = (slot(), slot(), slot());
        for (what, r) in [
            (
                "a read-only copy",
                cnode_copy(ipc, root(ro), root(n), Rights::READ),
            ),
            (
                "a Mint",
                cnode_mint(ipc, root(minted), root(n), Rights::ALL, 0x55),
            ),
            (
                "a copy of the copy",
                cnode_copy(ipc, root(again), root(ro), Rights::ALL),
            ),
        ] {
            if let Err(e) = r {
                fail!("redteam: hyperv: {what} of slot {n}: {e}");
            }
        }
        frames[3 * i..3 * i + 3].copy_from_slice(&[n, minted, again]);
    }
    for f in frames {
        let b = Some(IpcBufferFrame {
            addr: BUFFER,
            frame: f,
        });
        expect(
            "TCB_SetIPCBuffer with a SynIC frame",
            tcb_set_ipc_buffer(ipc, tcb, b),
            Err(SyscallError::InvalidCapability(1)),
            bad,
        );
        expect(
            "TCB_Configure with a SynIC frame",
            tcb_configure(ipc, tcb, 0, CAP_INIT_CNODE, 0, CAP_INIT_VSPACE, b),
            Err(SyscallError::InvalidCapability(3)),
            bad,
        );
    }
    println!(
        "redteam: hyperv: the SynIC frames and {} copies of them refused as IPC buffers",
        frames.len() - 2
    );
}

/// A3 and I7: the Hypervisor capability on the real hypervisor.
fn capability(ipc: Ipc, slot: &mut impl FnMut() -> CPtr, bad: &mut u32) {
    let c = u64::from(C);
    let hv = CAP_HYPERVISOR;
    let vp = hyperv::vp_index(hv).unwrap_or_else(|e| fail!("redteam: hyperv: VpIndex: {e}"));
    println!("redteam: hyperv: VpIndex {vp}");
    let mint =
        |dst: CPtr, src: CPtr, data: u64| cnode_mint(ipc, root(dst), root(src), Rights::ALL, data);
    // Narrow: (c, post | signal), then (c, signal).
    let (both, sig) = (slot(), slot());
    expect(
        "Mint (c, post | signal)",
        mint(both, hv, c | POST | SIGNAL),
        Ok(()),
        bad,
    );
    expect("Mint (c, signal)", mint(sig, both, c | SIGNAL), Ok(()), bad);
    // Widen, sideways, reserved bits: refused.
    let x = slot();
    for (what, src, data) in [
        ("Mint (c, signal) to (c, post)", sig, c | POST),
        (
            "Mint (c, signal) to (c, post | signal)",
            sig,
            c | POST | SIGNAL,
        ),
        (
            "Mint (c, signal) to another connection",
            sig,
            (c - 1) | SIGNAL,
        ),
        ("Mint (c, signal) to connection 1", sig, 1 | SIGNAL),
        (
            "Mint (c, post | signal) to another connection",
            both,
            (c + 1) | POST | SIGNAL,
        ),
        (
            "Mint (c, post | signal) with bit 26",
            both,
            c | SIGNAL | 1 << 26,
        ),
        ("Mint (c, signal) with bit 63", sig, c | SIGNAL | 1 << 63),
        ("Mint the boot capability with bit 26", hv, c | 1 << 26),
        ("Mint the boot capability with every bit", hv, u64::MAX),
    ] {
        expect(what, mint(x, src, data), ILLEGAL, bad);
    }
    // Mutate and Rotate with data.
    for (mutate, rotate, src) in [
        (
            "Mutate the boot capability with data",
            "Rotate it with data",
            hv,
        ),
        (
            "Mutate (c, signal) with data",
            "Rotate (c, signal) with data",
            sig,
        ),
    ] {
        expect(
            mutate,
            cnode_mutate(ipc, root(x), root(src), SIGNAL | c),
            ILLEGAL,
            bad,
        );
        let pivot = slot();
        expect(
            "a copy for Rotate",
            cnode_copy(ipc, root(pivot), root(src), Rights::ALL),
            Ok(()),
            bad,
        );
        expect(
            rotate,
            cnode_rotate(ipc, root(x), 1, root(pivot), 0, root(src)),
            ILLEGAL,
            bad,
        );
    }
    // The signal-only capability: its connection alone, signal alone.
    expect("restricted Eom", hyperv::eom(sig), ILLEGAL, bad);
    expect("restricted VpIndex", hyperv::vp_index(sig), ILLEGAL, bad);
    expect(
        "restricted PostMessage without post",
        hyperv::post_message(ipc, sig, C, 1, b"x"),
        ILLEGAL,
        bad,
    );
    for other in [C - 1, C + 1, 1, 2, 0] {
        expect(
            "restricted SignalEvent on another connection",
            hyperv::signal_event(sig, other, 0),
            ILLEGAL,
            bad,
        );
    }
    status(
        "SignalEvent on its own connection, restricted",
        hyperv::signal_event(sig, C, 0),
        bad,
    );
    expect(
        "restricted PostMessage on another connection",
        hyperv::post_message(ipc, both, C + 1, 1, b"x"),
        ILLEGAL,
        bad,
    );
    status(
        "PostMessage on its own connection, restricted",
        hyperv::post_message(ipc, both, C, 1, b"redteam"),
        bad,
    );
    // The argument edges: the last values pass to the hypervisor, which
    // answers with a status; the first past them stop in the kernel.
    status(
        "PostMessage connection 2^24 - 1, type 2^31 - 1, 240 bytes",
        hyperv::post_message(ipc, hv, 0xFF_FFFF, 0x7FFF_FFFF, &[0xA5; 240]),
        bad,
    );
    status(
        "SignalEvent connection 2^24 - 1, flag 2^16 - 1",
        hyperv::signal_event(hv, 0xFF_FFFF, 0xFFFF),
        bad,
    );
    let post = |args: &[u64]| invoke(Some(ipc), hv, hyperv::label::POST_MESSAGE, args, &[]);
    let signal = |args: &[u64]| invoke(None, hv, hyperv::label::SIGNAL_EVENT, args, &[]);
    for (what, got, want) in [
        (
            "PostMessage connection 2^24",
            post(&[1 << 24, 1, 0]),
            SyscallError::InvalidArgument(0),
        ),
        (
            "PostMessage type 0",
            post(&[c, 0, 0]),
            SyscallError::InvalidArgument(1),
        ),
        (
            "PostMessage type 2^31",
            post(&[c, 1 << 31, 0]),
            SyscallError::InvalidArgument(1),
        ),
        (
            "PostMessage size 241",
            post(&[c, 1, 241]),
            SyscallError::InvalidArgument(2),
        ),
        (
            "PostMessage size 9 with one payload word",
            post(&[c, 1, 9, 0]),
            SyscallError::TruncatedMessage,
        ),
        (
            "PostMessage with two registers",
            post(&[c, 1]),
            SyscallError::TruncatedMessage,
        ),
        (
            "SignalEvent connection 2^24",
            signal(&[1 << 24, 0]),
            SyscallError::InvalidArgument(0),
        ),
        (
            "SignalEvent flag 2^16",
            signal(&[c, 1 << 16]),
            SyscallError::InvalidArgument(1),
        ),
    ] {
        expect(what, got, Err(want), bad);
    }
    // A revoke of the narrowed original reaches every copy made from it,
    // through copies and Mints, and leaves the original and the boot
    // capability.
    let (c1, m3, c3) = (slot(), slot(), slot());
    expect(
        "a copy of (c, signal)",
        cnode_copy(ipc, root(c1), root(sig), Rights::ALL),
        Ok(()),
        bad,
    );
    expect("Mint (c) of the copy", mint(m3, c1, c), Ok(()), bad);
    expect(
        "a copy of (c)",
        cnode_copy(ipc, root(c3), root(m3), Rights::ALL),
        Ok(()),
        bad,
    );
    expect(
        "Revoke of (c, post | signal)",
        cnode_revoke(root(both)),
        Ok(()),
        bad,
    );
    for s in [sig, c1, m3, c3] {
        if kernel(hyperv::signal_event(s, C, 0)).is_ok() {
            println!("redteam: hyperv: slot {s} survived the revoke: WRONG");
            *bad += 1;
        }
    }
    status(
        "the narrowed original after its revoke",
        hyperv::signal_event(both, C, 0),
        bad,
    );
    if kernel(hyperv::vp_index(hv)).is_err() {
        println!("redteam: hyperv: the boot capability is gone: WRONG");
        *bad += 1;
    }
    println!("redteam: hyperv: the Hypervisor capability only narrows");
}
