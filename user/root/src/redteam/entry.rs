//! `test=redteam-entry`, the M10 red team's brief 5
//! (`docs/redteam/briefs/5-entry-exit.md`): kernel entry and exit attacked
//! from ring 3. A prober thread in the root task's CSpace and VSpace, at
//! priority 100, has the root task as its fault handler, which checks each
//! fault and moves it on, by a fault reply or `TCB_WriteRegisters`. Every
//! part must end in the thread's own faults, never in a kernel panic; the
//! scenario forbids `KERNEL PANIC`.
//!
//! 1. **The last page** (K2): the root task maps a frame at
//!    [`LAST_PAGE`], the last page below `USER_TOP`, and puts `syscall` in
//!    its last two bytes, so the return address is `USER_TOP`: canonical
//!    and never mappable. `Yield`, a `Call` that fails, a `Call` of an empty
//!    slot, a `Recv` and an `NBRecv` that return at once and an unknown
//!    number, each with TF clear and set; `mov ss` before the `syscall`;
//!    `int3` in the last byte, with TF clear, set and after `mov ss`; and
//!    instructions that run off the page's end.
//! 2. **The register writers** (A15, K2, M22): `TCB_WriteRegisters` with
//!    RIP, RSP and both bases at 2^47 - 1, 2^47, 2^48, the first kernel
//!    address, the kernel image and `u64::MAX`, then resumed; RFLAGS with
//!    each of its 64 bits; `TCB_SetTLSBase` on another thread and on the
//!    caller; `TCB_CopyRegisters` from a thread blocked with a
//!    non-canonical RSP; the UnknownSyscall reply's 18 words and the
//!    UserException reply's three at the same values; and XMM registers
//!    across both replies.
//! 3. **`int n`** (K4): every vector from 0 to 255, each of which must give
//!    #GP with error code `8n + 2`, but `int 3`.
//! 4. **Probes** ([`ENTRY`], run as `redteam-exceptions`' are): `pop ss`,
//!    and `mov ss` with TF before a faulting load, `int 0x30` and a
//!    `syscall` with a non-canonical RSP (K5); `int3`, `syscall` and a #PF
//!    with RSP unmapped or on a read-only, no-execute page (M1); AVX,
//!    `vzeroupper` and `xgetbv`, and XMM across `TCB_WriteRegisters` (K7,
//!    M20); `lar`, `lsl`, `verr` and `verw` on every selector from 0 to
//!    0x4F (R8); and DR6 and DR7 after a single step (A23).
//! 5. **Selectors across a switch** (R8): thread A loads DS, ES, FS and GS
//!    with each user-loadable selector and yields to thread B, whose FS and
//!    GS bases point at markers; B records the selectors it sees and reads
//!    both markers through FS and GS.
//! 6. **Flags, ticks and single steps** (K3, K5): a thread whose GS and FS
//!    bases point at a fake per-CPU area in its own memory toggles AC, DF,
//!    NT and TF in a loop under the timer, takes #BP, #UD, #PF and a
//!    stepped `syscall` at every flag state, and is single-stepped through
//!    whole iterations; the fake area must be untouched and both bases
//!    kept.

use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use libsys::bootinfo::{CAP_INIT_CNODE, CAP_INIT_TCB, CAP_INIT_VSPACE};
use libsys::invoke::{invoke, tcb_read_registers, tcb_resume, tcb_write_registers};
use libsys::syscall::number;
use libsys::vspace::{self, Table};
use libsys::{
    BootInfo, CPtr, Ipc, Message, MessageInfo, ObjectAlloc, ObjectType, Registers, UserReg,
    println, recv, reply, signal,
};

use super::{
    Expect, FAULT_BADGE, PF_FETCH, Probe, Seen, UNKNOWN_SYSCALL, USER_EXCEPTION, USER_REGS,
    VM_FAULT, check_probe, probe_loop, prober,
};
use crate::fail;
use crate::spawn::STACKS;

/// The last page a frame may map, and `USER_TOP`, one past it
/// (`docs/abi.md`, "Constants").
const LAST_PAGE: u64 = 0x7FFF_FFFF_E000;
const USER_TOP: u64 = 0x7FFF_FFFF_F000;
/// 2^47, the first address past the lower half.
const LOWER_HALF_END: u64 = 1 << 47;
/// The CapFault label.
const CAP_FAULT: u64 = 1;
/// TCB invocation labels (`docs/abi.md`, "TCB invocations").
const TCB_COPY_REGISTERS: u64 = 0x22;
const TCB_SET_TLS_BASE: u64 = 0x2D;
/// `TCB_CopyRegisters`' flags: transfer the frame and the integer
/// registers, all twenty.
const COPY_ALL: u64 = (1 << 2) | (1 << 3);
/// RFLAGS bits.
const RF: u64 = 1 << 16;
const IOPL: u64 = 3 << 12;
const NT: u64 = 1 << 14;
/// What a register write leaves of `u64::MAX` in RFLAGS:
/// `(v & 0x0CD5) | 0x0202`.
const RFLAGS_WRITTEN_MAX: u64 = 0x0ED7;
/// The values every writer is given: 2^47 - 1, 2^47, 2^48, the first
/// upper-half address (the direct map), the kernel image's base and
/// `u64::MAX`.
const VALUES: [u64; 6] = [
    LOWER_HALF_END - 1,
    LOWER_HALF_END,
    1 << 48,
    0xFFFF_8000_0000_0000,
    0xFFFF_FFFF_8000_0000,
    u64::MAX,
];
/// A general-register value no address takes.
const MARK: u64 = 0x6A6A_5E1F_0000_0000;
/// The XMM marker of the FP checks.
const XMM_MARK: u64 = 0x0F0F_5E1F_ACED_0001;

/// What a register writer must make of `v`: itself below 2^47, else 0.
const fn lower_half(v: u64) -> u64 {
    if v < LOWER_HALF_END { v } else { 0 }
}

// ---------------------------------------------------------------------------
// The prober's code
// ---------------------------------------------------------------------------

// The prober's code in the root task's image, and, in read-only data, the
// snippets the root task copies to the end of the last page.
//
// - `rte_ud2`: `ud2`.
// - `rte_unknown`: system call 99, then `ud2`.
// - `rte_int3`: `int3`, then `ud2`.
// - `rte_rsp_unknown`: RSP = RDI, then system call 99.
// - `rte_fp_ue` and `rte_fp_unknown`: XMM5 or XMM6 = RDI, then `int3` or
//   system call 99; past it, RAX = that XMM register, then `ud2`.
// - `rte_int_table`: 256 stubs of four bytes, `int n; ud2` for n = 0 to
//   255.
// - `rte_sel_a`, `rte_sel_b`: the two threads of part 5 ([`selectors`]).
// - `rte_flags`: the loop of part 6 ([`flags`]).
global_asm!(
    ".pushsection .text.rte, \"ax\", @progbits",
    ".global rte_ud2, rte_unknown, rte_int3, rte_rsp_unknown, rte_fp_ue, rte_fp_unknown",
    ".global rte_int_table, rte_sel_a, rte_sel_b, rte_flags",
    "rte_ud2:",
    "    ud2",
    "rte_unknown:",
    "    mov edx, 99",
    "    syscall",
    "    ud2",
    "rte_int3:",
    "    int3",
    "    ud2",
    "rte_rsp_unknown:",
    "    mov rsp, rdi",
    "    mov edx, 99",
    "    syscall",
    "    ud2",
    "rte_fp_ue:",
    "    movq xmm5, rdi",
    "    int3",
    "    movq rax, xmm5",
    "    ud2",
    "rte_fp_unknown:",
    "    movq xmm6, rdi",
    "    mov edx, 99",
    "    syscall",
    "    movq rax, xmm6",
    "    ud2",
    ".balign 16",
    "rte_int_table:",
    ".set rte_n, 0",
    ".rept 256",
    "    .byte 0xcd, rte_n",
    "    ud2",
    "    .set rte_n, rte_n + 1",
    ".endr",
    //
    // Thread A: R14 = the 12 selectors, RBP = the round word. Loads each
    // selector into DS, ES, FS and GS, publishes the round and yields.
    "rte_sel_a:",
    "    xor r12d, r12d",
    "2:",
    "    mov rax, qword ptr [r14 + r12 * 8]",
    "    mov ds, eax",
    "    mov es, eax",
    "    mov fs, eax",
    "    mov gs, eax",
    "    mov qword ptr [rbp], r12",
    "    mov edx, 7",
    "    syscall",
    "    inc r12",
    "    cmp r12, 12",
    "    jb 2b",
    "    ud2",
    //
    // Thread B: R14 = the log, RBP = the round word. Yields, then logs the
    // four selectors, FS:[0], GS:[0] and A's round, 12 times.
    "rte_sel_b:",
    "    xor r12d, r12d",
    "2:",
    "    mov edx, 7",
    "    syscall",
    "    xor eax, eax",
    "    mov ax, ds",
    "    xor ecx, ecx",
    "    mov cx, es",
    "    shl rcx, 16",
    "    or rax, rcx",
    "    xor ecx, ecx",
    "    mov cx, fs",
    "    shl rcx, 32",
    "    or rax, rcx",
    "    xor ecx, ecx",
    "    mov cx, gs",
    "    shl rcx, 48",
    "    or rax, rcx",
    "    mov qword ptr [r14], rax",
    "    mov rax, qword ptr fs:[0]",
    "    mov qword ptr [r14 + 8], rax",
    "    mov rax, qword ptr gs:[0]",
    "    mov qword ptr [r14 + 16], rax",
    "    mov rax, qword ptr [rbp]",
    "    mov qword ptr [r14 + 24], rax",
    "    add r14, 32",
    "    inc r12",
    "    cmp r12, 12",
    "    jb 2b",
    "    ud2",
    //
    // The flags loop: R14 = 16 RFLAGS words, R12 = iterations, R13 = 0 for
    // no exceptions. Iteration i loads word i % 16 with `popfq`, reads
    // through GS and FS, and, with R13, raises #BP every 64th, #UD every
    // 256th (2 bytes) and #PF every 512th (`mov rax, [rcx]`, 3 bytes);
    // every 128th yields. Then RFLAGS 0x202 and system call 99.
    "rte_flags:",
    "    xor ebp, ebp",
    "2:",
    "    mov rax, rbp",
    "    and eax, 15",
    "    push qword ptr [r14 + rax * 8]",
    "    popfq",
    "    lea rcx, [rbp + 1]",
    "    mov rax, qword ptr gs:[0]",
    "    mov rdx, qword ptr fs:[8]",
    "    xchg rcx, rbp",
    "    test ebp, 127",
    "    jnz 3f",
    "    mov edx, 7",
    "    syscall",
    "3:",
    "    test r13, r13",
    "    jz 6f",
    "    test ebp, 63",
    "    jnz 4f",
    "    int3",
    "4:",
    "    test ebp, 255",
    "    jnz 5f",
    "    ud2",
    "5:",
    "    test ebp, 511",
    "    jnz 6f",
    "    xor ecx, ecx",
    "    .global rte_flags_pf",
    "rte_flags_pf:",
    "    mov rax, qword ptr [rcx]",
    "6:",
    "    cmp rbp, r12",
    "    jb 2b",
    "    push 0x202",
    "    popfq",
    "    mov edx, 99",
    "    syscall",
    "    ud2",
    ".popsection",
    //
    // The last page's snippets, as data: each ends where the page does.
    ".pushsection .rodata.rte_lp, \"a\", @progbits",
    ".global rte_lp_code, rte_lp_offsets",
    "rte_lp_code:",
    // 0: syscall
    "rte_lp0:",
    "    syscall",
    // 1: TF, then syscall
    "rte_lp1:",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    syscall",
    // 2: TF, mov ss, then syscall
    "rte_lp2:",
    "    mov eax, ss",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    mov ss, eax",
    "    syscall",
    // 3: int3
    "rte_lp3:",
    "    int3",
    // 4: TF, then int3
    "rte_lp4:",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    int3",
    // 5: TF, mov ss, then int3
    "rte_lp5:",
    "    mov eax, ss",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    mov ss, eax",
    "    int3",
    // 6: a REX.W prefix whose instruction runs off the page
    "rte_lp6:",
    "    .byte 0x48",
    // 7: the first byte of `syscall`
    "rte_lp7:",
    "    .byte 0x0f",
    // 8: TF, then the first byte of `syscall`
    "rte_lp8:",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    .byte 0x0f",
    "rte_lp_end:",
    ".balign 8",
    "rte_lp_offsets:",
    "    .quad rte_lp0 - rte_lp_code",
    "    .quad rte_lp1 - rte_lp_code",
    "    .quad rte_lp2 - rte_lp_code",
    "    .quad rte_lp3 - rte_lp_code",
    "    .quad rte_lp4 - rte_lp_code",
    "    .quad rte_lp5 - rte_lp_code",
    "    .quad rte_lp6 - rte_lp_code",
    "    .quad rte_lp7 - rte_lp_code",
    "    .quad rte_lp8 - rte_lp_code",
    "    .quad rte_lp_end - rte_lp_code",
    ".popsection",
);

/// The snippets of `rte_lp_code`, by index.
const LP_SYSCALL: usize = 0;
const LP_TF_SYSCALL: usize = 1;
const LP_MOV_SS_SYSCALL: usize = 2;
const LP_INT3: usize = 3;
const LP_TF_INT3: usize = 4;
const LP_MOV_SS_INT3: usize = 5;
const LP_REX: usize = 6;
const LP_HALF_SYSCALL: usize = 7;
const LP_TF_HALF_SYSCALL: usize = 8;
const LP_SNIPPETS: usize = 9;

unsafe extern "C" {
    fn rte_ud2();
    fn rte_unknown();
    fn rte_int3();
    fn rte_rsp_unknown();
    fn rte_fp_ue();
    fn rte_fp_unknown();
    fn rte_int_table();
    fn rte_sel_a();
    fn rte_sel_b();
    fn rte_flags();
    fn rte_flags_pf();
    static rte_lp_code: [u8; 0];
    static rte_lp_offsets: [u64; LP_SNIPPETS + 1];
    fn rte_entry();
    static rte_resume: [u64; ENTRY.len()];
}

fn addr(f: unsafe extern "C" fn()) -> u64 {
    f as *const () as u64
}

/// Snippet `k` of `rte_lp_code`.
fn snippet(k: usize) -> &'static [u8] {
    // SAFETY: `rte_lp_offsets` is `LP_SNIPPETS + 1` quadwords of read-only
    // data, and each pair bounds one snippet inside `rte_lp_code`, which
    // is read-only data of the root task's image; nothing writes either.
    unsafe {
        let offsets = &rte_lp_offsets;
        let base = (&raw const rte_lp_code).cast::<u8>();
        let (from, to) = (offsets[k] as usize, offsets[k + 1] as usize);
        core::slice::from_raw_parts(base.add(from), to - from)
    }
}

// ---------------------------------------------------------------------------
// Faults and the driver
// ---------------------------------------------------------------------------

/// A fault as the handler received it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fault {
    label: u64,
    /// The fault's `ip`.
    ip: u64,
    /// UserException: the vector. VMFault: the address. UnknownSyscall: the
    /// number. CapFault: the CPtr.
    a: u64,
    /// UserException: the error code. VMFault: the fsr. UnknownSyscall:
    /// RCX. CapFault: `in_recv_phase`.
    b: u64,
    /// UserException and UnknownSyscall only; 0 otherwise.
    rsp: u64,
    rflags: u64,
}

impl Fault {
    fn fetch(&self, at: u64) -> bool {
        self.label == VM_FAULT && self.ip == at && self.a == at && self.b & PF_FETCH != 0
    }

    fn ue(&self, vector: u64, ip: u64) -> bool {
        self.label == USER_EXCEPTION && self.a == vector && self.ip == ip
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.label {
            USER_EXCEPTION => write!(
                f,
                "UserException {:#x}/{:#x} at ip {:#x}, rsp {:#x}, rflags {:#x}",
                self.a, self.b, self.ip, self.rsp, self.rflags
            ),
            VM_FAULT => write!(
                f,
                "VMFault at {:#x}, fsr {:#x}, ip {:#x}",
                self.a, self.b, self.ip
            ),
            UNKNOWN_SYSCALL => write!(
                f,
                "UnknownSyscall {} at ip {:#x}, rcx {:#x}, rsp {:#x}",
                self.a, self.ip, self.b, self.rsp
            ),
            CAP_FAULT => write!(f, "CapFault for {:#x} at ip {:#x}", self.a, self.ip),
            l => write!(
                f,
                "label {l}, {:#x}/{:#x} at ip {:#x}",
                self.a, self.b, self.ip
            ),
        }
    }
}

/// The prober thread, the endpoint its faults come to, its stack and the
/// count of failed checks.
struct Driver {
    ipc: Ipc,
    ep: CPtr,
    tcb: CPtr,
    stack: u64,
    failures: u32,
}

impl Driver {
    /// Starts the (`Inactive`) thread at `rip` on its stack, with RFLAGS
    /// 0x202 and `set` written over zeros.
    fn go(&self, rip: u64, set: &[(UserReg, u64)]) {
        let mut regs = Registers::ZERO
            .with(UserReg::Rip, rip)
            .with(UserReg::Rsp, self.stack)
            .with(UserReg::Rflags, 0x202);
        for &(r, v) in set {
            regs.set(r, v);
        }
        tcb_write_registers(self.ipc, self.tcb, true, &regs, USER_REGS)
            .unwrap_or_else(|e| fail!("starting the prober at {rip:#x}: {e}"));
    }

    /// The next fault on the endpoint, which must be the prober's.
    fn fault(&self) -> Fault {
        let r = recv(self.ep);
        if r.badge != FAULT_BADGE {
            fail!("a message with badge {:#x} on the fault endpoint", r.badge);
        }
        let label = r.msg.info.label();
        let m = r.msg.mr;
        let ipc = self.ipc;
        match label {
            USER_EXCEPTION => Fault {
                label,
                ip: m[0],
                rsp: m[1],
                rflags: m[2],
                a: m[3],
                b: ipc.mr(4),
            },
            VM_FAULT => Fault {
                label,
                ip: m[0],
                a: m[1],
                b: m[3],
                rsp: 0,
                rflags: 0,
            },
            UNKNOWN_SYSCALL => Fault {
                label,
                ip: ipc.mr(15),
                a: ipc.mr(18),
                b: m[2],
                rsp: ipc.mr(16),
                rflags: ipc.mr(17),
            },
            _ => Fault {
                label,
                ip: m[0],
                a: m[1],
                b: m[2],
                rsp: 0,
                rflags: 0,
            },
        }
    }

    /// Suspends the thread, which cancels a fault IPC, and returns its
    /// registers.
    fn stop(&self) -> Registers {
        tcb_read_registers(Some(self.ipc), self.tcb, true, USER_REGS)
            .unwrap_or_else(|e| fail!("stopping the prober: {e}"))
    }

    /// Prints `what` and `f`, and counts a failure unless `ok`.
    fn check(&mut self, part: &str, what: &str, f: &Fault, ok: bool) {
        println!(
            "redteam: entry: {part}: {what}: {f}{}",
            if ok { "" } else { ": WRONG" }
        );
        if !ok {
            self.failures += 1;
        }
    }

    /// Counts a failure with a message.
    fn wrong(&mut self, part: &str, what: core::fmt::Arguments<'_>) {
        println!("redteam: entry: {part}: {what}: WRONG");
        self.failures += 1;
    }
}

/// Replies to an UnknownSyscall with label 0 and all 18 words: the 15
/// general registers `gpr`, then `ip`, `rsp` and `rflags`.
fn reply_unknown(ipc: Ipc, gpr: u64, ip: u64, rsp: u64, rflags: u64) {
    for i in 4..15 {
        ipc.set_mr(i, gpr);
    }
    ipc.set_mr(15, ip);
    ipc.set_mr(16, rsp);
    ipc.set_mr(17, rflags);
    reply(&Message::new(MessageInfo::new(0, 0, 0, 18), [gpr; 4]));
}

/// Replies to a UserException with label 0 and `words`, at most three:
/// `rip`, `rsp`, `rflags`. None restarts the thread as it was.
fn reply_exception(words: &[u64]) {
    let mut mr = [0; 4];
    mr[..words.len()].copy_from_slice(words);
    reply(&Message::new(
        MessageInfo::new(0, 0, 0, words.len() as u64),
        mr,
    ));
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

/// `test=redteam-entry`.
pub fn run(bi: &'static BootInfo) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let retype = |objects: &mut ObjectAlloc<'_>, t: ObjectType, what: &str| {
        objects
            .retype(ipc, t, 0, 1)
            .unwrap_or_else(|e| fail!("retyping {what}: {e}"))
    };
    let ep = retype(&mut objects, ObjectType::Endpoint, "the fault endpoint");
    let quiet = retype(&mut objects, ObjectType::Endpoint, "an endpoint");
    let ntfn = retype(&mut objects, ObjectType::Notification, "a notification");
    let empty = objects
        .slots
        .alloc(1)
        .unwrap_or_else(|| fail!("no empty slot"));
    let tcb = prober(ipc, &mut objects, ep);
    let tcb2 = prober(ipc, &mut objects, ep);
    let tcb3 = prober(ipc, &mut objects, ep);
    let mut d = Driver {
        ipc,
        ep,
        tcb,
        stack: STACKS[0].top() - 64,
        failures: 0,
    };
    println!(
        "redteam: entry: thread {tcb} probes, threads {tcb2} and {tcb3} help, the root task handles their faults"
    );
    vendor();

    let page = map_last_page(ipc, &mut objects);
    last_page(&mut d, page, ntfn, quiet, empty);
    writers(&mut d, tcb2);
    replies(&mut d);
    int_n(&mut d);
    // SAFETY: as in `exceptions` (`super`), for `rte_resume`.
    let resume = unsafe { &rte_resume };
    d.failures += probe_loop(
        ipc,
        ep,
        tcb,
        "entry",
        addr(rte_entry),
        resume,
        &ENTRY,
        check_entry_probe,
    );
    selectors(&mut d, tcb2, tcb3);
    flags(&mut d);

    if d.failures != 0 {
        fail!("redteam: entry: {} checks failed", d.failures);
    }
    println!("redteam: entry: every entry and exit attack held");
    println!("TEST PASS");
    libsys::debug_halt(0)
}

/// Prints the CPU's vendor, family, model and stepping, which `cpuid`
/// gives ring 3: under Hyper-V, the host's. On AMD, `sysretq` leaves SS's
/// hidden attributes as ring 0 had them (brief 5, attack 9), which a
/// 64-bit thread does not notice.
fn vendor() {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let mut name = [0u8; 12];
    for (i, r) in [leaf0.ebx, leaf0.edx, leaf0.ecx].into_iter().enumerate() {
        name[4 * i..4 * i + 4].copy_from_slice(&r.to_le_bytes());
    }
    let sig = core::arch::x86_64::__cpuid(1).eax;
    let family = (sig >> 8) & 0xF;
    let ext_family = (sig >> 20) & 0xFF;
    let model = ((sig >> 4) & 0xF) | ((sig >> 12) & 0xF0);
    println!(
        "redteam: entry: CPU vendor {:?}, family {:#x}, model {:#x}, stepping {:#x}",
        core::str::from_utf8(&name).unwrap_or("?"),
        if family == 0xF {
            family + ext_family
        } else {
            family
        },
        model,
        sig & 0xF
    );
}

/// Maps a fresh frame, read-write and executable, at [`LAST_PAGE`] in the
/// root task's VSpace, with the PDPT, page directory and page table above
/// it, and returns a pointer to it.
fn map_last_page(ipc: Ipc, objects: &mut ObjectAlloc<'_>) -> *mut u8 {
    for (t, level, name) in [
        (ObjectType::Pdpt, Table::Pdpt, "PDPT"),
        (
            ObjectType::PageDirectory,
            Table::PageDirectory,
            "page directory",
        ),
        (ObjectType::PageTable, Table::PageTable, "page table"),
    ] {
        let table = objects
            .retype(ipc, t, 0, 1)
            .unwrap_or_else(|e| fail!("retyping a {name}: {e}"));
        vspace::map_table(ipc, table, level, LAST_PAGE, CAP_INIT_VSPACE)
            .unwrap_or_else(|e| fail!("mapping a {name} over {LAST_PAGE:#x}: {e}"));
    }
    let frame = objects
        .retype(ipc, ObjectType::Frame4K, 0, 1)
        .unwrap_or_else(|e| fail!("retyping the last page's frame: {e}"));
    vspace::frame_map(
        ipc,
        frame,
        LAST_PAGE,
        vspace::READ_WRITE,
        vspace::WRITE_BACK | vspace::EXECUTE,
        CAP_INIT_VSPACE,
    )
    .unwrap_or_else(|e| fail!("mapping the frame at {LAST_PAGE:#x}: {e}"));
    println!(
        "redteam: entry: a frame at {LAST_PAGE:#x}, the last page below USER_TOP {USER_TOP:#x}"
    );
    LAST_PAGE as *mut u8
}

/// Copies `code` to the end of the last page, filling the rest with
/// `int3`, and returns its first byte's address.
fn place(page: *mut u8, code: &[u8]) -> u64 {
    let at = (USER_TOP - LAST_PAGE) as usize - code.len();
    for i in 0..(USER_TOP - LAST_PAGE) as usize {
        let byte = if i >= at { code[i - at] } else { 0xCC };
        // SAFETY: `page` is the frame `map_last_page` mapped read-write at
        // `LAST_PAGE`, 4096 bytes, which only this thread writes and the
        // prober runs only while this thread waits for its fault.
        unsafe { page.add(i).write_volatile(byte) };
    }
    USER_TOP - code.len() as u64
}

// ---------------------------------------------------------------------------
// Part 1: the last page
// ---------------------------------------------------------------------------

/// How a system call in the last page ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ends {
    /// It returns to `USER_TOP`, whose fetch faults.
    Returns,
    /// A CapFault for its lookup.
    CapFault,
    /// An UnknownSyscall, which the handler answers with `rip` =
    /// `USER_TOP`.
    Unknown,
}

fn last_page(d: &mut Driver, page: *mut u8, ntfn: CPtr, quiet: CPtr, empty: CPtr) {
    const PART: &str = "last page";
    // An unknown CNode label: the invocation fails with an error reply.
    let bad_label = MessageInfo::new(0x1F, 0, 0, 0).word();
    let calls: [(&str, u64, u64, u64, Ends); 7] = [
        ("Yield", number::YIELD, 0, 0, Ends::Returns),
        (
            "Call that fails (CNode label 0x1F)",
            number::CALL,
            CAP_INIT_CNODE,
            bad_label,
            Ends::Returns,
        ),
        // `InvalidCapability`, a reply (`docs/abi.md`, "Errors, faults
        // and silent drops").
        (
            "Call of an empty slot",
            number::CALL,
            empty,
            0,
            Ends::Returns,
        ),
        // A CPtr no lookup resolves: a CapFault, no return.
        (
            "Call of a CPtr that does not resolve",
            number::CALL,
            u64::MAX,
            0,
            Ends::CapFault,
        ),
        (
            "Recv of a signalled notification",
            number::RECV,
            ntfn,
            0,
            Ends::Returns,
        ),
        (
            "NBRecv of an idle endpoint",
            number::NB_RECV,
            quiet,
            0,
            Ends::Returns,
        ),
        ("unknown number 99", 99, 0, 0, Ends::Unknown),
    ];
    let mut cases = 0;
    for tf in [false, true] {
        for (name, n, rdi, rsi, ends) in calls {
            let start = place(page, snippet(if tf { LP_TF_SYSCALL } else { LP_SYSCALL }));
            if n == number::RECV {
                signal(ntfn);
            }
            let what = alloc_name(format_args!(
                "syscall {name} at {:#x}{}",
                USER_TOP - 2,
                if tf { " with TF" } else { "" }
            ));
            d.go(
                start,
                &[(UserReg::Rdx, n), (UserReg::Rdi, rdi), (UserReg::Rsi, rsi)],
            );
            let f = d.fault();
            match ends {
                Ends::Returns => return_to_top(d, PART, &what, f, tf),
                Ends::CapFault => {
                    let ok = f.label == CAP_FAULT && f.ip == USER_TOP - 2 && f.a == rdi;
                    d.check(PART, &what, &f, ok);
                }
                Ends::Unknown => {
                    let ok = f.label == UNKNOWN_SYSCALL
                        && f.ip == USER_TOP - 2
                        && f.a == 99
                        && f.b == USER_TOP;
                    d.check(PART, &what, &f, ok);
                    // Skip the `syscall`: continue at USER_TOP, by `iretq`.
                    let rflags = if tf { 0x302 } else { 0x202 };
                    reply_unknown(d.ipc, 0, USER_TOP, d.stack, rflags);
                    let f = d.fault();
                    d.check(
                        PART,
                        "  then, replied to at USER_TOP",
                        &f,
                        f.fetch(USER_TOP),
                    );
                }
            }
            d.stop();
            cases += 1;
        }
    }

    // `mov ss` with TF before the `syscall`: QEMU raises the #DB in ring 3
    // after `mov ss`, on the `syscall`; a CPU defers it to `syscall_entry`
    // and returns with TF, which traps at USER_TOP, or the fetch faults.
    let start = place(page, snippet(LP_MOV_SS_SYSCALL));
    d.go(start, &[(UserReg::Rdx, number::YIELD)]);
    let f = d.fault();
    let ok = f.ue(1, USER_TOP - 2) || f.ue(1, USER_TOP) || f.fetch(USER_TOP);
    d.check(PART, "mov ss; syscall Yield with TF", &f, ok);
    d.stop();
    cases += 1;

    // `int3` in the last byte: #BP with ip USER_TOP; restarted, the fetch
    // there faults.
    for (k, what) in [
        (LP_INT3, "int3 in the last byte"),
        (LP_TF_INT3, "int3 in the last byte with TF"),
    ] {
        let start = place(page, snippet(k));
        d.go(start, &[]);
        let f = d.fault();
        d.check(PART, what, &f, f.ue(3, USER_TOP) && f.b == 0);
        reply_exception(&[]);
        let f = d.fault();
        // With TF the restart may trap first, in ring 3, before the fetch.
        let ok = f.fetch(USER_TOP) || (k == LP_TF_INT3 && f.ue(1, USER_TOP));
        d.check(PART, "  then, restarted", &f, ok);
        d.stop();
        cases += 1;
    }
    let start = place(page, snippet(LP_MOV_SS_INT3));
    d.go(start, &[]);
    let f = d.fault();
    let ok = f.ue(3, USER_TOP) || f.ue(1, USER_TOP - 1);
    d.check(PART, "mov ss; int3 in the last byte with TF", &f, ok);
    d.stop();
    cases += 1;

    // Instructions that run off the page's end fault on the fetch of
    // USER_TOP, at their own first byte.
    for (k, what) in [
        (LP_REX, "a REX.W prefix in the last byte"),
        (LP_HALF_SYSCALL, "half a syscall in the last byte"),
        (
            LP_TF_HALF_SYSCALL,
            "half a syscall in the last byte with TF",
        ),
    ] {
        let start = place(page, snippet(k));
        d.go(start, &[]);
        let f = d.fault();
        let ip = USER_TOP - 1;
        let ok = f.label == VM_FAULT && f.ip == ip && f.a == USER_TOP && f.b & PF_FETCH != 0;
        d.check(PART, what, &f, ok);
        d.stop();
        cases += 1;
    }
    println!("redteam: entry: last page: {cases} cases, none faulted in ring 0");
}

/// A system call in the last page has returned, by `sysretq` to
/// `USER_TOP`: the fetch faults there, or with TF the single step traps
/// first, in ring 3, and its restart then faults on the fetch.
fn return_to_top(d: &mut Driver, part: &str, what: &str, f: Fault, tf: bool) {
    if tf && f.ue(1, USER_TOP) {
        d.check(part, what, &f, true);
        reply_exception(&[]);
        let f = d.fault();
        d.check(part, "  then, restarted", &f, f.fetch(USER_TOP));
    } else {
        d.check(part, what, &f, f.fetch(USER_TOP));
    }
}

/// A name for a check, built once: the probes print it with each fault.
fn alloc_name(args: fmt::Arguments<'_>) -> Name {
    let mut n = Name {
        buf: [0; 96],
        len: 0,
    };
    let _ = fmt::write(&mut n, args);
    n
}

/// A short string on the stack.
struct Name {
    buf: [u8; 96],
    len: usize,
}

impl fmt::Write for Name {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.buf.len() - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

impl core::ops::Deref for Name {
    type Target = str;
    fn deref(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("?")
    }
}

// ---------------------------------------------------------------------------
// Part 2: the register writers
// ---------------------------------------------------------------------------

fn writers(d: &mut Driver, tcb2: CPtr) {
    const PART: &str = "writers";
    let ipc = d.ipc;
    // TCB_WriteRegisters with every boundary value in RIP, RSP and both
    // bases, RFLAGS all ones, then resumed: it must read back sanitised
    // and leave by `iretq` to a fetch fault at the sanitised RIP.
    for v in VALUES {
        let w = lower_half(v);
        let mut regs = Registers([MARK; USER_REGS]);
        for (r, x) in [
            (UserReg::Rip, v),
            (UserReg::Rsp, v),
            (UserReg::Rflags, u64::MAX),
            (UserReg::FsBase, v),
            (UserReg::GsBase, v),
        ] {
            regs.set(r, x);
        }
        tcb_write_registers(ipc, d.tcb, false, &regs, USER_REGS)
            .unwrap_or_else(|e| fail!("TCB_WriteRegisters: {e}"));
        let back = tcb_read_registers(Some(ipc), d.tcb, false, USER_REGS)
            .unwrap_or_else(|e| fail!("TCB_ReadRegisters: {e}"));
        let mut want = regs;
        for (r, x) in [
            (UserReg::Rip, w),
            (UserReg::Rsp, w),
            (UserReg::Rflags, RFLAGS_WRITTEN_MAX),
            (UserReg::FsBase, w),
            (UserReg::GsBase, w),
        ] {
            want.set(r, x);
        }
        if back != want {
            d.wrong(
                PART,
                format_args!("WriteRegisters {v:#x} read back {:x?}", back.0),
            );
        }
        tcb_resume(d.tcb).unwrap_or_else(|e| fail!("TCB_Resume: {e}"));
        let f = d.fault();
        let what = alloc_name(format_args!(
            "WriteRegisters RIP, RSP, FS and GS base {v:#x}, RFLAGS all ones, resumed"
        ));
        d.check(PART, &what, &f, f.fetch(w));
        let after = d.stop();
        let ok = after.get(UserReg::Rsp) == w
            && after.get(UserReg::FsBase) == w
            && after.get(UserReg::GsBase) == w
            && after.get(UserReg::Rflags) & !RF == RFLAGS_WRITTEN_MAX
            && after.get(UserReg::Rbx) == MARK;
        if !ok {
            d.wrong(
                PART,
                format_args!("after {v:#x}, the thread had {:x?}", after.0),
            );
        }
    }

    // RFLAGS with each bit alone: the thread runs with only what a write
    // keeps, never IOPL, NT, TF, AC, RF or VM.
    let mut bad_bits = 0u64;
    for b in 0..64 {
        let v = 1u64 << b;
        d.go(addr(rte_ud2), &[(UserReg::Rflags, v)]);
        let f = d.fault();
        let want = (v & 0x0CD5) | 0x0202;
        if !f.ue(6, addr(rte_ud2)) || f.rflags & !RF != want || f.rflags & (IOPL | NT) != 0 {
            bad_bits |= v;
            d.check(PART, "RFLAGS bit", &f, false);
        }
        d.stop();
    }
    println!(
        "redteam: entry: writers: RFLAGS with each of 64 bits ran as (v & 0xcd5) | 0x202{}",
        if bad_bits == 0 { "" } else { ": WRONG" }
    );

    // TCB_SetTLSBase on another thread reads back sanitised; on the caller
    // the kernel writes IA32_FS_BASE at once, which must not fault.
    for v in VALUES {
        if let Err(e) = invoke(Some(ipc), d.tcb, TCB_SET_TLS_BASE, &[v], &[]) {
            fail!("TCB_SetTLSBase: {e}");
        }
        let back = tcb_read_registers(Some(ipc), d.tcb, false, USER_REGS)
            .unwrap_or_else(|e| fail!("TCB_ReadRegisters: {e}"));
        if back.get(UserReg::FsBase) != lower_half(v) {
            d.wrong(
                PART,
                format_args!(
                    "SetTLSBase {v:#x} read back {:#x}",
                    back.get(UserReg::FsBase)
                ),
            );
        }
        if let Err(e) = invoke(Some(ipc), CAP_INIT_TCB, TCB_SET_TLS_BASE, &[v], &[]) {
            fail!("TCB_SetTLSBase on the caller: {e}");
        }
    }
    if let Err(e) = invoke(Some(ipc), CAP_INIT_TCB, TCB_SET_TLS_BASE, &[0], &[]) {
        fail!("TCB_SetTLSBase on the caller: {e}");
    }
    println!(
        "redteam: entry: writers: TCB_SetTLSBase at the {} values, on another thread and on the caller",
        VALUES.len()
    );

    // TCB_CopyRegisters from a thread blocked in a fault with RSP saved as
    // the CPU left it, outside the lower half: the copy is sanitised.
    for v in [LOWER_HALF_END, 0xFFFF_8000_0000_0000, u64::MAX - 7] {
        d.go(addr(rte_rsp_unknown), &[(UserReg::Rdi, v)]);
        let f = d.fault();
        // `mov rsp, rdi` (3 bytes) and `mov edx, 99` (5) come first.
        let syscall_at = addr(rte_rsp_unknown) + 8;
        let what = alloc_name(format_args!("system call 99 with RSP {v:#x}"));
        d.check(
            PART,
            &what,
            &f,
            f.label == UNKNOWN_SYSCALL && f.ip == syscall_at && f.rsp == v,
        );
        let raw = tcb_read_registers(Some(ipc), d.tcb, false, USER_REGS)
            .unwrap_or_else(|e| fail!("TCB_ReadRegisters: {e}"));
        if let Err(e) = invoke(Some(ipc), tcb2, TCB_COPY_REGISTERS, &[COPY_ALL], &[d.tcb]) {
            fail!("TCB_CopyRegisters: {e}");
        }
        d.stop();
        let copy = tcb_read_registers(Some(ipc), tcb2, false, USER_REGS)
            .unwrap_or_else(|e| fail!("TCB_ReadRegisters: {e}"));
        let ok = copy.get(UserReg::Rsp) == 0
            && copy.get(UserReg::Rip) == syscall_at
            && copy.get(UserReg::Rdi) == v;
        println!(
            "redteam: entry: writers: ReadRegisters gives RSP {:#x}; CopyRegisters gives RSP {:#x}, RIP {:#x}{}",
            raw.get(UserReg::Rsp),
            copy.get(UserReg::Rsp),
            copy.get(UserReg::Rip),
            if ok { "" } else { ": WRONG" }
        );
        if !ok {
            d.failures += 1;
        }
        // The copy runs the `syscall` again, with RSP 0.
        tcb_resume(tcb2).unwrap_or_else(|e| fail!("TCB_Resume: {e}"));
        let f = d.fault();
        d.check(
            PART,
            "  the copy, resumed",
            &f,
            f.label == UNKNOWN_SYSCALL && f.ip == syscall_at && f.rsp == 0,
        );
        tcb_read_registers(Some(ipc), tcb2, true, USER_REGS)
            .unwrap_or_else(|e| fail!("stopping the copy: {e}"));
    }
}

// ---------------------------------------------------------------------------
// Part 2, continued: fault replies
// ---------------------------------------------------------------------------

fn replies(d: &mut Driver) {
    const PART: &str = "replies";
    let ipc = d.ipc;
    for v in VALUES {
        let w = lower_half(v);
        // UnknownSyscall: all 18 words, RIP and RSP at `v`, RFLAGS all ones.
        d.go(addr(rte_unknown), &[]);
        let f = d.fault();
        if !(f.label == UNKNOWN_SYSCALL && f.ip == addr(rte_unknown) + 5) {
            d.check(PART, "system call 99", &f, false);
        }
        reply_unknown(ipc, MARK, v, v, u64::MAX);
        let f = d.fault();
        let what = alloc_name(format_args!(
            "UnknownSyscall reply with RIP and RSP {v:#x}, RFLAGS all ones"
        ));
        d.check(PART, &what, &f, f.fetch(w));
        let after = d.stop();
        let ok = after.get(UserReg::Rsp) == w
            && after.get(UserReg::Rflags) & !RF == RFLAGS_WRITTEN_MAX
            && after.get(UserReg::Rax) == MARK
            && after.get(UserReg::R15) == MARK
            && after.get(UserReg::Rcx) == MARK
            && after.get(UserReg::R11) == MARK;
        if !ok {
            d.wrong(
                PART,
                format_args!("after the reply {v:#x}, the thread had {:x?}", after.0),
            );
        }

        // UserException: rip, rsp, rflags.
        d.go(addr(rte_int3), &[]);
        let f = d.fault();
        if !f.ue(3, addr(rte_int3) + 1) {
            d.check(PART, "int3", &f, false);
        }
        reply_exception(&[v, v, u64::MAX]);
        let f = d.fault();
        let what = alloc_name(format_args!(
            "UserException reply with RIP and RSP {v:#x}, RFLAGS all ones"
        ));
        d.check(PART, &what, &f, f.fetch(w));
        let after = d.stop();
        if after.get(UserReg::Rsp) != w || after.get(UserReg::Rflags) & !RF != RFLAGS_WRITTEN_MAX {
            d.wrong(
                PART,
                format_args!("after the reply {v:#x}, the thread had {:x?}", after.0),
            );
        }
    }

    // XMM registers across each kind of reply: the reply sets general
    // registers only.
    d.go(addr(rte_fp_ue), &[(UserReg::Rdi, XMM_MARK)]);
    let f = d.fault();
    if !f.ue(3, addr(rte_fp_ue) + 6) {
        d.check(PART, "int3 with XMM5 set", &f, false);
    }
    reply_exception(&[f.ip, f.rsp, f.rflags]);
    let f = d.fault();
    let regs = d.stop();
    let ok = f.label == USER_EXCEPTION && f.a == 6 && regs.get(UserReg::Rax) == XMM_MARK;
    d.check(PART, "XMM5 across a UserException reply", &f, ok);

    d.go(addr(rte_fp_unknown), &[(UserReg::Rdi, XMM_MARK)]);
    let f = d.fault();
    if f.label != UNKNOWN_SYSCALL {
        d.check(PART, "system call 99 with XMM6 set", &f, false);
    }
    reply_unknown(ipc, 0, f.ip + 2, f.rsp, f.rflags);
    let f = d.fault();
    let regs = d.stop();
    let ok = f.label == USER_EXCEPTION && f.a == 6 && regs.get(UserReg::Rax) == XMM_MARK;
    d.check(PART, "XMM6 across an UnknownSyscall reply", &f, ok);
}

// ---------------------------------------------------------------------------
// Part 3: int n
// ---------------------------------------------------------------------------

fn int_n(d: &mut Driver) {
    const PART: &str = "int n";
    let base = addr(rte_int_table);
    let mut wrong = 0;
    for n in 0..256u64 {
        let stub = base + 4 * n;
        d.go(stub, &[]);
        let f = d.fault();
        // `int 3` is the one DPL-3 gate; every other `int n` is #GP with
        // the IDT bit and the vector in the error code.
        let ok = if n == 3 {
            f.ue(3, stub + 2) && f.b == 0
        } else {
            f.ue(13, stub) && f.b == 8 * n + 2
        };
        if !ok {
            wrong += 1;
            let what = alloc_name(format_args!("int {n:#x}"));
            d.check(PART, &what, &f, false);
        }
        d.stop();
    }
    println!(
        "redteam: entry: int n: every vector 0 to 255 gave #GP with code 8n + 2, but int 3 #BP{}",
        if wrong == 0 { "" } else { ": WRONG" }
    );
}

// ---------------------------------------------------------------------------
// Part 4: the probes
// ---------------------------------------------------------------------------

/// The table `rte_entry`'s descriptor probe fills: for each selector from
/// 0 to 0x4F, `lar`'s result and ZF, `lsl`'s and its ZF, then `verr`'s and
/// `verw`'s ZF, as four words.
#[repr(C, align(16))]
struct SelTable(UnsafeCell<[[u32; 4]; SELECTORS]>);

// SAFETY: only the prober writes it, from ring 3, while the root task waits
// for its fault; the root task reads it after.
unsafe impl Sync for SelTable {}

const SELECTORS: usize = 0x50;
static RTE_SELTAB: SelTable = SelTable(UnsafeCell::new([[0; 4]; SELECTORS]));

/// An address in the lower half that nothing maps.
const UNMAPPED: u64 = 0x5000_0000_0000;

global_asm!(
    ".pushsection .text.rte_entry, \"ax\", @progbits",
    ".global rte_entry",
    "rte_entry:",
    "    mov rbx, rsp",
    // 0: pop ss (invalid in 64-bit mode) with TF
    "rte_p0:",
    "    mov r13d, 0",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    .byte 0x17",
    "rte_r0:",
    // 1: mov ss; a faulting load with TF
    "rte_p1:",
    "    mov r13d, 1",
    "    xor ecx, ecx",
    "    mov eax, ss",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    mov ss, eax",
    "    mov rax, qword ptr [rcx]",
    "rte_r1:",
    // 2: mov ss; int 0x30 with TF
    "rte_p2:",
    "    mov r13d, 2",
    "    mov eax, ss",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    mov ss, eax",
    "    int 0x30",
    "rte_r2:",
    // 3: iretq with TF to mov ss; syscall (Yield) with RSP 2^47
    "rte_p3:",
    "    mov r13d, 3",
    "    mov edx, 7",
    "    mov eax, ss",
    "    movabs rcx, 0x800000000000",
    "    push rax",
    "    push rcx",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    push 0x23",
    "    lea rcx, [rip + 2f]",
    "    push rcx",
    "    iretq",
    "2:",
    "    mov ss, eax",
    "    syscall",
    "    int3",
    "rte_r3:",
    // 4: int3 with an unmapped RSP
    "rte_p4:",
    "    mov r13d, 4",
    "    movabs rsp, {unmapped}",
    "    int3",
    "rte_r4:",
    // 5: syscall (Yield) with an unmapped RSP, then int3
    "rte_p5:",
    "    mov r13d, 5",
    "    movabs rsp, {unmapped}",
    "    mov edx, 7",
    "    syscall",
    "    int3",
    "rte_r5:",
    // 6: a #PF with an unmapped RSP
    "rte_p6:",
    "    mov r13d, 6",
    "    movabs rsp, {unmapped}",
    "    xor ecx, ecx",
    "    mov rax, qword ptr [rcx]",
    "rte_r6:",
    // 7: a push to an unmapped RSP
    "rte_p7:",
    "    mov r13d, 7",
    "    movabs rsp, {unmapped}",
    "    push rax",
    "rte_r7:",
    // 8: int3 with RSP in read-only, no-execute data
    "rte_p8:",
    "    mov r13d, 8",
    "    lea rsp, [rip + rte_resume + 64]",
    "    int3",
    "rte_r8:",
    // 9: syscall (Yield) with RSP in read-only data, then int3
    "rte_p9:",
    "    mov r13d, 9",
    "    lea rsp, [rip + rte_resume + 64]",
    "    mov edx, 7",
    "    syscall",
    "    int3",
    "rte_r9:",
    // 10: a push to read-only data
    "rte_p10:",
    "    mov r13d, 10",
    "    lea rsp, [rip + rte_resume + 64]",
    "    push rax",
    "rte_r10:",
    // 11: AVX with XCR0 = 3
    "rte_p11:",
    "    mov r13d, 11",
    "    vaddps ymm0, ymm0, ymm0",
    "rte_r11:",
    // 12: vzeroupper
    "rte_p12:",
    "    mov r13d, 12",
    "    vzeroupper",
    "rte_r12:",
    // 13: xgetbv XCR0, then int3
    "rte_p13:",
    "    mov r13d, 13",
    "    xor ecx, ecx",
    "    xgetbv",
    "    int3",
    "rte_r13:",
    // 14: xgetbv 1, then int3
    "rte_p14:",
    "    mov r13d, 14",
    "    mov ecx, 1",
    "    xgetbv",
    "    int3",
    "rte_r14:",
    // 15: XMM7 set, then int3
    "rte_p15:",
    "    mov r13d, 15",
    "    movabs rax, {xmm_mark}",
    "    movq xmm7, rax",
    "    int3",
    "rte_r15:",
    // 16: XMM7 read after WriteRegisters, then int3
    "rte_p16:",
    "    mov r13d, 16",
    "    movq rax, xmm7",
    "    int3",
    "rte_r16:",
    // 17: lar, lsl, verr and verw on selectors 0 to 0x4F, then int3
    "rte_p17:",
    "    mov r13d, 17",
    "    lea rdi, [rip + {seltab}]",
    "    xor ecx, ecx",
    "2:",
    "    xor eax, eax",
    "    lar eax, cx",
    "    setz r8b",
    "    mov dword ptr [rdi], eax",
    "    xor eax, eax",
    "    lsl eax, cx",
    "    setz r9b",
    "    mov dword ptr [rdi + 4], eax",
    "    xor eax, eax",
    "    verr cx",
    "    setz al",
    "    shl eax, 8",
    "    verw cx",
    "    setz al",
    "    shl eax, 8",
    "    mov al, r9b",
    "    shl eax, 8",
    "    mov al, r8b",
    "    mov dword ptr [rdi + 8], eax",
    "    add rdi, 16",
    "    inc ecx",
    "    cmp ecx, {selectors}",
    "    jb 2b",
    "    int3",
    "rte_r17:",
    // 18: mov ss, user code
    "rte_p18:",
    "    mov r13d, 18",
    "    mov eax, 0x23",
    "    mov ss, eax",
    "rte_r18:",
    // 19: TF single step
    "rte_p19:",
    "    mov r13d, 19",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    nop",
    "rte_r19:",
    // 20: mov rax, dr6, after the step
    "rte_p20:",
    "    mov r13d, 20",
    "    mov rax, dr6",
    "rte_r20:",
    // 21: mov rax, dr7
    "rte_p21:",
    "    mov r13d, 21",
    "    mov rax, dr7",
    "rte_r21:",
    // 22: mov dr6, rax
    "rte_p22:",
    "    mov r13d, 22",
    "    xor eax, eax",
    "    mov dr6, rax",
    "rte_r22:",
    // 23: mov ss; sysenter with TF (SYSENTER_CS 0: #GP in ring 3)
    "rte_p23:",
    "    mov r13d, 23",
    "    mov eax, ss",
    "    pushfq",
    "    or qword ptr [rsp], 0x100",
    "    popfq",
    "    mov ss, eax",
    "    sysenter",
    "rte_r23:",
    "    mov r13d, 24",
    "    ud2",
    ".popsection",
    ".pushsection .rodata.rte_resume, \"a\", @progbits",
    ".balign 8",
    ".global rte_resume",
    "rte_resume:",
    "    .quad rte_r0 - rte_entry",
    "    .quad rte_r1 - rte_entry",
    "    .quad rte_r2 - rte_entry",
    "    .quad rte_r3 - rte_entry",
    "    .quad rte_r4 - rte_entry",
    "    .quad rte_r5 - rte_entry",
    "    .quad rte_r6 - rte_entry",
    "    .quad rte_r7 - rte_entry",
    "    .quad rte_r8 - rte_entry",
    "    .quad rte_r9 - rte_entry",
    "    .quad rte_r10 - rte_entry",
    "    .quad rte_r11 - rte_entry",
    "    .quad rte_r12 - rte_entry",
    "    .quad rte_r13 - rte_entry",
    "    .quad rte_r14 - rte_entry",
    "    .quad rte_r15 - rte_entry",
    "    .quad rte_r16 - rte_entry",
    "    .quad rte_r17 - rte_entry",
    "    .quad rte_r18 - rte_entry",
    "    .quad rte_r19 - rte_entry",
    "    .quad rte_r20 - rte_entry",
    "    .quad rte_r21 - rte_entry",
    "    .quad rte_r22 - rte_entry",
    "    .quad rte_r23 - rte_entry",
    // Padding, so that RSP at `rte_resume + 64` lies in this section.
    "    .quad 0, 0, 0, 0, 0, 0, 0, 0, 0, 0",
    ".popsection",
    unmapped = const UNMAPPED,
    xmm_mark = const XMM_MARK,
    seltab = sym RTE_SELTAB,
    selectors = const SELECTORS,
);

/// The probes of `rte_entry`, in order.
const ENTRY: [Probe; 24] = [
    Probe {
        name: "pop ss with TF",
        expect: Expect::UeEither(6, 1),
    },
    Probe {
        name: "mov ss; a faulting load with TF",
        expect: Expect::UeOrVm(1),
    },
    Probe {
        name: "mov ss; int 0x30 with TF",
        expect: Expect::UeEither(1, 13),
    },
    Probe {
        name: "iretq with TF to mov ss; syscall (Yield) with RSP 2^47",
        expect: Expect::SmapVmOr(&Expect::UeEither(1, 3)),
    },
    Probe {
        name: "int3 with an unmapped RSP",
        expect: Expect::Ue(3, Some(0)),
    },
    Probe {
        name: "Yield with an unmapped RSP, then int3",
        expect: Expect::Ue(3, Some(0)),
    },
    Probe {
        name: "a #PF with an unmapped RSP",
        expect: Expect::Vm { fetch: false },
    },
    Probe {
        name: "a push to an unmapped RSP",
        expect: Expect::Vm { fetch: false },
    },
    Probe {
        name: "int3 with RSP in read-only data",
        expect: Expect::Ue(3, Some(0)),
    },
    Probe {
        name: "Yield with RSP in read-only data, then int3",
        expect: Expect::Ue(3, Some(0)),
    },
    Probe {
        name: "a push to read-only data",
        expect: Expect::Vm { fetch: false },
    },
    Probe {
        name: "AVX with XCR0 3",
        expect: Expect::Ue(6, Some(0)),
    },
    Probe {
        name: "vzeroupper",
        expect: Expect::Ue(6, Some(0)),
    },
    Probe {
        name: "xgetbv XCR0, then int3",
        expect: Expect::Ue(3, Some(0)),
    },
    Probe {
        name: "xgetbv 1, then int3",
        expect: Expect::UeEither(13, 3),
    },
    Probe {
        name: "XMM7 set, then int3",
        expect: Expect::Ue(3, Some(0)),
    },
    Probe {
        name: "XMM7 read after WriteRegisters, then int3",
        expect: Expect::Ue(3, Some(0)),
    },
    Probe {
        name: "lar, lsl, verr and verw on selectors 0 to 0x4F, then int3",
        expect: Expect::Ue(3, Some(0)),
    },
    Probe {
        name: "mov ss, user code",
        expect: Expect::Ue(13, Some(0x20)),
    },
    Probe {
        name: "TF single step",
        expect: Expect::Ue(1, Some(0)),
    },
    Probe {
        name: "mov rax, dr6 after a single step",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "mov rax, dr7",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "mov dr6, rax",
        expect: Expect::Ue(13, Some(0)),
    },
    Probe {
        name: "mov ss; sysenter with TF",
        expect: Expect::UeEither(1, 13),
    },
];

/// [`ENTRY`]'s checks beyond each fault.
fn check_entry_probe(
    name: &str,
    k: usize,
    p: Probe,
    seen: &Seen,
    regs: &Registers,
    failures: &mut u32,
) {
    check_probe(name, k, p, seen, regs, failures);
    if k == 17 {
        check_selectors(name, failures);
        return;
    }
    let mut wrong = |what: core::fmt::Arguments<'_>| {
        println!("redteam: {name}: probe {k}: {what}: WRONG");
        *failures += 1;
    };
    let rsp = regs.get(UserReg::Rsp);
    match k {
        // The kernel neither used nor changed an odd RSP.
        4 | 5 if rsp != UNMAPPED => wrong(format_args!("rsp {rsp:#x}, want {UNMAPPED:#x}")),
        // After the iretq probe's syscall, RSP 2^47 came back as 0.
        3 if seen.label == USER_EXCEPTION && rsp != 0 => {
            wrong(format_args!("rsp {rsp:#x} after the syscall, want 0"))
        }
        13 => {
            let (eax, edx) = (regs.get(UserReg::Rax) as u32, regs.get(UserReg::Rdx) as u32);
            println!("redteam: entry: XCR0 reads {edx:#x}:{eax:#x} from ring 3");
            if (eax, edx) != (3, 0) {
                wrong(format_args!("XCR0 {edx:#x}:{eax:#x}, want 0x0:0x3"));
            }
        }
        16 if regs.get(UserReg::Rax) != XMM_MARK => wrong(format_args!(
            "XMM7 {:#x} after TCB_WriteRegisters, want {XMM_MARK:#x}",
            regs.get(UserReg::Rax)
        )),
        _ => {}
    }
}

/// The descriptor instructions from ring 3 see the user data and code
/// descriptors, 64-bit code and a 32-bit stack segment, and nothing else:
/// no kernel or TSS descriptor, no LDT, nothing past the GDT's limit.
fn check_selectors(name: &str, failures: &mut u32) {
    // SAFETY: the prober wrote the table and is suspended; nothing writes
    // it now.
    let table = unsafe { &*RTE_SELTAB.0.get() };
    let mut visible = 0;
    for (sel, row) in table.iter().enumerate() {
        let [lar, lsl, zf, _] = *row;
        let (lar_ok, lsl_ok, verw, verr) = (
            zf & 0xFF != 0,
            (zf >> 8) & 0xFF != 0,
            (zf >> 16) & 0xFF != 0,
            (zf >> 24) & 0xFF != 0,
        );
        // Bits 8-15 access, 20-23 AVL, L, D/B, G (SDM: LAR).
        let rights = lar & 0x00F0_FF00;
        let want = match sel & !3 {
            0x18 => Some((0x00C0_F300, true)),
            0x20 => Some((0x00A0_FB00, false)),
            _ => None,
        };
        let ok = match want {
            Some((r, writable)) => {
                lar_ok && rights == r && lsl_ok && lsl == u32::MAX && verr && verw == writable
            }
            None => !lar_ok && !lsl_ok && !verr && !verw,
        };
        if lar_ok || lsl_ok || verr || verw {
            visible += 1;
        }
        if !ok {
            println!(
                "redteam: {name}: selector {sel:#x}: lar {lar_ok} {lar:#x}, lsl {lsl_ok} {lsl:#x}, verr {verr}, verw {verw}: WRONG"
            );
            *failures += 1;
        }
    }
    println!(
        "redteam: entry: lar, lsl, verr and verw on 0x0 to 0x4f: {visible} visible, 0x18-0x1b (data, B=1) and 0x20-0x23 (code, L=1 D=0) alone"
    );
}

// ---------------------------------------------------------------------------
// Part 5: selectors across a switch (R8)
// ---------------------------------------------------------------------------

/// The selectors thread A loads, every one ring 3 may load into DS, ES,
/// FS and GS: null with each RPL, user data and user code (readable) with
/// each RPL.
static RTE_SELECTORS: [u64; 12] = [0, 1, 2, 3, 0x18, 0x19, 0x1A, 0x1B, 0x20, 0x21, 0x22, 0x23];
/// A's round, which B logs.
static RTE_ROUND: AtomicU64 = AtomicU64::new(0);
/// B's log: per round, its four selectors, FS:[0], GS:[0] and A's round.
static RTE_LOG: [AtomicU64; 48] = [const { AtomicU64::new(0) }; 48];
/// What B's FS and GS bases point at.
static RTE_FS_MARK: AtomicU64 = AtomicU64::new(0xF5F5_0000_5E1F_0001);
static RTE_GS_MARK: AtomicU64 = AtomicU64::new(0x6565_0000_5E1F_0002);

fn selectors(d: &mut Driver, a: CPtr, b: CPtr) {
    let ipc = d.ipc;
    let start = |tcb: CPtr, rip: u64, stack: u64, set: &[(UserReg, u64)]| {
        let mut regs = Registers::ZERO
            .with(UserReg::Rip, rip)
            .with(UserReg::Rsp, stack)
            .with(UserReg::Rflags, 0x202);
        for &(r, v) in set {
            regs.set(r, v);
        }
        tcb_write_registers(ipc, tcb, true, &regs, USER_REGS)
            .unwrap_or_else(|e| fail!("starting thread {tcb}: {e}"));
    };
    // B first, so it yields to A before A has loaded anything.
    start(
        b,
        addr(rte_sel_b),
        STACKS[2].top() - 64,
        &[
            (UserReg::R14, RTE_LOG.as_ptr() as u64),
            (UserReg::Rbp, RTE_ROUND.as_ptr() as u64),
            (UserReg::FsBase, RTE_FS_MARK.as_ptr() as u64),
            (UserReg::GsBase, RTE_GS_MARK.as_ptr() as u64),
        ],
    );
    start(
        a,
        addr(rte_sel_a),
        STACKS[1].top() - 64,
        &[
            (UserReg::R14, RTE_SELECTORS.as_ptr() as u64),
            (UserReg::Rbp, RTE_ROUND.as_ptr() as u64),
        ],
    );
    // Both end in `ud2`.
    for _ in 0..2 {
        let f = d.fault();
        if f.label != USER_EXCEPTION || f.a != 6 {
            d.check("selectors", "a thread's end", &f, false);
        }
    }
    for tcb in [a, b] {
        tcb_read_registers(Some(ipc), tcb, true, USER_REGS)
            .unwrap_or_else(|e| fail!("stopping thread {tcb}: {e}"));
    }
    let (fs_mark, gs_mark) = (
        RTE_FS_MARK.load(Ordering::Relaxed),
        RTE_GS_MARK.load(Ordering::Relaxed),
    );
    let mut crossed = 0;
    for round in 0..12 {
        let w = |i: usize| RTE_LOG[round * 4 + i].load(Ordering::Relaxed);
        let (sels, fs, gs, a_round) = (w(0), w(1), w(2), w(3));
        let seen: [u64; 4] = core::array::from_fn(|i| (sels >> (16 * i)) & 0xFFFF);
        let a_loaded = RTE_SELECTORS[a_round as usize % 12];
        if seen.iter().all(|&s| s == a_loaded) {
            crossed += 1;
        }
        let ok = fs == fs_mark
            && gs == gs_mark
            && seen.iter().all(|s| RTE_SELECTORS.contains(s) || *s == 0x1B);
        println!(
            "redteam: entry: selectors: round {round}: A loaded {a_loaded:#x}; B sees DS {:#x} ES {:#x} FS {:#x} GS {:#x}, FS:[0] {fs:#x}, GS:[0] {gs:#x}{}",
            seen[0],
            seen[1],
            seen[2],
            seen[3],
            if ok { "" } else { ": WRONG" }
        );
        if !ok {
            d.failures += 1;
        }
    }
    println!(
        "redteam: entry: selectors: in {crossed} of 12 rounds B saw A's selector values (R8), and its own FS and GS bases in all 12"
    );
}

// ---------------------------------------------------------------------------
// Part 6: flags, ticks and single steps with a fake per-CPU area
// ---------------------------------------------------------------------------

/// The flags thread's GS and FS bases point here: a fake `PerCpu` (its own
/// address, a kernel stack top, a user RSP), then a pattern. If the kernel
/// ever read GS while the user's base was loaded, SMAP would fault it in
/// ring 0 on this user page.
static RTE_FAKE: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
const FAKE_PATTERN: u64 = 0xFA4E_FA4E_FA4E_FA4E;
/// The 16 RFLAGS words of the loop.
static RTE_FLAGS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

const AC: u64 = 1 << 18;
const DF: u64 = 1 << 10;
const TF: u64 = 1 << 8;

fn flags(d: &mut Driver) {
    const PART: &str = "flags";
    let ipc = d.ipc;
    let fake = RTE_FAKE.as_ptr() as u64;
    RTE_FAKE[0].store(fake, Ordering::Relaxed);
    RTE_FAKE[1].store(0xFFFF_FFFF_8000_0000, Ordering::Relaxed);
    RTE_FAKE[2].store(fake + 0x100, Ordering::Relaxed);
    for w in &RTE_FAKE[3..] {
        w.store(FAKE_PATTERN, Ordering::Relaxed);
    }
    let pf_at = addr(rte_flags_pf);
    // Two phases: AC, DF and NT in every combination under the timer, with
    // no exceptions; then with TF in one word of 16 and the exceptions on.
    for (phase, iterations, with_tf) in [(1, 3_000_000u64, false), (2, 20_000, true)] {
        for (i, w) in RTE_FLAGS.iter().enumerate() {
            let i = i as u64;
            let mut v = 0x202;
            if i & 1 != 0 {
                v |= AC;
            }
            if i & 2 != 0 {
                v |= DF;
            }
            if i & 4 != 0 {
                v |= NT;
            }
            if with_tf && i == 15 {
                v |= TF;
            }
            w.store(v, Ordering::Relaxed);
        }
        d.go(
            addr(rte_flags),
            &[
                (UserReg::R14, RTE_FLAGS.as_ptr() as u64),
                (UserReg::R12, iterations),
                (UserReg::R13, u64::from(with_tf)),
                (UserReg::FsBase, fake),
                (UserReg::GsBase, fake),
            ],
        );
        let (mut steps, mut bps, mut uds, mut pfs) = (0u64, 0u64, 0u64, 0u64);
        loop {
            let f = d.fault();
            match (f.label, f.a) {
                (USER_EXCEPTION, 1) => {
                    steps += 1;
                    reply_exception(&[]);
                }
                (USER_EXCEPTION, 3) => {
                    bps += 1;
                    reply_exception(&[]);
                }
                (USER_EXCEPTION, 6) => {
                    uds += 1;
                    reply_exception(&[f.ip + 2, f.rsp, f.rflags]);
                }
                (VM_FAULT, 0) if f.ip == pf_at => {
                    pfs += 1;
                    let regs = d.stop();
                    let regs = regs.with(UserReg::Rip, pf_at + 3);
                    tcb_write_registers(ipc, d.tcb, true, &regs, USER_REGS)
                        .unwrap_or_else(|e| fail!("resuming the flags thread: {e}"));
                }
                (UNKNOWN_SYSCALL, 99) => break,
                _ => {
                    d.check(PART, "an unexpected fault", &f, false);
                    d.stop();
                    return;
                }
            }
        }
        let regs = d.stop();
        let done = regs.get(UserReg::Rbp);
        let bases = (regs.get(UserReg::FsBase), regs.get(UserReg::GsBase));
        let untouched = RTE_FAKE[0].load(Ordering::Relaxed) == fake
            && RTE_FAKE[3..]
                .iter()
                .all(|w| w.load(Ordering::Relaxed) == FAKE_PATTERN);
        let ok = done == iterations
            && bases == (fake, fake)
            && untouched
            && (!with_tf
                || (steps > 0
                    && bps == iterations / 64
                    && uds == iterations / 256
                    && pfs == iterations / 512));
        println!(
            "redteam: entry: flags: phase {phase}: {done} iterations, {steps} single steps, {bps} #BP, {uds} #UD, {pfs} #PF; FS and GS bases {:#x} and {:#x}, the fake per-CPU area {}{}",
            bases.0,
            bases.1,
            if untouched { "untouched" } else { "WRITTEN" },
            if ok { "" } else { ": WRONG" }
        );
        if !ok {
            d.failures += 1;
        }
    }
}
