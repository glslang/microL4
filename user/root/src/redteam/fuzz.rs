//! `test=redteam-fuzz`, the M10 red team's ring-3 system-call fuzzer
//! (`docs/redteam/briefs/6-syscall-fuzzer.md`): thread F issues random
//! system calls and invocations with random registers, from
//! `root::fuzz`'s generator, on the real kernel's entry, exit, objects,
//! paging and preemption, while the root task's own thread W, the watcher,
//! answers F's faults, restarts it, ends the epochs and checks what no
//! panic would show.
//!
//! | Thread | Priority | Where | Does |
//! | --- | --- | --- | --- |
//! | W | 250 (MCP 255) | the root task's | sets up, answers F's faults on E (N bound), restarts F, ends epochs, prints |
//! | F | 200, MCP 150 | a VSpace of its own from the root task's image; CSpace C | the invocations |
//! | L | 1 | the root task's, on `STACKS[0]` | signals N with badge 2: only when F is blocked |
//! | arena threads | ≤ 150 | VSpaces and CSpaces from the arena | run, fault and block |
//!
//! The PIT at 100 Hz on GSI 2 is W's watchdog: 20 ticks without F's
//! counter moving end the epoch early. At each epoch's end W suspends F,
//! revokes the arena and its originals of everything else it put in C,
//! and checks that every slot of C is empty, that the arena retypes whole,
//! and that the canary frames just before and just after the arena hold
//! their pattern. F's state (its generator, its model of C, the call in
//! flight) is in its own data pages and survives every restart; its
//! counter, outcome table and longest calls are on a page W maps read-only.
//!
//! Command line: `fuzz.seed=<s>`, `fuzz.count=<n>` (20,000),
//! `fuzz.epoch=<n>` (5,000), `fuzz.trace_from=<n>` (W prints each
//! invocation from the `n`th on, the first `n` rerun exactly as before),
//! `fuzz.release=1` (the release kernel: W prints through COM1's IOPort and
//! ends through the exit port).

use core::cell::UnsafeCell;
use core::fmt::Write;

use libsys::bootinfo::{
    CAP_INIT_CNODE, CAP_INIT_TCB, CAP_INIT_VSPACE, CAP_IO_PORT_CONTROL, CAP_IRQ_CONTROL,
};
use libsys::device::{
    ioport_control_issue, ioport_out8, irq_control_get_ioapic, irq_control_get_isa,
    irq_control_get_msi, irq_handler_ack, irq_handler_set_notification,
};
use libsys::invoke::{
    cnode_copy, cnode_mint, cnode_move, cnode_revoke, tcb_bind_notification, tcb_configure,
    tcb_resume, tcb_set_priority, tcb_set_sched_params, tcb_suspend, tcb_write_registers,
    untyped_retype,
};
use libsys::output::{IoPort, Polled};
use libsys::vspace::{self, READ, READ_WRITE, Table, WRITE_BACK};
use libsys::{
    BootInfo, CPtr, Error, Ipc, IpcBufferFrame, Message, MessageInfo, ObjectAlloc, ObjectType,
    Registers, Rights, Slot, SyscallError, UserReg, cmdline, rdtsc, recv, reply,
};
use root::fuzz::{self, Gen, Inv, KINDS, Kind, Model, OUTCOMES, slot};
use root::process::Plan;

use crate::servers;
use crate::spawn::{self, STACKS, Thread};

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// Where W prints: the debug console, or COM1 through its IOPort on the
/// release kernel, which prints nothing itself.
static mut COM1: CPtr = 0;

fn com1() -> CPtr {
    // SAFETY: W, the only thread that runs this module's printing, writes
    // `COM1` once in `run` before anything prints; no other thread reads
    // it.
    unsafe { COM1 }
}

macro_rules! out {
    ($($arg:tt)*) => {{
        if com1() == 0 {
            libsys::println!($($arg)*);
        } else {
            let _ = writeln!(Polled::com1(IoPort(com1())), $($arg)*);
        }
    }};
}

macro_rules! wfail {
    ($($arg:tt)*) => {{
        out!("TEST FAIL: redteam: fuzz: {}", format_args!($($arg)*));
        libsys::exit(1)
    }};
}

fn ok<T>(r: Result<T, Error>, what: &str) -> T {
    r.unwrap_or_else(|e| wfail!("{what}: {e}"))
}

fn rs(n: CPtr) -> Slot {
    Slot::root_cnode(n)
}

// ---------------------------------------------------------------------------
// What F and W share
// ---------------------------------------------------------------------------

/// F's shared page: at [`SHARED`] read-write in F's VSpace, at
/// [`W_SHARED`] read-only in W's.
const SHARED: u64 = 0x4000_0000;
/// W's own window: a page directory and table of its own at 2 GiB, for
/// the shared page and the canaries.
const W_WINDOW: u64 = 0x8000_0000;
const W_SHARED: u64 = W_WINDOW;
const W_CANARY: u64 = W_WINDOW + 0x1000;

const MAGIC: u64 = 0xF022_F022_0006_0010;
/// F's badge on E.
const F_BADGE: u64 = 0xF0;
/// L's and the PIT's badges on N.
const L_BADGE: u64 = 2;
const PIT_BADGE: u64 = 4;
/// The `rdi` W puts in its reply to an UnknownSyscall fault, which F
/// reads as "faulted".
const FAULTED: u64 = 0xFA17_ED00_FA17_ED00;
/// Unknown numbers F issues to talk to W: its epoch is done, trace this
/// call, a check broke.
const DONE: u64 = 0xF022_0000_0000_D0E5;
const TRACE: u64 = 0xF022_0000_0000_76AC;
const FAIL: u64 = 0xF022_0000_0000_FA11;
/// F's flags, in `rcx` at its entry.
const F_RESET: u64 = 1;
const F_EPOCH: u64 = 2;
const F_SELF: u64 = 4;
const F_RELEASE: u64 = 8;
/// Labels below this are counted for the longest calls.
const LABELS: usize = 0x90;
/// Fault labels.
const CAP_FAULT: u64 = 1;
const UNKNOWN_SYSCALL: u64 = 2;
const USER_EXCEPTION: u64 = 3;

#[repr(C)]
struct Shared {
    magic: u64,
    counter: u64,
    /// The generator's state at the last checkpoint.
    rng: u64,
    /// Outcomes by the target's kind in F's model and the error code (11
    /// faulted, 12 no kernel reply).
    outcomes: [[u32; OUTCOMES]; KINDS],
    /// The longest `Call` on a kernel object by label, in TSC ticks.
    longest: [u64; LABELS],
    /// The call in flight, for a trace or a failure.
    current: [u64; 28],
    /// A broken check: a code and what F saw.
    fail: u64,
    fail_words: [u64; 8],
}

const _: () = assert!(core::mem::size_of::<Shared>() <= 4096);

fn inv_words(inv: &Inv) -> [u64; 28] {
    let mut w = [0; 28];
    w[0] = inv.number;
    w[1] = inv.rdi;
    w[2] = inv.rsi;
    w[3..11].copy_from_slice(&inv.mrs);
    w[11..14].copy_from_slice(&inv.caps);
    w[14..17].copy_from_slice(&inv.recv);
    w[17..23].copy_from_slice(&inv.other);
    w[23] = inv.rsp.unwrap_or(0);
    w[24] = inv.rsp.is_some() as u64;
    w[25] = inv.flags;
    w
}

// ---------------------------------------------------------------------------
// F
// ---------------------------------------------------------------------------

/// The registers of one raw system call: inputs, then what came back.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Frame {
    /// rdx, rdi, rsi, r10, r8, r9, r15, rax, rbx, rbp, r12, r13, r14.
    input: [u64; 13],
    rsp: u64,
    flags: u64,
    use_rsp: u64,
    /// The same thirteen, then rsp and rflags.
    output: [u64; 15],
}

// The raw call: every register from the frame, RSP if asked and RFLAGS
// bits, `syscall`, every register back. Frame pointer and stack pointer
// are kept in statics, so no register is spared.
core::arch::global_asm!(
    ".pushsection .text.rtf_syscall,\"ax\",@progbits",
    ".global rtf_syscall",
    "rtf_syscall:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rip + {saved_rsp}], rsp",
    "mov [rip + {frame}], rdi",
    "mov r11, rdi",
    // The RFLAGS to issue with, on this stack.
    "pushfq",
    "mov rax, [r11 + 14*8]",
    "or [rsp], rax",
    "mov rdx, [r11 + 0*8]",
    "mov rdi, [r11 + 1*8]",
    "mov rsi, [r11 + 2*8]",
    "mov r10, [r11 + 3*8]",
    "mov r8, [r11 + 4*8]",
    "mov r9, [r11 + 5*8]",
    "mov r15, [r11 + 6*8]",
    "mov rax, [r11 + 7*8]",
    "mov rbx, [r11 + 8*8]",
    "mov rbp, [r11 + 9*8]",
    "mov r12, [r11 + 10*8]",
    "mov r13, [r11 + 11*8]",
    "mov r14, [r11 + 12*8]",
    "cmp qword ptr [r11 + 15*8], 0",
    "je 2f",
    // RSP from the frame, RFLAGS as they are: the generator never asks
    // for both.
    "mov rsp, [r11 + 13*8]",
    "syscall",
    "jmp 3f",
    "2:",
    // TF, AC, DF or NT, set by the last instruction before `syscall`.
    "popfq",
    "syscall",
    "3:",
    "mov [rip + {out_rsp}], rsp",
    "mov rsp, [rip + {saved_rsp}]",
    "push rax",
    "mov rax, [rip + {frame}]",
    "mov [rax + 16*8], rdx",
    "mov [rax + 17*8], rdi",
    "mov [rax + 18*8], rsi",
    "mov [rax + 19*8], r10",
    "mov [rax + 20*8], r8",
    "mov [rax + 21*8], r9",
    "mov [rax + 22*8], r15",
    "pop rdx",
    "mov [rax + 23*8], rdx",
    "mov [rax + 24*8], rbx",
    "mov [rax + 25*8], rbp",
    "mov [rax + 26*8], r12",
    "mov [rax + 27*8], r13",
    "mov [rax + 28*8], r14",
    "mov rdx, [rip + {out_rsp}]",
    "mov [rax + 29*8], rdx",
    "pushfq",
    "pop rdx",
    "mov [rax + 30*8], rdx",
    // TF, DF, AC and NT off again.
    "mov rdx, 0xFFFFFFFFFFFBBAFF",
    "pushfq",
    "and [rsp], rdx",
    "popfq",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
    ".popsection",
    saved_rsp = sym RTF_SAVED_RSP,
    frame = sym RTF_FRAME,
    out_rsp = sym RTF_OUT_RSP,
);

unsafe extern "C" {
    fn rtf_syscall(frame: *mut Frame);
}

#[unsafe(no_mangle)]
static mut RTF_SAVED_RSP: u64 = 0;
#[unsafe(no_mangle)]
static mut RTF_FRAME: u64 = 0;
#[unsafe(no_mangle)]
static mut RTF_OUT_RSP: u64 = 0;

/// F's own state, in its data pages: F alone runs in its VSpace.
struct FState {
    magic: u64,
    generator: Gen,
    model: Model,
    counter: u64,
    inflight: bool,
    current: Inv,
    kind: Kind,
}

struct FCell(UnsafeCell<FState>);

// SAFETY: only F touches it, one thread in a VSpace of its own; W's copy
// of the image's data is never used.
unsafe impl Sync for FCell {}

static F_STATE: FCell = FCell(UnsafeCell::new(FState {
    magic: 0,
    generator: Gen::new(0, false),
    model: Model {
        slots: [Kind::Empty; 256],
    },
    counter: 0,
    inflight: false,
    current: Inv::NONE,
    kind: Kind::Empty,
}));

fn shared() -> &'static mut Shared {
    // SAFETY: W mapped a frame read-write at `SHARED` in F's VSpace before
    // F first ran, page-aligned, and F is the one thread there; W reads
    // it through a read-only mapping of its own. Every bit pattern is a
    // valid `Shared`.
    unsafe { &mut *(SHARED as *mut Shared) }
}

/// An unknown system call W answers: `number` names it.
fn tell_w(number: u64) {
    let mut f = Frame {
        input: [number, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..Frame::default()
    };
    // SAFETY: `rtf_syscall` reads and writes only `f` and its statics and
    // restores every callee-saved register and the stack; W answers
    // these numbers by echoing every register, `ip` + 2.
    unsafe { rtf_syscall(&mut f) };
}

/// Publishes check `code`'s words and the call that broke it, whether or
/// not tracing has reached it, then asks W to end the run.
fn f_fail(code: u64, words: [u64; 8], inv: &Inv) -> ! {
    let s = shared();
    s.fail = code;
    s.fail_words = words;
    s.current = inv_words(inv);
    loop {
        tell_w(FAIL);
    }
}

/// F's entry: `seed`, the counter at which this epoch ends, the first call
/// to trace, and the flags.
extern "C" fn f_main(seed: u64, stop_at: u64, trace_from: u64, flags: u64) -> ! {
    // SAFETY: see `FCell`.
    let st = unsafe { &mut *F_STATE.0.get() };
    let sh = shared();
    if flags & F_RESET != 0 || st.magic != MAGIC {
        st.magic = MAGIC;
        st.generator = Gen::new(seed, flags & F_RELEASE != 0);
        st.counter = 0;
        st.inflight = false;
        sh.counter = 0;
        sh.outcomes = [[0; OUTCOMES]; KINDS];
        sh.longest = [0; LABELS];
    }
    sh.magic = MAGIC;
    if flags & F_EPOCH != 0 {
        st.model = Model::start(flags & F_SELF != 0);
        st.generator.dumped = false;
        if st.inflight {
            // The epoch ended with a call in flight.
            st.inflight = false;
            st.counter += 1;
        }
    }
    if st.inflight {
        // Restarted after a fault: the call faulted.
        st.inflight = false;
        sh.outcomes[st.kind as usize][fuzz::FAULTED] += 1;
        st.counter += 1;
        // Whatever it did is unknown.
        for s in st.model.slots.iter_mut().skip(slot::FREE as usize) {
            if *s != Kind::Empty {
                *s = Kind::Unknown;
            }
        }
    }
    sh.counter = st.counter;
    let ipc = Ipc::root();
    loop {
        if st.counter >= stop_at {
            tell_w(DONE);
            continue;
        }
        let inv = st.generator.next(&st.model);
        let kind = st
            .model
            .resolve(inv.rdi)
            .map_or(Kind::Unknown, |n| st.model.get(n));
        st.current = inv;
        st.kind = kind;
        st.inflight = true;
        sh.rng = st.generator.rng.0;
        if st.counter >= trace_from {
            sh.current = inv_words(&inv);
            tell_w(TRACE);
        }
        for (i, &v) in inv.mrs.iter().enumerate().skip(4) {
            ipc.set_mr(i, v);
        }
        ipc.set_caps(&inv.caps);
        ipc.set_receive_slot(Some(Slot::new(inv.recv[0], inv.recv[1], inv.recv[2])));
        let mut f = Frame {
            input: [
                inv.number,
                inv.rdi,
                inv.rsi,
                inv.mrs[0],
                inv.mrs[1],
                inv.mrs[2],
                inv.mrs[3],
                inv.other[0],
                inv.other[1],
                inv.other[2],
                inv.other[3],
                inv.other[4],
                inv.other[5],
            ],
            rsp: inv.rsp.unwrap_or(0),
            flags: inv.flags,
            use_rsp: inv.rsp.is_some() as u64,
            output: [0; 15],
        };
        let t0 = rdtsc();
        // SAFETY: as in `tell_w`; any number may fault, and W answers an
        // UnknownSyscall with every register as the fault message gave
        // it, a UserException with `rip`, `rsp` and `rflags`, and any
        // other fault by restarting F at this entry.
        unsafe { rtf_syscall(&mut f) };
        let took = rdtsc() - t0;
        st.inflight = false;
        let o = f.output;
        let (rdx, rdi, rsi) = (o[0], o[1], o[2]);
        let mrs = [o[3], o[4], o[5], o[6]];
        let sent = [inv.mrs[0], inv.mrs[1], inv.mrs[2], inv.mrs[3]];
        let others_in = [
            f.input[7],
            f.input[8],
            f.input[9],
            f.input[10],
            f.input[11],
            f.input[12],
            inv.number,
        ];
        let others_out = [o[7], o[8], o[9], o[10], o[11], o[12], rdx];
        let mut words = [0u64; 8];
        words[0] = st.counter;
        // Every system call keeps rax, rbx, rbp, r12 to r14 and rdx, and a
        // fault W answered gives them all back.
        if others_in != others_out {
            words[1..7].copy_from_slice(&others_out[..6]);
            words[7] = rdx;
            f_fail(1, words, &inv);
        }
        // RSP comes back as F left it, if it was a user address.
        if inv.rsp.is_some_and(|r| r < 0x0000_8000_0000_0000) && o[13] != inv.rsp.unwrap() {
            words[1] = o[13];
            f_fail(2, words, &inv);
        }
        let outcome;
        if rdi == FAULTED {
            // An UnknownSyscall W answered: the message gave back F's
            // rsi and message registers too.
            if rsi != inv.rsi || mrs != sent {
                words[1] = rsi;
                words[2..6].copy_from_slice(&mrs);
                f_fail(3, words, &inv);
            }
            outcome = fuzz::FAULTED;
        } else if inv.number == 1 && kind.is_kernel_object() {
            match fuzz::check_reply(rdi, rsi, mrs, sent) {
                Ok(code) => {
                    outcome = code as usize;
                    if code == 0 {
                        st.generator.succeeded(inv);
                        let l = inv.label() as usize;
                        if l < LABELS && took > sh.longest[l] {
                            sh.longest[l] = took;
                        }
                    }
                }
                Err(_) => {
                    words[1] = rdi;
                    words[2] = rsi;
                    words[3..7].copy_from_slice(&mrs);
                    f_fail(4, words, &inv);
                }
            }
        } else {
            // After Send, NBSend and Reply, rdi, rsi and MR0 to MR3 are as
            // F left them.
            if matches!(inv.number, 3 | 4 | 6) && (rdi != inv.rdi || rsi != inv.rsi || mrs != sent)
            {
                words[1] = rdi;
                words[2] = rsi;
                words[3..7].copy_from_slice(&mrs);
                f_fail(5, words, &inv);
            }
            outcome = fuzz::NO_REPLY;
        }
        sh.outcomes[kind as usize][outcome] += 1;
        let res = fuzz::Result {
            number: inv.number,
            rdi,
            rsi,
        };
        if rdi != FAULTED {
            fuzz::update(&mut st.model, &inv, &res);
        }
        st.counter += 1;
        sh.counter = st.counter;
    }
}

// ---------------------------------------------------------------------------
// L
// ---------------------------------------------------------------------------

/// L: signals N with badge 2 for as long as it runs, which is only when
/// nothing above priority 1 is runnable.
extern "C" fn l_main(ntfn: u64, _: u64, _: u64, _: u64) -> ! {
    loop {
        libsys::signal(ntfn);
    }
}

// ---------------------------------------------------------------------------
// W
// ---------------------------------------------------------------------------

struct Config {
    seed: u64,
    count: u64,
    epoch: u64,
    trace_from: u64,
    release: bool,
}

fn number(bi: &BootInfo, key: &str, default: u64) -> u64 {
    match cmdline::value(bi.cmdline(), key) {
        None => default,
        Some(v) => v
            .parse()
            .unwrap_or_else(|_| wfail!("{key}={v} is not a number")),
    }
}

/// Root slots of the objects W remakes every epoch from the arena, and
/// the ones it keeps.
struct W {
    ipc: Ipc,
    cfg: Config,
    /// E, N and N's badged copies.
    e: CPtr,
    /// F's TCB, CNode C, VSpace and IPC buffer frame.
    f_tcb: CPtr,
    c: CPtr,
    f_pml4: CPtr,
    f_buffer: CPtr,
    f_entry_rsp: u64,
    f_buffer_addr: u64,
    /// The arena untyped (16 MiB) and a slot for the whole-retype check.
    arena: CPtr,
    arena_bits: u64,
    whole: CPtr,
    /// 64 free root slots the epoch's objects take.
    epoch_slots: CPtr,
    /// The handlers and the IOPort W keeps the originals of.
    msi: CPtr,
    gsi5: CPtr,
    com2: CPtr,
    pit_handler: CPtr,
    /// The canary frames, mapped at `W_CANARY` and the next page.
    canaries: [CPtr; 2],
    /// The shared page, read-only.
    tsc_hz: u64,
    epoch_no: u64,
    started: u64,
}

const CANARY: u64 = 0xCA4A_21E5_0F0F_F0F0;

fn shared_ro() -> &'static Shared {
    // SAFETY: `setup` mapped a read-only copy of F's shared frame at
    // `W_SHARED` in this VSpace; F writes it, so W reads only words it
    // tolerates seeing mid-update. Every bit pattern is a valid `Shared`.
    unsafe { &*(W_SHARED as *const Shared) }
}

fn canary_page(i: u64) -> &'static mut [u64; 512] {
    // SAFETY: `setup` mapped canary frame `i` read-write at `W_CANARY` +
    // `i` pages in this VSpace and no other; W is the one thread that
    // touches it.
    unsafe { &mut *((W_CANARY + i * 0x1000) as *mut [u64; 512]) }
}

pub fn run(bi: &'static BootInfo) -> ! {
    let ipc = Ipc::root();
    let cfg = Config {
        seed: number(bi, "fuzz.seed", 1),
        count: number(bi, "fuzz.count", 20_000),
        epoch: number(bi, "fuzz.epoch", 5_000).max(1),
        trace_from: number(bi, "fuzz.trace_from", u64::MAX),
        release: cmdline::value(bi.cmdline(), "fuzz.release") == Some("1"),
    };
    let mut objects = ObjectAlloc::new(bi);
    if cfg.release {
        let exit = servers::exit_port(ipc, &mut objects, bi);
        libsys::output::set_exit_port(exit);
        let port = objects.slots.alloc(1).unwrap_or_else(|| libsys::exit(1));
        if ioport_control_issue(ipc, CAP_IO_PORT_CONTROL, 0x3F8, 0x3FF, rs(port)).is_err() {
            libsys::exit(1);
        }
        // SAFETY: W is the only thread yet, and the only one that prints.
        unsafe { COM1 = port };
    }
    let mut w = setup(bi, ipc, &mut objects, cfg);
    out!(
        "redteam: fuzz: seed {}: {} invocations in epochs of {}, F at priority 200 (MCP 150), W at 250, L at 1, the PIT at 100 Hz{}",
        w.cfg.seed,
        w.cfg.count,
        w.cfg.epoch,
        if w.cfg.release {
            ", release kernel"
        } else {
            ""
        }
    );
    w.started = rdtsc();
    let mut reset = true;
    let mut last_checkpoint = 0;
    while shared_ro().counter < w.cfg.count || reset {
        let start = if reset { 0 } else { shared_ro().counter };
        let stop = (start + w.cfg.epoch).min(w.cfg.count);
        let self_epoch = w.epoch_no % 4 == 3;
        w.start_epoch(self_epoch);
        w.start_f(
            stop,
            F_EPOCH | if reset { F_RESET } else { 0 } | if self_epoch { F_SELF } else { 0 },
        );
        reset = false;
        w.serve(stop, self_epoch);
        w.end_epoch(self_epoch);
        let n = shared_ro().counter;
        let secs_x1000 = (rdtsc() - w.started) * 1000 / w.tsc_hz.max(1);
        out!(
            "redteam: fuzz: epoch {}: {} invocations, {} a second",
            w.epoch_no,
            n,
            n * 1000 / secs_x1000.max(1)
        );
        if n / 10_000 > last_checkpoint {
            last_checkpoint = n / 10_000;
            out!(
                "redteam: fuzz: checkpoint {n}: generator {:#x} (progress only; replay with fuzz.seed={} fuzz.trace_from=<n>)",
                shared_ro().rng,
                w.cfg.seed
            );
        }
        w.epoch_no += 1;
    }
    w.finish()
}

fn setup(bi: &'static BootInfo, ipc: Ipc, objects: &mut ObjectAlloc, cfg: Config) -> W {
    let retype = |o: &mut ObjectAlloc, ty, bits, n| {
        o.retype(ipc, ty, bits, n)
            .unwrap_or_else(|e| wfail!("retyping {n} {ty:?}: {e}"))
    };
    let slots =
        |o: &mut ObjectAlloc, n| o.slots.alloc(n).unwrap_or_else(|| wfail!("no free slots"));
    let e = retype(objects, ObjectType::Endpoint, 0, 1);
    let n = retype(objects, ObjectType::Notification, 0, 1);
    ok(
        tcb_bind_notification(ipc, CAP_INIT_TCB, n),
        "binding N to W",
    );
    // W's window at 2 GiB: a page directory and a page table.
    let pd = retype(objects, ObjectType::PageDirectory, 0, 1);
    let pt = retype(objects, ObjectType::PageTable, 0, 1);
    ok(
        vspace::map_table(ipc, pd, Table::PageDirectory, W_WINDOW, CAP_INIT_VSPACE),
        "W's page directory",
    );
    ok(
        vspace::map_table(ipc, pt, Table::PageTable, W_WINDOW, CAP_INIT_VSPACE),
        "W's page table",
    );
    // F's VSpace from the image, as a server's, and its shared page.
    let plan = Plan::new(servers::image(bi), bi.user_image_frames)
        .unwrap_or_else(|e| wfail!("the root task's image: {e}"));
    let scratch = plan.scratch().unwrap_or_else(|| wfail!("no scratch page"));
    let space = servers::vspace(ipc, objects, &plan, scratch);
    let fpd = retype(objects, ObjectType::PageDirectory, 0, 1);
    let fpt = retype(objects, ObjectType::PageTable, 0, 1);
    ok(
        vspace::map_table(ipc, fpd, Table::PageDirectory, SHARED, space.pml4),
        "F's page directory",
    );
    ok(
        vspace::map_table(ipc, fpt, Table::PageTable, SHARED, space.pml4),
        "F's page table",
    );
    let sh = retype(objects, ObjectType::Frame4K, 0, 1);
    let sh_ro = slots(objects, 1);
    ok(
        cnode_copy(ipc, rs(sh_ro), rs(sh), Rights::READ),
        "copying the shared page",
    );
    ok(
        vspace::frame_map(ipc, sh, SHARED, READ_WRITE, WRITE_BACK, space.pml4),
        "F's shared page",
    );
    ok(
        vspace::frame_map(ipc, sh_ro, W_SHARED, READ, WRITE_BACK, CAP_INIT_VSPACE),
        "W's shared page",
    );
    let f_tcb = retype(objects, ObjectType::Tcb, 0, 1);
    let c = retype(objects, ObjectType::CNode, 8, 1);
    // The arena and its canaries: from a 64 MiB untyped P, B, the arena
    // and D at 16 MiB each; the last page of B and the first of D.
    let p = retype(objects, ObjectType::Untyped, 26, 1);
    let bad = slots(objects, 3);
    ok(
        untyped_retype(
            ipc,
            p,
            ObjectType::Untyped,
            24,
            Slot::cnode_itself(CAP_INIT_CNODE),
            bad,
            3,
        ),
        "B, the arena and D",
    );
    let (b, arena, d) = (bad, bad + 1, bad + 2);
    let halves = slots(objects, 2 * 12 + 2);
    let mut cur = b;
    for i in 0..12 {
        let at = halves + 2 * i;
        ok(
            untyped_retype(
                ipc,
                cur,
                ObjectType::Untyped,
                23 - i,
                Slot::cnode_itself(CAP_INIT_CNODE),
                at,
                2,
            ),
            "halving B",
        );
        cur = at + 1;
    }
    let before = halves + 24;
    let after = halves + 25;
    ok(
        untyped_retype(
            ipc,
            cur,
            ObjectType::Frame4K,
            0,
            Slot::cnode_itself(CAP_INIT_CNODE),
            before,
            1,
        ),
        "the canary before",
    );
    ok(
        untyped_retype(
            ipc,
            d,
            ObjectType::Frame4K,
            0,
            Slot::cnode_itself(CAP_INIT_CNODE),
            after,
            1,
        ),
        "the canary after",
    );
    let addr = |f| ok(vspace::frame_get_address(f), "a frame's address");
    let arena_at = ok(vspace::frame_get_address(before), "the canary") + 0x1000;
    if addr(after) != arena_at + (1 << 24) {
        wfail!(
            "the canaries are not next to the arena: {:#x}, {:#x}, arena at {arena_at:#x}",
            addr(before),
            addr(after)
        );
    }
    for (i, f) in [before, after].into_iter().enumerate() {
        ok(
            vspace::frame_map(
                ipc,
                f,
                W_CANARY + 0x1000 * i as u64,
                READ_WRITE,
                WRITE_BACK,
                CAP_INIT_VSPACE,
            ),
            "a canary",
        );
        let page = canary_page(i as u64);
        for (j, v) in page.iter_mut().enumerate() {
            *v = CANARY ^ j as u64;
        }
    }
    let whole = slots(objects, 1);
    let epoch_slots = slots(objects, 64);
    // The handlers and the IOPort F gets copies of.
    let msi = slots(objects, 1);
    ok(
        irq_control_get_msi(ipc, CAP_IRQ_CONTROL, rs(msi)).map(|_| ()),
        "GetMSI",
    );
    let gsi5 = slots(objects, 1);
    ok(
        irq_control_get_ioapic(ipc, CAP_IRQ_CONTROL, 5, true, false, rs(gsi5)).map(|_| ()),
        "GetIOAPIC(5)",
    );
    let com2 = slots(objects, 1);
    ok(
        ioport_control_issue(ipc, CAP_IO_PORT_CONTROL, 0x2F8, 0x2FF, rs(com2)),
        "COM2's ports",
    );
    // The PIT at 100 Hz on GSI 2, bound to N with its badge.
    let pit = slots(objects, 1);
    ok(
        ioport_control_issue(ipc, CAP_IO_PORT_CONTROL, 0x40, 0x43, rs(pit)),
        "the PIT's ports",
    );
    let pit_handler = slots(objects, 1);
    ok(
        irq_control_get_isa(ipc, CAP_IRQ_CONTROL, 0, rs(pit_handler)).map(|_| ()),
        "the PIT's IRQ",
    );
    let n_pit = slots(objects, 1);
    ok(
        cnode_mint(ipc, rs(n_pit), rs(n), Rights::WRITE, PIT_BADGE),
        "N for the PIT",
    );
    ok(
        irq_handler_set_notification(ipc, pit_handler, n_pit),
        "binding the PIT",
    );
    let divisor: u16 = 11932;
    let [lo, hi] = divisor.to_le_bytes();
    ok(ioport_out8(pit, 0x43, 0x34), "PIT mode");
    ok(ioport_out8(pit, 0x40, lo), "PIT divisor");
    ok(ioport_out8(pit, 0x40, hi), "PIT divisor");
    ok(irq_handler_ack(pit_handler), "the PIT's first Ack");
    // L, at priority 1.
    let l = retype(objects, ObjectType::Tcb, 0, 1);
    let n_l = slots(objects, 1);
    ok(
        cnode_mint(ipc, rs(n_l), rs(n), Rights::WRITE, L_BADGE),
        "N for L",
    );
    let t = Thread {
        tcb: l,
        fault_ep: 0,
        stack: STACKS[0],
        entry: l_main,
        args: [n_l, 0, 0, 0],
    };
    ok(spawn::prepare(ipc, &t), "preparing L");
    ok(tcb_set_priority(ipc, l, CAP_INIT_TCB, 1), "L's priority");
    ok(tcb_resume(l), "starting L");
    // W drops to 250; its MCP stays 255.
    ok(
        tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, 250),
        "W's priority",
    );
    let end = plan.image().end;
    W {
        ipc,
        cfg,
        e,
        f_tcb,
        c,
        f_pml4: space.pml4,
        f_buffer: space.buffer,
        f_entry_rsp: end - 8,
        f_buffer_addr: end,
        arena,
        arena_bits: 24,
        whole,
        epoch_slots,
        msi,
        gsi5,
        com2,
        pit_handler,
        canaries: [before, after],
        tsc_hz: bi.tsc_hz,
        epoch_no: 0,
        started: 0,
    }
}

impl W {
    fn c_slot(&self, n: u64) -> Slot {
        Slot::new(self.c, n, 8)
    }

    /// Puts the epoch's starting set in C.
    fn start_epoch(&mut self, self_epoch: bool) {
        let ipc = self.ipc;
        let root = Slot::cnode_itself(CAP_INIT_CNODE);
        let s = self.epoch_slots;
        // The arena: two halves, the first for the starting objects.
        ok(
            untyped_retype(
                ipc,
                self.arena,
                ObjectType::Untyped,
                self.arena_bits - 1,
                root,
                s,
                2,
            ),
            "the arena's halves",
        );
        let (a0, a1) = (s, s + 1);
        let mut next = s + 2;
        let mut make = |ty: ObjectType, bits: u64, n: u64| {
            let at = next;
            next += n;
            ok(
                untyped_retype(ipc, a0, ty, bits, root, at, n),
                "an epoch's object",
            );
            at
        };
        let ep = make(ObjectType::Endpoint, 0, 2);
        let ntfn = make(ObjectType::Notification, 0, 2);
        let ca = make(ObjectType::CNode, 4, 1);
        let cb = make(ObjectType::CNode, 4, 1);
        let tcbs = make(ObjectType::Tcb, 0, 2);
        let pml4 = make(ObjectType::Pml4, 0, 2);
        let pdpt = make(ObjectType::Pdpt, 0, 2);
        let pd = make(ObjectType::PageDirectory, 0, 2);
        let pt = make(ObjectType::PageTable, 0, 2);
        let frames = make(ObjectType::Frame4K, 0, 7);
        let big = make(ObjectType::Frame2M, 0, 1);
        let small = make(ObjectType::Untyped, 16, 1);
        // The mapped VSpace: PDPT, page directory and table, frames at
        // 2 MiB.
        ok(
            vspace::map_table(ipc, pdpt, Table::Pdpt, 0, pml4),
            "the arena PDPT",
        );
        ok(
            vspace::map_table(ipc, pd, Table::PageDirectory, 0, pml4),
            "the arena page directory",
        );
        ok(
            vspace::map_table(ipc, pt, Table::PageTable, 0x20_0000, pml4),
            "the arena page table",
        );
        for i in 0..2 {
            ok(
                vspace::frame_map(
                    ipc,
                    frames + i,
                    0x20_0000 + 0x1000 * i,
                    READ_WRITE,
                    WRITE_BACK,
                    pml4,
                ),
                "an arena frame",
            );
        }
        // CNode A holds copies; CNode B the arena threads' fault endpoint
        // and a notification.
        let a = |n: u64| Slot::new(ca, n, 4);
        let b = |n: u64| Slot::new(cb, n, 4);
        ok(cnode_copy(ipc, a(0), rs(ep), Rights::ALL), "CNode A");
        ok(cnode_copy(ipc, a(1), rs(ntfn), Rights::ALL), "CNode A");
        ok(
            cnode_copy(ipc, a(2), rs(frames + 3), Rights::ALL),
            "CNode A",
        );
        ok(cnode_mint(ipc, b(1), rs(ep), Rights::ALL, 0xB1), "CNode B");
        ok(cnode_copy(ipc, b(2), rs(ntfn + 1), Rights::ALL), "CNode B");
        // The arena threads: CSpace B with its 60-bit guard (CPtr 1 is
        // B's slot 1), the mapped VSpace, a buffer, priority 100.
        for i in 0..2 {
            let t = tcbs + i;
            let buffer = IpcBufferFrame {
                addr: 0x10_0000,
                frame: frames + 2,
            };
            ok(
                tcb_configure(ipc, t, 1, cb, 60, pml4, Some(buffer)),
                "an arena thread",
            );
            ok(
                tcb_set_sched_params(ipc, t, CAP_INIT_TCB, 100, 100),
                "an arena thread's priority",
            );
            let regs = Registers::ZERO
                .with(UserReg::Rip, 0x20_0000)
                .with(UserReg::Rsp, 0x20_1FF0)
                .with(UserReg::Rflags, 0x202);
            ok(
                tcb_write_registers(ipc, t, true, &regs, 3),
                "starting an arena thread",
            );
        }
        // C: itself, F's fault endpoint, the arena's second half, and the
        // rest.
        let cs = |n| self.c_slot(n);
        ok(
            cnode_copy(ipc, cs(slot::C), rs(self.c), Rights::ALL),
            "C in slot 1",
        );
        ok(
            cnode_mint(ipc, cs(slot::FAULT_EP), rs(self.e), Rights::ALL, F_BADGE),
            "F's fault endpoint",
        );
        ok(cnode_move(ipc, cs(slot::ARENA), rs(a1)), "the arena");
        for i in 0..2 {
            ok(
                cnode_mint(
                    ipc,
                    cs(slot::EP_BADGED + i),
                    rs(ep + i),
                    Rights(Rights::WRITE.0 | (Rights::READ.0 * i as u8)),
                    0x60 + i,
                ),
                "a badged endpoint",
            );
            ok(
                cnode_mint(
                    ipc,
                    cs(slot::NTFN_BADGED + i),
                    rs(ntfn + i),
                    if i == 0 { Rights::WRITE } else { Rights::READ },
                    0x80 + i,
                ),
                "a badged notification",
            );
        }
        let moves = [
            (slot::EP, ep, 2),
            (slot::NTFN, ntfn, 2),
            (slot::TCB, tcbs, 2),
            (slot::PML4, pml4, 1),
            (slot::PML4 + 1, pdpt, 1),
            (slot::PML4 + 2, pd, 1),
            (slot::PML4 + 3, pt, 1),
            (slot::MAPPED, frames, 3),
            (slot::PML4_FREE, pml4 + 1, 1),
            (slot::PML4_FREE + 1, pdpt + 1, 1),
            (slot::PML4_FREE + 2, pd + 1, 1),
            (slot::PML4_FREE + 3, pt + 1, 1),
            (slot::FRAME, frames + 3, 4),
            (slot::FRAME_2M, big, 1),
            (slot::UNTYPED, small, 1),
        ];
        for (dst, src, n) in moves {
            for i in 0..n {
                ok(cnode_move(ipc, cs(dst + i), rs(src + i)), "moving into C");
            }
        }
        ok(
            cnode_mint(ipc, cs(slot::CNODE_A), rs(ca), Rights::ALL, 4),
            "CNode A in C",
        );
        ok(
            cnode_mint(ipc, cs(slot::CNODE_B), rs(cb), Rights::ALL, 60),
            "CNode B in C",
        );
        ok(
            cnode_copy(ipc, cs(slot::HANDLER), rs(self.msi), Rights::ALL),
            "the MSI handler",
        );
        ok(
            cnode_copy(ipc, cs(slot::HANDLER + 1), rs(self.gsi5), Rights::ALL),
            "the GSI 5 handler",
        );
        ok(
            cnode_copy(ipc, cs(slot::IOPORT), rs(self.com2), Rights::ALL),
            "COM2's ports",
        );
        if self_epoch {
            ok(
                cnode_copy(ipc, cs(slot::SELF_TCB), rs(self.f_tcb), Rights::ALL),
                "F's own TCB",
            );
        }
    }

    /// Configures F and starts it at its entry with a fresh stack.
    fn start_f(&self, stop: u64, flags: u64) {
        let ipc = self.ipc;
        let _ = tcb_suspend(self.f_tcb);
        let buffer = IpcBufferFrame {
            addr: self.f_buffer_addr,
            frame: self.f_buffer,
        };
        ok(
            tcb_configure(
                ipc,
                self.f_tcb,
                slot::FAULT_EP << 8,
                self.c,
                48,
                self.f_pml4,
                Some(buffer),
            ),
            "configuring F",
        );
        ok(
            tcb_set_sched_params(ipc, self.f_tcb, CAP_INIT_TCB, 150, 200),
            "F's priority",
        );
        // The fixed slots F may have emptied: C and its fault endpoint.
        let _ = cnode_copy(ipc, self.c_slot(slot::C), rs(self.c), Rights::ALL);
        let _ = cnode_mint(
            ipc,
            self.c_slot(slot::FAULT_EP),
            rs(self.e),
            Rights::ALL,
            F_BADGE,
        );
        let flags = flags | if self.cfg.release { F_RELEASE } else { 0 };
        let regs = Registers::ZERO
            .with(UserReg::Rip, f_main as *const () as u64)
            .with(UserReg::Rsp, self.f_entry_rsp)
            .with(UserReg::Rflags, 0x202)
            .with(UserReg::Rdi, self.cfg.seed)
            .with(UserReg::Rsi, stop)
            .with(UserReg::Rdx, self.cfg.trace_from)
            .with(UserReg::Rcx, flags);
        ok(
            tcb_write_registers(ipc, self.f_tcb, true, &regs, UserReg::Rdi.index() + 1),
            "starting F",
        );
    }

    /// Answers F until it reaches `stop`, or the watchdog ends the epoch.
    fn serve(&self, stop: u64, self_epoch: bool) {
        let mut last = shared_ro().counter;
        let mut idle_ticks = 0;
        loop {
            let r = recv(self.e);
            if r.badge & (L_BADGE | PIT_BADGE) != 0 && r.badge != F_BADGE {
                if r.badge & PIT_BADGE != 0 {
                    let _ = irq_handler_ack(self.pit_handler);
                    let now = shared_ro().counter;
                    if now == last {
                        idle_ticks += 1;
                    } else {
                        idle_ticks = 0;
                        last = now;
                    }
                    if idle_ticks >= 20 {
                        out!(
                            "redteam: fuzz: no progress for 20 ticks at {now}: the epoch ends early"
                        );
                        return;
                    }
                }
                if r.badge & L_BADGE != 0 {
                    // F is blocked: restart it.
                    if shared_ro().counter >= stop {
                        return;
                    }
                    self.start_f(stop, 0);
                }
                continue;
            }
            if r.badge != F_BADGE {
                // A message no one should send here: answer and go on.
                reply(&Message::new(MessageInfo::new(1, 0, 0, 0), [0; 4]));
                continue;
            }
            let label = r.msg.info.label();
            match label {
                UNKNOWN_SYSCALL => {
                    let ipc = self.ipc;
                    let mut words = [0u64; 18];
                    for (i, w) in words.iter_mut().enumerate() {
                        *w = if i < 4 { r.msg.mr[i] } else { ipc.mr(i) };
                    }
                    let number = ipc.mr(18);
                    if number == DONE && shared_ro().counter >= stop {
                        return;
                    }
                    if number == TRACE {
                        out!(
                            "redteam: fuzz: trace {}: {:x?}",
                            shared_ro().counter,
                            &shared_ro().current[..26]
                        );
                    } else if number == FAIL {
                        let s = shared_ro();
                        wfail!(
                            "F's check {} broke at invocation {}: {:#x?}; the call: {:x?}",
                            s.fail,
                            s.fail_words[0],
                            &s.fail_words[1..],
                            &s.current[..26]
                        );
                    } else if !matches!(number, DONE) {
                        // A number that names nothing: "faulted" in rdi.
                        words[5] = FAULTED;
                    }
                    words[15] += 2;
                    for (i, &v) in words.iter().enumerate().skip(4) {
                        ipc.set_mr(i, v);
                    }
                    reply(&Message::new(
                        MessageInfo::new(0, 0, 0, 18),
                        [words[0], words[1], words[2], words[3]],
                    ));
                }
                USER_EXCEPTION => {
                    let rflags = r.msg.mr[2] & !((1 << 8) | (1 << 18) | (1 << 14) | (1 << 10));
                    reply(&Message::new(
                        MessageInfo::new(0, 0, 0, 3),
                        [r.msg.mr[0], r.msg.mr[1], rflags, 0],
                    ));
                }
                _ => {
                    // A CapFault, a VMFault or a forged message: stop the
                    // sender if it faulted, and restart F.
                    let _ = CAP_FAULT;
                    reply(&Message::new(MessageInfo::new(1, 0, 0, 0), [0; 4]));
                    if shared_ro().counter >= stop {
                        return;
                    }
                    self.start_f(stop, 0);
                }
            }
            let _ = self_epoch;
        }
    }

    /// The epoch's end: F stops, everything F held goes, and the checks.
    fn end_epoch(&self, self_epoch: bool) {
        let ipc = self.ipc;
        ok(tcb_suspend(self.f_tcb), "suspending F");
        for (what, s) in [
            ("the arena", self.arena),
            ("C", self.c),
            ("E", self.e),
            ("F's TCB", self.f_tcb),
            ("the MSI handler", self.msi),
            ("the GSI 5 handler", self.gsi5),
            ("COM2's ports", self.com2),
        ] {
            ok(cnode_revoke(rs(s)), what);
        }
        // Every slot of C is empty: a Move of a slot onto itself finds
        // nothing to move.
        for n in 0..256 {
            match cnode_move(ipc, self.c_slot(n), self.c_slot(n)) {
                Err(e) if matches!(e.kernel(), Some(SyscallError::FailedLookup { .. })) => {}
                other => wfail!(
                    "epoch {}: slot {n} of C holds something after the revokes: {other:?}",
                    self.epoch_no
                ),
            }
        }
        // The arena retypes whole: no object of the epoch is left in it.
        let root = Slot::cnode_itself(CAP_INIT_CNODE);
        if let Err(e) = untyped_retype(
            ipc,
            self.arena,
            ObjectType::Untyped,
            self.arena_bits,
            root,
            self.whole,
            1,
        ) {
            wfail!(
                "epoch {}: the arena does not retype whole after its revoke: {e}",
                self.epoch_no
            );
        }
        ok(cnode_revoke(rs(self.arena)), "the arena's whole child");
        for i in 0..2 {
            let page = canary_page(i);
            for (j, &v) in page.iter().enumerate() {
                if v != CANARY ^ j as u64 {
                    wfail!("epoch {}: canary {i} word {j} is {v:#x}", self.epoch_no);
                }
            }
        }
        let s = shared_ro();
        if s.magic != MAGIC && !self_epoch {
            wfail!(
                "epoch {}: F's shared page lost its magic word",
                self.epoch_no
            );
        }
        let _ = self.canaries;
    }

    fn finish(&self) -> ! {
        let s = shared_ro();
        let n = s.counter;
        let ticks = rdtsc() - self.started;
        let secs_x1000 = ticks * 1000 / self.tsc_hz.max(1);
        let rate = n * 1000 / secs_x1000.max(1);
        let names = [
            "empty",
            "unknown",
            "Untyped",
            "TCB",
            "Endpoint",
            "Notification",
            "CNode",
            "Frame",
            "PageTable",
            "PageDirectory",
            "PDPT",
            "PML4",
            "IRQHandler",
            "IOPort",
            "Reply",
        ];
        out!(
            "redteam: fuzz: outcomes by the target's kind in F's model: NoError, errors 1 to 10, faulted, no kernel reply"
        );
        let mut total_ok = 0u64;
        let mut kernel_replies = 0u64;
        for (k, row) in s.outcomes.iter().enumerate() {
            if row.iter().all(|&c| c == 0) {
                continue;
            }
            out!("redteam: fuzz:   {:>13}: {:?}", names[k], row);
            if Kind::ALL[k].is_kernel_object() {
                total_ok += u64::from(row[0]);
                kernel_replies += row[..11].iter().map(|&c| u64::from(c)).sum::<u64>();
            }
        }
        // The longest calls, the top ten.
        let mut longest: [(u64, usize); LABELS] = core::array::from_fn(|l| (s.longest[l], l));
        longest.sort_unstable_by(|a, b| b.cmp(a));
        for &(t, l) in longest.iter().take(10).filter(|(t, _)| *t > 0) {
            out!(
                "redteam: fuzz: longest label {l:#04x}: {} us",
                t * 1_000_000 / self.tsc_hz.max(1)
            );
        }
        // Every kind of the starting set reached NoError, and enough calls
        // did.
        for k in [
            Kind::Untyped,
            Kind::Tcb,
            Kind::CNode,
            Kind::Frame,
            Kind::PageTable,
            Kind::PageDirectory,
            Kind::Pdpt,
            Kind::IrqHandler,
            Kind::IoPort,
        ] {
            if s.outcomes[k as usize][0] == 0 && n >= 10_000 {
                wfail!("no {} invocation reached NoError", names[k as usize]);
            }
        }
        if n >= 10_000 && total_ok * 10 < kernel_replies {
            wfail!("only {total_ok} of {kernel_replies} kernel replies were NoError");
        }
        out!(
            "redteam: fuzz: seed {}: {n} invocations, {total_ok} NoError of {kernel_replies} kernel replies, {rate} a second, {} epochs, no kernel panic",
            self.cfg.seed,
            self.epoch_no
        );
        out!("TEST PASS");
        libsys::exit(0)
    }
}
