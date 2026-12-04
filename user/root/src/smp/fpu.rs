//! `test=smp-fpu`: `docs/design.md`, "FP state and FS/GS bases": a
//! thread's FP state and bases are in its TCB or held by one core, and
//! follow it when its affinity changes.
//!
//! Workers X0 to X3 each load x87, SSE, MXCSR and FCW values of their own
//! ([`STATES`], as `test=isolation`'s threads do) and get FS and GS bases
//! of their own, over marker words, from `TCB_WriteRegisters`. Each then
//! checks, over and over without a system call, that its registers still
//! hold its values and `fs:[0]` and `gs:[0]` its markers, and after each
//! check publishes its processor's APIC ID (`cpuid`) and its count of
//! checks.
//!
//! The root task, on core 0, starts them on cores 1, 2, 3 and 1, learning
//! which processor each core is ([`CoreMap`]), and then moves them
//! [`MOVES`] times with `TCB_SetAffinity`, one at a time, each round cores
//! 1 to 3 ([`fpu_core`]): four workers on three cores, so at every moment
//! two share one, switched by its ticks, while the others have a core to
//! themselves. After each move the moved worker must check twice more, on
//! the new core's processor, and no check anywhere may fail. Every
//! [`ROOT_EVERY`] moves the root task moves itself to one of cores 1 to 3
//! and back, checking its own x87 and SSE values and the marker its FS
//! base names (`TCB_SetTLSBase`) on each core. At the end it stops each
//! worker with `TCB_ReadRegisters`' suspend flag and checks that the FS
//! and GS bases in its TCB are still its own.

use core::arch::global_asm;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use core::sync::atomic::{AtomicU32, AtomicU64};

use libsys::bootinfo::CAP_INIT_TCB;
use libsys::cpu::apic_id;
use libsys::invoke::{
    invoke, tcb_read_registers, tcb_resume, tcb_set_priority, tcb_write_registers,
};
use libsys::{BootInfo, Ipc, ObjectAlloc, ObjectType, Registers, UserReg, println};
use root::check::smp::{CoreMap, fpu_core};

use super::{Machine, move_root, pin, require, spin_until};
use crate::fail;
use crate::isolation::{E, FpState, HALF, ONE, PI, THREE, TWO, load_fp, segment_marks, store_fp};
use crate::spawn::{self, STACKS, Thread};

/// Workers, and the cores they move round: 1 to 3.
const WORKERS: usize = 4;
const CORES: u64 = 4;
/// Moves in all, and how often the root task moves itself.
const MOVES: u64 = 240;
const ROOT_EVERY: u64 = 30;
/// The workers' priority, below the root task's 255.
const PRIORITY: u64 = 100;
/// How long each wait may take.
const WAIT_MS: u64 = 5_000;
/// `TCB_SetTLSBase`'s label (`docs/abi.md`, "`0x2D` `TCB_SetTLSBase`").
const TCB_SET_TLS_BASE: u64 = 0x2D;

/// What X0 to X3 load: MXCSR and FCW with rounding and precision controls
/// of their own, none the initial 0x1F80 and 0x37F.
static STATES: [FpState; WORKERS] = [
    FpState::new(0x3300, [ONE, PI], 0x3F80, 0x077F),
    FpState::new(0x3301, [TWO, E], 0x5F80, 0x0B7F),
    FpState::new(0x3302, [THREE, HALF], 0x7F80, 0x0F7F),
    FpState::new(0x3303, [PI, TWO], 0x9F80, 0x067F),
];
/// What the root task loads.
static ROOT_STATE: FpState = FpState::new(0x33FF, [E, ONE], 0xFF80, 0x027F);

/// The workers' FS and GS markers, and the root task's FS marker.
static FS_MARKS: [u64; WORKERS] = [
    0xF5F5_0000_0011_0000,
    0xF5F5_0000_0011_0001,
    0xF5F5_0000_0011_0002,
    0xF5F5_0000_0011_0003,
];
static GS_MARKS: [u64; WORKERS] = [
    0x6565_0000_0011_0000,
    0x6565_0000_0011_0001,
    0x6565_0000_0011_0002,
    0x6565_0000_0011_0003,
];
static ROOT_FS_MARK: u64 = 0xF5F5_0000_0011_00FF;

/// Each worker's checks so far, its processor after its last check (plus
/// one), and its first failed check's code and count (0: none).
static CHECKS: [AtomicU64; WORKERS] = [const { AtomicU64::new(0) }; WORKERS];
static APIC: [AtomicU32; WORKERS] = [const { AtomicU32::new(0) }; WORKERS];
static ERROR: [AtomicU64; WORKERS] = [const { AtomicU64::new(0) }; WORKERS];
static ERROR_AT: [AtomicU64; WORKERS] = [const { AtomicU64::new(0) }; WORKERS];

// `fs:[0]` alone, for the root task, whose GS base is 0.
global_asm!(
    ".pushsection .text.smp_fpu, \"ax\", @progbits",
    ".global smp_fpu_fs_mark",
    "smp_fpu_fs_mark:",
    "    mov rax, qword ptr fs:[0]",
    "    ret",
    ".popsection",
);

unsafe extern "C" {
    fn smp_fpu_fs_mark() -> u64;
}

/// Worker `i`'s check: 0, or 1 to 20 for the first x87 or SSE register
/// that changed (`isolation`'s codes), 21 or 22 for the FS or GS marker.
fn check(i: usize) -> u64 {
    match store_fp().diff(&STATES[i]) {
        0 => {}
        e => return e,
    }
    let [fs, gs] = segment_marks();
    if fs != FS_MARKS[i] {
        return 21;
    }
    if gs != GS_MARKS[i] {
        return 22;
    }
    0
}

/// Worker X`i`: loads its state, then checks it for ever.
extern "C" fn worker(i: u64, _: u64, _: u64, _: u64) -> ! {
    let me = i as usize;
    // SAFETY: nothing in this program keeps values in the x87 and SSE
    // registers (it builds for a target without SSE); the worker's are its
    // own.
    unsafe { load_fp(&STATES[me]) };
    let mut n = 0u64;
    loop {
        let e = check(me);
        if e != 0 && ERROR[me].load(Relaxed) == 0 {
            ERROR_AT[me].store(n, Relaxed);
            ERROR[me].store(e, Release);
        }
        APIC[me].store(apic_id() + 1, Release);
        n += 1;
        CHECKS[me].store(n, Release);
    }
}

struct Test {
    m: Machine,
    map: CoreMap,
}

pub fn run(bi: &BootInfo) -> ! {
    let m = require(bi, "smp-fpu");
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let tcbs = objects
        .retype(ipc, ObjectType::Tcb, 0, WORKERS as u64)
        .unwrap_or_else(|e| fail!("smp-fpu: retyping the TCBs: {e}"));
    for i in 0..WORKERS {
        let tcb = tcbs + i as u64;
        let t = Thread {
            tcb,
            fault_ep: 0,
            stack: STACKS[i],
            entry: worker,
            args: [i as u64, 0, 0, 0],
        };
        // Every register, so that the FS and GS bases are set too.
        let regs = Registers::ZERO
            .with(UserReg::Rip, worker as *const () as u64)
            .with(UserReg::Rsp, STACKS[i].top() - 8)
            .with(UserReg::Rflags, 0x202)
            .with(UserReg::Rdi, i as u64)
            .with(UserReg::FsBase, &FS_MARKS[i] as *const u64 as u64)
            .with(UserReg::GsBase, &GS_MARKS[i] as *const u64 as u64);
        spawn::prepare(ipc, &t)
            .and_then(|()| tcb_write_registers(ipc, tcb, false, &regs, regs.0.len()))
            .and_then(|()| tcb_set_priority(ipc, tcb, CAP_INIT_TCB, PRIORITY))
            .unwrap_or_else(|e| fail!("smp-fpu: setting up X{i}: {e}"));
        pin(tcb, fpu_core(i as u64, 0, CORES), "a worker");
    }
    // SAFETY: as in `worker`; the root task's values are its own.
    unsafe { load_fp(&ROOT_STATE) };
    invoke(
        Some(ipc),
        CAP_INIT_TCB,
        TCB_SET_TLS_BASE,
        &[&ROOT_FS_MARK as *const u64 as u64],
        &[],
    )
    .unwrap_or_else(|e| fail!("smp-fpu: TCB_SetTLSBase of the root task: {e}"));
    let mut test = Test {
        m,
        map: CoreMap::new(),
    };
    if let Err(e) = test.map.learn(0, m.root_apic) {
        fail!("smp-fpu: {e}");
    }
    test.check_root("before the moves");
    for i in 0..WORKERS as u64 {
        tcb_resume(tcbs + i).unwrap_or_else(|e| fail!("smp-fpu: starting X{i}: {e}"));
    }
    for i in 0..WORKERS {
        test.on_core(i, fpu_core(i as u64, 0, CORES), 0, "starting");
    }
    println!(
        "smp-fpu: X0 to X3, each with x87, SSE, FS and GS values of its own, run on cores 1, 2, 3 and 1 (processors {:?}, {:?}, {:?})",
        test.map.get(1),
        test.map.get(2),
        test.map.get(3)
    );

    for n in 0..MOVES {
        let i = (n % WORKERS as u64) as usize;
        let core = fpu_core(i as u64, n / WORKERS as u64 + 1, CORES);
        pin(tcbs + i as u64, core, "a worker");
        let from = CHECKS[i].load(Acquire);
        test.on_core(i, core, from, "after a move");
        if (n + 1) % ROOT_EVERY == 0 {
            let away = 1 + (n / ROOT_EVERY) % (CORES - 1);
            move_root(&mut test.map, away, "smp-fpu");
            test.check_root("on another core");
            move_root(&mut test.map, 0, "smp-fpu");
            test.check_root("back on core 0");
        }
    }
    test.errors();
    let checks: [u64; WORKERS] = core::array::from_fn(|i| CHECKS[i].load(Acquire));
    println!(
        "smp-fpu: ok   {MOVES} moves of X0 to X3 round cores 1 to 3, two sharing a core at a time: every check passed ({checks:?} checks by worker); the root task moved itself {} times and kept its own",
        MOVES / ROOT_EVERY
    );

    for i in 0..WORKERS {
        let r = tcb_read_registers(Some(ipc), tcbs + i as u64, true, 20)
            .unwrap_or_else(|e| fail!("smp-fpu: stopping X{i}: {e}"));
        let bases = (r.get(UserReg::FsBase), r.get(UserReg::GsBase));
        let want = (
            &FS_MARKS[i] as *const u64 as u64,
            &GS_MARKS[i] as *const u64 as u64,
        );
        if bases != want {
            fail!("smp-fpu: X{i}'s TCB holds FS and GS bases {bases:#x?}, not {want:#x?}");
        }
    }
    test.errors();
    test.check_root("at the end");
    println!(
        "smp-fpu: ok   each worker, stopped, has its own FS and GS bases in its TCB; the root task's x87, SSE and FS base are its own"
    );
    println!("TEST PASS");
    libsys::exit(0)
}

impl Test {
    /// Waits until worker `i` has checked twice more than `from` and ran
    /// its last check on core `core`'s processor, learnt if new.
    fn on_core(&mut self, i: usize, core: u64, from: u64, what: &str) {
        let known = self.map.get(core as usize);
        let ok = spin_until(self.m.deadline(WAIT_MS), || {
            CHECKS[i].load(Acquire) >= from + 2
                && match known {
                    Some(k) => APIC[i].load(Acquire) == k + 1,
                    None => true,
                }
        });
        let apic = APIC[i].load(Acquire).wrapping_sub(1);
        if !ok {
            fail!(
                "smp-fpu: {what}: X{i} did not run twice on core {core} ({known:?}) in {WAIT_MS} ms: {} checks, from {from}, the last on processor {apic}",
                CHECKS[i].load(Acquire)
            );
        }
        if let Err(e) = self.map.learn(core as usize, apic) {
            fail!("smp-fpu: X{i} {what}: {e}");
        }
        self.errors();
    }

    /// Fails the test if any worker's check failed.
    fn errors(&self) {
        for i in 0..WORKERS {
            let e = ERROR[i].load(Acquire);
            if e != 0 {
                fail!(
                    "smp-fpu: X{i}'s check {} failed with code {e} (1 to 16 XMM0 to XMM15, 17 and 18 ST0 and ST1, 19 MXCSR, 20 FCW, 21 and 22 the FS and GS markers); its last check ran on processor {}",
                    ERROR_AT[i].load(Acquire),
                    APIC[i].load(Acquire).wrapping_sub(1)
                );
            }
        }
    }

    /// The root task's x87, SSE and FS marker.
    fn check_root(&self, what: &str) {
        let e = store_fp().diff(&ROOT_STATE);
        if e != 0 {
            fail!("smp-fpu: the root task's x87 and SSE state {what}: check code {e}");
        }
        // SAFETY: the root task's FS base names `ROOT_FS_MARK`, which
        // `TCB_SetTLSBase` set; the function reads that word only.
        let fs = unsafe { smp_fpu_fs_mark() };
        if fs != ROOT_FS_MARK {
            fail!("smp-fpu: the root task's fs:[0] {what} is {fs:#x}, not its marker");
        }
    }
}
