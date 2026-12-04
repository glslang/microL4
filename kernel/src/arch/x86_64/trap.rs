//! Trap entry and the ring-0 handlers (`docs/design.md`, "Kernel entry and
//! exit": "Entry", "NMI, double fault, machine check and debug",
//! "Interrupts and exceptions taken in ring 0"; ADR 0008), and the idle loop
//! with its interrupt path ("Idle thread").
//!
//! Every vector has a stub, `trap_vector_00` to `trap_vector_ff`, that
//! pushes a zero error code where the CPU pushes none, pushes its vector,
//! runs `clac` and `cld`, and jumps to one of two entries, which push the
//! general registers to complete the [`TrapFrame`] and call Rust with a
//! pointer to it:
//!
//! - `trap_common_entry`, for every vector but NMI, `#DF` and `#MC`, runs
//!   `swapgs` if the saved CS is ring 3, then calls [`trap_from_kernel`] or
//!   [`trap_from_user`]. The second hands the frame to
//!   [`super::entry`], which owns every entry from ring 3.
//! - `trap_fatal_entry`, for NMI, `#DF` and `#MC`, which arrive on their IST
//!   stacks, calls [`trap_fatal`] without `swapgs`; nothing after it reads
//!   GS.
//!
//! No handler returns. A ring-0 trap is a kernel bug and panics with one
//! report, except an interrupt taken in the idle loop, which runs the
//! interrupt path and idles again on a fresh stack, and two single-step
//! `#DB`s a thread with TF set can raise in ring 0, which return at once:
//! a `syscall`'s at `syscall_entry`, and the one `mov ss` defers past an
//! `int3`, on the first instruction of the `#BP` stub. An MSI on 8 or 10
//! to 14, from either ring, never reaches a handler: its stub EOIs it and
//! returns at once (R24, `trap_stub` below).
//!
//! With `selftest`, the test hooks of `tests/qemu/` live here too: the
//! traps a `test=` raises, the idle and fatal-handler tests, and the resume
//! hook the idle path calls.

use core::arch::{asm, global_asm};
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use l4core::smp::REMOTE_CALL_VECTOR;
use l4core::trap::{self as t, KernelTrap, Report, TrapFrame};
use l4core::window::{DeviceWindow, LAPIC_PAGE};

use super::{cpu, entry, gdt, irq, smp};

#[cfg(feature = "selftest")]
pub use self::selftest::{
    Provoke, arm_nmi_overflow, idle_interrupts, idle_self_test, print_stack_use, provoke,
    set_resume_hook,
};

global_asm!(
    // `trap_stub v`: vector v's entry. The masks come from `l4core::trap`.
    ".macro trap_stub v",
    "    .if \\v < 32",
    // An error-code vector's stub first asks whether an MSI, which pushes
    // no error code, brought it: a driver with MSI power can send one on
    // any vector, and QEMU delivers those below 16 (R24). Such a message
    // sets the vector's ISR bit, which an exception never does, so the
    // stub EOIs it and returns before anything reads the frame. It asks
    // only once the local APIC is mapped (`LAPIC_READY`), so that an
    // exception early in boot is still reported. It touches no register
    // but RFLAGS, which `iretq` restores, and with `selftest` counts the
    // messages and copies the RIP, CS and RFLAGS each interrupted, through
    // the stack, for `test=redteam-vector-<v>`.
    "        .if ({error_code} >> \\v) & 1",
    "            cmp byte ptr [rip + {lapic_ready}], 0",
    "            je 1f",
    "            test dword ptr [{isr_low}], 1 << \\v",
    "            jz 1f",
    "            .if {selftest}",
    "                lock inc qword ptr [rip + {stub_msis}]",
    "                mov byte ptr [rip + {stub_msi_vector}], \\v",
    "                push qword ptr [rsp]",
    "                pop qword ptr [rip + {stub_msi_frame}]",
    "                push qword ptr [rsp + 8]",
    "                pop qword ptr [rip + {stub_msi_frame} + 8]",
    "                push qword ptr [rsp + 16]",
    "                pop qword ptr [rip + {stub_msi_frame} + 16]",
    "            .endif",
    "            mov dword ptr [{eoi}], 0",
    "            iretq",
    "1:",
    "        .endif",
    "        .if (({error_code} >> \\v) & 1) == 0",
    "            push 0",
    "        .endif",
    "    .else",
    "        push 0",
    "    .endif",
    "    push \\v",
    "    clac",
    "    cld",
    "    .if \\v < 32",
    "        .if ({fatal_vectors} >> \\v) & 1",
    "            jmp trap_fatal_entry",
    "        .else",
    "            jmp trap_common_entry",
    "        .endif",
    "    .else",
    "        jmp trap_common_entry",
    "    .endif",
    ".endm",
    //
    ".pushsection .text.trap, \"ax\", @progbits",
    ".irp hi, 0,1,2,3,4,5,6,7,8,9,a,b,c,d,e,f",
    ".irp lo, 0,1,2,3,4,5,6,7,8,9,a,b,c,d,e,f",
    "trap_vector_\\hi\\lo:",
    "    trap_stub 0x\\hi\\lo",
    ".endr",
    ".endr",
    //
    // RSP points at the vector; the saved CS is three words above it.
    "trap_common_entry:",
    "    test byte ptr [rsp + {cs_above_vector}], 3",
    "    jz 2f",
    "    swapgs",
    "2:",
    "    push rax",
    "    push rbx",
    "    push rcx",
    "    push rdx",
    "    push rsi",
    "    push rdi",
    "    push rbp",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    // The frame is 22 words and the CPU aligned RSP to 16 before pushing
    // SS, so RSP is 16-byte aligned at each call.
    "    mov rdi, rsp",
    "    test byte ptr [rsp + {frame_cs}], 3",
    "    jnz 3f",
    "    call {from_kernel}",
    "    ud2",
    "3:",
    "    call {from_user}",
    "    ud2",
    //
    // NMI, #DF and #MC, on IST2, IST1 and IST3: no `swapgs`, whatever the
    // ring, so the window between `swapgs` and `sysretq` or `iretq` in M5
    // cannot mislead them.
    "trap_fatal_entry:",
    "    push rax",
    "    push rbx",
    "    push rcx",
    "    push rdx",
    "    push rsi",
    "    push rdi",
    "    push rbp",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    mov rdi, rsp",
    "    call {fatal}",
    "    ud2",
    ".popsection",
    ".purgem trap_stub",
    //
    // Each stub's address, in vector order, for the IDT.
    ".pushsection .rodata.trap_stubs, \"a\", @progbits",
    ".balign 8",
    // Labels Rust names through `extern` must be global: the asm and its
    // user can land in different codegen units.
    ".global TRAP_STUBS",
    "TRAP_STUBS:",
    ".irp hi, 0,1,2,3,4,5,6,7,8,9,a,b,c,d,e,f",
    ".irp lo, 0,1,2,3,4,5,6,7,8,9,a,b,c,d,e,f",
    "    .quad trap_vector_\\hi\\lo",
    ".endr",
    ".endr",
    ".popsection",
    //
    // The idle loop, then, with `selftest`, its `test=idle_irq` variant,
    // which raises the spurious vector itself. A ring-0 interrupt is taken
    // only with RIP in [idle_loop, idle_loop_end). Neither loop continues
    // after an interrupt: the handler discards the frame and enters a loop
    // afresh; only an MSI that an error-code stub EOIs returns to them
    // (R24, above).
    ".pushsection .text.idle, \"ax\", @progbits",
    ".global idle_loop, idle_loop_end",
    "idle_loop:",
    "    sti",
    "    hlt",
    "    jmp idle_loop",
    ".if {selftest}",
    ".global idle_loop_int",
    "idle_loop_int:",
    "    sti",
    "    int {spurious}",
    "    jmp idle_loop_int",
    ".endif",
    "idle_loop_end:",
    ".popsection",
    error_code = const t::ERROR_CODE_VECTORS,
    fatal_vectors = const t::FATAL_VECTORS,
    cs_above_vector = const t::FRAME_CS - t::FRAME_VECTOR,
    frame_cs = const t::FRAME_CS,
    from_kernel = sym trap_from_kernel,
    from_user = sym trap_from_user,
    fatal = sym trap_fatal,
    spurious = const t::SPURIOUS,
    selftest = const cfg!(feature = "selftest") as u8,
    lapic_ready = sym LAPIC_READY,
    isr_low = const DeviceWindow::virt(LAPIC_PAGE) + l4core::apic::ISR as u64,
    eoi = const DeviceWindow::virt(LAPIC_PAGE) + l4core::apic::EOI as u64,
    stub_msis = sym STUB_MSIS,
    stub_msi_vector = sym STUB_MSI_VECTOR,
    stub_msi_frame = sym STUB_MSI_FRAME,
);

/// Set once [`super::apic::init`] has the local APIC mapped and in xAPIC
/// mode: from then on the error-code stubs read its ISR (R24).
static LAPIC_READY: AtomicBool = AtomicBool::new(false);
/// MSIs the error-code stubs have EOI'd, and the vector of the last and
/// the RIP, CS and RFLAGS it interrupted, for `test=redteam-vector-<v>`;
/// never written without `selftest`.
static STUB_MSIS: AtomicU64 = AtomicU64::new(0);
static STUB_MSI_VECTOR: AtomicU8 = AtomicU8::new(0);
static STUB_MSI_FRAME: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Lets the error-code stubs read the local APIC's ISR; called at the end
/// of [`super::apic::init`].
pub fn lapic_ready() {
    LAPIC_READY.store(true, Ordering::Release);
}

/// What the error-code stubs saw of the MSIs they EOI'd (R24).
#[cfg(feature = "selftest")]
#[derive(Clone, Copy)]
pub struct StubMsis {
    /// How many.
    pub count: u64,
    /// The last one's vector, and the RIP, CS and RFLAGS it interrupted.
    pub vector: u8,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
}

/// The MSIs the error-code stubs have EOI'd, if any.
#[cfg(feature = "selftest")]
pub fn stub_msis() -> Option<StubMsis> {
    let count = STUB_MSIS.load(Ordering::Relaxed);
    let [rip, cs, rflags] = STUB_MSI_FRAME.each_ref().map(|w| w.load(Ordering::Relaxed));
    (count > 0).then_some(StubMsis {
        count,
        vector: STUB_MSI_VECTOR.load(Ordering::Relaxed),
        rip,
        cs,
        rflags,
    })
}

// SAFETY: the `global_asm!` above defines each symbol: `TRAP_STUBS` as 256
// quadwords in read-only data, the others as code labels whose addresses are
// all that is used; none of the code labels is ever called.
unsafe extern "C" {
    safe static TRAP_STUBS: [u64; 256];
    fn idle_loop();
    #[cfg(feature = "selftest")]
    fn idle_loop_int();
    fn idle_loop_end();
}

/// Each vector's stub address, for the IDT.
pub fn stubs() -> &'static [u64; 256] {
    &TRAP_STUBS
}

/// The code in which a ring-0 interrupt is taken: the idle loop and, with
/// `selftest`, its test variant.
fn idle_range() -> Range<u64> {
    idle_loop as *const () as u64..idle_loop_end as *const () as u64
}

/// The report of a fatal trap at `frame`.
pub(super) fn report(frame: &TrapFrame, cr2: u64) -> Report<'_> {
    Report {
        frame,
        cr2,
        stack: gdt::stack_layout().stack_of(frame as *const TrapFrame as u64),
    }
}

/// A trap taken in ring 0, other than NMI, `#DF` and `#MC`. `frame` is at
/// the top of the interrupted stack, or of IST4 for `#DB`.
extern "C" fn trap_from_kernel(frame: *const TrapFrame) -> ! {
    // CR2 first: nothing here may fault before it is read.
    let cr2 = cpu::read_cr2();
    // SAFETY: `trap_common_entry` passes the frame it just pushed: aligned,
    // initialised, and not referred to by anything else. Nothing writes it
    // while this reference lives.
    let frame = unsafe { &*frame };
    if l4core::entry::single_step_into_syscall_entry(frame, entry::syscall_entry_addr())
        || l4core::entry::single_step_into_breakpoint_stub(frame, stubs())
    {
        // SAFETY: a `#DB` on IST4 at the first instruction of
        // `syscall_entry`, before its `swapgs`, or of the `#BP` stub, whose
        // frame from ring 3 the CPU had just pushed at the top of the
        // kernel stack: the frame is the one `trap_common_entry` pushed,
        // nothing has been done since but read CR2, and either entry runs
        // from its start as if no trap had been taken. The `#BP` frame is
        // on the kernel stack, which this handler did not touch, not on
        // IST4, so the `#DB` overwrote nothing.
        unsafe { entry::return_to_kernel(frame) }
    }
    match t::kernel_trap(frame, &idle_range()) {
        KernelTrap::IdleInterrupt(vector) => {
            // SAFETY: the interrupt came from the idle loop, which holds
            // nothing on the kernel stack, and this handler holds only
            // `vector`, passed in a register; the frame is dead.
            unsafe { on_fresh_stack(interrupt_from_idle, vector.into()) }
        }
        KernelTrap::Fatal => panic!("fatal trap: {}", report(frame, cr2)),
    }
}

/// A trap with a ring-3 saved CS, after `swapgs`: an exception the thread
/// caused or an interrupt taken while it ran. The frame is at the top of
/// the kernel stack (RSP0), except for `#DB`, whose gate uses IST4: that
/// one continues on the kernel stack (`docs/design.md`, "NMI, double
/// fault, machine check and debug"). Then [`entry::from_user`] takes it.
extern "C" fn trap_from_user(frame: *const TrapFrame) -> ! {
    // CR2 first: nothing here may fault before it is read.
    let cr2 = cpu::read_cr2();
    // SAFETY: as in `trap_from_kernel`.
    let frame = unsafe { &*frame };
    if frame.vector == u64::from(t::DEBUG) {
        // SAFETY: the thread was in ring 3, so the kernel stack holds
        // nothing; the frame stays on IST4, which only a `#DB` uses, and
        // none can be raised in ring 0 but at `syscall_entry` or the `#BP`
        // stub, neither of which runs before this frame is read.
        unsafe { on_fresh_stack(debug_from_user, frame as *const TrapFrame as u64) }
    }
    entry::from_user(frame, l4core::entry::classify(frame, cr2))
}

/// A `#DB` from ring 3, moved to the top of the kernel stack; `frame` is
/// the address of its frame on IST4.
extern "C" fn debug_from_user(frame: u64) -> ! {
    // SAFETY: `trap_from_user` passes the frame `trap_common_entry` pushed
    // on IST4, which nothing has written since and nothing else refers to.
    let frame = unsafe { &*(frame as *const TrapFrame) };
    entry::from_user(frame, l4core::entry::classify(frame, 0))
}

/// NMI, `#DF` and `#MC`, from either ring, on their own IST stacks. Fatal;
/// never reads GS or the interrupted RSP. From M11, a core that takes one
/// while another core ends the run, which is how that core's NMI arrives,
/// halts at once, printing nothing.
extern "C" fn trap_fatal(frame: *const TrapFrame) -> ! {
    let cr2 = cpu::read_cr2();
    if smp::stopped_elsewhere() {
        super::halt()
    }
    // SAFETY: as in `trap_from_kernel`; `trap_fatal_entry` pushed the frame
    // on the vector's IST stack.
    let frame = unsafe { &*frame };
    #[cfg(feature = "selftest")]
    selftest::fatal_hooks(frame, cr2);
    panic!("fatal trap: {}", report(frame, cr2))
}

/// Calls `f(arg)` at the top of the kernel stack.
///
/// # Safety
///
/// Nothing on the kernel stack may be used again: the caller and every frame
/// below it on that stack are abandoned, without running destructors, and
/// nothing on it is pinned.
unsafe fn on_fresh_stack(f: extern "C" fn(u64) -> !, arg: u64) -> ! {
    // SAFETY: the caller abandons the kernel stack; `f` diverges, so control
    // never comes back to it. The top is 16-byte aligned, so `f` starts with
    // RSP 8 below a 16-byte boundary, as the ABI requires.
    unsafe {
        asm!(
            "mov rsp, {top}",
            "xor ebp, ebp",
            "call {f}",
            "ud2",
            top = in(reg) gdt::kernel_stack_top(),
            f = in(reg) f,
            in("rdi") arg,
            options(noreturn),
        )
    }
}

/// Idles: releases the kernel lock (M11), then enables interrupts and
/// halts, at the top of this core's kernel stack, until an interrupt
/// arrives. The interrupt discards the idle frame, takes the lock and runs
/// [`irq::handle`] with interrupts off, then idles again on a fresh stack.
///
/// Whatever is on the kernel stack when this is called is abandoned and its
/// memory reused without running a destructor. So call it only where no
/// caller's frame holds anything that relies on being dropped or on its
/// address staying valid, such as a pinned value: in practice, at the end of
/// `kmain` or of an entry path.
pub fn idle() -> ! {
    // The last thing before `sti; hlt`: nothing after it reads shared
    // state.
    smp::unlock();
    idle_unlocked()
}

/// Enters the idle loop at the top of this core's kernel stack, without
/// the kernel lock: [`idle`] after its release, and the remote-call IPI's
/// entry from the idle loop, which never took it (M11).
fn idle_unlocked() -> ! {
    #[cfg(feature = "selftest")]
    let entry = if smp::core() == 0 && selftest::idle_test_running() {
        idle_loop_int as *const () as u64
    } else {
        idle_loop as *const () as u64
    };
    #[cfg(not(feature = "selftest"))]
    let entry = idle_loop as *const () as u64;
    let top = gdt::kernel_stack_top();
    // SAFETY: the loop enables interrupts and halts; it touches no memory and
    // never returns, and every interrupt leaves it through
    // `trap_from_kernel`. Kernel code runs on one stack with no pinned or
    // borrowed state across this call, which diverges, so abandoning the
    // stack is sound; the top is 16-byte aligned.
    unsafe {
        asm!(
            "mov rsp, {top}",
            "xor ebp, ebp",
            "jmp {entry}",
            top = in(reg) top,
            entry = in(reg) entry,
            options(noreturn),
        )
    }
}

/// The interrupt path for an interrupt taken in the idle loop, at the top of
/// the kernel stack with interrupts off, which first takes the kernel lock
/// (M11). After the interrupt, the resume hook an M4 self-test installed,
/// if any, runs on core 0, and restarts the operation an interrupt
/// preempted; otherwise the scheduler runs, and a thread the interrupt
/// woke, or one preempted in a system call, goes on. The remote-call IPI
/// serves its call without the lock and idles again (M11): an idle core
/// runs no thread, so no stall takes one. An AP's timer tick only counts
/// and idles again, also without the lock (`irq::idle_tick`).
extern "C" fn interrupt_from_idle(vector: u64) -> ! {
    #[cfg(feature = "selftest")]
    let (rsp, rflags) = (selftest::rsp(), selftest::rflags());
    let vector = vector as u8;
    if vector == REMOTE_CALL_VECTOR {
        let took = smp::remote_call_entry(None);
        debug_assert!(!took, "a stall took an idle core's thread");
        // A self-test on core 0 still sees the interrupt, an MSI on 0xF0
        // in `test=redteam-vectors`, and its resume hook runs under the
        // lock, as after any other.
        #[cfg(feature = "selftest")]
        if smp::core() == 0 {
            selftest::count_idle_interrupt(vector);
            if let Some(resume) = selftest::RESUME_HOOK.get() {
                smp::lock();
                resume()
            }
        }
        idle_unlocked()
    }
    // An AP's tick needs no lock when it is idle (M11).
    if irq::idle_tick(vector) {
        idle_unlocked()
    }
    smp::lock();
    irq::handle(vector);
    // The self-tests run on core 0; the other cores only idle and tick.
    #[cfg(feature = "selftest")]
    if smp::core() == 0 {
        selftest::count_idle_interrupt(vector);
        selftest::idle_test_round(vector, rsp, rflags);
        if let Some(resume) = selftest::RESUME_HOOK.get() {
            resume()
        }
    }
    // The scheduler picks a thread and exits to it, or idles again.
    super::thread::exit_to_scheduled()
}

/// The test hooks (`tests/qemu/`), with `selftest` only.
#[cfg(feature = "selftest")]
mod selftest {
    use core::arch::asm;
    use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

    use l4core::trap::{self as t, TrapFrame};

    use super::super::{ExitCode, StaticCell, exit, gdt};
    use super::{idle, on_fresh_stack};

    /// Called on the idle path after every interrupt, if a self-test
    /// installed it.
    pub static RESUME_HOOK: StaticCell<fn() -> !> = StaticCell::new();

    /// Interrupts taken in the idle loop, and the vector of the last, for
    /// `test=redteam-vectors`, whose resume hook must tell which vector
    /// came.
    static IDLE_INTERRUPTS: AtomicU64 = AtomicU64::new(0);
    static LAST_IDLE_VECTOR: AtomicU8 = AtomicU8::new(0);

    /// Counts an interrupt taken in the idle loop, after `irq::handle`.
    pub fn count_idle_interrupt(vector: u8) {
        LAST_IDLE_VECTOR.store(vector, Ordering::Relaxed);
        IDLE_INTERRUPTS.fetch_add(1, Ordering::Relaxed);
    }

    /// The interrupts taken in the idle loop so far, and the last one's
    /// vector.
    pub fn idle_interrupts() -> (u64, u8) {
        (
            IDLE_INTERRUPTS.load(Ordering::Relaxed),
            LAST_IDLE_VECTOR.load(Ordering::Relaxed),
        )
    }

    /// Installs `hook`, which the idle path calls after every interrupt
    /// from now on, instead of idling again. Once per boot. A self-test
    /// whose call was preempted idles; the interrupt is taken, and the hook
    /// restarts the call, or idles if there is nothing to restart. M5
    /// replaces it with `schedule()`.
    pub fn set_resume_hook(hook: fn() -> !) {
        RESUME_HOOK.init(hook);
    }

    /// The fatal handler's test hooks: `test=nmi_stack` and
    /// `test=df_stack`. Return if neither is armed.
    pub fn fatal_hooks(frame: &TrapFrame, cr2: u64) {
        if NMI_OVERFLOW.load(Ordering::Relaxed) {
            nmi_overflow_test(frame, cr2);
        }
        if DF_OVERFLOW.load(Ordering::Relaxed) != 0 {
            df_overflow_test(frame, cr2);
        }
    }

    pub fn rsp() -> u64 {
        let v;
        // SAFETY: reading RSP has no side effects.
        unsafe { asm!("mov {}, rsp", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    pub fn rflags() -> u64 {
        let v;
        // SAFETY: `pushfq; pop` reads RFLAGS through two stack slots it owns.
        unsafe { asm!("pushfq", "pop {}", out(reg) v, options(nomem, preserves_flags)) };
        v
    }

    /// Set by `test=df_stack` (M3 review) only: 1 once armed, then the number
    /// of `#DF`s the handler has seen plus 1.
    static DF_OVERFLOW: AtomicU8 = AtomicU8::new(0);

    /// `test=df_stack`, in the fatal handler (M3 review). `docs/design.md`
    /// says an overflow of IST1, the `#DF` stack, ends in a triple fault. On
    /// the first `#DF`: recurse until IST1 runs into its guard page. The `#PF`
    /// cannot push its frame there, which makes a `#DF`, but delivering that
    /// `#DF` reloads RSP from the TSS's IST1 slot, the mapped top of IST1, so
    /// no triple fault follows: the handler runs again over the first one's
    /// frames. On that second `#DF`: report it and pass. A triple fault would
    /// end the run with QEMU's own status instead.
    fn df_overflow_test(frame: &TrapFrame, cr2: u64) {
        if frame.vector != u64::from(t::DOUBLE_FAULT) {
            return;
        }
        let ist1 = &gdt::stack_layout().ist[0];
        let here = gdt::stack_layout().stack_of(frame as *const TrapFrame as u64);
        match DF_OVERFLOW.fetch_add(1, Ordering::Relaxed) {
            1 => {
                kprintln!(
                    "df_stack: #DF on {here}; recursing until IST1 ({:#x}-{:#x}) overflows",
                    ist1.start,
                    ist1.end
                );
                let depth = overflow_stack(0);
                panic!("df_stack: IST1 never overflowed (depth {depth})")
            }
            2 => {
                kprintln!(
                    "df_stack: #DF again, frame on {here} at {:#x}, CR2 {cr2:#x} {} IST1's guard page: no triple fault",
                    frame as *const TrapFrame as u64,
                    if (ist1.start - 4096..ist1.start).contains(&cr2) {
                        "in"
                    } else {
                        "NOT in"
                    }
                );
                kprintln!("TEST PASS");
                exit(ExitCode::Success)
            }
            _ => {}
        }
    }

    /// Set by `test=nmi_stack` only: the NMI handler recurses until IST2
    /// overflows.
    static NMI_OVERFLOW: AtomicBool = AtomicBool::new(false);

    /// Arms `test=nmi_stack`'s recursion in the NMI handler.
    pub fn arm_nmi_overflow() {
        NMI_OVERFLOW.store(true, Ordering::Relaxed);
    }

    /// `test=nmi_stack`, in the fatal handler. On the NMI: recurse until IST2
    /// runs into the unmapped guard page below it, where the page fault cannot
    /// push its frame and becomes a double fault on IST1. On that double fault:
    /// say whether CR2 is in IST2's guard page, then report as usual.
    fn nmi_overflow_test(frame: &TrapFrame, cr2: u64) {
        let ist2 = &gdt::stack_layout().ist[1];
        match u8::try_from(frame.vector) {
            Ok(t::NMI) => {
                kprintln!(
                    "nmi_stack: NMI on {}; recursing until IST2 ({:#x}-{:#x}) overflows",
                    gdt::stack_layout().stack_of(frame as *const TrapFrame as u64),
                    ist2.start,
                    ist2.end
                );
                let depth = overflow_stack(0);
                panic!("nmi_stack: IST2 never overflowed (depth {depth})")
            }
            Ok(t::DOUBLE_FAULT) => kprintln!(
                "nmi_stack: double fault with CR2 {cr2:#x} {} IST2's guard page",
                if (ist2.start - 4096..ist2.start).contains(&cr2) {
                    "in"
                } else {
                    "NOT in"
                }
            ),
            _ => {}
        }
    }

    /// Recurses until the stack runs into its guard page. Each frame holds 512
    /// bytes the optimiser cannot drop, so an 8 KiB IST stack is gone after
    /// about 16 calls.
    fn overflow_stack(depth: u64) -> u64 {
        let frame = core::hint::black_box([depth; 64]);
        if depth == u64::MAX {
            return 0;
        }
        overflow_stack(depth + 1) + frame[(depth % 64) as usize]
    }

    /// How many times `test=idle_irq` runs the interrupt path.
    const IDLE_TEST: u32 = 3;
    /// Rounds of `test=idle_irq` left; while non-zero, [`idle`] enters the loop
    /// that raises the spurious vector itself.
    static IDLE_TEST_ROUNDS: AtomicU32 = AtomicU32::new(0);
    /// RSP in the interrupt path in the first round.
    static IDLE_TEST_RSP: AtomicU64 = AtomicU64::new(0);

    /// Whether `test=idle_irq` has rounds left, so [`idle`] enters the loop
    /// that raises the spurious vector itself.
    pub fn idle_test_running() -> bool {
        IDLE_TEST_ROUNDS.load(Ordering::Relaxed) > 0
    }

    /// `test=idle_irq`: idles in the loop that runs `int 0xff`, so that the
    /// interrupt path runs without a timer, [`IDLE_TEST`] times, then passes if
    /// each round got the spurious vector with interrupts off, at the same RSP.
    pub fn idle_self_test() -> ! {
        IDLE_TEST_ROUNDS.store(IDLE_TEST, Ordering::Relaxed);
        idle()
    }

    /// One round of `test=idle_irq`, on the idle path after `irq::handle`.
    pub fn idle_test_round(vector: u8, rsp: u64, rflags: u64) {
        const IF: u64 = 1 << 9;
        let left = IDLE_TEST_ROUNDS.load(Ordering::Relaxed);
        if left == 0 {
            return;
        }
        // The periodic timer runs from step 5; its ticks are not rounds.
        if vector == t::TIMER {
            return;
        }
        let round = IDLE_TEST - left + 1;
        assert_eq!(vector, t::SPURIOUS, "round {round}: wrong vector");
        assert_eq!(
            rflags & IF,
            0,
            "round {round}: interrupts on in the interrupt path"
        );
        let first = IDLE_TEST_RSP.load(Ordering::Relaxed);
        if first == 0 {
            IDLE_TEST_RSP.store(rsp, Ordering::Relaxed);
        } else {
            assert_eq!(rsp, first, "round {round}: the stack was not fresh");
        }
        kprintln!("idle: round {round}: interrupt {vector:#04x} with IF 0 at RSP {rsp:#x}");
        IDLE_TEST_ROUNDS.store(left - 1, Ordering::Relaxed);
        if left == 1 {
            kprintln!("idle: {IDLE_TEST} interrupts from the idle loop, each on a fresh stack");
            kprintln!("TEST PASS");
            exit(ExitCode::Success);
        }
    }

    /// An upper-half address no page table maps: PML4 slot 300, between the
    /// direct map (256) and the kernel image (511).
    const UNMAPPED: u64 = 0xFFFF_9600_0000_0000;

    /// A trap a `test=` hook raises in ring 0. Each one panics with its report.
    #[derive(Clone, Copy, Debug)]
    pub enum Provoke {
        /// `#PF`: a read of [`UNMAPPED`].
        PageFault,
        /// `#DF`: `ud2` with RSP in [`UNMAPPED`]'s page, so neither the `#UD`
        /// nor the `#PF` that follows it can push a frame. IST1 is painted first
        /// and the panic prints how much of it the report used.
        DoubleFault,
        /// `#DF` as [`Provoke::DoubleFault`] raises it, whose handler then
        /// overflows IST1 (`test=df_stack`, M3 review).
        DoubleFaultStack,
        /// `#BP`: `int3`, with a distinct value in each general register.
        Breakpoint,
        /// `#GP`: a load of DS with selector `0x38`, past the GDT's limit, so
        /// the CPU pushes the selector as the error code.
        GeneralProtection,
        /// `int 2`: the NMI handler on IST2.
        Nmi,
        /// `int 18`: the `#MC` handler on IST3.
        MachineCheck,
        /// `#DB`: a single step in ring 0, TF set by `popfq`, on IST4. (QEMU
        /// 8.2's TCG raises `#UD` for `int1` in ring 0.)
        Debug,
        /// `int 21`: `#CP`, which cannot occur; its stub must not expect the
        /// error code the CPU would push for a real one.
        CannotOccur,
        /// `int 0x30` outside the idle loop.
        InterruptOutsideIdle,
    }

    /// Raises `p` in ring 0. In every arm the instruction traps and the handler
    /// never returns (a trailing `ud2` would panic if it did); the asm touches
    /// no memory Rust can see but the stack it abandons.
    pub fn provoke(p: Provoke) -> ! {
        match p {
            // SAFETY: the load faults; nothing is read.
            Provoke::PageFault => unsafe {
                asm!("mov rax, qword ptr [{}]", "ud2", in(reg) UNMAPPED, options(noreturn, nostack));
            },
            Provoke::DoubleFault => {
                paint_ist(1);
                // SAFETY: the kernel stack is abandoned for RSP in an unmapped
                // page, which no push can reach; the #DF handler runs on IST1.
                unsafe {
                    asm!("mov rsp, {}", "ud2", in(reg) UNMAPPED + 0x1000, options(noreturn));
                }
            }
            Provoke::DoubleFaultStack => {
                DF_OVERFLOW.store(1, Ordering::Relaxed);
                // SAFETY: as for `Provoke::DoubleFault`.
                unsafe {
                    asm!("mov rsp, {}", "ud2", in(reg) UNMAPPED + 0x1000, options(noreturn));
                }
            }
            // SAFETY: the registers are clobbered only on the way to the trap.
            Provoke::Breakpoint => unsafe {
                asm!(
                    "mov rax, 0xaaaa",
                    "mov rbx, 0xbbbb",
                    "mov rcx, 0xcccc",
                    "mov rdx, 0xdddd",
                    "mov rsi, 0x5151",
                    "mov rdi, 0xd1d1",
                    "mov rbp, 0xb9b9",
                    "mov r8, 0x8888",
                    "mov r9, 0x9999",
                    "mov r10, 0x1010",
                    "mov r11, 0x1111",
                    "mov r12, 0x1212",
                    "mov r13, 0x1313",
                    "mov r14, 0x1414",
                    "mov r15, 0x1515",
                    "int3",
                    "ud2",
                    options(noreturn, nostack),
                );
            },
            // SAFETY: the selector load faults before DS changes.
            Provoke::GeneralProtection => unsafe {
                asm!(
                    "mov eax, 0x38",
                    "mov ds, ax",
                    "ud2",
                    options(noreturn, nostack)
                );
            },
            // SAFETY: a software interrupt through the NMI gate.
            Provoke::Nmi => unsafe { asm!("int 2", "ud2", options(noreturn, nostack)) },
            // SAFETY: a software interrupt through the #MC gate.
            Provoke::MachineCheck => unsafe { asm!("int 18", "ud2", options(noreturn, nostack)) },
            // SAFETY: TF set by `popfq` traps after the next instruction; the one
            // stack slot is pushed and popped here.
            Provoke::Debug => unsafe {
                asm!(
                    "pushfq",
                    "or qword ptr [rsp], {tf}",
                    "popfq",
                    "nop",
                    "ud2",
                    tf = const 1 << 8,
                    options(noreturn),
                );
            },
            // SAFETY: a software interrupt through the #CP gate.
            Provoke::CannotOccur => unsafe { asm!("int 21", "ud2", options(noreturn, nostack)) },
            // SAFETY: a software interrupt through a device vector's gate.
            Provoke::InterruptOutsideIdle => unsafe {
                asm!("int 0x30", "ud2", options(noreturn, nostack));
            },
        }
    }

    /// What a painted stack holds where nothing has written.
    const PAINT: u64 = 0x5A5A_5A5A_5A5A_5A5A;
    /// The IST stack painted by [`Provoke::DoubleFault`], 1 to 4, or 0.
    static PAINTED_IST: AtomicU8 = AtomicU8::new(0);

    fn ist_words(n: u8) -> (*mut u64, usize) {
        let r = &gdt::stack_layout().ist[usize::from(n) - 1];
        (r.start as *mut u64, ((r.end - r.start) / 8) as usize)
    }

    fn paint_ist(n: u8) {
        let (start, len) = ist_words(n);
        // SAFETY: IST n is mapped, writable kernel memory that only its vector's
        // handler uses, and that handler is not running: this runs on the kernel
        // stack. No reference to it exists.
        unsafe { core::slice::from_raw_parts_mut(start, len) }.fill(PAINT);
        PAINTED_IST.store(n, Ordering::Relaxed);
    }

    /// Called by the panic handler after the message: if a test painted an IST
    /// stack, moves to the kernel stack, prints how many bytes of the IST stack
    /// the panic used, and ends the run. Otherwise does nothing.
    pub fn print_stack_use() {
        if PAINTED_IST.load(Ordering::Relaxed) != 0 {
            // SAFETY: only the double_fault test paints a stack, and it
            // abandoned the kernel stack before faulting.
            unsafe { on_fresh_stack(measure_painted_stack, 0) }
        }
    }

    extern "C" fn measure_painted_stack(_: u64) -> ! {
        let n = PAINTED_IST.load(Ordering::Relaxed);
        let (start, len) = ist_words(n);
        // SAFETY: the panic that ran on IST n was abandoned when this function
        // moved to the kernel stack, so nothing runs on that stack or refers to
        // it; it is mapped kernel memory.
        let words = unsafe { core::slice::from_raw_parts(start, len) };
        kprintln!(
            "IST{n}: the fatal report used {} of {} bytes",
            t::high_water(words, PAINT),
            gdt::IST_STACK_SIZE
        );
        exit(ExitCode::Failure)
    }
}
