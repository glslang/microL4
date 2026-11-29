//! `test=redteam-retype`, the M10 red team's brief 3
//! (`docs/redteam/briefs/3-untyped-retype.md`): the allocator attacked
//! from ring 3, where the real reset, the real device memory and the real
//! BootInfo are.
//!
//! - **Kernel memory (attack 6, A20 and M13).** From BootInfo alone: every
//!   untyped is aligned, at least a page, below `2^phys_addr_bits`, above
//!   1 MiB and disjoint from every other; no untyped covers the local
//!   APIC page and the MSI window, the I/O APIC page, the HPET page (but
//!   on Hyper-V, which has none) or any frame of the boot region (the IPC
//!   buffer, BootInfo, the image frames, by `Frame_GetAddress`); the
//!   [`Carver`] finds no untyped for a frame at any of those addresses;
//!   and the device untyped next to each kernel device page, carved at
//!   its edge, ends or starts where BootInfo says.
//! - **Device memory (attack 5, M8).** A chain of device untyped from the
//!   framebuffer's, three deep: every kernel object type from each is
//!   `InvalidArgument(0)`; a frame from the deepest maps write-back
//!   never, uncached and write-combining yes, is refused as an IPC
//!   buffer, and keeps what was written through it across a revoke and a
//!   retype, so no device retype clears. A RAM frame maps uncached or
//!   write-combining never.
//! - **A reset preempted while another thread acts (attack 4, M12).** U,
//!   64 MiB (a child of the largest RAM untyped, P), is dirtied through
//!   2 MiB frames and freed, so its next retype clears all of it in 4 KiB
//!   chunks. The root task, at priority 100, makes that retype; the PIT
//!   at about 1 kHz wakes thread A at 200, which acts only when the root
//!   task stands at a `syscall` instruction inside the call, that is,
//!   preempted in the reset. Each round A does one thing there: nothing,
//!   move U, copy U and retype from the copy, retype another type from U,
//!   rewrite the call's `node_offset` and `num_objects` in the root task's
//!   IPC buffer, rewrite its `type` and `size_bits` registers with
//!   `TCB_WriteRegisters`, revoke U, delete U, or revoke P. The restarted
//!   call must give that round's result, and every frame either thread
//!   made must read zero wherever the dirt was.
//! - **Stale state after reuse (attack 8, M12).** In a 64 KiB untyped S,
//!   an endpoint with a thread blocked on it, a notification with a
//!   word, a CNode with capabilities, a TCB with registers and an FS
//!   base, and a frame with data; S revoked, the same types at the same
//!   addresses start clean, a CNode over the dead TCB's slots is empty, a
//!   TCB over the dead CNode reads clean, and 16 frames over all of S
//!   read zero.

use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use libsys::bootinfo::{
    CAP_BOOTINFO_FRAME, CAP_INIT_CNODE, CAP_INIT_IPC_BUFFER, CAP_INIT_TCB, CAP_INIT_VSPACE,
    CAP_IO_PORT_CONTROL, CAP_IRQ_CONTROL, HYPERVISOR_HYPERV, UntypedDesc,
};
use libsys::device::{
    ioport_control_issue, ioport_out8, irq_control_get_isa, irq_handler_ack,
    irq_handler_set_notification,
};
use libsys::invoke::{
    cnode_copy, cnode_delete, cnode_move, cnode_revoke, invoke, tcb_read_registers, tcb_resume,
    tcb_set_ipc_buffer, tcb_set_priority, tcb_write_registers, untyped_retype,
};
use libsys::objects::{CarveError, Carver};
use libsys::vspace::{
    HUGE_PAGE, PAGE, READ_WRITE, Table, UNCACHED, WRITE_BACK, WRITE_COMBINING, frame_get_address,
    frame_map, frame_unmap, map_table,
};
use libsys::{
    BootInfo, CPtr, Error, Ipc, IpcBufferFrame, LookupFailure, Message, MessageInfo, ObjectAlloc,
    ObjectType, Registers, Rights, Slot, SyscallError, UserReg, nb_send, poll, println, recv,
    signal, wait,
};

use super::USER_REGS;
use crate::fail;
use crate::spawn::{self, STACKS, Thread};

/// A 1 GiB window of the root task's VSpace nothing else uses: PML4
/// entry 2. A page table covers its first 2 MiB, for 4 KiB frames;
/// [`WINDOW_2M`] takes one 2 MiB frame at a time.
const WINDOW: u64 = 0x100_0000_0000;
const WINDOW_2M: u64 = WINDOW + HUGE_PAGE;

/// The kernel device pages no untyped may cover (`docs/design.md`, "What
/// each physical page becomes"): the local APIC page and the MSI window,
/// the I/O APIC page (q35 and Hyper-V), and q35's HPET page.
const MSI_WINDOW: (u64, u64) = (0xFEE0_0000, 0xFEF0_0000);
const IOAPIC: u64 = 0xFEC0_0000;
const HPET: u64 = 0xFED0_0000;
const ONE_MIB: u64 = 1 << 20;
/// The direct map's largest end: RAM untyped stay below it.
const DIRECT_MAP_MAX: u64 = 64 << 30;

/// U's size, and the 2 MiB frames the root task's retype makes from it.
const U_BITS: u32 = 26;
const FRAMES: u64 = 16;
/// The word written in each page of U before it is freed.
const DIRT: u64 = 0xD1E7_0000_0000_0000;

/// The PIT's ports and a divisor for about 1 kHz.
const PIT_CH0: u16 = 0x40;
const PIT_CMD: u16 = 0x43;
const PIT_DIVISOR: u16 = 1193;

/// Priorities in attack 4: A above the root task.
const ROOT_LOW: u64 = 100;
const A_PRIORITY: u64 = 200;

fn ok<T>(r: Result<T, Error>, what: &str) -> T {
    r.unwrap_or_else(|e| fail!("redteam: retype: {what}: {e}"))
}

fn refused<T: core::fmt::Debug>(r: Result<T, Error>, want: SyscallError, what: &str) {
    match r {
        Err(e) if e.kernel() == Some(want) => {}
        other => fail!("redteam: retype: {what}: got {other:?}, want {want:?}"),
    }
}

fn root(n: CPtr) -> Slot {
    Slot::root_cnode(n)
}

fn here() -> Slot {
    Slot::cnode_itself(CAP_INIT_CNODE)
}

fn read(at: u64) -> u64 {
    // SAFETY: the caller has just mapped a frame readable at `at` in this
    // VSpace's window, which nothing in this program refers to.
    unsafe { ptr::read_volatile(at as *const u64) }
}

fn write(at: u64, v: u64) {
    // SAFETY: as in `read`, mapped writable.
    unsafe { ptr::write_volatile(at as *mut u64, v) };
}

/// Whether `a` and `b`, each `[start, end)`, overlap.
fn overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// Runs the test.
pub fn run(bi: &BootInfo) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    // The window's PDPT, page directory and page table, from untyped the
    // picker chooses before anything else is taken.
    let tables = [
        (ObjectType::Pdpt, Table::Pdpt),
        (ObjectType::PageDirectory, Table::PageDirectory),
        (ObjectType::PageTable, Table::PageTable),
    ];
    for (ty, level) in tables {
        let t = retype(ipc, &mut objects, ty, 0, 1);
        ok(
            map_table(ipc, t, level, WINDOW, CAP_INIT_VSPACE),
            "mapping the window",
        );
    }
    kernel_memory(bi, ipc, &mut objects);
    device_memory(bi, ipc, &mut objects);
    preempted_reset(bi, ipc, &mut objects);
    stale_state(bi, ipc, &mut objects);
    println!("redteam: retype: every untyped attack held");
    println!("TEST PASS");
    libsys::debug_halt(0)
}

// ---------------------------------------------------------------------
// Attack 6: kernel memory, from BootInfo alone.

fn kernel_memory(bi: &BootInfo, ipc: Ipc, objects: &mut ObjectAlloc<'_>) {
    let list = bi.untyped();
    let top = 1u64 << bi.phys_addr_bits;
    let hyperv = bi.hypervisor_vendor == HYPERVISOR_HYPERV;
    let mut forbidden = [
        ("the local APIC page and the MSI window", MSI_WINDOW),
        ("the I/O APIC page", (IOAPIC, IOAPIC + PAGE)),
        ("the HPET page", (HPET, HPET + PAGE)),
        ("[0, 1 MiB)", (0, ONE_MIB)),
    ];
    if hyperv {
        // Hyper-V has no HPET: its page is no kernel page there.
        forbidden[2] = forbidden[3];
    }
    // The boot region's frames: the IPC buffer, BootInfo's two and the
    // image's, at most 2048 for an 8 MiB image.
    let mut boot = [0u64; 2051];
    let mut nboot = 0;
    let frames = [CAP_INIT_IPC_BUFFER, CAP_BOOTINFO_FRAME]
        .into_iter()
        .chain(bi.extra_bootinfo_frames.start..bi.extra_bootinfo_frames.end)
        .chain(bi.user_image_frames.start..bi.user_image_frames.end);
    for f in frames {
        if nboot == boot.len() {
            fail!("redteam: retype: more boot frames than an 8 MiB image has");
        }
        boot[nboot] = ok(frame_get_address(f), "Frame_GetAddress of a boot frame");
        nboot += 1;
    }
    let boot = &boot[..nboot];
    let (lo, hi) = boot
        .iter()
        .fold((u64::MAX, 0), |(lo, hi), &a| (lo.min(a), hi.max(a + PAGE)));
    let mut ram = 0u64;
    for (i, d) in list.iter().enumerate() {
        let r = (d.paddr, d.end());
        let name = |what: &str| -> ! {
            fail!(
                "redteam: retype: untyped {i} ({:#x}+2^{}, {}) {what}",
                d.paddr,
                d.size_bits,
                if d.device() { "device" } else { "RAM" }
            )
        };
        if !(12..=47).contains(&d.size_bits) || !d.paddr.is_multiple_of(d.size()) {
            name("is not an aligned power of two from 4 KiB to 2^47");
        }
        if r.1 > top {
            name("reaches past 2^phys_addr_bits");
        }
        if !d.device() {
            ram += d.size();
            if r.1 > DIRECT_MAP_MAX {
                name("is RAM past 64 GiB, outside the direct map");
            }
        }
        for (what, f) in forbidden {
            if overlap(r, f) {
                name(what);
            }
        }
        if overlap(r, (lo, hi)) {
            name("covers part of the boot region");
        }
        if list[i + 1..].iter().any(|e| overlap(r, (e.paddr, e.end()))) {
            name("overlaps a later untyped");
        }
    }
    println!(
        "redteam: retype: {} untyped, {} KiB of RAM: aligned, disjoint, below 2^{}, none over [0, 1 MiB), \
         the LAPIC and MSI window, the I/O APIC{}, or the boot region's {} frames at {lo:#x}-{hi:#x}",
        list.len(),
        ram >> 10,
        bi.phys_addr_bits,
        if hyperv { "" } else { ", the HPET" },
        boot.len()
    );

    // The Carver finds no untyped for a frame at any of them.
    let mut carver = Carver::new(bi, &objects.untyped);
    let mut tried = 0;
    let lapic_pages = (MSI_WINDOW.0..MSI_WINDOW.1).step_by(0x10_0000 / 4);
    let pages = [0u64, 0x9_F000, 0xF_F000, IOAPIC, HPET]
        .into_iter()
        .chain(lapic_pages)
        .chain(boot.iter().copied());
    for paddr in pages {
        if hyperv && paddr == HPET {
            continue;
        }
        match carver.carve_frame(ipc, objects, paddr, ObjectType::Frame4K) {
            Err(CarveError::NotHeld { .. }) => tried += 1,
            other => fail!("redteam: retype: carving a frame at {paddr:#x} gave {other:?}"),
        }
    }
    // The device untyped either side of each kernel device page: carved at
    // the edge nearest the page, the frame is where BootInfo says, and
    // outside the page.
    let mut edges = 0;
    let fb = bi.framebuffer_untyped;
    let free = |i: usize| list[i].device() && !fb.contains(bi.untyped.start + i as u64);
    for (_, f) in &forbidden[..3] {
        let below = nearest(list, |d| d.end() <= f.0, |d| d.end());
        let above = nearest(list, |d| d.paddr >= f.1, |d| u64::MAX - d.paddr);
        for (i, paddr) in [
            below.map(|i| (i, list[i].end() - PAGE)),
            above.map(|i| (i, list[i].paddr)),
        ]
        .into_iter()
        .flatten()
        {
            if !free(i) {
                continue;
            }
            let frame = match carver.carve_frame(ipc, objects, paddr, ObjectType::Frame4K) {
                Ok(frame) => frame,
                Err(e) => fail!("redteam: retype: carving the device frame at {paddr:#x}: {e}"),
            };
            let got = ok(
                frame_get_address(frame),
                "Frame_GetAddress of a carved frame",
            );
            if got != paddr || overlap((got, got + PAGE), *f) {
                fail!("redteam: retype: the frame carved at {paddr:#x} is at {got:#x}");
            }
            edges += 1;
        }
    }
    println!(
        "redteam: retype: the Carver found no untyped for {tried} frames at those pages; \
         {edges} device frames carved beside them lie where BootInfo says"
    );
}

/// The index of the untyped in `list` passing `keep` with the largest
/// `key`.
fn nearest(
    list: &[UntypedDesc],
    keep: impl Fn(&UntypedDesc) -> bool,
    key: impl Fn(&UntypedDesc) -> u64,
) -> Option<usize> {
    (0..list.len())
        .filter(|&i| keep(&list[i]))
        .max_by_key(|&i| key(&list[i]))
}

/// `n` fresh consecutive slots.
fn slots(objects: &mut ObjectAlloc<'_>, n: u64) -> CPtr {
    objects
        .slots
        .alloc(n)
        .unwrap_or_else(|| fail!("redteam: retype: no {n} free slots"))
}

/// `n` objects from the untyped the picker chooses.
fn retype(ipc: Ipc, objects: &mut ObjectAlloc<'_>, ty: ObjectType, bits: u64, n: u64) -> CPtr {
    objects
        .retype(ipc, ty, bits, n)
        .unwrap_or_else(|e| fail!("redteam: retype: retyping {n} {ty:?}: {e}"))
}

// ---------------------------------------------------------------------
// Attack 5: device memory.

/// Every type a device untyped must refuse.
const KERNEL_TYPES: [(ObjectType, u64); 8] = [
    (ObjectType::Tcb, 0),
    (ObjectType::Endpoint, 0),
    (ObjectType::Notification, 0),
    (ObjectType::CNode, 1),
    (ObjectType::PageTable, 0),
    (ObjectType::PageDirectory, 0),
    (ObjectType::Pdpt, 0),
    (ObjectType::Pml4, 0),
];

fn device_memory(bi: &BootInfo, ipc: Ipc, objects: &mut ObjectAlloc<'_>) {
    let fb = bi.framebuffer_untyped;
    let list = bi.untyped();
    let Some(f) = (fb.start..fb.end).find(|&s| {
        let d = list[(s - bi.untyped.start) as usize];
        d.device() && d.size_bits >= 16
    }) else {
        println!("redteam: retype: no framebuffer untyped of 64 KiB: the device attack is skipped");
        return;
    };
    let base = list[(f - bi.untyped.start) as usize].paddr;
    // F, then D1 (32 KiB) from F, D2 (16 KiB) from D1, D3 (8 KiB) from D2,
    // each at its parent's base.
    let chain = slots(objects, 4);
    let mut parent = f;
    for (k, bits) in [15u64, 14, 13].into_iter().enumerate() {
        let at = chain + k as u64;
        ok(
            untyped_retype(ipc, parent, ObjectType::Untyped, bits, here(), at, 1),
            "retyping a device untyped from a device untyped",
        );
        parent = at;
    }
    let spare = slots(objects, 1);
    let mut refusals = 0;
    for u in [f, chain, chain + 1, chain + 2] {
        for (ty, bits) in KERNEL_TYPES {
            refused(
                untyped_retype(ipc, u, ty, bits, here(), spare, 1),
                SyscallError::InvalidArgument(0),
                "a kernel object from device untyped",
            );
            refusals += 1;
        }
    }
    // A frame from D3: device memory.
    let d3 = chain + 2;
    let frame = chain + 3;
    ok(
        untyped_retype(ipc, d3, ObjectType::Frame4K, 0, here(), frame, 1),
        "a frame from D3",
    );
    if ok(frame_get_address(frame), "Frame_GetAddress") != base {
        fail!("redteam: retype: D3's frame is not at the framebuffer untyped's base {base:#x}");
    }
    refused(
        frame_map(ipc, frame, WINDOW, READ_WRITE, WRITE_BACK, CAP_INIT_VSPACE),
        SyscallError::InvalidArgument(2),
        "mapping a device frame write-back",
    );
    // The root task's own buffer address, so only the frame is wrong.
    let buffer = IpcBufferFrame {
        addr: bi.ipc_buffer,
        frame,
    };
    if tcb_set_ipc_buffer(ipc, CAP_INIT_TCB, Some(buffer)).is_ok() {
        fail!("redteam: retype: a device frame became an IPC buffer");
    }
    ok(
        frame_map(ipc, frame, WINDOW, READ_WRITE, UNCACHED, CAP_INIT_VSPACE),
        "mapping a device frame uncached",
    );
    ok(frame_unmap(frame), "unmapping it");
    ok(
        frame_map(
            ipc,
            frame,
            WINDOW,
            READ_WRITE,
            WRITE_COMBINING,
            CAP_INIT_VSPACE,
        ),
        "mapping a device frame write-combining",
    );
    let marks = [0xDE71_CE00_0000_0001u64, 0xDE71_CE00_0000_0002];
    write(WINDOW, marks[0]);
    write(WINDOW + PAGE - 8, marks[1]);
    ok(frame_unmap(frame), "unmapping it");
    // Revoke D2 (D3 and its frame go), retype D3 and its frame again: the
    // marks are still there, so neither retype cleared the memory.
    ok(cnode_revoke(root(chain + 1)), "revoking D2");
    ok(
        untyped_retype(ipc, chain + 1, ObjectType::Untyped, 13, here(), d3, 1),
        "D3 again",
    );
    ok(
        untyped_retype(ipc, d3, ObjectType::Frame4K, 0, here(), frame, 1),
        "D3's frame again",
    );
    ok(
        frame_map(
            ipc,
            frame,
            WINDOW,
            READ_WRITE,
            WRITE_COMBINING,
            CAP_INIT_VSPACE,
        ),
        "mapping the new frame",
    );
    let seen = [read(WINDOW), read(WINDOW + PAGE - 8)];
    if seen != marks {
        fail!("redteam: retype: a device retype changed the memory: {seen:#x?}, want {marks:#x?}");
    }
    ok(frame_unmap(frame), "unmapping it");
    ok(cnode_revoke(root(f)), "revoking the framebuffer untyped");
    // RAM frames map write-back only.
    let ram = retype(ipc, objects, ObjectType::Frame4K, 0, 1);
    for attrs in [UNCACHED, WRITE_COMBINING] {
        refused(
            frame_map(ipc, ram, WINDOW, READ_WRITE, attrs, CAP_INIT_VSPACE),
            SyscallError::InvalidArgument(2),
            "mapping a RAM frame uncached or write-combining",
        );
    }
    ok(cnode_delete(root(ram)), "deleting the RAM frame");
    println!(
        "redteam: retype: device untyped three deep refused all {refusals} kernel objects; \
         its frame mapped uncached and write-combining, never write-back or as an IPC buffer, \
         and kept its data across a revoke and two retypes"
    );
}

// ---------------------------------------------------------------------
// Attack 4: a reset preempted while another thread acts.

/// What A does at the root task's retype, one per round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
enum Act {
    Nothing = 0,
    MoveU = 1,
    CopyAndRetype = 2,
    RetypeOther = 3,
    RewriteBuffer = 4,
    RewriteRegisters = 5,
    RevokeU = 6,
    DeleteU = 7,
    RevokeP = 8,
}

const ROUNDS: [Act; 9] = [
    Act::Nothing,
    Act::MoveU,
    Act::CopyAndRetype,
    Act::RetypeOther,
    Act::RewriteBuffer,
    Act::RewriteRegisters,
    Act::RevokeU,
    Act::DeleteU,
    Act::RevokeP,
];

/// A acts at this many stops of the root task inside its call.
const ACT_AT: u64 = 3;

/// Shared with A: the round's act, whether the root task is in its
/// retype, A's counts and its verdict.
static ACT: AtomicU64 = AtomicU64::new(0);
static IN_CALL: AtomicU64 = AtomicU64::new(0);
static WAKES: AtomicU64 = AtomicU64::new(0);
static STOPS: AtomicU64 = AtomicU64::new(0);
static ACTED: AtomicU64 = AtomicU64::new(0);
/// 0, or the error code of A's act plus 1, or 99 if A failed otherwise.
static ACT_ERROR: AtomicU64 = AtomicU64::new(0);
/// The slots A uses: P, U, U's other slot, the copy, A's object, the
/// alternative destination, the notification, the handler.
static SLOTS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
const SP: usize = 0;
const SU: usize = 1;
const SU2: usize = 2;
const SC: usize = 3;
const SX: usize = 4;
const SALT: usize = 5;
const SN: usize = 6;
const SH: usize = 7;

fn slot(i: usize) -> CPtr {
    SLOTS[i].load(Ordering::Relaxed)
}

/// The rewritten call of [`Act::RewriteBuffer`]: 8 frames from
/// `node_offset` [`SALT`].
const ALT_FRAMES: u64 = 8;
/// The rewritten call of [`Act::RewriteRegisters`]: Untyped of 2 MiB.
const ALT_BITS: u64 = 21;

/// Thread A: woken by the PIT through notification [`SN`], it counts the
/// root task's stops at a `syscall` instruction inside its retype, acts
/// at the [`ACT_AT`]th, then acknowledges the interrupt and waits again.
extern "C" fn attacker(buffer: u64, _: u64, _: u64, _: u64) -> ! {
    let ipc = spawn::thread_ipc(buffer);
    loop {
        wait(slot(SN));
        if IN_CALL.load(Ordering::Acquire) == 1 {
            WAKES.fetch_add(1, Ordering::Relaxed);
            let regs = match tcb_read_registers(Some(ipc), CAP_INIT_TCB, false, USER_REGS) {
                Ok(r) => r,
                Err(_) => {
                    ACT_ERROR.store(99, Ordering::Relaxed);
                    Registers::ZERO
                }
            };
            let rip = regs.get(UserReg::Rip);
            // SAFETY: `rip`, unless 0 for a failed read, is where the root
            // task stopped, in its own text, which this thread shares and
            // may read.
            let at = (rip != 0).then(|| unsafe { ptr::read_volatile(rip as *const [u8; 2]) });
            if at == Some([0x0F, 0x05]) {
                let n = STOPS.fetch_add(1, Ordering::Relaxed) + 1;
                if n == ACT_AT && ACTED.load(Ordering::Relaxed) == 0 {
                    let act = ACT.load(Ordering::Relaxed);
                    if let Err(e) = act_on(ipc, act, regs) {
                        ACT_ERROR.store(e.kernel().map_or(99, |k| k.code() + 1), Ordering::Relaxed);
                    }
                    ACTED.store(1, Ordering::Release);
                }
            }
        }
        if irq_handler_ack(slot(SH)).is_err() {
            ACT_ERROR.store(98, Ordering::Relaxed);
        }
    }
}

/// A's act of the round.
fn act_on(ipc: Ipc, act: u64, regs: Registers) -> Result<(), Error> {
    let u = slot(SU);
    match act {
        x if x == Act::MoveU as u64 => cnode_move(ipc, root(slot(SU2)), root(u)),
        x if x == Act::CopyAndRetype as u64 => {
            cnode_copy(ipc, root(slot(SC)), root(u), Rights::ALL)?;
            untyped_retype(ipc, slot(SC), ObjectType::Frame2M, 0, here(), slot(SX), 1)
        }
        x if x == Act::RetypeOther as u64 => {
            untyped_retype(ipc, u, ObjectType::Notification, 0, here(), slot(SX), 1)
        }
        x if x == Act::RewriteBuffer as u64 => {
            // MR4 and MR5 are in the root task's IPC buffer.
            let root_ipc = Ipc::root();
            root_ipc.set_mr(4, slot(SALT));
            root_ipc.set_mr(5, ALT_FRAMES);
            Ok(())
        }
        x if x == Act::RewriteRegisters as u64 => {
            // MR0 and MR1 are r10 and r8.
            let regs = regs
                .with(UserReg::R10, ObjectType::Untyped as u64)
                .with(UserReg::R8, ALT_BITS);
            tcb_write_registers(ipc, CAP_INIT_TCB, false, &regs, USER_REGS)
        }
        x if x == Act::RevokeU as u64 => cnode_revoke(root(u)),
        x if x == Act::DeleteU as u64 => cnode_delete(root(u)),
        x if x == Act::RevokeP as u64 => cnode_revoke(root(slot(SP))),
        _ => Ok(()),
    }
}

/// Maps the 2 MiB frame `frame` at [`WINDOW_2M`], runs `f` on it, and
/// unmaps it.
fn with_2m<T>(ipc: Ipc, frame: CPtr, f: impl FnOnce() -> T) -> T {
    ok(
        frame_map(
            ipc,
            frame,
            WINDOW_2M,
            READ_WRITE,
            WRITE_BACK,
            CAP_INIT_VSPACE,
        ),
        "mapping a 2 MiB frame",
    );
    let t = f();
    ok(frame_unmap(frame), "unmapping a 2 MiB frame");
    t
}

/// The two words of each page of a 2 MiB frame the dirt went into.
fn dirt_words() -> impl Iterator<Item = u64> {
    (0..HUGE_PAGE / PAGE).flat_map(|p| [p * PAGE + (p * 8) % PAGE, p * PAGE + PAGE - 8])
}

/// Checks that the 2 MiB frame `frame` reads zero wherever dirt was.
fn check_zero_2m(ipc: Ipc, frame: CPtr, what: &str) {
    let bad = with_2m(ipc, frame, || {
        dirt_words().find(|&off| read(WINDOW_2M + off) != 0)
    });
    if let Some(off) = bad {
        let pa = frame_get_address(frame).unwrap_or(0);
        fail!(
            "redteam: retype: {what}: {:#x} at {:#x}: memory a retype handed out is not zero",
            read_once(ipc, frame, off),
            pa + off
        );
    }
}

fn read_once(ipc: Ipc, frame: CPtr, off: u64) -> u64 {
    with_2m(ipc, frame, || read(WINDOW_2M + off))
}

/// Makes U from P, which has no children, dirties all of it through 2 MiB
/// frames, and frees them: U has no children and its watermark at its
/// size, so its next retype clears 64 MiB.
fn dirty_u(ipc: Ipc, frames: CPtr) {
    let (p, u) = (slot(SP), slot(SU));
    ok(
        untyped_retype(ipc, p, ObjectType::Untyped, U_BITS.into(), here(), u, 1),
        "retyping U from P",
    );
    let n = 1u64 << (U_BITS - 21);
    ok(
        untyped_retype(ipc, u, ObjectType::Frame2M, 0, here(), frames, n),
        "retyping U into 2 MiB frames",
    );
    for i in 0..n {
        with_2m(ipc, frames + i, || {
            for off in dirt_words() {
                write(WINDOW_2M + off, DIRT | off);
            }
        });
    }
    ok(cnode_revoke(root(u)), "freeing U's frames");
}

fn preempted_reset(bi: &BootInfo, ipc: Ipc, objects: &mut ObjectAlloc<'_>) {
    // P: the largest RAM untyped, unused so far.
    let list = bi.untyped();
    let (pi, pd) = list
        .iter()
        .enumerate()
        .filter(|(i, d)| {
            !d.device()
                && objects
                    .untyped
                    .used(bi.untyped.start + *i as u64)
                    .is_none_or(|u| u == 0)
        })
        .max_by_key(|(_, d)| d.size_bits)
        .unwrap_or_else(|| fail!("redteam: retype: no unused RAM untyped"));
    if u32::from(pd.size_bits) < U_BITS {
        fail!(
            "redteam: retype: the largest unused RAM untyped is 2^{}, below 2^{U_BITS}",
            pd.size_bits
        );
    }
    let p = bi.untyped.start + pi as u64;
    let first = slots(objects, 8);
    for (i, s) in SLOTS.iter().enumerate() {
        s.store(
            if i == SP { p } else { first + i as u64 },
            Ordering::Relaxed,
        );
    }
    let frames = slots(objects, 1 << (U_BITS - 21));
    let made = slots(objects, FRAMES);
    // SALT names a run of ALT_FRAMES slots of its own.
    let alt = slots(objects, ALT_FRAMES);
    SLOTS[SALT].store(alt, Ordering::Relaxed);
    let n = retype(ipc, objects, ObjectType::Notification, 0, 1);
    SLOTS[SN].store(n, Ordering::Relaxed);
    let pit = slots(objects, 1);
    ok(
        ioport_control_issue(ipc, CAP_IO_PORT_CONTROL, 0x40, 0x43, root(pit)),
        "issuing the PIT's ports",
    );
    ok(
        irq_control_get_isa(ipc, CAP_IRQ_CONTROL, 0, root(slot(SH))).map(|_| ()),
        "the PIT's handler",
    );
    ok(
        irq_handler_set_notification(ipc, slot(SH), n),
        "binding the PIT's handler",
    );
    let a = retype(ipc, objects, ObjectType::Tcb, 0, 1);
    let buffer = spawn::root_frame_buffer(bi, 1)
        .unwrap_or_else(|| fail!("redteam: retype: no IPC buffer for A"));
    let thread = Thread {
        tcb: a,
        fault_ep: 0,
        stack: STACKS[1],
        entry: attacker,
        args: [buffer.addr, 0, 0, 0],
    };
    ok(
        spawn::prepare_with(
            ipc,
            &thread,
            spawn::Space {
                buffer: Some(buffer),
                ..spawn::Space::ROOT
            },
        ),
        "preparing A",
    );
    ok(
        tcb_set_priority(ipc, a, CAP_INIT_TCB, A_PRIORITY),
        "A's priority",
    );
    ok(tcb_resume(a), "starting A");
    // A waits now. The PIT runs, and the root task drops below A.
    ok(ioport_out8(pit, PIT_CMD, 0x34), "PIT mode");
    let [lo, hi] = PIT_DIVISOR.to_le_bytes();
    ok(ioport_out8(pit, PIT_CH0, lo), "PIT divisor");
    ok(ioport_out8(pit, PIT_CH0, hi), "PIT divisor");
    ok(irq_handler_ack(slot(SH)), "the first Ack");
    ok(
        tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, ROOT_LOW),
        "the root task's priority",
    );

    for act in ROUNDS {
        dirty_u(ipc, frames);
        ACT.store(act as u64, Ordering::Relaxed);
        for c in [&WAKES, &STOPS, &ACTED, &ACT_ERROR] {
            c.store(0, Ordering::Relaxed);
        }
        IN_CALL.store(1, Ordering::Release);
        let res = untyped_retype(ipc, slot(SU), ObjectType::Frame2M, 0, here(), made, FRAMES);
        IN_CALL.store(0, Ordering::Release);
        let (wakes, stops) = (WAKES.load(Ordering::Relaxed), STOPS.load(Ordering::Relaxed));
        let acted = ACTED.load(Ordering::Acquire) == 1;
        let err = ACT_ERROR.load(Ordering::Relaxed);
        if act != Act::Nothing && !acted {
            fail!(
                "redteam: retype: {act:?}: A never caught the reset ({wakes} wakes, {stops} stops)"
            );
        }
        if err != 0 {
            fail!("redteam: retype: {act:?}: A's act failed with {err}");
        }
        let empty = SyscallError::InvalidCapability(0);
        let check_made = |what: &str| {
            for i in 0..FRAMES {
                check_zero_2m(ipc, made + i, what);
            }
        };
        match act {
            Act::Nothing | Act::RevokeU => {
                ok(res, "the retype");
                check_made("the retype's frames");
            }
            Act::MoveU => {
                refused(res, empty, "the retype restarted on U's old slot");
                ok(
                    untyped_retype(ipc, slot(SU2), ObjectType::Frame2M, 0, here(), made, FRAMES),
                    "the retype from U's new slot",
                );
                check_made("frames from the moved U");
            }
            Act::CopyAndRetype => {
                refused(
                    res,
                    SyscallError::NotEnoughMemory(0),
                    "the retype after a copy",
                );
                check_zero_2m(ipc, slot(SX), "the copy's frame");
            }
            Act::RetypeOther => {
                ok(res, "the retype after another one");
                let n0 = ok(frame_get_address(made), "the first frame's address");
                if n0 != pd.paddr + HUGE_PAGE {
                    fail!(
                        "redteam: retype: the frames start at {n0:#x}, not above A's notification"
                    );
                }
                if poll(slot(SX)) != 0 {
                    fail!("redteam: retype: A's notification has a word");
                }
                check_made("frames above A's notification");
            }
            Act::RewriteBuffer => {
                ok(res, "the rewritten retype");
                for i in 0..ALT_FRAMES {
                    check_zero_2m(ipc, alt + i, "the rewritten call's frames");
                }
                if frame_get_address(made).is_ok() {
                    fail!("redteam: retype: the call that was cut short made its frames");
                }
            }
            Act::RewriteRegisters => {
                ok(res, "the retype with rewritten registers");
                for i in 0..FRAMES {
                    // Each is an Untyped of 2 MiB: retype it into a frame
                    // in A's slot and check it.
                    ok(
                        untyped_retype(ipc, made + i, ObjectType::Frame2M, 0, here(), slot(SX), 1),
                        "a frame from a rewritten call's untyped",
                    );
                    check_zero_2m(ipc, slot(SX), "a frame from the rewritten call's untyped");
                    ok(cnode_delete(root(slot(SX))), "deleting it");
                }
            }
            Act::DeleteU | Act::RevokeP => {
                refused(res, empty, "the retype restarted on a deleted U");
            }
        }
        // Everything goes, U included; P has no children again.
        ok(cnode_revoke(root(p)), "revoking P");
        println!(
            "redteam: retype: {act:?}: the 64 MiB reset stopped {stops} times at its syscall ({wakes} wakes){}",
            if act == Act::Nothing {
                ""
            } else {
                "; A acted at the third"
            }
        );
    }
    ok(
        tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, 255),
        "the root task's priority",
    );
    ok(ioport_out8(pit, PIT_CMD, 0x30), "PIT stop");
    println!(
        "redteam: retype: a preempted reset gave every round its result and zeroed memory: {} rounds",
        ROUNDS.len()
    );
}

// ---------------------------------------------------------------------
// Attack 8: stale state after reuse.

/// The offset in S of the first frame, as the retypes lay S out: the
/// endpoint at 0, the notification at 64, the CNode at 512, the TCB at
/// 2048, the frame at 4096, the PML4 at 8192, its PDPT, page directory
/// and page table at 16, 24 and 32 KiB and their frame at 40 KiB.
const F_OFF: u64 = 4096;
/// Where the VSpace in S maps its frame.
const VS_ADDR: u64 = 0x10_0000_0000;

/// A thread that receives on the endpoint in its argument for ever.
extern "C" fn receiver(ep: u64, _: u64, _: u64, _: u64) -> ! {
    loop {
        let _ = recv(ep);
    }
}

fn stale_state(bi: &BootInfo, ipc: Ipc, objects: &mut ObjectAlloc<'_>) {
    let _ = bi;
    let s = retype(ipc, objects, ObjectType::Untyped, 16, 1);
    let first = slots(objects, 32);
    let (e, n, c, t, f) = (first, first + 1, first + 2, first + 3, first + 4);
    let probe = first + 5;
    let frames = first + 8;
    let vs = first + 24;
    let make = |ty: ObjectType, bits: u64, at: CPtr, n: u64| {
        ok(
            untyped_retype(ipc, s, ty, bits, here(), at, n),
            "retyping from S",
        );
    };
    // The objects, and a VSpace with a frame mapped: every map must find
    // its entry empty, in a new PML4 as in a reused one.
    let place = |ipc: Ipc| {
        make(ObjectType::Endpoint, 0, e, 1);
        make(ObjectType::Notification, 0, n, 1);
        make(ObjectType::CNode, 4, c, 1);
        make(ObjectType::Tcb, 0, t, 1);
        make(ObjectType::Frame4K, 0, f, 1);
        let base = ok(frame_get_address(f), "the frame's address") - F_OFF;
        let levels = [
            (ObjectType::Pdpt, Table::Pdpt),
            (ObjectType::PageDirectory, Table::PageDirectory),
            (ObjectType::PageTable, Table::PageTable),
        ];
        make(ObjectType::Pml4, 0, vs, 1);
        for (k, (ty, level)) in levels.into_iter().enumerate() {
            make(ty, 0, vs + 1 + k as u64, 1);
            ok(
                map_table(ipc, vs + 1 + k as u64, level, VS_ADDR, vs),
                "mapping a table into the VSpace in S",
            );
        }
        make(ObjectType::Frame4K, 0, vs + 4, 1);
        ok(
            frame_map(ipc, vs + 4, VS_ADDR, READ_WRITE, WRITE_BACK, vs),
            "mapping a frame into the VSpace in S",
        );
        base
    };
    let base = place(ipc);
    // Use them: a word, capabilities, registers, a blocked receiver, data.
    signal(n);
    for (i, cap) in [n, e, CAP_INIT_CNODE, s].into_iter().enumerate() {
        let r = cnode_copy(ipc, Slot::new(c, i as u64, 4), root(cap), Rights::ALL);
        if cap == s {
            // S has children: no copy.
            refused(r, SyscallError::RevokeFirst, "copying S");
        } else {
            ok(r, "filling the CNode");
        }
    }
    let thread = Thread {
        tcb: t,
        fault_ep: 0,
        stack: STACKS[2],
        entry: receiver,
        args: [e, 0, 0, 0],
    };
    ok(spawn::prepare(ipc, &thread), "preparing the receiver");
    ok(
        invoke(Some(ipc), t, 0x2D, &[0x5_7A1E_0000], &[]).map(|_| ()),
        "the receiver's TLS base",
    );
    ok(
        tcb_set_priority(ipc, t, CAP_INIT_TCB, 50),
        "the receiver's priority",
    );
    ok(tcb_resume(t), "starting the receiver");
    spawn::let_others_run(ipc);
    ok(
        frame_map(ipc, f, WINDOW, READ_WRITE, WRITE_BACK, CAP_INIT_VSPACE),
        "mapping the frame",
    );
    for i in 0..PAGE / 8 {
        write(WINDOW + i * 8, 0x5_7A1E_0000_0000 | i);
    }
    ok(frame_unmap(f), "unmapping it");
    // Free S, then the same objects at the same addresses.
    ok(cnode_revoke(root(s)), "revoking S");
    if place(ipc) != base {
        fail!("redteam: retype: S's objects moved");
    }
    if poll(n) != 0 {
        fail!("redteam: retype: a new notification has the dead one's word");
    }
    let empty_source = SyscallError::FailedLookup {
        source: true,
        failure: LookupFailure::MissingCapability { bits_left: 0 },
    };
    for i in 0..16 {
        refused(
            cnode_copy(ipc, root(probe), Slot::new(c, i, 4), Rights::ALL),
            empty_source,
            "copying from a new CNode's slot",
        );
    }
    // A send to the new endpoint reaches no one: the dead receiver is in no
    // queue.
    nb_send(e, &Message::new(MessageInfo::new(0, 0, 0, 1), [7, 0, 0, 0]));
    let regs = ok(
        tcb_read_registers(Some(ipc), t, false, USER_REGS),
        "a new TCB's registers",
    );
    for r in UserReg::ALL {
        let want = if r == UserReg::Rflags { 0x202 } else { 0 };
        if regs.get(r) != want {
            fail!(
                "redteam: retype: a new TCB at a dead one's address has {r:?} = {:#x}",
                regs.get(r)
            );
        }
    }
    ok(
        frame_map(ipc, f, WINDOW, READ_WRITE, WRITE_BACK, CAP_INIT_VSPACE),
        "mapping the new frame",
    );
    if let Some(i) = (0..PAGE / 8).find(|i| read(WINDOW + i * 8) != 0) {
        fail!("redteam: retype: a new frame has the dead one's word {i}");
    }
    ok(frame_unmap(f), "unmapping it");
    // Fill the new TCB's slots (CSpace, VSpace) and the new CNode again,
    // then put other types over each other: a CNode over the TCB's slots,
    // a TCB over the CNode and the endpoint, then frames over all of S.
    ok(spawn::prepare(ipc, &thread), "configuring the new TCB");
    for (i, cap) in [n, e, CAP_INIT_CNODE].into_iter().enumerate() {
        ok(
            cnode_copy(ipc, Slot::new(c, i as u64, 4), root(cap), Rights::ALL),
            "filling the new CNode",
        );
    }
    ok(cnode_revoke(root(s)), "revoking S");
    make(ObjectType::Tcb, 0, t, 1);
    make(ObjectType::CNode, 6, c, 1);
    let tcb_at = ok(
        tcb_read_registers(Some(ipc), t, false, USER_REGS),
        "registers of a TCB over the CNode",
    );
    if UserReg::ALL
        .iter()
        .any(|&r| tcb_at.get(r) != if r == UserReg::Rflags { 0x202 } else { 0 })
    {
        fail!("redteam: retype: a TCB over a dead CNode and endpoint is not clean");
    }
    for i in 0..64 {
        refused(
            cnode_copy(ipc, root(probe), Slot::new(c, i, 6), Rights::ALL),
            empty_source,
            "copying from a CNode over a dead TCB",
        );
    }
    ok(cnode_revoke(root(s)), "revoking S");
    make(ObjectType::Frame4K, 0, frames, 16);
    for k in 0..16 {
        let fr = frames + k;
        ok(
            frame_map(
                ipc,
                fr,
                WINDOW + k * PAGE,
                READ_WRITE,
                WRITE_BACK,
                CAP_INIT_VSPACE,
            ),
            "mapping S's frames",
        );
        if let Some(i) = (0..PAGE / 8).find(|i| read(WINDOW + k * PAGE + i * 8) != 0) {
            fail!(
                "redteam: retype: S's memory at {:#x} is not zero after its objects died",
                base + k * PAGE + i * 8
            );
        }
        ok(frame_unmap(fr), "unmapping it");
    }
    ok(cnode_revoke(root(s)), "revoking S");
    println!(
        "redteam: retype: an endpoint, a notification, a CNode, a TCB, a frame and a mapped VSpace \
         reused at their own and each other's addresses started clean, and all 64 KiB of S read zero"
    );
}
