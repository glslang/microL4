//! `test=redteam-paging`, the M10 brief 4's (`docs/redteam/briefs/
//! 4-address-spaces.md`): the paging rules from ring 3. The root task maps
//! frames and tables in its own VSpace under [`WIN`] (PML4 entry 2, which
//! nothing else uses) and a prober thread in the same VSpace, so no CR3
//! write falls between the root task's change and the prober's access,
//! touches the addresses; other threads run in small VSpaces of their own
//! that map only this file's code ([`code_space`]).
//!
//! 1. **Stale paging-structure caches** (attack 2, M10): a page touched
//!    through a page table (or a page directory) that is then unmapped, its
//!    untyped revoked and retyped as frames, and the frames filled with
//!    entries that would map a frame of ours: the old address must fault,
//!    and no accessed or dirty bit may appear in the pattern.
//! 2. **Global entries** (attack 2, M2, M6): two VSpaces map different
//!    frames at one address, and a third address only in one; threads of
//!    each, alternating, must see their own frame or fault.
//! 3. **Aliases** (attack 4, A7, M9): a 2 MiB frame where a page table is,
//!    and a page table where a 2 MiB frame is; Copy and Mint of each table
//!    type; copies of a mapped frame at a second address and in a second
//!    VSpace, unmapped and deleted one by one.
//! 4. **Relocation** (attack 5, M9, M11): mapped frames and tables moved,
//!    mutated and rotated, then unmapped through their new slots; a mapped
//!    frame in a CNode deleted through a Zombie swap; the untyped revoked
//!    and reused.
//! 5. **Ranges and rights** (attack 6, M4 to M7): the lowest and highest
//!    pages, 2 MiB at the top, the kernel half; rights never widened by
//!    Map, Remap or execute; RAM and device frames' cache types.
//! 6. **The VSpace slot** (attack 7, M10): `TCB_Configure` with a
//!    non-PML4; a thread whose VSpace is revoked under it; a thread that
//!    deletes the PML4 it and another thread run in; and from M11 a PML4
//!    deleted from core 0 while a thread runs in it on core 1, which the
//!    kernel's remote `Unload` must take off that core first.
//!
//! QEMU's TCG keeps no TLB or paging-structure cache across a CR3 write or
//! `invlpg`, so parts 1 and 2 cannot fail there; `microl4-vhdx-m10-check`
//! carries this test for the owner's Hyper-V run
//! (`tools/hyperv/README.md`).

use core::arch::global_asm;
use core::ptr;

use libsys::bootinfo::{CAP_INIT_CNODE, CAP_INIT_TCB, CAP_INIT_VSPACE};
use libsys::invoke::{
    Slot, cnode_copy, cnode_delete, cnode_mint, cnode_move, cnode_mutate, cnode_revoke,
    cnode_rotate, invoke, tcb_configure, tcb_read_registers, tcb_set_affinity, tcb_set_priority,
    untyped_retype,
};
use libsys::vspace::frame_get_address;
use libsys::{
    BootInfo, CPtr, Error, Ipc, MessageInfo, ObjectAlloc, ObjectType, Rights, SyscallError,
    UserReg, println, recv,
};
use root::process::Plan;

use super::{FAULT_BADGE, USER_EXCEPTION, USER_REGS, VM_FAULT, prober, start};
use crate::fail;
use crate::servers;
use crate::spawn::STACKS;

/// Labels (`docs/abi.md`, "Invocation labels").
const PDPT_MAP: u64 = 0x40;
const PD_MAP: u64 = 0x42;
const PD_UNMAP: u64 = 0x43;
const PT_MAP: u64 = 0x44;
const PT_UNMAP: u64 = 0x45;
const FRAME_MAP: u64 = 0x50;
const FRAME_UNMAP: u64 = 0x51;
const FRAME_REMAP: u64 = 0x52;
const CNODE_REVOKE: u64 = 0x10;
/// Rights words.
const RW: u64 = Rights::READ.0 as u64 | Rights::WRITE.0 as u64;
const RO: u64 = Rights::READ.0 as u64;
const WO: u64 = Rights::WRITE.0 as u64;
/// Attributes.
const WB: u64 = 0;
const UC: u64 = 3;
const WC: u64 = 4;
const X: u64 = 1 << 3;

/// Entry bits for the patterns of part 1.
const E_P: u64 = 1;
const E_RW: u64 = 1 << 1;
const E_US: u64 = 1 << 2;
const E_ACCESSED: u64 = 1 << 5;
const E_DIRTY: u64 = 1 << 6;
const E_PS: u64 = 1 << 7;
const E_XD: u64 = 1 << 63;

/// The page-fault error code's bits.
const PF_PRESENT: u64 = 1;
const PF_WRITE: u64 = 1 << 1;
const PF_FETCH: u64 = 1 << 4;

const PAGE: u64 = 0x1000;
const HUGE: u64 = 0x20_0000;
const USER_MIN: u64 = 0x1000;
const USER_TOP: u64 = 0x7FFF_FFFF_F000;

/// The root task's window: PML4 entry 2, 1 TiB from 0x100_0000_0000; its
/// page directory's 2 MiB slots by number.
const WIN: u64 = 0x100_0000_0000;
const fn slot2m(n: u64) -> u64 {
    WIN + n * HUGE
}
/// Part 1's directory variant: PDPT entry 1 of the window.
const WIN_GIB1: u64 = WIN + 0x4000_0000;

/// Fault badges of the threads in other VSpaces.
const B_BADGE: u64 = 0xB1;
const T1_BADGE: u64 = 0xC1;
const TA_BADGE: u64 = 0xC2;
const TB_BADGE: u64 = 0xC3;
const TC_BADGE: u64 = 0xC4;

// The threads' code, in one section that `code_space` maps.
// `rt_pg_touch(addr, op, value)`: op 0 reads the word at `addr`, op 1
// writes `value` there; if the access worked, `ud2` with the word in
// `rax`. `rt_pg_call(cnode, info, index)`: a `Call` on `cnode` with `info`,
// MR0 `index` and MR1 64, then `ud2`. `rt_pg_spin`: loops for ever. None
// touches a stack or data.
global_asm!(
    ".pushsection .text.rt_pg, \"ax\", @progbits",
    ".global rt_pg_start, rt_pg_touch, rt_pg_call, rt_pg_spin, rt_pg_end",
    ".balign 16",
    "rt_pg_start:",
    "rt_pg_touch:",
    "    test rsi, rsi",
    "    jnz 1f",
    "    mov rax, qword ptr [rdi]",
    "    ud2",
    "1:",
    "    mov qword ptr [rdi], rdx",
    "    mov rax, rdx",
    "    ud2",
    "rt_pg_call:",
    "    mov r10, rdx",
    "    mov r8d, 64",
    "    mov edx, 1",
    "    syscall",
    "    ud2",
    "rt_pg_spin:",
    "    pause",
    "    jmp rt_pg_spin",
    "rt_pg_end:",
    "    ud2",
    ".popsection",
);

unsafe extern "C" {
    fn rt_pg_start();
    fn rt_pg_touch();
    fn rt_pg_call();
    fn rt_pg_spin();
    fn rt_pg_end();
}

fn addr(f: unsafe extern "C" fn()) -> u64 {
    f as *const () as u64
}

fn root(n: CPtr) -> Slot {
    Slot::root_cnode(n)
}

fn kernel(e: SyscallError) -> Result<(), Error> {
    Err(Error::Kernel(e))
}

/// An invocation that must succeed.
fn must(ipc: Ipc, what: &str, cap: CPtr, label: u64, args: &[u64], caps: &[CPtr]) {
    if let Err(e) = invoke(Some(ipc), cap, label, args, caps) {
        fail!("redteam: paging: {what}: {e}");
    }
}

/// An invocation that must fail with `want`.
fn refused(
    ipc: Ipc,
    what: &str,
    cap: CPtr,
    label: u64,
    args: &[u64],
    caps: &[CPtr],
    want: SyscallError,
) {
    match invoke(Some(ipc), cap, label, args, caps) {
        Err(Error::Kernel(e)) if e == want => {}
        other => fail!(
            "redteam: paging: {what}: {:?}, want {want:?}",
            other.map(|_| ())
        ),
    }
}

fn root_write(at: u64, v: u64) {
    // SAFETY: the caller has just mapped a frame read-write at `at`, a
    // window address nothing in this program refers to.
    unsafe { ptr::write_volatile(at as *mut u64, v) };
}

fn root_read(at: u64) -> u64 {
    // SAFETY: as in `root_write`, mapped readable.
    unsafe { ptr::read_volatile(at as *const u64) }
}

/// What one of the threads' accesses ended in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Touch {
    /// The access worked; a read saw this word.
    Done(u64),
    /// A VMFault at `ip` for `addr` with error code `fsr`.
    Fault { ip: u64, addr: u64, fsr: u64 },
}

/// A thread whose faults come to the test's endpoint with `badge`.
#[derive(Clone, Copy)]
struct Thread {
    tcb: CPtr,
    badge: u64,
}

struct Ctx {
    ipc: Ipc,
    ep: CPtr,
    /// In the root task's VSpace.
    prober: Thread,
}

impl Ctx {
    /// Waits for `t`'s fault and reads what it says.
    fn wait(&self, t: Thread) -> Touch {
        let r = recv(self.ep);
        if r.badge != t.badge {
            fail!(
                "redteam: paging: badge {:#x} on the fault endpoint, want {:#x}",
                r.badge,
                t.badge
            );
        }
        let regs = tcb_read_registers(Some(self.ipc), t.tcb, true, USER_REGS)
            .unwrap_or_else(|e| fail!("redteam: paging: reading thread {}: {e}", t.tcb));
        match (r.msg.info.label(), r.msg.mr[3]) {
            (USER_EXCEPTION, 6) => Touch::Done(regs.get(UserReg::Rax)),
            (VM_FAULT, fsr) => Touch::Fault {
                ip: r.msg.mr[0],
                addr: r.msg.mr[1],
                fsr,
            },
            (label, w) => fail!(
                "redteam: paging: thread {} raised fault {label} ({w:#x}) at {:#x}",
                t.tcb,
                r.msg.mr[0]
            ),
        }
    }

    /// Runs `rt_pg_touch` in `t` on `at`.
    fn touch_in(&self, t: Thread, at: u64, write: bool, value: u64) -> Touch {
        start(
            self.ipc,
            t.tcb,
            addr(rt_pg_touch),
            STACKS[0].top() - 8,
            [at, u64::from(write), value],
        );
        self.wait(t)
    }

    /// `t`'s access to `at` must fault there, after `what`.
    fn faults_in(&self, t: Thread, what: &str, at: u64, write: bool) -> u64 {
        match self.touch_in(t, at, write, 0xBAD) {
            Touch::Fault { addr, fsr, .. } if addr == at => {
                println!(
                    "redteam: paging: {what}: a {} of {at:#x} faults (fsr {fsr:#x})",
                    if write { "write" } else { "read" }
                );
                fsr
            }
            other => fail!(
                "redteam: paging: {what}: a {} of {at:#x} gave {other:x?}: a stale or widened translation",
                if write { "write" } else { "read" }
            ),
        }
    }

    fn faults(&self, what: &str, at: u64, write: bool) -> u64 {
        self.faults_in(self.prober, what, at, write)
    }

    /// `t`'s read of `at` must see `want`.
    fn reads_in(&self, t: Thread, what: &str, at: u64, want: u64) {
        match self.touch_in(t, at, false, 0) {
            Touch::Done(w) if w == want => {}
            other => {
                fail!("redteam: paging: {what}: a read of {at:#x} gave {other:x?}, want {want:#x}")
            }
        }
    }

    fn reads(&self, what: &str, at: u64, want: u64) {
        self.reads_in(self.prober, what, at, want)
    }

    fn map_frame(&self, frame: CPtr, at: u64, rights: u64, attrs: u64, vspace: CPtr) {
        must(
            self.ipc,
            "Frame_Map",
            frame,
            FRAME_MAP,
            &[at, rights, attrs],
            &[vspace],
        );
    }

    fn map_table(&self, table: CPtr, label: u64, at: u64, vspace: CPtr) {
        must(self.ipc, "a table's Map", table, label, &[at], &[vspace]);
    }

    fn unmap(&self, frame: CPtr) {
        must(self.ipc, "Frame_Unmap", frame, FRAME_UNMAP, &[], &[]);
    }
}

/// Fresh objects of the root task's.
fn new(ipc: Ipc, objects: &mut ObjectAlloc<'_>, ty: ObjectType, size: u64, n: u64) -> CPtr {
    objects
        .retype(ipc, ty, size, n)
        .unwrap_or_else(|e| fail!("redteam: paging: retyping {n} {ty:?}: {e}"))
}

fn slots(objects: &mut ObjectAlloc<'_>, n: u64) -> CPtr {
    objects
        .slots
        .alloc(n)
        .unwrap_or_else(|| fail!("redteam: paging: no free slots"))
}

/// `n` objects from the untyped `ut`, which the test owns, into fresh
/// slots.
fn from(ipc: Ipc, objects: &mut ObjectAlloc<'_>, ut: CPtr, ty: ObjectType, n: u64) -> CPtr {
    let at = slots(objects, n);
    untyped_retype(ipc, ut, ty, 0, Slot::cnode_itself(CAP_INIT_CNODE), at, n)
        .unwrap_or_else(|e| fail!("redteam: paging: retyping {n} {ty:?} from untyped {ut}: {e}"));
    at
}

/// A thread at `priority` in `vspace`, with the root CNode, no IPC
/// buffer, and its faults on `ep` with `badge`.
fn thread(
    ipc: Ipc,
    objects: &mut ObjectAlloc<'_>,
    ep: CPtr,
    badge: u64,
    vspace: CPtr,
    priority: u64,
) -> Thread {
    let tcb = new(ipc, objects, ObjectType::Tcb, 0, 1);
    let fault_ep = slots(objects, 1);
    cnode_mint(ipc, root(fault_ep), root(ep), Rights::ALL, badge)
        .and_then(|()| tcb_configure(ipc, tcb, fault_ep, CAP_INIT_CNODE, 0, vspace, None))
        .and_then(|()| tcb_set_priority(ipc, tcb, CAP_INIT_TCB, priority))
        .unwrap_or_else(|e| fail!("redteam: paging: configuring a thread: {e}"));
    Thread { tcb, badge }
}

/// A VSpace that maps only the pages of `.text.rt_pg`, read and execute,
/// through copies of the root task's image frames: its PML4 and tables
/// from the untyped `ut` if given, so that revoking `ut` deletes them.
fn code_space(ipc: Ipc, objects: &mut ObjectAlloc<'_>, plan: &Plan, ut: Option<CPtr>) -> CPtr {
    fn make(ipc: Ipc, objects: &mut ObjectAlloc<'_>, ut: Option<CPtr>, ty: ObjectType) -> CPtr {
        match ut {
            Some(u) => from(ipc, objects, u, ty, 1),
            None => new(ipc, objects, ty, 0, 1),
        }
    }
    let first = addr(rt_pg_start) & !(PAGE - 1);
    let last = (addr(rt_pg_end) + 2) & !(PAGE - 1);
    let pml4 = make(ipc, objects, ut, ObjectType::Pml4);
    let pdpt = make(ipc, objects, ut, ObjectType::Pdpt);
    must(ipc, "PDPT_Map", pdpt, PDPT_MAP, &[first], &[pml4]);
    let pd = make(ipc, objects, ut, ObjectType::PageDirectory);
    must(ipc, "PageDirectory_Map", pd, PD_MAP, &[first], &[pml4]);
    let mut pt_base = u64::MAX;
    for page in (first..=last).step_by(PAGE as usize) {
        if page / HUGE != pt_base {
            let pt = make(ipc, objects, ut, ObjectType::PageTable);
            must(ipc, "PageTable_Map", pt, PT_MAP, &[page], &[pml4]);
            pt_base = page / HUGE;
        }
        let Some(frame) = plan.pages().find(|p| p.addr == page).and_then(|p| p.frame) else {
            fail!("redteam: paging: no image frame for code page {page:#x}")
        };
        let copy = slots(objects, 1);
        cnode_copy(ipc, root(copy), root(frame), Rights::READ)
            .unwrap_or_else(|e| fail!("redteam: paging: copying image frame {frame}: {e}"));
        must(
            ipc,
            "Frame_Map (code)",
            copy,
            FRAME_MAP,
            &[page, RO, WB | X],
            &[pml4],
        );
    }
    pml4
}

/// `test=redteam-paging`.
pub fn run(bi: &BootInfo) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let plan = Plan::new(servers::image(bi), bi.user_image_frames)
        .unwrap_or_else(|e| fail!("redteam: paging: the image's plan: {e:?}"));
    let ep = new(ipc, &mut objects, ObjectType::Endpoint, 0, 1);
    let prober = Thread {
        tcb: prober(ipc, &mut objects, ep),
        badge: FAULT_BADGE,
    };
    let t = Ctx { ipc, ep, prober };
    let vs = CAP_INIT_VSPACE;
    // The window's PDPT and directory, and page tables for 2 MiB slots
    // 1 (scratch), 2 (global entries) and 3 (aliases).
    let pdpt = new(ipc, &mut objects, ObjectType::Pdpt, 0, 1);
    t.map_table(pdpt, PDPT_MAP, WIN, vs);
    let pd = new(ipc, &mut objects, ObjectType::PageDirectory, 0, 1);
    t.map_table(pd, PD_MAP, WIN, vs);
    let pts = new(ipc, &mut objects, ObjectType::PageTable, 0, 3);
    for i in 0..3 {
        t.map_table(pts + i, PT_MAP, slot2m(i + 1), vs);
    }
    stale_walks(&t, &mut objects);
    global_entries(&t, &mut objects, &plan);
    aliases(&t, &mut objects, &plan, pdpt, pd, pts + 2);
    relocation(&t, &mut objects);
    ranges_and_rights(&t, &mut objects, bi);
    vspace_slot(&t, &mut objects, &plan, pdpt, libsys::smp::cores(bi));
    println!("TEST PASS");
    libsys::debug_halt(0)
}

/// Part 1.
fn stale_walks(t: &Ctx, objects: &mut ObjectAlloc<'_>) {
    let (ipc, vs) = (t.ipc, CAP_INIT_VSPACE);
    let scratch = slot2m(1);
    // Z: a frame the patterns point at, with a marker.
    let z = new(ipc, objects, ObjectType::Frame4K, 0, 1);
    t.map_frame(z, scratch, RW, WB, vs);
    root_write(scratch, 0x5A1E_0000_0000_0001);
    let z_phys = frame_get_address(z).unwrap_or_else(|e| fail!("Frame_GetAddress: {e}"));
    // A 2 MiB frame with a marker at 0x3000, for the directory variant.
    let big = new(ipc, objects, ObjectType::Frame2M, 0, 1);
    t.map_frame(big, slot2m(8), RW, WB, vs);
    root_write(slot2m(8) + 0x3000, 0x5A1E_0000_0000_0002);
    let big_phys = frame_get_address(big).unwrap_or_else(|e| fail!("Frame_GetAddress: {e}"));

    // The page-table variant: the table at slot 0 of the window, from an
    // 8 KiB untyped of its own.
    let ut = new(ipc, objects, ObjectType::Untyped, 13, 1);
    let pt = from(ipc, objects, ut, ObjectType::PageTable, 1);
    t.map_table(pt, PT_MAP, slot2m(0), vs);
    let y = new(ipc, objects, ObjectType::Frame4K, 0, 1);
    let at = slot2m(0) + 0x5000;
    t.map_frame(y, at, RW, WB, vs);
    root_write(at, 0x7EB1);
    t.reads("the page table, before", at, 0x7EB1);
    root_write(at, 0x7EB2);
    must(ipc, "PageTable_Unmap", pt, PT_UNMAP, &[], &[]);
    let pte = z_phys | E_P | E_RW | E_US | E_XD;
    let frames = reuse(t, objects, ut, pte);
    t.faults(
        "a page table unmapped, revoked and retyped as frames full of PTEs",
        at,
        false,
    );
    t.faults("the same", at, true);
    unchanged(frames, pte);

    // The directory variant: a page directory at PDPT entry 1, from an 8
    // KiB untyped of its own, with a page table under it.
    let ut = new(ipc, objects, ObjectType::Untyped, 13, 1);
    let pd = from(ipc, objects, ut, ObjectType::PageDirectory, 1);
    t.map_table(pd, PD_MAP, WIN_GIB1, vs);
    let pt = new(ipc, objects, ObjectType::PageTable, 0, 1);
    t.map_table(pt, PT_MAP, WIN_GIB1, vs);
    let at = WIN_GIB1 + 0x3000;
    t.map_frame(y, at, RW, WB, vs);
    root_write(at, 0x7EB3);
    t.reads("the page directory, before", at, 0x7EB3);
    must(ipc, "PageDirectory_Unmap", pd, PD_UNMAP, &[], &[]);
    let pde = big_phys | E_P | E_RW | E_US | E_PS | E_XD;
    let frames = reuse(t, objects, ut, pde);
    t.faults(
        "a page directory unmapped, revoked and retyped as frames full of PDEs",
        at,
        false,
    );
    t.faults("the same", at, true);
    unchanged(frames, pde);
    // The orphan page table still holds Y; its own Unmap empties it.
    must(ipc, "PageTable_Unmap (orphan)", pt, PT_UNMAP, &[], &[]);
    t.reads("Z, still", scratch, 0x5A1E_0000_0000_0001);
}

/// Revokes `ut`, whose structure was just unmapped, retypes its 8 KiB as
/// two frames, maps them in the scratch slot's page table and fills the
/// first (the old hardware table) with `entry` and the second (the old
/// back-references) with a marker. Returns where they are mapped.
fn reuse(t: &Ctx, objects: &mut ObjectAlloc<'_>, ut: CPtr, entry: u64) -> u64 {
    let (ipc, vs) = (t.ipc, CAP_INIT_VSPACE);
    cnode_revoke(root(ut)).unwrap_or_else(|e| fail!("redteam: paging: revoking the untyped: {e}"));
    let f = from(ipc, objects, ut, ObjectType::Frame4K, 2);
    // Pages 2 and 3 of the scratch slot; the next pair after each reuse.
    static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let at = slot2m(1) + (2 + 2 * n) * PAGE;
    for i in 0..2 {
        t.map_frame(f + i, at + i * PAGE, RW, WB, vs);
    }
    for i in 0..512 {
        root_write(at + 8 * i, entry);
        root_write(at + PAGE + 8 * i, 0x0B5E_55ED_0000_0000 | i);
    }
    at
}

/// The frames `reuse` filled still hold what it wrote: no walk set an
/// accessed or dirty bit in them.
fn unchanged(at: u64, entry: u64) {
    for i in 0..512 {
        let (e, b) = (root_read(at + 8 * i), root_read(at + PAGE + 8 * i));
        if e != entry || b != 0x0B5E_55ED_0000_0000 | i {
            fail!(
                "redteam: paging: word {i} of the reused structure changed: {e:#x} ({}{}), {b:#x}: a walk through a stale cached entry",
                if e & E_ACCESSED != 0 { "A" } else { "" },
                if e & E_DIRTY != 0 { "D" } else { "" },
            );
        }
    }
    println!("redteam: paging: the reused structure's 1024 words are as written");
}

/// Part 2.
fn global_entries(t: &Ctx, objects: &mut ObjectAlloc<'_>, plan: &Plan) {
    let (ipc, vs) = (t.ipc, CAP_INIT_VSPACE);
    let at = slot2m(2) + 0x7000;
    let only_root = at + PAGE;
    let q = new(ipc, objects, ObjectType::Frame4K, 0, 3);
    t.map_frame(q, at, RW, WB, vs);
    t.map_frame(q + 1, only_root, RW, WB, vs);
    root_write(at, 0x61_0000_000A);
    root_write(only_root, 0x61_0000_000C);
    // VSpace B maps its own frame at `at` and nothing at `only_root`.
    let b = code_space(ipc, objects, plan, None);
    let b_tables = [
        (ObjectType::Pdpt, PDPT_MAP),
        (ObjectType::PageDirectory, PD_MAP),
        (ObjectType::PageTable, PT_MAP),
    ];
    for (ty, label) in b_tables {
        let s = new(ipc, objects, ty, 0, 1);
        t.map_table(s, label, at, b);
    }
    // Q2's marker through a copy the root task maps.
    let q2_root = slots(objects, 1);
    cnode_copy(ipc, root(q2_root), root(q + 2), Rights::ALL)
        .unwrap_or_else(|e| fail!("redteam: paging: copying Q2: {e}"));
    t.map_frame(q2_root, slot2m(1) + 0x40_000, RW, WB, vs);
    root_write(slot2m(1) + 0x40_000, 0x61_0000_000B);
    t.map_frame(q + 2, at, RW, WB, b);
    let tb = thread(ipc, objects, t.ep, B_BADGE, b, 100);
    for round in 0..3 {
        t.reads("root's VSpace", at, 0x61_0000_000A);
        t.reads_in(tb, "VSpace B", at, 0x61_0000_000B);
        t.faults_in(tb, "VSpace B, which maps nothing there", only_root, false);
        t.reads("root's VSpace", only_root, 0x61_0000_000C);
        if round == 0 {
            println!("redteam: paging: two VSpaces, one address: each thread sees its own frame");
        }
    }
    // The root task's own accesses, then B's, with nothing between but
    // the switch's CR3 write.
    root_write(only_root, 0x61_0000_000D);
    t.faults_in(tb, "VSpace B, after the root task's write", only_root, true);
    if root_read(only_root) != 0x61_0000_000D || root_read(at) != 0x61_0000_000A {
        fail!("redteam: paging: B's accesses reached the root task's frames");
    }
    println!("redteam: paging: no translation survived a VSpace switch");
}

/// Part 3. `pdpt` and `pd` are the window's; `pt` the page table at slot
/// 3.
fn aliases(t: &Ctx, objects: &mut ObjectAlloc<'_>, plan: &Plan, pdpt: CPtr, pd: CPtr, pt: CPtr) {
    let (ipc, vs) = (t.ipc, CAP_INIT_VSPACE);
    let delete_first = SyscallError::DeleteFirst;
    // A 2 MiB frame where a page table is, and a page table where a 2 MiB
    // frame is.
    let big = new(ipc, objects, ObjectType::Frame2M, 0, 1);
    refused(
        ipc,
        "a 2 MiB frame over a page table",
        big,
        FRAME_MAP,
        &[slot2m(3), RW, WB],
        &[vs],
        delete_first,
    );
    let pt2 = new(ipc, objects, ObjectType::PageTable, 0, 1);
    t.map_frame(big, slot2m(4), RW, WB, vs);
    refused(
        ipc,
        "a page table over a 2 MiB frame",
        pt2,
        PT_MAP,
        &[slot2m(4)],
        &[vs],
        delete_first,
    );
    let f = new(ipc, objects, ObjectType::Frame4K, 0, 1);
    refused(
        ipc,
        "a 4 KiB frame inside a 2 MiB frame",
        f,
        FRAME_MAP,
        &[slot2m(4) + PAGE, RW, WB],
        &[vs],
        SyscallError::FailedLookup {
            source: false,
            failure: libsys::LookupFailure::MissingCapability { bits_left: 21 },
        },
    );
    t.unmap(big);
    println!("redteam: paging: a 2 MiB frame and a page table never share an entry");
    // Copy and Mint of each table type, mapped or not.
    let spare = slots(objects, 1);
    for (cap, what) in [
        (pdpt, "PDPT"),
        (pd, "page directory"),
        (pt, "page table"),
        (pt2, "unmapped page table"),
    ] {
        for r in [
            cnode_copy(ipc, root(spare), root(cap), Rights::ALL),
            cnode_mint(ipc, root(spare), root(cap), Rights::ALL, 1),
        ] {
            if r != kernel(SyscallError::IllegalOperation) {
                fail!("redteam: paging: copying the {what} gave {r:?}");
            }
        }
    }
    println!("redteam: paging: Copy and Mint refuse every table capability");
    // A frame and two copies: one at a second address here, one read-only
    // in VSpace B.
    let (a1, a2) = (slot2m(3) + 0x1000, slot2m(3) + 0x2000);
    t.map_frame(f, a1, RW, WB, vs);
    let copies = slots(objects, 2);
    cnode_copy(ipc, root(copies), root(f), Rights::ALL)
        .and_then(|()| cnode_copy(ipc, root(copies + 1), root(f), Rights::READ))
        .unwrap_or_else(|e| fail!("redteam: paging: copying the frame: {e}"));
    t.map_frame(copies, a2, RW, WB, vs);
    let b = code_space(ipc, objects, plan, None);
    for (ty, label) in [
        (ObjectType::Pdpt, PDPT_MAP),
        (ObjectType::PageDirectory, PD_MAP),
        (ObjectType::PageTable, PT_MAP),
    ] {
        let s = new(ipc, objects, ty, 0, 1);
        t.map_table(s, label, a1, b);
    }
    t.map_frame(copies + 1, a1, RW, WB, b);
    let tb = thread(ipc, objects, t.ep, B_BADGE + 1, b, 100);
    root_write(a1, 0xA11A5);
    t.reads("the second address", a2, 0xA11A5);
    t.reads_in(tb, "VSpace B's read-only copy", a1, 0xA11A5);
    t.faults_in(tb, "VSpace B's read-only copy", a1, true);
    for cap in [f, copies, copies + 1] {
        refused(
            ipc,
            "a mapped frame mapped again",
            cap,
            FRAME_MAP,
            &[slot2m(3) + 0x3000, RO, WB],
            &[vs],
            SyscallError::InvalidCapability(0),
        );
    }
    t.unmap(f);
    t.faults("Frame_Unmap of the original", a1, false);
    t.reads("the copy, after the original's unmap", a2, 0xA11A5);
    cnode_delete(root(copies)).unwrap_or_else(|e| fail!("deleting the copy: {e}"));
    t.faults("CNode_Delete of the mapped copy", a2, false);
    t.reads_in(tb, "VSpace B, after both", a1, 0xA11A5);
    cnode_delete(root(copies + 1)).unwrap_or_else(|e| fail!("deleting the copy: {e}"));
    t.faults_in(tb, "CNode_Delete of VSpace B's copy", a1, false);
    // The original maps again.
    t.map_frame(f, a2, RO, WB, vs);
    t.reads("the original, mapped again", a2, 0xA11A5);
    t.unmap(f);
}

/// Part 4.
fn relocation(t: &Ctx, objects: &mut ObjectAlloc<'_>) {
    let (ipc, vs) = (t.ipc, CAP_INIT_VSPACE);
    // Everything from one 256 KiB untyped, revoked at the end.
    let ut = new(ipc, objects, ObjectType::Untyped, 18, 1);
    let frames = from(ipc, objects, ut, ObjectType::Frame4K, 6);
    let tables = from(ipc, objects, ut, ObjectType::PageTable, 2);
    let spare = slots(objects, 4);
    let mut marker = 0x4E10_0000u64;
    let mut prime = |frame: CPtr, at: u64| -> u64 {
        t.map_frame(frame, at, RW, WB, vs);
        marker += 1;
        root_write(at, marker);
        t.reads("a fresh mapping", at, marker);
        marker
    };
    // Move a mapped frame, unmap it through its new slot.
    let a = slot2m(5);
    t.map_table(tables, PT_MAP, a, vs);
    let m = prime(frames, a);
    cnode_move(ipc, root(spare), root(frames)).unwrap_or_else(|e| fail!("CNode_Move: {e}"));
    if invoke(Some(ipc), frames, FRAME_UNMAP, &[], &[]).is_ok() {
        fail!("redteam: paging: the moved frame's old slot still unmaps");
    }
    t.reads("the moved frame", a, m);
    t.unmap(spare);
    t.faults("Frame_Unmap through the moved capability", a, false);
    // Mutate a mapped page table with data; unmap it through its new slot.
    prime(frames + 1, a + PAGE);
    cnode_mutate(ipc, root(spare + 1), root(tables), 0x55)
        .unwrap_or_else(|e| fail!("CNode_Mutate: {e}"));
    must(
        ipc,
        "PageTable_Unmap (mutated)",
        spare + 1,
        PT_UNMAP,
        &[],
        &[],
    );
    t.faults(
        "PageTable_Unmap through the mutated capability",
        a + PAGE,
        false,
    );
    // A swap of a mapped frame and a mapped page table.
    t.map_table(spare + 1, PT_MAP, a, vs);
    prime(frames + 2, a + 2 * PAGE);
    let b = slot2m(6);
    t.map_table(tables + 1, PT_MAP, b, vs);
    let m = prime(frames + 3, b);
    cnode_rotate(
        ipc,
        root(frames + 2),
        0,
        root(tables + 1),
        0,
        root(frames + 2),
    )
    .unwrap_or_else(|e| fail!("CNode_Rotate (swap): {e}"));
    // Slot `frames + 2` holds the page table now, and `tables + 1` the frame.
    t.unmap(tables + 1);
    t.faults(
        "Frame_Unmap through the swapped capability",
        a + 2 * PAGE,
        false,
    );
    t.reads("the swapped page table's frame", b, m);
    must(
        ipc,
        "PageTable_Unmap (swapped)",
        frames + 2,
        PT_UNMAP,
        &[],
        &[],
    );
    t.faults("PageTable_Unmap through the swapped capability", b, false);
    // A mapped frame in a CNode deleted with a nested one: C holds a
    // mapped frame in slot 0 and D's only capability in slot 1; D holds a
    // mapped frame in slot 0, which the nested deletion swaps out.
    t.map_table(frames + 2, PT_MAP, b, vs);
    prime(frames + 4, b + PAGE);
    prime(frames + 5, a + 4 * PAGE);
    let cnodes = slots(objects, 2);
    untyped_retype(
        ipc,
        ut,
        ObjectType::CNode,
        2,
        Slot::cnode_itself(CAP_INIT_CNODE),
        cnodes,
        2,
    )
    .unwrap_or_else(|e| fail!("retyping C and D: {e}"));
    let (c, d) = (cnodes, cnodes + 1);
    cnode_move(ipc, Slot::new(d, 0, 2), root(frames + 4))
        .and_then(|()| cnode_move(ipc, Slot::new(c, 1, 2), root(d)))
        .and_then(|()| cnode_move(ipc, Slot::new(c, 0, 2), root(frames + 5)))
        .unwrap_or_else(|e| fail!("filling C and D: {e}"));
    cnode_delete(root(c)).unwrap_or_else(|e| fail!("deleting C: {e}"));
    t.faults("deleting the CNode holding it", a + 4 * PAGE, false);
    t.faults(
        "deleting the CNode holding the CNode holding it",
        b + PAGE,
        false,
    );
    // Revoke the untyped: D's Zombie and both page tables go; a frame
    // from it maps where the old ones were.
    cnode_revoke(root(ut)).unwrap_or_else(|e| fail!("revoking the untyped: {e}"));
    let fresh = from(ipc, objects, ut, ObjectType::PageTable, 1);
    t.map_table(fresh, PT_MAP, a, vs);
    let f = from(ipc, objects, ut, ObjectType::Frame4K, 1);
    t.map_frame(f, a, RO, WB, vs);
    t.reads("a frame from the revoked untyped", a, 0);
    cnode_revoke(root(ut)).unwrap_or_else(|e| fail!("revoking the untyped: {e}"));
    t.faults("the untyped revoked again", a, false);
    println!(
        "redteam: paging: moved, mutated, rotated and Zombie-swapped mappings unmap from where they are"
    );
}

/// Part 5.
fn ranges_and_rights(t: &Ctx, objects: &mut ObjectAlloc<'_>, bi: &BootInfo) {
    let (ipc, vs) = (t.ipc, CAP_INIT_VSPACE);
    let range = SyscallError::InvalidArgument(0);
    let align = SyscallError::AlignmentError;
    let f = new(ipc, objects, ObjectType::Frame4K, 0, 2);
    // The lowest pages: a page table over [0, 2 MiB), if the root task's
    // directory has none there.
    let low = new(ipc, objects, ObjectType::PageTable, 0, 1);
    match invoke(Some(ipc), low, PT_MAP, &[0xFFF], &[vs]) {
        Ok(_) => {
            refused(
                ipc,
                "Frame_Map at 0",
                f,
                FRAME_MAP,
                &[0, RW, WB],
                &[vs],
                range,
            );
            refused(
                ipc,
                "Frame_Map at USER_MIN - 1",
                f,
                FRAME_MAP,
                &[USER_MIN - 1, RW, WB],
                &[vs],
                align,
            );
            t.map_frame(f, USER_MIN, RW, WB, vs);
            t.reads("USER_MIN", USER_MIN, 0);
            t.faults("page 0, never mapped", 0, false);
            must(ipc, "PageTable_Unmap", low, PT_UNMAP, &[], &[]);
            t.faults("PageTable_Unmap of the lowest table", USER_MIN, false);
        }
        Err(e) => println!(
            "redteam: paging: [0, 2 MiB) is taken in the root task's VSpace ({e}); skipped"
        ),
    }
    // The highest: PML4 entry 255, PDPT entry 511, directory entry 511.
    let top = new(ipc, objects, ObjectType::Pdpt, 0, 1);
    t.map_table(top, PDPT_MAP, USER_TOP, vs);
    let top_pd = new(ipc, objects, ObjectType::PageDirectory, 0, 1);
    t.map_table(top_pd, PD_MAP, (1 << 47) - 1, vs);
    t.map_table(low, PT_MAP, USER_TOP | 0xFFF, vs);
    for (at, e) in [
        (USER_TOP, range),
        ((1 << 47) - 1, align),
        (1 << 47, range),
        (0xFFFF_8000_0000_0000, range),
        (0xFFFF_FFFF_8000_0000, range),
        (0xFFFF_FFFF_FFFF_F000, range),
    ] {
        refused(
            ipc,
            "Frame_Map at the top or above",
            f + 1,
            FRAME_MAP,
            &[at, RW, WB],
            &[vs],
            e,
        );
    }
    t.map_frame(f + 1, USER_TOP - PAGE, RW, WB, vs);
    root_write(USER_TOP - 8, 0x70F);
    t.reads("the last mappable page", USER_TOP - 8, 0x70F);
    let big = new(ipc, objects, ObjectType::Frame2M, 0, 1);
    let top_2m = USER_TOP & !(HUGE - 1);
    for (at, e) in [
        (USER_TOP - HUGE, align),
        (USER_TOP - PAGE, align),
        (top_2m, range),
        (0xFFFF_FFFF_FFE0_0000, range),
    ] {
        refused(
            ipc,
            "a 2 MiB Frame_Map at the top",
            big,
            FRAME_MAP,
            &[at, RW, WB],
            &[vs],
            e,
        );
    }
    for attrs in [UC, WC, UC | X, WC | X] {
        refused(
            ipc,
            "a RAM 2 MiB frame not write-back",
            big,
            FRAME_MAP,
            &[top_2m - HUGE, RW, attrs],
            &[vs],
            SyscallError::InvalidArgument(2),
        );
    }
    t.map_frame(big, top_2m - HUGE, RW, WB | X, vs);
    root_write(top_2m - 8, 0x2F);
    t.reads("the highest 2 MiB frame", top_2m - 8, 0x2F);
    let spare_pdpt = new(ipc, objects, ObjectType::Pdpt, 0, 1);
    let spare_pd = new(ipc, objects, ObjectType::PageDirectory, 0, 1);
    for (cap, label, at) in [
        (spare_pdpt, PDPT_MAP, 0xFFFF_8000_0000_0000u64),
        (spare_pdpt, PDPT_MAP, u64::MAX),
        (spare_pd, PD_MAP, 1 << 47),
        (spare_pd, PD_MAP, (1 << 47) | 0x3FFF_FFFF),
    ] {
        refused(
            ipc,
            "a table map at 2^47 or in the kernel half",
            cap,
            label,
            &[at],
            &[vs],
            range,
        );
    }
    t.unmap(big);
    t.unmap(f + 1);
    println!("redteam: paging: the range's edges hold for 4 KiB, 2 MiB and the tables");

    // Rights: a read-only copy asked for Write and execute.
    let at = slot2m(3) + 0x10_000;
    let ro = slots(objects, 1);
    cnode_copy(ipc, root(ro), root(f + 1), Rights::READ).unwrap_or_else(|e| fail!("copying: {e}"));
    for rights in [WO, 0, 4] {
        refused(
            ipc,
            "Frame_Map without Read",
            ro,
            FRAME_MAP,
            &[at, rights, WB],
            &[vs],
            SyscallError::InvalidArgument(1),
        );
    }
    t.map_frame(ro, at, u64::MAX, WB | X, vs);
    t.reads("a read-only copy", at, 0);
    let fsr = t.faults("a read-only copy mapped RW and executable", at, true);
    if fsr & (PF_PRESENT | PF_WRITE) != PF_PRESENT | PF_WRITE {
        fail!("redteam: paging: the write fault's code {fsr:#x} is not a write to a present page");
    }
    for (rights, attrs) in [(RW, WB), (RW, X), (u64::MAX, WB)] {
        must(ipc, "Frame_Remap", ro, FRAME_REMAP, &[rights, attrs], &[]);
        t.faults("a read-only copy remapped RW", at, true);
    }
    for rights in [WO, 0] {
        refused(
            ipc,
            "Frame_Remap without Read",
            ro,
            FRAME_REMAP,
            &[rights, WB],
            &[],
            SyscallError::InvalidArgument(0),
        );
    }
    for attrs in [UC, WC, 1, 0x10] {
        refused(
            ipc,
            "a RAM frame remapped not write-back",
            ro,
            FRAME_REMAP,
            &[RO, attrs],
            &[],
            SyscallError::InvalidArgument(1),
        );
        refused(
            ipc,
            "a RAM frame mapped not write-back",
            f,
            FRAME_MAP,
            &[at + PAGE, RW, attrs],
            &[vs],
            SyscallError::InvalidArgument(2),
        );
    }
    t.unmap(ro);
    println!("redteam: paging: Map, Remap and execute never widen a capability's rights");

    // A device frame from the framebuffer's untyped: uncached or
    // write-combining only.
    if bi.framebuffer_untyped.start == bi.framebuffer_untyped.end {
        println!("redteam: paging: no framebuffer untyped; the device cache types skipped");
    } else {
        let dev = objects
            .retype_from(ipc, bi.framebuffer_untyped.start, ObjectType::Frame4K, 0, 1)
            .unwrap_or_else(|e| fail!("redteam: paging: a device frame: {e}"));
        for attrs in [WB, WB | X, 1, 2, 5] {
            refused(
                ipc,
                "a device frame not UC or WC",
                dev,
                FRAME_MAP,
                &[at, RW, attrs],
                &[vs],
                SyscallError::InvalidArgument(2),
            );
        }
        t.map_frame(dev, at, RW, UC, vs);
        root_write(at, 0x00FF_00FF_00FF_00FF);
        t.reads("a device frame, uncached", at, 0x00FF_00FF_00FF_00FF);
        refused(
            ipc,
            "a device frame remapped write-back",
            dev,
            FRAME_REMAP,
            &[RW, WB],
            &[],
            SyscallError::InvalidArgument(1),
        );
        must(ipc, "Frame_Remap to WC", dev, FRAME_REMAP, &[RW, WC], &[]);
        t.reads("a device frame, write-combining", at, 0x00FF_00FF_00FF_00FF);
        t.unmap(dev);
        println!("redteam: paging: a device frame maps only uncached or write-combining");
    }
    // The kernel half from ring 3: supervisor-only, present.
    for (at, what) in [
        (0xFFFF_FFFF_8000_0000u64, "kernel text"),
        (0xFFFF_8000_0000_0000, "the direct map"),
    ] {
        let fsr = t.faults(what, at, false);
        if fsr & PF_PRESENT == 0 {
            println!("redteam: paging: {what} is not present at {at:#x}");
        }
    }
}

/// Part 6. `pdpt` is a mapped PDPT, to name as a VSpace; `cores` is
/// BootInfo's.
fn vspace_slot(t: &Ctx, objects: &mut ObjectAlloc<'_>, plan: &Plan, pdpt: CPtr, cores: u32) {
    let ipc = t.ipc;
    // TCB_Configure with anything but a PML4 as the VSpace.
    let tcb = new(ipc, objects, ObjectType::Tcb, 0, 1);
    let f = new(ipc, objects, ObjectType::Frame4K, 0, 1);
    let empty = slots(objects, 1);
    for (cap, what) in [
        (pdpt, "a PDPT"),
        (f, "a frame"),
        (t.ep, "an endpoint"),
        (CAP_INIT_CNODE, "a CNode"),
        (empty, "an empty slot"),
    ] {
        match tcb_configure(ipc, tcb, 0, CAP_INIT_CNODE, 0, cap, None) {
            Err(e) => println!("redteam: paging: TCB_Configure with {what} as the VSpace: {e}"),
            Ok(()) => fail!("redteam: paging: TCB_Configure took {what} as the VSpace"),
        }
    }
    // A thread whose VSpace is revoked before it runs: its slot is empty,
    // so it runs on the kernel PML4 and its first fetch faults.
    let ut = new(ipc, objects, ObjectType::Untyped, 16, 1);
    let v1 = code_space(ipc, objects, plan, Some(ut));
    let t1 = thread(ipc, objects, t.ep, T1_BADGE, v1, 100);
    t.reads_in(t1, "a thread in a VSpace of its own", addr(rt_pg_touch), {
        // Its first instruction's bytes, as the root task reads them.
        root_read(addr(rt_pg_touch))
    });
    cnode_revoke(root(ut)).unwrap_or_else(|e| fail!("revoking its VSpace's untyped: {e}"));
    let entry = addr(rt_pg_touch);
    match t.touch_in(t1, entry, false, 0) {
        Touch::Fault { ip, addr, fsr } if ip == entry && addr == entry && fsr & PF_FETCH != 0 => {
            println!(
                "redteam: paging: a thread whose VSpace was revoked faults on its first fetch (fsr {fsr:#x})"
            );
        }
        other => fail!("redteam: paging: a thread whose VSpace was revoked gave {other:x?}"),
    }
    // Two threads in one VSpace V2 at one priority: A spins, B revokes
    // V2's untyped while V2 is loaded. Then A runs again.
    let ut = new(ipc, objects, ObjectType::Untyped, 16, 1);
    let v2 = code_space(ipc, objects, plan, Some(ut));
    let ta = thread(ipc, objects, t.ep, TA_BADGE, v2, 100);
    let tb = thread(ipc, objects, t.ep, TB_BADGE, v2, 100);
    start(ipc, ta.tcb, addr(rt_pg_spin), 0, [0; 3]);
    let info = MessageInfo::new(CNODE_REVOKE, 0, 0, 2).word();
    start(ipc, tb.tcb, addr(rt_pg_call), 0, [CAP_INIT_CNODE, info, ut]);
    // Below both, so they run now; back up once both have faulted.
    tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, 50)
        .and_then(|()| tcb_set_priority(ipc, CAP_INIT_TCB, CAP_INIT_TCB, 255))
        .unwrap_or_else(|e| fail!("the root task's priority: {e}"));
    let mut seen = 0;
    for _ in 0..2 {
        let r = recv(t.ep);
        let (label, ip, fault_addr, fsr) =
            (r.msg.info.label(), r.msg.mr[0], r.msg.mr[1], r.msg.mr[3]);
        let (code, name) = match r.badge {
            TA_BADGE => (addr(rt_pg_spin)..addr(rt_pg_end), "A, which spun"),
            TB_BADGE => (addr(rt_pg_call)..addr(rt_pg_spin), "B, which revoked"),
            other => fail!("redteam: paging: badge {other:#x} on the fault endpoint"),
        };
        if label != VM_FAULT || !code.contains(&ip) || fault_addr != ip || fsr & PF_FETCH == 0 {
            fail!(
                "redteam: paging: thread {name} gave fault {label} at {ip:#x} ({fault_addr:#x}, {fsr:#x}), not a fetch fault in its code"
            );
        }
        seen |= r.badge;
        println!("redteam: paging: thread {name} faults on its next fetch (fsr {fsr:#x})");
    }
    if seen != TA_BADGE | TB_BADGE {
        fail!("redteam: paging: one thread faulted twice");
    }
    // A tick may have cut the revoke short: finish it.
    cnode_revoke(root(ut)).unwrap_or_else(|e| fail!("finishing the revoke: {e}"));
    println!("redteam: paging: the loaded PML4 deleted under two threads: the kernel survived");
    // M11: thread C spins in V3 on core 1 while the root task, on core 0,
    // deletes V3's PML4: first C's TCB's copy of the capability (a revoke
    // of the root task's), so that the root task's is the last, then that.
    // V3's tables stay mapped, so core 1 still has the PML4 loaded when it
    // is finalised, unless one of C's ticks came between the two calls;
    // the kernel must make core 1 load another (a remote Unload) before
    // the PML4's memory can go, which a debug kernel asserts. C then
    // faults on its next fetch, on core 1.
    if cores < 2 {
        println!("redteam: paging: one core: no PML4 deleted under another core");
        return;
    }
    let ut = new(ipc, objects, ObjectType::Untyped, 16, 1);
    let v3 = code_space(ipc, objects, plan, Some(ut));
    let tc = thread(ipc, objects, t.ep, TC_BADGE, v3, 100);
    tcb_set_affinity(tc.tcb, 1).unwrap_or_else(|e| fail!("C's core: {e}"));
    start(ipc, tc.tcb, addr(rt_pg_spin), 0, [0; 3]);
    // Long enough for core 1 to take C into ring 3: many of its ticks.
    let begin = libsys::rdtsc();
    while libsys::rdtsc().wrapping_sub(begin) < 200_000_000 {
        core::hint::spin_loop();
    }
    cnode_revoke(root(v3))
        .and_then(|()| cnode_delete(root(v3)))
        .unwrap_or_else(|e| fail!("deleting V3's PML4: {e}"));
    let r = recv(t.ep);
    let (label, ip, fault_addr, fsr) = (r.msg.info.label(), r.msg.mr[0], r.msg.mr[1], r.msg.mr[3]);
    let spin = addr(rt_pg_spin)..addr(rt_pg_end);
    if r.badge != TC_BADGE
        || label != VM_FAULT
        || !spin.contains(&ip)
        || fault_addr != ip
        || fsr & PF_FETCH == 0
    {
        fail!(
            "redteam: paging: after V3's revoke, badge {:#x} gave fault {label} at {ip:#x} ({fault_addr:#x}, {fsr:#x}), not C's fetch fault",
            r.badge
        );
    }
    cnode_revoke(root(ut)).unwrap_or_else(|e| fail!("revoking V3's untyped: {e}"));
    println!(
        "redteam: paging: the PML4 deleted under a thread running on core 1: it faults on its next fetch (fsr {fsr:#x})"
    );
}
