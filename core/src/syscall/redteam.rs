//! The M10 red team's host fuzzer (brief 6, `docs/redteam/briefs/`):
//! random system calls with random registers, by every thread of a world
//! that holds every object type, through [`super::handle_syscall`] as the
//! kernel calls it, with the scheduler run at every exit.
//!
//! It grows from the M4 fuzzer's boundary words (`crate::invoke::redteam`)
//! and the M6 fuzzer's world (`crate::ipc::redteam`): a root CNode of 256
//! slots with a 48-bit guard, so `CPtr` `n << 8` is slot `n` and the low
//! eight bits go on into a CNode that slot holds, and slot 1 a copy with
//! no guard, so `0x100 | n` names slot `n` exactly; two more CNodes, one
//! with a 60-bit guard; four endpoints and four notifications with badged
//! and reduced copies; six threads, one without an IPC buffer and one with
//! a read-only one; two VSpaces, one mapped (PDPT, page directory, page
//! table, two 4 KiB frames and a 2 MiB one) and one not; four 4 KiB frames
//! and a 2 MiB one; a 64 KiB untyped and a 2 MiB arena untyped; IRQControl
//! (with q35's routes and a SynIC), an issued IRQHandler, IOPortControl, an
//! issued IOPort and a Hypervisor capability. Its kernel ([`Fuzz`]) is
//! `IpcTestKernel` with the hooks the real kernel's `arch::Objects` has
//! for paging: a Frame unmaps when deleted, a paging structure empties, a
//! PML4 gets the kernel half when made, a moved mapping's back-reference
//! follows it, and new objects are zero rather than `TestKernel`'s dirt.
//!
//! Each step is one system call (`Call` 55%, `Send`, `NBSend`, `NBRecv`
//! 8% each, `Recv`, `ReplyRecv`, `Reply` 4% each, `Yield` 2%, a number that
//! is none 7%) or, 3% of the time, a ring-3 exception; on a capability F's
//! model says is there 80% of the time, with the target type's labels 85%
//! of the time and each argument from its natural range 70% of the time
//! (the brief's weights); a quarter of the steps replay one of the last 64
//! calls that returned `NoError` with one word changed. Interrupt lines
//! pulse, preemption points fire at random, and a preempted call runs
//! again at once.
//!
//! After every step, and every step's checks are the brief's:
//!
//! - `sched::check_exit`, `ipc::check` and `check_notifications` over
//!   every live thread, endpoint and notification, and `irq::check`;
//! - `cdt::check_slot` on every slot reachable from the root CNode (every
//!   CNode, TCB and Zombie a capability names, and the IRQ node), and no
//!   derivation link leaves that set (M16);
//! - the paging links: every live structure's entries and back-references
//!   agree with the capabilities (L1 to L3), each structure is mapped at
//!   most once, and every PML4's kernel half is the kernel's;
//! - the M6 fuzzer's reply-capability rules;
//! - after a kernel's reply to a `Call`: a label that is an error code,
//!   with the detail words that code has, the registers past the reply's
//!   length as the caller left them, and `rax`, `rbx`, `rbp`, `r12` to
//!   `r14` and `rdx` untouched; after `Send`, `NBSend` and `Reply`, `rdi`,
//!   `rsi` and MR0 to MR3 as the caller left them;
//! - a preempted call restarts with its caller's `rdx`, `rdi`, `rsi` and
//!   message registers (K9);
//! - a fault reply sets only its type's registers (A15);
//! - with `debug` off, 16 to 18 are `UnknownSyscall` (A21).
//!
//! Any panic or debug assertion in `l4core` is a kernel panic. The default
//! run is short; `REDTEAM_SEEDS=<n>` runs `n` seeds of 100,000 steps each
//! (`cargo test -p l4core --release --lib syscall::redteam` with
//! `REDTEAM_SEEDS=10` is the million).

use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::String;
use std::vec::Vec;

use crate::cap::{
    Cap, CapType, FRAME_2M_BITS, MAX_DERIVATION_DEPTH, ObjectType, Rights, SLOT_SIZE,
    TCB_SLOT_CSPACE, TCB_SLOT_IPC_BUFFER, TCB_SLOT_REPLY, TCB_SLOT_VSPACE, TCB_SLOTS, cnode_data,
};
use crate::cdt;
use crate::hyperv::{Hypercalls, PostMessage, SignalEvent};
use crate::invoke::{self, ExtraCap, Message, label};
use crate::ioport::{self, IoPorts, PortAccess, PortBitmap};
use crate::ipc::{self, IpcEnv, MessageInfo, check_notifications, word};
use crate::irq::{self, Action, Interrupts, IrqTable, Routing, SintAction};
use crate::kernel::{Kernel, Preempted};
use crate::regs::{Exit, Fault, Regs};
use crate::sched::{self, Scheduler, Scheduling};
use crate::slot::{Slot, SlotAddr, SlotMemory};
use crate::syscall::{self, Outcome};
use crate::tcb::{self, EpRef, NtfnRef, TcbRef, Tcbs, ThreadState, Threads};
use crate::testing::{FakeDevices, FakeSynic, IpcTestKernel};
use crate::vspace::paging::{self, PagingStore};
use crate::vspace::{ADDR_4K, P, PAGE_2M, PS, RW, Table, US, user_table};

// ---------------------------------------------------------------------------
// The kernel: IpcTestKernel with the real kernel's paging hooks
// ---------------------------------------------------------------------------

/// The kernel PML4's entries, which every PML4's kernel half copies.
fn kernel_pml4() -> Table {
    let mut t = [0; 512];
    t[256] = 0x0123_4000 | P | RW;
    t[511] = 0x0567_8000 | P | RW;
    t
}

/// [`IpcTestKernel`], whose `finalise`, `moved` and `init_object` do what
/// `arch::Objects`'s do for paging objects and new objects.
struct Fuzz(IpcTestKernel);

const fn is_paging(t: CapType) -> bool {
    matches!(
        t,
        CapType::Frame
            | CapType::PageTable
            | CapType::PageDirectory
            | CapType::Pdpt
            | CapType::Pml4
    )
}

impl SlotMemory for Fuzz {
    fn load(&self, at: SlotAddr) -> Slot {
        self.0.load(at)
    }

    fn store(&mut self, at: SlotAddr, slot: Slot) {
        self.0.store(at, slot)
    }
}

impl Kernel for Fuzz {
    fn finalise(&mut self, cap: Cap, last: bool) -> Option<Cap> {
        if is_paging(cap.cap_type()) {
            // The flush has no TLB to act on here.
            let _ = paging::finalise(self, cap, last);
            return None;
        }
        self.0.finalise(cap, last)
    }

    fn after_delete(&mut self, cleanup: Cap) {
        self.0.after_delete(cleanup)
    }

    fn moved(&mut self, cap: Cap, from: SlotAddr, to: SlotAddr) {
        if is_paging(cap.cap_type()) {
            let _ = paging::moved(self, cap, from, to);
        }
        self.0.moved(cap, from, to)
    }

    fn zero(&mut self, paddr: u64, len: u64) {
        self.0.zero(paddr, len)
    }

    fn init_object(&mut self, cap: Cap) {
        match cap.cap_type() {
            CapType::Tcb => tcb::init(self, TcbRef::from_cap(&cap).unwrap()),
            CapType::Pml4 => paging::init_pml4(self, cap.object(), &kernel_pml4()),
            _ => {}
        }
    }

    fn preempt(&mut self) -> Result<(), Preempted> {
        self.0.preempt()
    }
}

impl Tcbs for Fuzz {
    fn tcb_word(&self, t: TcbRef, offset: u64) -> u64 {
        self.0.tcb_word(t, offset)
    }

    fn set_tcb_word(&mut self, t: TcbRef, offset: u64, value: u64) {
        self.0.set_tcb_word(t, offset, value)
    }
}

impl Scheduling for Fuzz {
    fn scheduler(&self) -> &Scheduler {
        self.0.scheduler()
    }

    fn scheduler_mut(&mut self) -> &mut Scheduler {
        self.0.scheduler_mut()
    }
}

impl Threads for Fuzz {
    fn cancel_ipc(&mut self, t: TcbRef) {
        ipc::cancel_ipc(self, t);
    }

    fn cancel_badged_sends(&mut self, ep: EpRef, badge: u64) {
        ipc::cancel_badged_sends(self, ep, badge);
    }

    fn invoked_by_call(&self) -> bool {
        syscall::invoked_by_call(self)
    }

    fn synic_pages(&self) -> [u64; 2] {
        self.0.synic_pages()
    }

    fn set_current_fs_base(&mut self, value: u64) {
        self.0.set_current_fs_base(value)
    }

    fn write_buffer_word(&mut self, paddr: u64, value: u64) {
        self.0.write_buffer_word(paddr, value)
    }

    fn notification_word(&self, n: NtfnRef, offset: u64) -> u64 {
        self.0.notification_word(n, offset)
    }

    fn set_notification_word(&mut self, n: NtfnRef, offset: u64, value: u64) {
        self.0.set_notification_word(n, offset, value)
    }
}

impl PagingStore for Fuzz {
    fn entry(&self, table: u64, i: usize) -> u64 {
        self.0.entry(table, i)
    }

    fn set_entry(&mut self, table: u64, i: usize, entry: u64) {
        self.0.set_entry(table, i, entry)
    }

    fn backref(&self, table: u64, i: usize) -> u64 {
        self.0.backref(table, i)
    }

    fn set_backref(&mut self, table: u64, i: usize, backref: u64) {
        self.0.set_backref(table, i, backref)
    }

    fn flush(&mut self, flush: paging::Flush) {
        self.0.flush(flush)
    }
}

impl IpcEnv for Fuzz {
    fn endpoint_word(&self, ep: EpRef, offset: u64) -> u64 {
        self.0.endpoint_word(ep, offset)
    }

    fn set_endpoint_word(&mut self, ep: EpRef, offset: u64, value: u64) {
        self.0.set_endpoint_word(ep, offset, value)
    }

    fn read_buffer_word(&self, paddr: u64) -> u64 {
        self.0.read_buffer_word(paddr)
    }
}

impl Interrupts for Fuzz {
    fn irq_table(&self) -> &IrqTable {
        self.0.irq_table()
    }

    fn irq_table_mut(&mut self) -> &mut IrqTable {
        self.0.irq_table_mut()
    }

    fn routing(&self) -> &Routing {
        self.0.routing()
    }

    fn irq_node(&self) -> SlotAddr {
        self.0.irq_node()
    }

    fn irq_action(&mut self, action: Action) -> bool {
        self.0.irq_action(action)
    }

    fn apic_id(&self) -> u8 {
        self.0.apic_id()
    }

    fn synic(&self) -> bool {
        self.0.synic()
    }

    fn sint_action(&mut self, action: SintAction) {
        self.0.sint_action(action)
    }
}

impl Hypercalls for Fuzz {
    fn post_message(&mut self, call: PostMessage) -> u16 {
        self.0.post_message(call)
    }

    fn signal_event(&mut self, call: SignalEvent) -> u16 {
        self.0.signal_event(call)
    }

    fn eom(&mut self) {
        self.0.eom()
    }

    fn vp_index(&mut self) -> u64 {
        self.0.vp_index()
    }
}

impl IoPorts for Fuzz {
    fn port_bitmap(&self) -> &PortBitmap {
        self.0.port_bitmap()
    }

    fn port_bitmap_mut(&mut self) -> &mut PortBitmap {
        self.0.port_bitmap_mut()
    }

    fn port_in(&mut self, access: PortAccess) -> u32 {
        self.0.port_in(access)
    }

    fn port_out(&mut self, access: PortAccess, value: u32) {
        self.0.port_out(access, value)
    }
}

// ---------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------

const MEM_END: u64 = 0x60_0000;
/// The root CNode: radix 8, a 48-bit guard of 0.
const ROOT: u64 = 0x1000;
const ROOT_RADIX: u32 = 8;
const ROOT_GUARD: u32 = 48;
/// A CNode of radix 4 with a 4-bit guard: `(n << 8) | j` reaches slot
/// `j` when root slot `n` holds it.
const CN_A: u64 = 0x3000;
/// A CNode of radix 4 with a 60-bit guard.
const CN_B: u64 = 0x3200;
const EP_BASE: u64 = 0x3400;
const EPS: usize = 4;
const NTFN_BASE: u64 = 0x3480;
const NTFNS: usize = 4;
const TCB_BASE: u64 = 0x4000;
const FRAME_RW: u64 = 0x7000;
const FRAME_RO: u64 = 0x8000;
/// Paging structures, 8 KiB each.
const PML4_A: u64 = 0xA000;
const PDPT_A: u64 = 0xC000;
const PD_A: u64 = 0xE000;
const PT_A: u64 = 0x1_0000;
const PML4_B: u64 = 0x1_2000;
const PDPT_B: u64 = 0x1_4000;
const PD_B: u64 = 0x1_6000;
const PT_B: u64 = 0x1_8000;
/// Four 4 KiB frames.
const FRAMES: u64 = 0x1_A000;
const UT_SMALL: u64 = 0x2_0000;
const FRAME_BIG: u64 = 0x20_0000;
const ARENA: u64 = 0x40_0000;
const BUFFER_VADDR: u64 = 0x10_0000;

// Root slots.
const S_SELF: u64 = 1;
const S_ROOT: u64 = 2;
const S_CN_A: u64 = 3;
const S_CN_B: u64 = 4;
const S_EP: u64 = 8;
const S_EP0_BADGED: u64 = 12;
const S_EP0_W: u64 = 13;
/// Write and GrantReply: every thread's fault endpoint.
const S_EP0_WGR: u64 = 14;
const S_EP0_R: u64 = 15;
const S_N: u64 = 16;
const S_N0_BADGED: u64 = 20;
const S_N0_W: u64 = 21;
const S_N0_R: u64 = 22;
const S_TCB: u64 = 24;
const S_FRAME_RW: u64 = 30;
const S_FRAME_RO: u64 = 31;
const S_PML4_A: u64 = 32;
const S_FRAMES: u64 = 40;
const S_FRAME_BIG: u64 = 44;
const S_UT_SMALL: u64 = 45;
const S_ARENA: u64 = 46;
const S_IRQC: u64 = 47;
const S_IOPC: u64 = 48;
const S_HV: u64 = 49;
const S_HANDLER: u64 = 50;
const S_IOPORT: u64 = 51;
const S_FREE: u64 = 52;

/// The CPtr that names root slot `n` exactly, through slot 1.
const fn exact(n: u64) -> u64 {
    0x100 | (n & 0xFF)
}

fn sa(a: u64) -> SlotAddr {
    SlotAddr::new(a).unwrap()
}

fn rs(i: u64) -> SlotAddr {
    sa(ROOT).offset(i)
}

fn tcb_at(i: usize) -> TcbRef {
    TcbRef::new(TCB_BASE + ((i as u64) << crate::cap::TCB_BITS)).unwrap()
}

fn ep_cap(i: usize, rights: Rights, badge: u64) -> Cap {
    Cap::new(
        CapType::Endpoint,
        EP_BASE + 32 * i as u64,
        crate::cap::ENDPOINT_BITS,
        rights,
        false,
        badge,
    )
}

fn ntfn_cap(i: usize, rights: Rights, badge: u64) -> Cap {
    Cap::new(
        CapType::Notification,
        NTFN_BASE + 64 * i as u64,
        crate::cap::NOTIFICATION_BITS,
        rights,
        false,
        badge,
    )
}

fn frame(base: u64, bits: u32, rights: Rights) -> Cap {
    Cap::new(CapType::Frame, base, bits, rights, false, 0)
}

fn structure(ty: CapType, base: u64) -> Cap {
    Cap::new(
        ty,
        base,
        crate::cap::PAGING_STRUCTURE_BITS,
        Rights::NONE,
        false,
        0,
    )
}

const RW_RIGHTS: Rights = Rights(Rights::READ.0 | Rights::WRITE.0);

/// One system call as the thread made it, for the mutations.
#[derive(Clone, Debug)]
struct Call {
    number: u64,
    rdi: u64,
    rsi: u64,
    /// Every message word, MR0 and up.
    mrs: Vec<u64>,
    /// `caps_or_badges`.
    caps: [u64; 3],
    recv: [u64; 3],
}

struct World {
    k: Fuzz,
    debug: bool,
    /// The six fixed threads, by index.
    fixed: Vec<TcbRef>,
    /// Calls that returned `NoError`, the last 64.
    good: Vec<Call>,
    /// Counts, for the coverage line: (type, label, code).
    outcomes: BTreeMap<(CapType, u64, u64), u64>,
    /// A preempted call to run again next: its thread and registers.
    restart: Option<(TcbRef, Regs)>,
    /// No TCB capability is left: the world can do nothing more.
    dead: bool,
}

impl World {
    fn new(debug: bool) -> World {
        let mut k = Fuzz(IpcTestKernel::new(0, MEM_END));
        k.0.dev = FakeDevices::q35(0x20);
        k.0.dev.synic = FakeSynic::new(true);
        k.0.synic = [FRAMES + 0x3000, 0];
        let root = Cap::cnode(ROOT, ROOT_RADIX, ROOT_GUARD, 0);
        cdt::insert_root(&mut k, rs(S_ROOT), root);
        cdt::insert_derived(
            &mut k,
            rs(S_ROOT),
            rs(S_SELF),
            Cap::cnode(ROOT, ROOT_RADIX, 0, 0),
            false,
        )
        .unwrap();
        cdt::insert_root(&mut k, rs(S_CN_A), Cap::cnode(CN_A, 4, 4, 0));
        cdt::insert_root(&mut k, rs(S_CN_B), Cap::cnode(CN_B, 4, 60, 0));
        for i in 0..EPS {
            cdt::insert_root(&mut k, rs(S_EP + i as u64), ep_cap(i, Rights::ALL, 0));
        }
        let wgr = Rights(Rights::WRITE.0 | Rights::GRANT_REPLY.0);
        for (slot, cap, original) in [
            (S_EP0_BADGED, ep_cap(0, Rights::ALL, 0x77), true),
            (S_EP0_W, ep_cap(0, Rights::WRITE, 0), false),
            (S_EP0_WGR, ep_cap(0, wgr, 0), false),
            (S_EP0_R, ep_cap(0, Rights::READ, 0), false),
        ] {
            cdt::insert_derived(&mut k, rs(S_EP), rs(slot), cap, original).unwrap();
        }
        for i in 0..NTFNS {
            cdt::insert_root(&mut k, rs(S_N + i as u64), ntfn_cap(i, Rights::ALL, 0));
        }
        for (slot, cap, original) in [
            (S_N0_BADGED, ntfn_cap(0, Rights::ALL, 5), true),
            (S_N0_W, ntfn_cap(0, Rights::WRITE, 0), false),
            (S_N0_R, ntfn_cap(0, Rights::READ, 0), false),
        ] {
            cdt::insert_derived(&mut k, rs(S_N), rs(slot), cap, original).unwrap();
        }
        // CN_A and CN_B hold copies.
        let cn_a = sa(CN_A);
        let cn_b = sa(CN_B);
        cdt::insert_derived(&mut k, rs(S_EP), cn_a, ep_cap(0, Rights::ALL, 0), false).unwrap();
        cdt::insert_derived(
            &mut k,
            rs(S_N),
            cn_a.offset(1),
            ntfn_cap(0, Rights::ALL, 0),
            false,
        )
        .unwrap();
        cdt::insert_derived(
            &mut k,
            rs(S_EP + 1),
            cn_b.offset(2),
            ep_cap(1, wgr, 9),
            true,
        )
        .unwrap();
        cdt::insert_root(&mut k, rs(S_FRAME_RW), frame(FRAME_RW, 12, RW_RIGHTS));
        cdt::insert_root(&mut k, rs(S_FRAME_RO), frame(FRAME_RO, 12, Rights::READ));
        let structures = [
            (CapType::Pml4, PML4_A),
            (CapType::Pdpt, PDPT_A),
            (CapType::PageDirectory, PD_A),
            (CapType::PageTable, PT_A),
            (CapType::Pml4, PML4_B),
            (CapType::Pdpt, PDPT_B),
            (CapType::PageDirectory, PD_B),
            (CapType::PageTable, PT_B),
        ];
        for (i, (ty, base)) in structures.into_iter().enumerate() {
            cdt::insert_root(&mut k, rs(S_PML4_A + i as u64), structure(ty, base));
            if ty == CapType::Pml4 {
                paging::init_pml4(&mut k, base, &kernel_pml4());
            }
        }
        for i in 0..4 {
            cdt::insert_root(
                &mut k,
                rs(S_FRAMES + i),
                frame(FRAMES + 0x1000 * i, 12, RW_RIGHTS),
            );
        }
        cdt::insert_root(
            &mut k,
            rs(S_FRAME_BIG),
            frame(FRAME_BIG, FRAME_2M_BITS, RW_RIGHTS),
        );
        cdt::insert_root(&mut k, rs(S_UT_SMALL), Cap::untyped(UT_SMALL, 16, false, 0));
        cdt::insert_root(&mut k, rs(S_ARENA), Cap::untyped(ARENA, 21, false, 0));
        let none = |t| Cap::new(t, 0, 0, Rights::NONE, false, 0);
        cdt::insert_root(&mut k, rs(S_IRQC), none(CapType::IrqControl));
        cdt::insert_root(&mut k, rs(S_IOPC), none(CapType::IoPortControl));
        cdt::insert_root(&mut k, rs(S_HV), none(CapType::Hypervisor));
        // VSpace A: PDPT at 0, page directory at 0, page table at 2 MiB,
        // frames 0 and 1 there, the 2 MiB frame at 4 MiB.
        let vs = Cap::new(CapType::Pml4, PML4_A, 13, Rights::NONE, false, 0);
        for (slot, vaddr) in [
            (S_PML4_A + 1, 0),
            (S_PML4_A + 2, 0),
            (S_PML4_A + 3, 0x20_0000),
        ] {
            let _ = paging::map_table(&mut k, rs(slot), vs, vaddr).unwrap();
        }
        let attrs = paging::Attributes::RAM.word();
        for (slot, vaddr) in [
            (S_FRAMES, 0x20_0000),
            (S_FRAMES + 1, 0x20_1000),
            (S_FRAME_BIG, 0x40_0000),
        ] {
            let _ = paging::map_frame(&mut k, rs(slot), vs, vaddr, 3, attrs).unwrap();
        }
        let mut fixed = Vec::new();
        let prios = [100, 100, 90, 110, 100, 80];
        for (i, &prio) in prios.iter().enumerate() {
            let t = tcb_at(i);
            let cap = Cap::new(CapType::Tcb, t.get(), 11, Rights::NONE, false, 0);
            cdt::insert_root(&mut k, rs(S_TCB + i as u64), cap);
            tcb::init(&mut k, t);
            cdt::insert_derived(&mut k, rs(S_ROOT), t.slot(TCB_SLOT_CSPACE), root, false).unwrap();
            if i < 3 {
                cdt::insert_derived(
                    &mut k,
                    rs(S_PML4_A),
                    t.slot(TCB_SLOT_VSPACE),
                    structure(CapType::Pml4, PML4_A),
                    false,
                )
                .unwrap();
            }
            let buffer = match i {
                0..=3 => Some((S_FRAME_RW, frame(FRAME_RW, 12, RW_RIGHTS), 0x400 * i as u64)),
                4 => Some((S_FRAME_RO, frame(FRAME_RO, 12, Rights::READ), 0)),
                _ => None,
            };
            if let Some((src, cap, offset)) = buffer {
                cdt::insert_derived(&mut k, rs(src), t.slot(TCB_SLOT_IPC_BUFFER), cap, false)
                    .unwrap();
                k.set_ipc_buffer(t, BUFFER_VADDR + offset);
            }
            cdt::insert_root(
                &mut k,
                t.slot(TCB_SLOT_REPLY),
                Cap::reply(t.get(), true, true),
            );
            k.set_priority(t, prio);
            k.set_mcp(t, 200);
            k.set_fault_ep(t, exact(S_EP0_WGR));
            let mut regs = Regs::new_thread();
            regs.fault_ip = 0x40_0000 + 0x1000 * i as u64;
            regs.next_ip = regs.fault_ip;
            k.set_regs(t, &regs);
            k.set_state(t, ThreadState::Running);
            // Thread 3, the highest, runs; the others are queued.
            if i == 3 {
                k.scheduler_mut().set_current(Some(t));
            } else {
                sched::append(&mut k, t);
            }
            fixed.push(t);
        }
        // Thread 0 issues the IRQHandler (GSI 5) and the IOPort
        // (COM2's 0x2F8 to 0x2FF) into their slots, as root would.
        let root_extra = [ExtraCap::load(&k, rs(S_SELF))];
        for (slot, lbl, mrs) in [
            (S_IRQC, irq::label::GET_IOAPIC, &[5, 1, 0, S_HANDLER, 8][..]),
            (
                S_IOPC,
                ioport::label::ISSUE,
                &[0x2F8, 0x2FF, S_IOPORT, 8][..],
            ),
        ] {
            let msg = Message {
                label: lbl,
                mrs,
                extra_caps: &root_extra,
            };
            invoke::invoke(&mut k, rs(slot), &msg).unwrap();
        }
        let mut w = World {
            k,
            debug,
            fixed,
            good: Vec::new(),
            outcomes: BTreeMap::new(),
            restart: None,
            dead: false,
        };
        w.clear_logs();
        w.check(0).unwrap();
        w
    }

    fn clear_logs(&mut self) {
        let k = &mut self.k.0.0;
        k.events.clear();
        k.thread_events.clear();
        k.dev.actions.clear();
        k.dev.port_log.clear();
        k.dev.hypercalls.clear();
        k.dev.synic.writes.clear();
    }

    fn cap(&self, s: SlotAddr) -> Cap {
        self.k.load(s).cap
    }
}

// ---------------------------------------------------------------------------
// What is live: slots, threads, endpoints, notifications, structures
// ---------------------------------------------------------------------------

struct Live {
    slots: Vec<SlotAddr>,
    slot_set: BTreeSet<SlotAddr>,
    threads: Vec<TcbRef>,
    eps: Vec<EpRef>,
    ntfns: Vec<NtfnRef>,
    /// Live paging structures and their levels.
    structures: BTreeMap<u64, u32>,
}

/// Every slot reachable from the root CNode, the fixed threads' and the
/// IRQ node's: the slots of every CNode, TCB and Zombie a capability in
/// one of them names.
fn live(w: &World) -> Live {
    let mut slots = Vec::new();
    let mut seen_nodes = BTreeSet::new();
    // The threads a TCB capability names: one whose last capability went
    // is finalised, and a Zombie's is being deleted.
    let mut threads: BTreeSet<TcbRef> = BTreeSet::new();
    let mut eps: BTreeSet<EpRef> = (0..EPS)
        .map(|i| EpRef::new(EP_BASE + 32 * i as u64).unwrap())
        .collect();
    let mut ntfns: BTreeSet<NtfnRef> = (0..NTFNS)
        .map(|i| NtfnRef::new(NTFN_BASE + 64 * i as u64).unwrap())
        .collect();
    let mut structures = BTreeMap::new();
    // (first slot, count) to visit.
    let mut todo: Vec<(u64, u64)> = std::vec![(ROOT, 1 << ROOT_RADIX)];
    seen_nodes.insert(ROOT);
    for &t in &w.fixed {
        todo.push((t.slot(0).get(), TCB_SLOTS));
        seen_nodes.insert(t.get());
    }
    let node = w.k.irq_node().get();
    todo.push((node, irq::IRQS as u64));
    let mut seen_slots = BTreeSet::new();
    while let Some((base, n)) = todo.pop() {
        for i in 0..n {
            let s = sa(base + i * SLOT_SIZE);
            if !seen_slots.insert(s) {
                continue;
            }
            slots.push(s);
            // A CNode whose only capabilities lie in itself is alive but
            // out of reach: its slots are found through their derivation
            // links. A link to a slot that holds nothing is the error
            // `check` reports.
            let node = w.k.load(s).node;
            for link in [node.prev(), node.next()].into_iter().flatten() {
                if !seen_slots.contains(&link) && !w.cap(link).is_null() {
                    todo.push((link.get(), 1));
                }
            }
            let c = w.cap(s);
            match c.cap_type() {
                CapType::CNode => {
                    if seen_nodes.insert(c.object()) {
                        todo.push((c.object(), 1 << c.radix()));
                    }
                }
                CapType::Tcb => {
                    let t = TcbRef::from_cap(&c).unwrap();
                    threads.insert(t);
                    if seen_nodes.insert(t.get()) {
                        todo.push((t.slot(0).get(), TCB_SLOTS));
                    }
                }
                CapType::Zombie => {
                    if seen_nodes.insert(c.object()) {
                        let count = if c.zombie_is_tcb() {
                            TCB_SLOTS
                        } else {
                            c.zombie_slots()
                        };
                        todo.push((c.object(), count));
                    }
                }
                CapType::Endpoint => {
                    eps.insert(EpRef::new(c.object()).unwrap());
                }
                CapType::Notification => {
                    ntfns.insert(NtfnRef::new(c.object()).unwrap());
                }
                t => {
                    if let Some(level) = paging::structure_level(t) {
                        structures.insert(c.object(), level);
                    }
                }
            }
        }
    }
    // Threads blocked on an object no capability names any more are
    // still in its queue.
    for &t in &threads {
        match w.k.state(t) {
            ThreadState::BlockedOnSend { ep, .. } | ThreadState::BlockedOnReceive { ep, .. } => {
                eps.insert(ep);
            }
            ThreadState::BlockedOnNotification { ntfn } => {
                ntfns.insert(ntfn);
            }
            _ => {}
        }
    }
    let slot_set = slots.iter().copied().collect();
    Live {
        slots,
        slot_set,
        threads: threads.into_iter().collect(),
        eps: eps.into_iter().collect(),
        ntfns: ntfns.into_iter().collect(),
        structures,
    }
}

impl World {
    /// Every invariant of the module docs but the per-call ones.
    fn check(&self, step: u64) -> Result<(), String> {
        let l = live(self);
        let k = &self.k;
        sched::check_exit(k, l.threads.len()).map_err(String::from)?;
        ipc::check(k, &l.threads, &l.eps).map_err(String::from)?;
        check_notifications(k, &l.threads, &l.ntfns).map_err(String::from)?;
        irq::check(k).map_err(String::from)?;
        for &s in &l.slots {
            cdt::check_slot(k, s).map_err(|e| format!("slot {:#x}: {e}", s.get()))?;
            let n = k.load(s).node;
            for link in [n.prev(), n.next()].into_iter().flatten() {
                if !l.slot_set.contains(&link) {
                    return Err(format!(
                        "slot {:#x}: a derivation link to {:#x}, no live slot",
                        s.get(),
                        link.get()
                    ));
                }
            }
            if n.depth() > MAX_DERIVATION_DEPTH {
                return Err(format!("slot {:#x}: depth {}", s.get(), n.depth()));
            }
        }
        check_replies(self, &l)?;
        check_paging(self, &l)?;
        // The M6 fuzzer's is_final rule, every 64 steps (it is quadratic).
        if step.is_multiple_of(64) && !cfg!(miri) {
            let caps: Vec<(SlotAddr, Cap)> = l
                .slots
                .iter()
                .map(|&s| (s, self.cap(s)))
                .filter(|(_, c)| !c.is_null())
                .collect();
            for (a, c) in &caps {
                let others = caps.iter().any(|(b, d)| b != a && d.same_object(c));
                if cdt::is_final(k, *a) == others {
                    return Err(format!("is_final({:#x}) wrong for {c:x?}", a.get()));
                }
            }
        }
        Ok(())
    }
}

/// The M6 fuzzer's reply-capability rules over every live slot.
fn check_replies(w: &World, l: &Live) -> Result<(), String> {
    let mut targets = BTreeSet::new();
    for &s in &l.slots {
        let c = w.cap(s);
        if c.cap_type() != CapType::Reply {
            continue;
        }
        let to = TcbRef::new(c.object()).ok_or("a reply capability names no TCB")?;
        if c.is_reply_master() {
            if s != to.slot(TCB_SLOT_REPLY) {
                return Err(format!("a master reply capability in {:#x}", s.get()));
            }
            continue;
        }
        if !Rights::GRANT.contains(c.rights()) {
            return Err(format!("a reply capability with {:?}", c.rights()));
        }
        if w.k.state(to) != ThreadState::BlockedOnReply {
            return Err(format!(
                "a reply capability in {:#x} to a thread not waiting for one",
                s.get()
            ));
        }
        if cdt::first_child(&w.k, to.slot(TCB_SLOT_REPLY)) != Some(s) {
            return Err(String::from(
                "a reply capability not derived from its master",
            ));
        }
        if !targets.insert(to) {
            return Err(String::from("two reply capabilities to one thread"));
        }
    }
    Ok(())
}

/// The paging links, from memory alone, as `vspace::testkit::check` does:
/// L1 to L3, each structure mapped at most once, the leaf format, and every
/// PML4's kernel half.
fn check_paging(w: &World, l: &Live) -> Result<(), String> {
    let k = &w.k;
    let kernel = kernel_pml4();
    let mut pointed = BTreeSet::new();
    for (&t, &level) in &l.structures {
        if level == 3 {
            for (i, &want) in kernel.iter().enumerate().skip(256) {
                if k.entry(t, i) != want || k.backref(t, i) != 0 {
                    return Err(format!("PML4 {t:#x}: kernel half entry {i} differs"));
                }
            }
        }
        let n = if level == 3 { 256 } else { 512 };
        for i in 0..n {
            let (e, b) = (k.entry(t, i), k.backref(t, i));
            if (b != 0) != (e & P != 0) {
                return Err(format!("L1: {t:#x}[{i}] entry {e:#x} backref {b:#x}"));
            }
            if b == 0 {
                continue;
            }
            let slot = SlotAddr::new(b & !1)
                .filter(|s| b & 1 == 1 && l.slot_set.contains(s))
                .ok_or_else(|| format!("{t:#x}[{i}]: back-reference {b:#x} to no live slot"))?;
            let cap = k.load(slot).cap;
            let link = paging::Link { table: t, index: i };
            if paging::holder_level(&cap) != Some(level) || paging::link_of(&cap) != Some(link) {
                return Err(format!("L2: {t:#x}[{i}] names {b:#x} holding {cap:x?}"));
            }
            if cap.cap_type() == CapType::Frame {
                let large = cap.size_bits() == FRAME_2M_BITS;
                let mask = if large {
                    !(PAGE_2M - 1) & ADDR_4K
                } else {
                    ADDR_4K
                };
                if e & mask != cap.object()
                    || (level == 1 && e & PS == 0)
                    || e & US == 0
                    || (e & RW != 0 && !cap.rights().contains(Rights::WRITE))
                    || !cap.rights().contains(Rights::READ)
                {
                    return Err(format!("leaf {t:#x}[{i}] = {e:#x} for {cap:x?}"));
                }
            } else {
                if e != user_table(cap.object()) {
                    return Err(format!("table entry {t:#x}[{i}] = {e:#x} for {cap:x?}"));
                }
                if l.structures.get(&cap.object()) != Some(&(level - 1)) {
                    return Err(format!("{t:#x}[{i}] points at {:#x}", cap.object()));
                }
                if !pointed.insert(cap.object()) {
                    return Err(format!("{:#x} is mapped twice", cap.object()));
                }
            }
        }
    }
    for &s in &l.slots {
        let cap = k.load(s).cap;
        if let Some(link) = paging::link_of(&cap) {
            let level = paging::holder_level(&cap).unwrap();
            if l.structures.get(&link.table) != Some(&level) {
                return Err(format!(
                    "L3: {cap:x?} in {:#x} names a dead or wrong-level table",
                    s.get()
                ));
            }
            if k.backref(link.table, link.index) != s.get() | 1 {
                return Err(format!("L3: {cap:x?} in {:#x} is not named back", s.get()));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The generator
// ---------------------------------------------------------------------------

/// With `REDTEAM_TRACE` set, prints each step.
fn trace(f: impl FnOnce() -> String) {
    if std::env::var_os("REDTEAM_TRACE").is_some() {
        std::eprintln!("{}", f());
    }
}

/// SplitMix64, as the M4 fuzzer's.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }

    /// The M4 fuzzer's boundary words, guard patterns and 255 and 256.
    fn boundary(&mut self) -> u64 {
        const B: [u64; 24] = [
            0,
            1,
            2,
            4,
            42,
            47,
            63,
            64,
            65,
            255,
            256,
            257,
            4095,
            1 << 32,
            1 << 47,
            1 << 63,
            (1 << 63) + 1,
            u64::MAX - 1,
            u64::MAX,
            0x100,
            0x1FF,
            0xFFFF_FFFF_FFFF_0000,
            0x0000_8000_0000_0000,
            0x0000_7FFF_FFFF_F000,
        ];
        if self.chance(1, 4) {
            self.next()
        } else {
            self.pick(&B)
        }
    }

    /// 70% `natural`, 20% a boundary word, 10% random.
    fn word(&mut self, natural: u64) -> u64 {
        match self.below(10) {
            0..=6 => natural,
            7 | 8 => self.boundary(),
            _ => self.next(),
        }
    }
}

/// The labels of each type (`docs/abi.md`, Invocation label index).
fn labels(t: CapType) -> &'static [u64] {
    use crate::hyperv::invocation::label as hv;
    use crate::tcb::label as tl;
    use crate::vspace::decode::label as vl;
    match t {
        CapType::Untyped => &[label::UNTYPED_RETYPE],
        CapType::CNode => &[
            label::CNODE_REVOKE,
            label::CNODE_DELETE,
            label::CNODE_CANCEL_BADGED_SENDS,
            label::CNODE_COPY,
            label::CNODE_MINT,
            label::CNODE_MOVE,
            label::CNODE_MUTATE,
            label::CNODE_ROTATE,
            label::CNODE_SAVE_CALLER,
        ],
        CapType::Tcb => &[
            tl::READ_REGISTERS,
            tl::WRITE_REGISTERS,
            tl::COPY_REGISTERS,
            tl::CONFIGURE,
            tl::SET_PRIORITY,
            tl::SET_MC_PRIORITY,
            tl::SET_SCHED_PARAMS,
            tl::SET_IPC_BUFFER,
            tl::SET_SPACE,
            tl::SUSPEND,
            tl::RESUME,
            tl::RESUME,
            tl::BIND_NOTIFICATION,
            tl::UNBIND_NOTIFICATION,
            tl::SET_TLS_BASE,
        ],
        CapType::Pdpt => &[vl::PDPT_MAP, vl::PDPT_UNMAP],
        CapType::PageDirectory => &[vl::PAGE_DIRECTORY_MAP, vl::PAGE_DIRECTORY_UNMAP],
        CapType::PageTable => &[vl::PAGE_TABLE_MAP, vl::PAGE_TABLE_UNMAP],
        CapType::Frame => &[
            vl::FRAME_MAP,
            vl::FRAME_UNMAP,
            vl::FRAME_REMAP,
            vl::FRAME_GET_ADDRESS,
        ],
        CapType::IrqControl => &[
            irq::label::GET_ISA,
            irq::label::GET_IOAPIC,
            irq::label::GET_MSI,
            irq::label::GET_SINT,
        ],
        CapType::IrqHandler => &[
            irq::label::ACK,
            irq::label::SET_NOTIFICATION,
            irq::label::CLEAR,
        ],
        CapType::IoPortControl => &[ioport::label::ISSUE],
        CapType::IoPort => &[
            ioport::label::IN8,
            ioport::label::IN16,
            ioport::label::IN32,
            ioport::label::OUT8,
            ioport::label::OUT16,
            ioport::label::OUT32,
        ],
        CapType::Hypervisor => &[hv::POST_MESSAGE, hv::SIGNAL_EVENT, hv::EOM, hv::VP_INDEX],
        // Endpoints and notifications have no labels; a PML4 none.
        _ => &[1, 2, 0x55],
    }
}

/// A root slot index that holds a capability of one of `types`, or any
/// slot that holds one.
fn slot_of(w: &World, r: &mut Rng, types: &[CapType]) -> u64 {
    let full: Vec<u64> = (0..256)
        .filter(|&i| {
            let t = w.cap(rs(i)).cap_type();
            t != CapType::Null && (types.is_empty() || types.contains(&t))
        })
        .collect();
    if full.is_empty() || r.chance(1, 10) {
        r.below(256)
    } else {
        r.pick(&full)
    }
}

/// A free root slot, mostly.
fn free_slot(w: &World, r: &mut Rng) -> u64 {
    let empty: Vec<u64> = (S_FREE..256).filter(|&i| w.cap(rs(i)).is_null()).collect();
    if empty.is_empty() || r.chance(1, 10) {
        r.below(256)
    } else {
        r.pick(&empty)
    }
}

/// A `CPtr` naming a slot holding one of `types`: exact through slot 1
/// mostly, `n << 8` sometimes, which continues into a CNode.
fn cptr_of(w: &World, r: &mut Rng, types: &[CapType]) -> u64 {
    let n = slot_of(w, r, types);
    let c = match r.below(10) {
        0..=6 => exact(n),
        7 | 8 => n << 8,
        _ => (n << 8) | r.below(16),
    };
    r.word(c)
}

/// A slot argument (index, depth) of a CNode invocation on `cnode`, mostly
/// one that resolves.
fn slot_arg(w: &World, r: &mut Rng, cnode: Cap, slot: u64) -> (u64, u64) {
    let bits = u64::from(cnode.guard_size() + cnode.radix());
    let (i, d) = if cnode.cap_type() != CapType::CNode
        || (cnode.object() == ROOT && cnode.guard_size() == 0)
    {
        (slot, 8)
    } else if cnode.object() == ROOT {
        (slot, 56)
    } else {
        (
            (cnode.guard() << cnode.radix()) | (slot & ((1 << cnode.radix()) - 1)),
            bits,
        )
    };
    let _ = w;
    if r.chance(1, 10) {
        (r.boundary(), r.below(66))
    } else {
        (r.word(i), r.word(d))
    }
}

/// A user address near the interesting boundaries.
fn vaddr(r: &mut Rng) -> u64 {
    let base = r.pick(&[
        0,
        0x1000,
        0x20_0000,
        0x20_1000,
        0x20_2000,
        0x40_0000,
        0x60_0000,
        0x4000_0000,
        0x80_0000_0000,
        0x7FFF_FFFF_F000,
        0x7FFF_FFE0_0000,
        0x0000_8000_0000_0000,
        BUFFER_VADDR,
    ]);
    let jitter = r.pick(&[0, 0, 0, 0x1000, 0x400, 1, 0x20_0000]);
    r.word(base.wrapping_add(jitter))
}

/// 70% the natural value, as [`Rng::word`]: a macro, so the value may use
/// the generator too.
macro_rules! x {
    ($r:expr, $v:expr) => {{
        let v = $v;
        $r.word(v)
    }};
}

/// The message words and extra capabilities of invocation `lbl` on `cap`.
fn args(w: &World, r: &mut Rng, cap: Cap, lbl: u64) -> (Vec<u64>, Vec<u64>) {
    use crate::hyperv::invocation::label as hv;
    use crate::tcb::label as tl;
    use crate::vspace::decode::label as vl;
    let root_cnode = || exact(S_SELF);
    let self_cap = w.cap(rs(S_SELF));
    let any_slot = |r: &mut Rng| slot_of(w, r, &[]);
    match lbl {
        label::UNTYPED_RETYPE => {
            let ty = r.below(11);
            let size = match ObjectType::from_number(ty) {
                Some(ObjectType::Untyped) => r.pick(&[4, 5, 12, 13, 16, 21, 22]),
                Some(ObjectType::CNode) => r.pick(&[1, 2, 4, 8, 9]),
                _ => r.pick(&[0, 0, 0, 1, 12]),
            };
            let (node_i, node_d) = if r.chance(7, 10) {
                (0, 0)
            } else {
                let s = slot_of(w, r, &[CapType::CNode]);
                slot_arg(w, r, self_cap, s)
            };
            let free = free_slot(w, r);
            let mrs = std::vec![
                x!(r, ty),
                x!(r, size),
                node_i,
                node_d,
                x!(r, free),
                x!(r, 1 + r.below(2)),
            ];
            let root = if r.chance(8, 10) {
                root_cnode()
            } else {
                cptr_of(w, r, &[CapType::CNode])
            };
            (mrs, std::vec![root])
        }
        label::CNODE_REVOKE | label::CNODE_DELETE | label::CNODE_CANCEL_BADGED_SENDS => {
            let s = any_slot(r);
            let (i, d) = slot_arg(w, r, cap, s);
            (std::vec![i, d], std::vec![])
        }
        label::CNODE_SAVE_CALLER => {
            let s = free_slot(w, r);
            let (i, d) = slot_arg(w, r, cap, s);
            (std::vec![i, d], std::vec![])
        }
        label::CNODE_COPY | label::CNODE_MINT | label::CNODE_MOVE | label::CNODE_MUTATE => {
            let dst = free_slot(w, r);
            let (di, dd) = slot_arg(w, r, cap, dst);
            let src = any_slot(r);
            let (si, sd) = slot_arg(w, r, self_cap, src);
            let mut mrs = std::vec![di, dd, si, sd];
            let data = match r.below(4) {
                0 => r.below(16),
                1 => cnode_data(r.below(64) as u32, r.below(4)),
                2 => r.below(1 << 24) | r.pick(&[0, 1 << 24, 1 << 25, 1 << 26]),
                _ => r.boundary(),
            };
            match lbl {
                label::CNODE_COPY => mrs.push(x!(r, r.below(16))),
                label::CNODE_MINT => {
                    mrs.push(x!(r, r.below(16)));
                    mrs.push(data);
                }
                label::CNODE_MUTATE => mrs.push(data),
                _ => {}
            }
            (mrs, std::vec![root_cnode()])
        }
        label::CNODE_ROTATE => {
            let dst = free_slot(w, r);
            let (di, dd) = slot_arg(w, r, cap, dst);
            let p = any_slot(r);
            let (pi, pd) = slot_arg(w, r, self_cap, p);
            let s = any_slot(r);
            let (si, sd) = slot_arg(w, r, self_cap, s);
            let (a, b) = (r.below(256), r.below(256));
            (
                std::vec![di, dd, a, pi, pd, b, si, sd],
                std::vec![root_cnode(), root_cnode()],
            )
        }
        tl::READ_REGISTERS => (
            std::vec![x!(r, r.below(2)), x!(r, 1 + r.below(20))],
            std::vec![],
        ),
        tl::WRITE_REGISTERS => {
            let count = r.below(21);
            let mut mrs = std::vec![x!(r, r.below(2)), x!(r, count)];
            for i in 0..count {
                mrs.push(match i {
                    0 => 0x40_0000 + r.below(0x4000),
                    1 => 0x7FFF_0000 + r.below(0x1000),
                    2 => r.pick(&[0x202, 0x302, 0x40202, 0x246, u64::MAX]),
                    _ => r.boundary(),
                });
            }
            (mrs, std::vec![])
        }
        tl::COPY_REGISTERS => (
            std::vec![x!(r, r.below(16))],
            std::vec![cptr_of(w, r, &[CapType::Tcb])],
        ),
        tl::CONFIGURE | tl::SET_SPACE => {
            let fault = x!(
                r,
                r.pick(&[exact(S_EP0_WGR), exact(S_EP + 1), exact(S_EP0_W), 0])
            );
            let data = r.pick(&[0, 0, cnode_data(48, 0), cnode_data(0, 0), cnode_data(60, 1)]);
            let mut mrs = std::vec![fault, x!(r, data)];
            let mut caps = std::vec![
                cptr_of(w, r, &[CapType::CNode]),
                cptr_of(w, r, &[CapType::Pml4]),
            ];
            if lbl == tl::CONFIGURE {
                mrs.push(x!(
                    r,
                    r.pick(&[0, BUFFER_VADDR, BUFFER_VADDR + 0x400, 0x10_0200])
                ));
                caps.push(cptr_of(w, r, &[CapType::Frame]));
            }
            (mrs, caps)
        }
        tl::SET_PRIORITY | tl::SET_MC_PRIORITY => (
            std::vec![x!(
                r,
                r.pick(&[0, 1, 50, 100, 150, 199, 200, 201, 255, 256])
            )],
            std::vec![cptr_of(w, r, &[CapType::Tcb])],
        ),
        tl::SET_SCHED_PARAMS => (
            std::vec![x!(r, r.below(256)), x!(r, r.below(256))],
            std::vec![cptr_of(w, r, &[CapType::Tcb])],
        ),
        tl::SET_IPC_BUFFER => (
            std::vec![x!(
                r,
                r.pick(&[0, BUFFER_VADDR, BUFFER_VADDR + 0xC00, 0x123])
            )],
            std::vec![cptr_of(w, r, &[CapType::Frame])],
        ),
        tl::BIND_NOTIFICATION => (
            std::vec![],
            std::vec![cptr_of(w, r, &[CapType::Notification])],
        ),
        tl::SET_TLS_BASE => (std::vec![x!(r, 0x7000_0000)], std::vec![]),
        vl::PDPT_MAP | vl::PAGE_DIRECTORY_MAP | vl::PAGE_TABLE_MAP => (
            std::vec![vaddr(r)],
            std::vec![cptr_of(w, r, &[CapType::Pml4])],
        ),
        vl::FRAME_MAP => (
            std::vec![vaddr(r), x!(r, r.below(4)), x!(r, r.below(32))],
            std::vec![cptr_of(w, r, &[CapType::Pml4])],
        ),
        vl::FRAME_REMAP => (
            std::vec![x!(r, r.below(4)), x!(r, r.below(32))],
            std::vec![],
        ),
        irq::label::GET_ISA => {
            let s = free_slot(w, r);
            (
                std::vec![x!(r, r.below(17)), x!(r, s), x!(r, 8)],
                std::vec![root_cnode()],
            )
        }
        irq::label::GET_IOAPIC => {
            let s = free_slot(w, r);
            (
                std::vec![
                    x!(r, r.below(26)),
                    x!(r, r.below(2)),
                    x!(r, r.below(2)),
                    x!(r, s),
                    x!(r, 8)
                ],
                std::vec![root_cnode()],
            )
        }
        irq::label::GET_MSI => {
            let s = free_slot(w, r);
            (std::vec![x!(r, s), x!(r, 8)], std::vec![root_cnode()])
        }
        irq::label::GET_SINT => {
            let s = free_slot(w, r);
            (
                std::vec![x!(r, r.below(17)), x!(r, s), x!(r, 8)],
                std::vec![root_cnode()],
            )
        }
        irq::label::SET_NOTIFICATION => (
            std::vec![],
            std::vec![cptr_of(w, r, &[CapType::Notification])],
        ),
        ioport::label::ISSUE => {
            let first = r.pick(&[0x2F8, 0x20, 0xA0, 0x3F8, 0x40, 0xFFFF, 0x2F0, 0x80]);
            let last = first + r.pick(&[0, 1, 7, 0x10]);
            let s = free_slot(w, r);
            (
                std::vec![x!(r, first), x!(r, last), x!(r, s), x!(r, 8)],
                std::vec![root_cnode()],
            )
        }
        ioport::label::IN8 | ioport::label::IN16 | ioport::label::IN32 => {
            (std::vec![x!(r, 0x2F8 + r.below(10))], std::vec![])
        }
        ioport::label::OUT8 | ioport::label::OUT16 | ioport::label::OUT32 => {
            (std::vec![x!(r, 0x2F6 + r.below(12)), r.next()], std::vec![])
        }
        hv::POST_MESSAGE => {
            let size = r.pick(&[0, 1, 8, 16, 240, 241]);
            let mut mrs = std::vec![x!(r, r.below(4)), x!(r, 1 + r.below(3)), x!(r, size)];
            for _ in 0..size.div_ceil(8).min(31) {
                mrs.push(r.next());
            }
            (mrs, std::vec![])
        }
        hv::SIGNAL_EVENT => (std::vec![x!(r, r.below(4)), x!(r, r.below(4))], std::vec![]),
        // Ack, Clear, Eom, VpIndex, the Unmaps, GetAddress, Suspend,
        // Resume, Unbind, and labels of no invocation.
        _ => {
            let n = r.below(3);
            ((0..n).map(|_| r.boundary()).collect(), std::vec![])
        }
    }
}

/// The system-call numbers, by the brief's weights.
fn number(w: &World, r: &mut Rng) -> u64 {
    match r.below(100) {
        0..=54 => 1,
        55..=62 => 3,
        63..=70 => 4,
        71..=78 => 8,
        79..=82 => 5,
        83..=86 => 2,
        87..=90 => 6,
        91 | 92 => 7,
        _ => {
            let mut v = std::vec![
                0,
                9,
                10,
                11,
                12,
                13,
                14,
                15,
                19,
                20,
                25,
                31,
                32,
                1 << 63,
                u64::MAX
            ];
            if !w.debug {
                v.extend([16, 17, 18]);
            }
            r.pick(&v)
        }
    }
}

/// The receive slot words: a free root slot mostly.
fn recv_words(w: &World, r: &mut Rng) -> [u64; 3] {
    match r.below(10) {
        0..=6 => [exact(S_SELF), free_slot(w, r), 8],
        7 => [exact(S_CN_A), r.below(16), 8],
        8 => [exact(S_EP), 1, 8],
        _ => [r.boundary(), r.boundary(), r.below(66)],
    }
}

/// A new call by thread `t`.
fn generate(w: &World, r: &mut Rng) -> Call {
    if !w.good.is_empty() && r.chance(1, 4) {
        let mut c = w.good[r.below(w.good.len() as u64) as usize].clone();
        let n = 3 + c.mrs.len() as u64 + 3;
        let i = r.below(n);
        let v = r.boundary();
        match i {
            0 => c.rdi = v,
            1 => c.rsi = MessageInfo::from_word(c.rsi).word() ^ (1 << r.below(64)),
            2 => c.number = r.pick(&[1, 3, 4, 2]),
            i if i < 3 + c.mrs.len() as u64 => c.mrs[(i - 3) as usize] = v,
            i => c.caps[((i - 3 - c.mrs.len() as u64) % 3) as usize] = v,
        }
        return c;
    }
    let number = number(w, r);
    let mut cap = Cap::NULL;
    let target = if r.chance(8, 10) {
        let n = slot_of(w, r, &[]);
        cap = w.cap(rs(n));
        if cap.cap_type() == CapType::CNode || r.chance(8, 10) {
            exact(n)
        } else {
            n << 8
        }
    } else if r.chance(1, 2) {
        exact(free_slot(w, r))
    } else {
        match r.below(4) {
            0 => r.boundary(),
            1 => r.below(256) << 8 | r.below(256),
            2 => r.boundary() << 8,
            _ => r.next(),
        }
    };
    let lbl = match r.below(20) {
        0..=16 => r.pick(labels(cap.cap_type())),
        17 | 18 => r.below(0x90),
        _ => r.next() >> 12,
    };
    let (mrs, extra) = args(w, r, cap, lbl);
    let mut caps = [0; 3];
    for (i, c) in extra.iter().enumerate().take(3) {
        caps[i] = *c;
    }
    let extra_n = if r.chance(9, 10) {
        extra.len() as u64
    } else {
        r.below(4)
    };
    for c in caps.iter_mut().skip(extra.len()) {
        *c = cptr_of(w, r, &[]);
    }
    let len = match r.below(20) {
        0..=16 => mrs.len() as u64,
        17 => (mrs.len() as u64 + r.below(5)).saturating_sub(2),
        18 => 0,
        _ => r.pick(&[120, 121, 127]),
    };
    let rsi = MessageInfo::new(lbl & ((1 << 52) - 1), 0, extra_n, len.min(127)).word();
    let rsi = if r.chance(1, 50) { r.next() } else { rsi };
    let mut mrs = mrs;
    mrs.resize(128, 0);
    Call {
        number,
        rdi: target,
        rsi,
        mrs,
        caps,
        recv: recv_words(w, r),
    }
}

// ---------------------------------------------------------------------------
// One step
// ---------------------------------------------------------------------------

/// The registers past a message that the ABI leaves alone: every one but
/// the message's and `rdi`, `rsi`, `rcx`, `r11`.
fn others(r: &Regs) -> [u64; 7] {
    [r.rax, r.rbx, r.rbp, r.r12, r.r13, r.r14, r.rdx]
}

fn mrs_of(r: &Regs) -> [u64; 4] {
    [r.r10, r.r8, r.r9, r.r15]
}

/// The registers a fault reply may set, by fault: none, the user set's
/// first 18 words, or `rip`, `rsp` and `rflags`.
fn fault_regs_same(f: Fault, a: &Regs, b: &Regs) -> bool {
    let gprs = |r: &Regs| {
        [
            r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.r8, r.r9, r.r10, r.r11, r.r12,
            r.r13, r.r14, r.r15, r.fs_base, r.gs_base,
        ]
    };
    match f {
        Fault::CapFault { .. } | Fault::VmFault { .. } => {
            gprs(a) == gprs(b) && a.rsp == b.rsp && a.rflags == b.rflags
        }
        Fault::UserException { .. } => gprs(a) == gprs(b),
        Fault::UnknownSyscall { .. } => a.fs_base == b.fs_base && a.gs_base == b.gs_base,
    }
}

/// A kernel's reply in `regs`, as the caller got it: an error code and
/// the detail words that code has, or `NoError` with results.
fn check_reply(regs: &Regs, before: &Regs) -> Result<u64, String> {
    let info = MessageInfo::from_word(regs.rsi);
    let (code, len) = (info.label(), info.length());
    if regs.rdi != 0 {
        return Err(format!("a kernel reply with rdi {:#x}", regs.rdi));
    }
    if info.extra_caps() != 0 || info.caps_unwrapped() != 0 {
        return Err(format!("a kernel reply with caps: {:#x}", regs.rsi));
    }
    let ok_len = match code {
        0 => len <= 20,
        1 | 2 | 10 => len == 1,
        3 | 5 | 7 | 8 | 9 => len == 0,
        4 => len == 2,
        6 => (2..=5).contains(&len),
        _ => false,
    };
    if !ok_len {
        return Err(format!("a kernel reply with code {code} and length {len}"));
    }
    let mut words = [0; 4];
    words.copy_from_slice(&mrs_of(regs));
    if code == 1 && words[0] > 8 {
        return Err(format!("InvalidArgument {}", words[0]));
    }
    if code == 2 && words[0] > 3 {
        return Err(format!("InvalidCapability {}", words[0]));
    }
    if code == 4 && words[0] > words[1] {
        return Err(format!("RangeError {} to {}", words[0], words[1]));
    }
    if code == 6 && (words[0] > 1 || !(1..=4).contains(&words[1])) {
        return Err(format!("FailedLookup {:x?}", words));
    }
    // MR0 to MR3 past the length keep the caller's values.
    let old = mrs_of(before);
    for i in (len as usize).min(4)..4 {
        if words[i] != old[i] {
            return Err(format!("MR{i} changed past the reply's length {len}"));
        }
    }
    if others(regs) != others(before) {
        return Err(format!(
            "a kernel reply changed rax, rbx, rbp, r12 to r14 or rdx: {:x?} to {:x?}",
            others(before),
            others(regs)
        ));
    }
    Ok(code)
}

impl World {
    fn buffer_addr(&self, t: TcbRef, w: usize) -> Option<u64> {
        tcb::buffer_word(&self.k, t, w, true)
    }

    /// Writes `c`'s buffer words into `t`'s IPC buffer, if it has a
    /// writable one.
    fn write_buffer(&mut self, t: TcbRef, c: &Call) {
        if self.buffer_addr(t, 0).is_none() {
            return;
        }
        for (i, &v) in c.mrs.iter().enumerate().take(ipc::MSG_MAX_LENGTH).skip(4) {
            let a = self.buffer_addr(t, word::MSG + i).unwrap();
            self.k.0.mem.write(a, v);
        }
        for (i, &v) in c.caps.iter().enumerate() {
            let a = self.buffer_addr(t, word::CAPS_OR_BADGES + i).unwrap();
            self.k.0.mem.write(a, v);
        }
        for (i, w) in [
            word::RECEIVE_CNODE,
            word::RECEIVE_INDEX,
            word::RECEIVE_DEPTH,
        ]
        .into_iter()
        .enumerate()
        {
            let a = self.buffer_addr(t, w).unwrap();
            self.k.0.mem.write(a, c.recv[i]);
        }
    }

    /// The runnable threads.
    fn runnable(&self) -> Vec<TcbRef> {
        live(self)
            .threads
            .into_iter()
            .filter(|&t| self.k.state(t).is_runnable())
            .collect()
    }

    /// Makes `t` current, as the scheduler would.
    fn run(&mut self, t: TcbRef) {
        let cur = self.k.scheduler().current();
        if cur == Some(t) {
            return;
        }
        if let Some(c) = cur
            && self.k.state(c).is_runnable()
        {
            sched::append(&mut self.k, c);
        }
        sched::dequeue(&mut self.k, t);
        self.k.scheduler_mut().set_current(Some(t));
        tcb::activate(&mut self.k, t);
    }

    fn exit(&mut self) {
        let next = sched::schedule(&mut self.k);
        if let Some(n) = next {
            tcb::activate(&mut self.k, n);
        }
    }

    /// Takes every pending interrupt, as the kernel does on its way out.
    fn interrupts(&mut self) {
        while let Some(v) = self.k.0.dev.take() {
            if let Some(i) = irq::irq_of_vector(v) {
                irq::deliver(&mut self.k, i);
            }
            self.k.0.dev.eoi(v);
        }
    }

    /// One step. Returns an error for a broken check.
    fn step(&mut self, r: &mut Rng) -> Result<(), String> {
        self.clear_logs();
        // A line pulses now and then, a level one may stay up.
        if r.chance(1, 20) {
            let gsi = r.pick(&[1u32, 3, 4, 5, 6, 7, 9, 10, 11, 12, 16, 20]);
            self.k.0.dev.set_line(gsi, true);
            if r.chance(3, 4) {
                self.k.0.dev.set_line(gsi, false);
            }
        }
        if r.chance(1, 50) {
            self.k.0.dev.raise_sint(r.below(16) as u8);
        }
        // A preempted call runs again first, with its own registers.
        if let Some((t, regs)) = self.restart.take()
            && self.k.state(t) == ThreadState::Restart
        {
            self.run(t);
            let now = self.k.regs(t);
            if (now.rdx, now.rdi, now.rsi, mrs_of(&now))
                != (regs.rdx, regs.rdi, regs.rsi, mrs_of(&regs))
            {
                return Err(format!(
                    "a preempted call restarts with {now:x?}, not {regs:x?}"
                ));
            }
            return self.enter(t, None, r);
        }
        let runnable = self.runnable();
        if runnable.is_empty() {
            // Every thread stopped: W resumes one, as its watchdog would,
            // through a TCB capability; with none left the world is done.
            trace(|| String::from("idle: resume a thread"));
            let tcbs: Vec<SlotAddr> = live(self)
                .slots
                .into_iter()
                .filter(|&s| self.cap(s).cap_type() == CapType::Tcb)
                .collect();
            if tcbs.is_empty() {
                self.dead = true;
                return Ok(());
            }
            let s = r.pick(&tcbs);
            let msg = Message {
                label: tcb::label::RESUME,
                mrs: &[],
                extra_caps: &[],
            };
            invoke::invoke(&mut self.k, s, &msg).map_err(|e| format!("Resume: {e:?}"))?;
            self.exit();
            return Ok(());
        }
        // The current thread, or another at the top priority as a timer
        // tick would choose: never one below a runnable thread.
        let top = runnable.iter().map(|&u| self.k.priority(u)).max().unwrap();
        let tops: Vec<TcbRef> = runnable
            .into_iter()
            .filter(|&u| self.k.priority(u) == top)
            .collect();
        let t = match self.k.scheduler().current() {
            Some(c) if tops.contains(&c) && r.chance(1, 2) => c,
            _ => r.pick(&tops),
        };
        self.run(t);
        if r.chance(3, 100) {
            let vector = r.pick(&[0u8, 1, 3, 6, 10, 11, 12, 13, 14, 16, 19]);
            let mut regs = self.k.regs(t);
            regs.fault_ip = regs.next_ip;
            regs.error = r.below(32);
            regs.set_exit(Exit::Iret);
            self.k.set_regs(t, &regs);
            trace(|| format!("{t:x?}: exception {vector}"));
            syscall::handle_exception(&mut self.k, vector, r.below(32), r.boundary());
            self.exit();
            return Ok(());
        }
        let c = generate(self, r);
        trace(|| {
            format!(
                "{t:x?}: {} {:#x} {:#x} {:x?} {:x?}",
                c.number,
                c.rdi,
                c.rsi,
                &c.mrs[..6],
                c.caps
            )
        });
        self.enter(t, Some(c), r)
    }

    /// Thread `t`, current, makes call `c`, or with `None` runs its
    /// `syscall` again.
    fn enter(&mut self, t: TcbRef, c: Option<Call>, r: &mut Rng) -> Result<(), String> {
        let mut regs = self.k.regs(t);
        if let Some(c) = &c {
            self.write_buffer(t, c);
            regs.rdx = c.number;
            regs.rdi = c.rdi;
            regs.rsi = c.rsi;
            for (i, &v) in c.mrs.iter().enumerate().take(4) {
                regs.set_message_register(i, v);
            }
            regs.rax = r.next();
            regs.rbx = r.next();
            regs.rbp = r.next();
            regs.r12 = r.next();
            regs.r13 = r.next();
            regs.r14 = r.next();
            if r.chance(1, 100) {
                regs.rsp = r.boundary();
            }
            if r.chance(1, 100) {
                regs.rflags |= r.pick(&[1 << 8, 1 << 18, 1 << 10, 1 << 14]);
            }
        }
        regs.fault_ip = regs.next_ip;
        regs.next_ip += 2;
        regs.rcx = regs.next_ip;
        regs.r11 = regs.rflags;
        regs.error = 0;
        regs.set_exit(Exit::Sysret);
        self.k.set_regs(t, &regs);
        // What a fault reply may touch: the threads waiting for one.
        let waiting: Vec<(TcbRef, Fault, Regs)> = live(self)
            .threads
            .into_iter()
            .filter(|&u| self.k.state(u) == ThreadState::BlockedOnReply)
            .filter_map(|u| self.k.fault(u).map(|f| (u, f, self.k.regs(u))))
            .collect();
        let target = syscall_target(self, t, &regs);
        if r.chance(1, 8) {
            self.k.0.preempt_in = Some(r.below(6));
        }
        let out = syscall::handle_syscall(&mut self.k, self.debug);
        self.k.0.preempt_in = None;
        let after = self.k.regs(t);
        let running = self.k.state(t) == ThreadState::Running;
        let number = regs.rdx;
        if !self.debug && (16..=18).contains(&number) {
            let f = self.k.fault(t);
            if !matches!(out, Outcome::Done | Outcome::Stopped(_))
                || (f.is_some() && f != Some(Fault::UnknownSyscall { number }))
            {
                return Err(format!("{number} on a release kernel: {out:?}"));
            }
        }
        match out {
            Outcome::Preempted => {
                if self.k.state(t) == ThreadState::Restart {
                    self.restart = Some((t, regs));
                }
                self.interrupts();
            }
            Outcome::Debug(_) if !self.debug => {
                return Err(String::from("a debug call without debug"));
            }
            _ => {}
        }
        // After a kernel's reply to a Call.
        let kernel_object = target.is_some_and(|c| {
            !matches!(
                c.cap_type(),
                CapType::Endpoint | CapType::Notification | CapType::Reply | CapType::Null
            )
        });
        if number == 1 && running && kernel_object && out == Outcome::Done {
            let code = check_reply(&after, &regs)
                .map_err(|e| format!("{e}, after {:#x} on {target:x?}", regs.rsi))?;
            let ty = target.unwrap().cap_type();
            let lbl = MessageInfo::from_word(regs.rsi).label();
            trace(|| format!("  -> {ty:?} {lbl:#x}: code {code} {:x?}", mrs_of(&after)));
            *self.outcomes.entry((ty, lbl, code)).or_default() += 1;
            if code == 0
                && let Some(c) = c
            {
                if self.good.len() == 64 {
                    self.good.remove(0);
                }
                self.good.push(c);
            }
        }
        if matches!(number, 3 | 4 | 6)
            && running
            && out == Outcome::Done
            && self.k.fault(t).is_none()
        {
            let same =
                (after.rdi, after.rsi, mrs_of(&after)) == (regs.rdi, regs.rsi, mrs_of(&regs));
            // A Send that delivered to a thread can make `t` lose the CPU
            // but never its registers; one on a reply capability or a
            // notification neither.
            if !same && !(number == 3 && target.is_some_and(|c| c.cap_type() == CapType::Tcb)) {
                return Err(format!(
                    "a {number} changed its caller's rdi, rsi or MR0 to MR3: {regs:x?} to {after:x?}"
                ));
            }
        }
        // A fault reply sets only its type's registers.
        let replying = matches!(number, 2 | 6)
            || (matches!(number, 1 | 3 | 4)
                && target.is_some_and(|c| c.cap_type() == CapType::Reply));
        if replying {
            for (u, f, before) in waiting {
                if u != t
                    && self.k.fault(u).is_none()
                    && !fault_regs_same(f, &before, &self.k.regs(u))
                {
                    return Err(format!(
                        "a reply to {f:?} set registers it may not: {before:x?} to {:x?}",
                        self.k.regs(u)
                    ));
                }
            }
        }
        self.exit();
        Ok(())
    }
}

/// The capability `t`'s `rdi` names, as the dispatch will look it up.
fn syscall_target(w: &World, t: TcbRef, regs: &Regs) -> Option<Cap> {
    let root = w.k.load(t.slot(TCB_SLOT_CSPACE)).cap;
    crate::cspace::lookup_cap(&w.k, root, regs.rdi)
        .ok()
        .map(|s| w.k.load(s).cap)
}

// ---------------------------------------------------------------------------
// The runs
// ---------------------------------------------------------------------------

/// Steps in one world before a fresh one, as the ring-3 fuzzer's epochs.
const EPOCH: u64 = 2000;

/// Runs `steps` steps from `seed`, in fresh worlds of at most [`EPOCH`]
/// steps, until that many have run; panics with the seed and step on the
/// first broken check. Returns the outcome counts and how many worlds
/// ended early, their threads all gone.
fn run(seed: u64, steps: u64) -> (BTreeMap<(CapType, u64, u64), u64>, u64) {
    let mut r = Rng(seed);
    let mut outcomes = BTreeMap::new();
    let mut done = 0;
    let mut died = 0;
    for epoch in 0u64.. {
        if done >= steps {
            break;
        }
        let mut w = World::new(!seed.is_multiple_of(3) && !epoch.is_multiple_of(3));
        let mut ran = 0;
        for i in 0..EPOCH.min(steps - done) {
            let step = done + i;
            if let Err(e) = w.step(&mut r).and_then(|()| w.check(step)) {
                panic!("seed {seed}, step {step}: {e}");
            }
            if w.dead {
                // The step that found no thread to resume did nothing.
                died += 1;
                break;
            }
            ran = i + 1;
        }
        assert!(
            ran > 0,
            "seed {seed}: a fresh world at step {done} had no thread"
        );
        done += ran;
        for (k, v) in w.outcomes {
            *outcomes.entry(k).or_default() += v;
        }
    }
    (outcomes, died)
}

/// The default run: three seeds of 6,000 steps, a few seconds. With
/// `REDTEAM_SEEDS=<n>`, `n` seeds of 100,000 steps from seed 1.
#[test]
#[cfg_attr(miri, ignore = "a long random search")]
fn random_system_calls_keep_every_invariant() {
    let seeds: Option<u64> = std::env::var("REDTEAM_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok());
    let (n, steps) = seeds.map_or((3, 6000), |n| (n, 100_000));
    let mut all = BTreeMap::new();
    let mut died = 0;
    for seed in 1..=n {
        let (outcomes, d) = run(seed, steps);
        died += d;
        for (k, v) in outcomes {
            *all.entry(k).or_default() += v;
        }
    }
    let mut by_type: BTreeMap<(CapType, u64), u64> = BTreeMap::new();
    for ((t, _, c), v) in &all {
        *by_type.entry((*t, *c)).or_default() += v;
    }
    let table: String = by_type
        .iter()
        .map(|((t, c), v)| format!("  {t:?} code {c}: {v}\n"))
        .collect();
    let total: u64 = all.values().sum();
    let ok: u64 = all
        .iter()
        .filter(|((_, _, c), _)| *c == 0)
        .map(|(_, v)| v)
        .sum();
    std::println!(
        "{n} seeds of {steps} steps ({died} worlds ended early, their threads gone): {total} kernel replies, {ok} NoError\n{table}"
    );
    // Every object type of the starting set reached NoError, and a fifth
    // of the kernel's replies were NoError.
    assert!(ok * 5 >= total, "only {ok} of {total} replies were NoError");
    for ty in [
        CapType::Untyped,
        CapType::CNode,
        CapType::Tcb,
        CapType::Frame,
        CapType::PageTable,
        CapType::PageDirectory,
        CapType::Pdpt,
        CapType::IrqControl,
        CapType::IrqHandler,
        CapType::IoPortControl,
        CapType::IoPort,
        CapType::Hypervisor,
    ] {
        let ok: u64 = all
            .iter()
            .filter(|((t, _, c), _)| *t == ty && *c == 0)
            .map(|(_, v)| v)
            .sum();
        assert!(ok > 0, "no {ty:?} invocation reached NoError");
    }
}

/// A short run under Miri: the world's set-up and a few hundred steps,
/// with every check.
#[test]
fn a_short_random_run_under_miri() {
    let steps = if cfg!(miri) { 6 } else { 400 };
    let mut r = Rng(7);
    let mut w = World::new(true);
    for step in 0..steps {
        if let Err(e) = w.step(&mut r).and_then(|()| w.check(step)) {
            panic!("step {step}: {e}");
        }
    }
}

// Brief 2's revoke and delete races, on this world.
mod races;
