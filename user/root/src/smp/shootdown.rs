//! `test=smp-shootdown`: M11's done-when, "an unmap on one core makes a
//! thread reading that page on another core fault"; `docs/design.md`,
//! "Translations": once an unmap, a remap or a table's removal returns,
//! no core holds the removed translation.
//!
//! Reader R, pinned to core 1 in the root task's own VSpace, reads one
//! word of a page in a loop, without a system call, so its TLB keeps the
//! translation unless the kernel's shootdown drops it. After each read it
//! records what it found, by the read's number, and then publishes how
//! many reads it has made. Each frame the test maps at the page holds
//! [`value`]`(round)` while it is mapped there, which the root task writes
//! through a mapping of its own of the same frame; once an unmap of a frame
//! has returned, the root task writes [`poison`]`(round)` into it, which
//! no read may ever find. R's faults go to endpoint E.
//!
//! 1. **Unmap.** `Frame_Unmap` of frame A while R reads it. Once it
//!    returns, the root task reads R's count; at most the read under way
//!    then may finish, so R's fault, a `VMFault` at the page, must reach E
//!    with R's count at most one more ([`unmapped`]), and R must never
//!    have found the poison. The root task then maps frame B there and
//!    replies, which restarts R's read: R must find B's value.
//! 2. **Remap to a different frame**, [`ROUNDS`] times: `Frame_Unmap` of
//!    the frame mapped there, the poison into it, then `Frame_Map` of the
//!    other frame, which holds the round's new value. R may fault between
//!    the two (the root task answers such a fault once the new frame is
//!    mapped), and must then find the new frame's value: no read started
//!    after the unmap returned may find the old frame's ([`remapped`]),
//!    and none the poison.
//! 3. **`PageTable_Unmap`** (a CR3 reload rather than an `invlpg`): R
//!    reads a page under a page table of its own; the root task unmaps the
//!    table, and R must fault there as in 1.
//!
//! Every wait has a deadline, so a stale translation that lets R read on
//! for ever fails the test with R's count rather than hanging it.

use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use core::sync::atomic::{AtomicU32, AtomicU64};

use libsys::bootinfo::{CAP_INIT_TCB, CAP_INIT_VSPACE};
use libsys::cpu::apic_id;
use libsys::fault_label::VM_FAULT;
use libsys::invoke::{Slot, cnode_copy, tcb_resume, tcb_set_priority, tcb_suspend};
use libsys::vspace::{self, READ_WRITE, Table, WRITE_BACK};
use libsys::{
    BootInfo, CPtr, Ipc, Message, ObjectAlloc, ObjectType, Rights, nb_recv, println, reply,
};
use root::check::smp::{Seen, poison, remapped, seen, unmapped, value};

use super::{Machine, pin, require, spin_until};
use crate::fail;
use crate::spawn::{self, STACKS, Thread};

/// The page R reads, under the root task's own page table, which covers
/// the 2 MiB from 0x400000 (as `test=tlb`'s).
const PAGE: u64 = 0x5F_0000;
/// The root task's own mappings of frames A, B and T, under that table.
const ALIAS: [u64; 3] = [0x5E_0000, 0x5E_1000, 0x5E_2000];
/// A page in the next 2 MiB, under a page table the test maps.
const TABLE_PAGE: u64 = 0x60_0000;
/// Phase 2's rounds.
const ROUNDS: u64 = 200;
/// R's priority; it is alone on core 1.
const PRIORITY: u64 = 100;
/// Reads R must make before an unmap, so its TLB holds the translation.
const WARM_READS: u64 = 1000;
/// How long each wait may take.
const WAIT_MS: u64 = 5_000;
/// The page-fault error code's user bit: a user read of a page not
/// present.
const PF_USER: u64 = 1 << 2;
const PF_LOW_BITS: u64 = 0x1F;

/// The page R reads now: [`PAGE`] or [`TABLE_PAGE`].
static TARGET: AtomicU64 = AtomicU64::new(PAGE);
/// Reads R has made.
static READS: AtomicU64 = AtomicU64::new(0);
/// The word R's last read found.
static LAST: AtomicU64 = AtomicU64::new(0);
/// By round modulo 4, the number of the last read that found that round's
/// value.
static LAST_OF: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// The first read that found poison or anything but a value, and what it
/// found (number plus one; 0 for none).
static BAD_READ: AtomicU64 = AtomicU64::new(0);
static BAD_WORD: AtomicU64 = AtomicU64::new(0);
/// R's processor, plus one.
static APIC: AtomicU32 = AtomicU32::new(0);

/// The root task's side: the endpoint, R's TCB and the frames.
struct Test {
    m: Machine,
    ipc: Ipc,
    ep: CPtr,
    /// Frames A and B, each mapped at most at [`PAGE`].
    frames: [CPtr; 2],
    /// Faults R took in phase 2.
    faults: u64,
}

pub fn run(bi: &BootInfo) -> ! {
    let m = require(bi, "smp-shootdown");
    let ipc = Ipc::root();
    let mapped = bi.user_image_start..bi.user_image_end + 0x3000;
    for page in [PAGE, ALIAS[0], ALIAS[1], ALIAS[2]] {
        if mapped.contains(&page) || page >> 21 != bi.user_image_start >> 21 {
            fail!("smp-shootdown: {page:#x} is not a free page under the root task's page table");
        }
    }
    if TABLE_PAGE >> 21 == (bi.user_image_end + 0x2fff) >> 21 {
        fail!("smp-shootdown: {TABLE_PAGE:#x} lies under the root task's page table");
    }
    let mut objects = ObjectAlloc::new(bi);
    let mut retype = |ty, n, what| {
        objects
            .retype(ipc, ty, 0, n)
            .unwrap_or_else(|e| fail!("smp-shootdown: retyping {what}: {e}"))
    };
    let ep = retype(ObjectType::Endpoint, 1, "the endpoint");
    let tcb = retype(ObjectType::Tcb, 1, "R's TCB");
    let frames = retype(ObjectType::Frame4K, 3, "frames A, B and T");
    let table = retype(ObjectType::PageTable, 1, "the page table");
    let copies = objects
        .slots
        .alloc(3)
        .unwrap_or_else(|| fail!("smp-shootdown: no free slots"));
    // A frame capability maps once: the root task's own mappings are of
    // copies.
    for i in 0..3 {
        cnode_copy(
            ipc,
            Slot::root_cnode(copies + i),
            Slot::root_cnode(frames + i),
            Rights::ALL,
        )
        .and_then(|()| {
            vspace::frame_map(
                ipc,
                copies + i,
                ALIAS[i as usize],
                READ_WRITE,
                WRITE_BACK,
                CAP_INIT_VSPACE,
            )
        })
        .unwrap_or_else(|e| fail!("smp-shootdown: the root task's mapping of frame {i}: {e}"));
    }
    let mut t = Test {
        m,
        ipc,
        ep,
        frames: [frames, frames + 1],
        faults: 0,
    };
    write(ALIAS[0], value(0));
    t.map(0, "frame A");
    let r = Thread {
        tcb,
        fault_ep: ep,
        stack: STACKS[0],
        entry: reader,
        args: [0; 4],
    };
    spawn::prepare(ipc, &r)
        .and_then(|()| tcb_set_priority(ipc, tcb, CAP_INIT_TCB, PRIORITY))
        .unwrap_or_else(|e| fail!("smp-shootdown: setting up R: {e}"));
    pin(tcb, 1, "R");
    tcb_resume(tcb).unwrap_or_else(|e| fail!("smp-shootdown: starting R: {e}"));
    t.wait_reads(WARM_READS, "R's first reads");
    let r_apic = APIC.load(Acquire).wrapping_sub(1);
    if r_apic == m.root_apic {
        fail!("smp-shootdown: R runs on processor {r_apic}, the root task's: not on another core");
    }
    println!(
        "smp-shootdown: R, pinned to core 1 (processor {r_apic}), reads page {PAGE:#x} in a loop; frame A is mapped there"
    );

    // 1. Unmap: R faults.
    vspace::frame_unmap(t.frames[0]).unwrap_or_else(|e| fail!("smp-shootdown: Frame_Unmap: {e}"));
    let snapshot = READS.load(Acquire);
    write(ALIAS[0], poison(1));
    let reads = t.fault(PAGE, "the unmap");
    if !unmapped(snapshot, reads) {
        fail!(
            "smp-shootdown: R made {reads} reads by its fault, but {snapshot} once Frame_Unmap returned: a read after it went through a stale translation"
        );
    }
    t.check_reads("the unmap");
    println!(
        "smp-shootdown: ok   Frame_Unmap: R's next read faulted at {PAGE:#x} ({snapshot} reads when the unmap returned, {reads} at the fault)"
    );
    write(ALIAS[1], value(1));
    t.map(1, "frame B");
    reply(&Message::EMPTY);
    t.wait_value(1);
    println!(
        "smp-shootdown: ok   Frame_Map of frame B and the fault's reply: R's read restarted and found B's value"
    );

    // 2. Remaps to the other frame.
    let mut cur = 1;
    for round in 2..2 + ROUNDS {
        let other = 1 - cur;
        write(ALIAS[other], value(round));
        vspace::frame_unmap(t.frames[cur])
            .unwrap_or_else(|e| fail!("smp-shootdown: round {round}: Frame_Unmap: {e}"));
        let snapshot = READS.load(Acquire);
        write(ALIAS[cur], poison(round));
        t.map(other, "the other frame");
        t.wait_value(round);
        let last_old = LAST_OF[((round - 1) % 4) as usize].load(Acquire);
        if !remapped(snapshot, last_old) {
            fail!(
                "smp-shootdown: round {round}: R's read {last_old} found the old frame's value, but the unmap returned at {snapshot} reads: a stale translation"
            );
        }
        t.check_reads("a remap");
        cur = other;
    }
    println!(
        "smp-shootdown: ok   {ROUNDS} remaps to the other frame: no read after an unmap returned found the old frame, every round R found the new one; R faulted {} times between an unmap and its map",
        t.faults
    );

    // 3. PageTable_Unmap: a CR3 reload on R's core.
    vspace::map_table(ipc, table, Table::PageTable, TABLE_PAGE, CAP_INIT_VSPACE)
        .unwrap_or_else(|e| fail!("smp-shootdown: PageTable_Map: {e}"));
    let t_frame = frames + 2;
    write(ALIAS[2], value(ROUNDS + 2));
    vspace::frame_map(
        ipc,
        t_frame,
        TABLE_PAGE,
        READ_WRITE,
        WRITE_BACK,
        CAP_INIT_VSPACE,
    )
    .unwrap_or_else(|e| fail!("smp-shootdown: Frame_Map of frame T: {e}"));
    TARGET.store(TABLE_PAGE, Release);
    t.wait_value(ROUNDS + 2);
    let warm = READS.load(Acquire);
    t.wait_reads(warm + WARM_READS, "R's reads under the new page table");
    vspace::unmap_table(table, Table::PageTable)
        .unwrap_or_else(|e| fail!("smp-shootdown: PageTable_Unmap: {e}"));
    let snapshot = READS.load(Acquire);
    write(ALIAS[2], poison(ROUNDS + 2));
    let reads = t.fault(TABLE_PAGE, "PageTable_Unmap");
    if !unmapped(snapshot, reads) {
        fail!(
            "smp-shootdown: R made {reads} reads by its fault, but {snapshot} once PageTable_Unmap returned: a read after it went through a stale translation"
        );
    }
    t.check_reads("PageTable_Unmap");
    println!(
        "smp-shootdown: ok   PageTable_Unmap: R's next read faulted at {TABLE_PAGE:#x} ({snapshot} reads when the unmap returned, {reads} at the fault)"
    );
    tcb_suspend(tcb).unwrap_or_else(|e| fail!("smp-shootdown: suspending R: {e}"));
    println!("TEST PASS");
    libsys::exit(0)
}

impl Test {
    /// `Frame_Map` of frame `i` (0 for A, 1 for B) at [`PAGE`].
    fn map(&self, i: usize, what: &str) {
        vspace::frame_map(
            self.ipc,
            self.frames[i],
            PAGE,
            READ_WRITE,
            WRITE_BACK,
            CAP_INIT_VSPACE,
        )
        .unwrap_or_else(|e| fail!("smp-shootdown: Frame_Map of {what}: {e}"));
    }

    /// Waits until R has made `n` reads.
    fn wait_reads(&self, n: u64, what: &str) {
        if !spin_until(self.m.deadline(WAIT_MS), || READS.load(Acquire) >= n) {
            fail!(
                "smp-shootdown: {what}: R made {} reads in {WAIT_MS} ms, not {n}: R on core 1 does not run",
                READS.load(Acquire)
            );
        }
    }

    /// Waits for R's fault at `page` on E; returns R's count then. Leaves
    /// the fault unanswered.
    fn fault(&self, page: u64, what: &str) -> u64 {
        let deadline = self.m.deadline(WAIT_MS);
        loop {
            let r = nb_recv(self.ep);
            let info = r.msg.info;
            if info.label() == VM_FAULT && info.length() == 4 {
                let [ip, addr, _, fsr] = r.msg.mr;
                if addr != page || fsr & PF_LOW_BITS != PF_USER {
                    fail!(
                        "smp-shootdown: after {what}: R's fault at {addr:#x}, ip {ip:#x}, fsr {fsr:#x}; want a user read of {page:#x}, not present"
                    );
                }
                return READS.load(Acquire);
            }
            if info.label() != 0 || info.length() != 0 {
                fail!(
                    "smp-shootdown: after {what}: label {:#x}, length {}, MR0 to MR3 {:#x?} on E instead of R's VMFault",
                    info.label(),
                    info.length(),
                    r.msg.mr
                );
            }
            if libsys::rdtsc() > deadline {
                fail!(
                    "smp-shootdown: after {what}: no fault from R in {WAIT_MS} ms, and R made {} reads: it reads {page:#x} through a stale translation",
                    READS.load(Acquire)
                );
            }
            core::hint::spin_loop();
        }
    }

    /// Waits until R's last read found `value(round)`, answering any fault
    /// R takes meanwhile, which restarts its read.
    fn wait_value(&mut self, round: u64) {
        let want = value(round);
        let deadline = self.m.deadline(WAIT_MS);
        while LAST.load(Acquire) != want {
            let r = nb_recv(self.ep);
            let info = r.msg.info;
            if info.label() == VM_FAULT && info.length() == 4 {
                let [_, addr, _, fsr] = r.msg.mr;
                if addr != TARGET.load(Relaxed) || fsr & PF_LOW_BITS != PF_USER {
                    fail!(
                        "smp-shootdown: round {round}: R's fault at {addr:#x}, fsr {fsr:#x}, MR0 to MR3 {:#x?}",
                        r.msg.mr
                    );
                }
                self.faults += 1;
                reply(&Message::EMPTY);
            } else if info.label() != 0 || info.length() != 0 {
                fail!(
                    "smp-shootdown: round {round}: label {:#x}, MR0 to MR3 {:#x?} on E",
                    info.label(),
                    r.msg.mr
                );
            }
            if libsys::rdtsc() > deadline {
                fail!(
                    "smp-shootdown: round {round}: R did not find the new frame's {want:#x} in {WAIT_MS} ms; it last found {:#x}, after {} reads",
                    LAST.load(Acquire),
                    READS.load(Acquire)
                );
            }
            core::hint::spin_loop();
        }
    }

    /// Fails the test if R ever found poison or a stray word.
    fn check_reads(&self, what: &str) {
        if let Some(n) = BAD_READ.load(Acquire).checked_sub(1) {
            fail!(
                "smp-shootdown: by {what}: R's read {n} found {:#x}, which no frame held while mapped: a read through a stale translation",
                BAD_WORD.load(Acquire)
            );
        }
    }
}

/// Reads the word at `addr`, which the caller says is mapped readable or
/// faults to E.
fn read(addr: u64) -> u64 {
    // SAFETY: `addr` is a page of the root task's own VSpace that the test
    // maps and unmaps; the read finds the frame mapped there or faults,
    // and the fault goes to E, where the root task maps a frame back
    // before it restarts the read.
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}

/// Writes `value` to the word at `addr`, one of the root task's own
/// mappings of the test's frames.
fn write(addr: u64, value: u64) {
    // SAFETY: `addr` is one of [`ALIAS`], where the root task mapped a
    // copy of a frame that holds nothing but this test's words, read-write.
    unsafe { core::ptr::write_volatile(addr as *mut u64, value) }
}

/// R: reads its page for ever, recording each word by the read's number,
/// then the count.
extern "C" fn reader(_: u64, _: u64, _: u64, _: u64) -> ! {
    APIC.store(apic_id() + 1, Release);
    let mut n = 0u64;
    loop {
        let word = read(TARGET.load(Relaxed));
        match seen(word) {
            Seen::Value(round) => LAST_OF[(round % 4) as usize].store(n, Release),
            Seen::Poison(_) | Seen::Other(_) => {
                if BAD_READ.load(Relaxed) == 0 {
                    BAD_WORD.store(word, Relaxed);
                    BAD_READ.store(n + 1, Release);
                }
            }
        }
        LAST.store(word, Release);
        n += 1;
        READS.store(n, Release);
    }
}
