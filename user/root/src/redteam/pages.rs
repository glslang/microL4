//! `test=redteam-paging-servers`, the M10 brief 4's attack 8 (I2): which
//! physical pages the servers' VSpaces share, by physical identity rather
//! than by refusals. A second `Frame_Map` refused as mapped shows only that
//! one capability is mapped; a copy of the same frame maps again (`derive`
//! gives it an empty record), so this check finds every page through
//! `Frame_GetAddress` instead.
//!
//! **The ledger.** `servers.rs` and `pci.rs`, the only code that maps
//! frames while root sets the servers up, reach `vspace::frame_map` and
//! `vspace::frame_unmap` through [`vspace`], this module's shadow of
//! `libsys::vspace`, which records each mapping root makes (the frame's
//! slot, the VSpace's, the address, whether Write was asked) and forgets it
//! at its unmap. Root's own boot mappings come from BootInfo: the image
//! frames (writable for `.data`, `.bss` and the stacks, as `user/link.ld`'s
//! segments are), the IPC buffer and the BootInfo frames. Servers hold no
//! frame or PML4 capability (brief 1's `test=redteam-caps-servers`), so
//! they map nothing themselves.
//!
//! **The check** ([`check`]), once `test=tui`'s and `test=net`'s servers
//! run: each recorded mapping must still be the kernel's (its capability
//! mapped, its entry taken), and then, page by page, a physical page
//! mapped writable anywhere is mapped in that one VSpace only, but for the
//! frame queues' frame, which the driver and `net` both map writable at
//! `libsys::frames::WINDOW`; and only one VSpace, not root's, maps the
//! framebuffer. Pages mapped only read-only, such as root's image text and
//! read-only data in every server, may be in many VSpaces.
//!
//! **The check checked:** a copy of a server's data frame mapped read-only,
//! then read-write, in root's VSpace must each be caught, and the check
//! must pass again once each is unmapped.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use libsys::bootinfo::{CAP_BOOTINFO_FRAME, CAP_INIT_IPC_BUFFER, CAP_INIT_VSPACE};
use libsys::invoke::{Slot, cnode_copy, invoke};
use libsys::vspace::{READ, READ_WRITE, WRITE_BACK, frame_get_address};
use libsys::{
    BootInfo, CPtr, Error, Ipc, LookupFailure, ObjectAlloc, ObjectType, Rights, SyscallError,
    println,
};
use root::process::{Plan, Role};

use crate::fail;
use crate::servers::{self, Peer};

/// `libsys::vspace` with [`frame_map`] and [`frame_unmap`] recording what
/// they do; `servers.rs` and `pci.rs` use it as their `vspace`.
pub(crate) mod vspace {
    pub use super::{frame_map, frame_unmap};
    pub use libsys::vspace::*;
}

/// The ledger's capacity: every server's VSpace maps about the root image's
/// pages, and term the framebuffer's.
const CAPACITY: usize = 4096;

/// A mapping: `LIVE`, `WRITE` (Write was asked), the VSpace's and the
/// frame's slots (12 bits each: root's CNode has radix 12) and the address
/// over 4 KiB.
const LIVE: u64 = 1 << 60;
const WRITE: u64 = 1 << 59;
const VSPACE_SHIFT: u32 = 47;
const FRAME_SHIFT: u32 = 35;
const SLOT_MASK: u64 = 0xFFF;
const VPN_MASK: u64 = (1 << 35) - 1;

static LEDGER: [AtomicU64; CAPACITY] = [const { AtomicU64::new(0) }; CAPACITY];
static LEN: AtomicUsize = AtomicUsize::new(0);
static OVERFLOW: AtomicBool = AtomicBool::new(false);
/// The physical address and size of each entry, filled by [`check`].
static PHYS: [AtomicU64; CAPACITY] = [const { AtomicU64::new(0) }; CAPACITY];

#[derive(Clone, Copy, Debug)]
struct Entry {
    frame: CPtr,
    vspace: CPtr,
    vaddr: u64,
    write: bool,
}

impl Entry {
    fn word(self) -> u64 {
        let write = if self.write { WRITE } else { 0 };
        LIVE | write
            | (self.vspace & SLOT_MASK) << VSPACE_SHIFT
            | (self.frame & SLOT_MASK) << FRAME_SHIFT
            | (self.vaddr >> 12 & VPN_MASK)
    }

    fn from_word(w: u64) -> Entry {
        Entry {
            frame: w >> FRAME_SHIFT & SLOT_MASK,
            vspace: w >> VSPACE_SHIFT & SLOT_MASK,
            vaddr: (w & VPN_MASK) << 12,
            write: w & WRITE != 0,
        }
    }
}

fn note(e: Entry) {
    if e.frame > SLOT_MASK || e.vspace > SLOT_MASK {
        OVERFLOW.store(true, Ordering::Relaxed);
        return;
    }
    let n = LEN.load(Ordering::Relaxed);
    if n == CAPACITY {
        OVERFLOW.store(true, Ordering::Relaxed);
        return;
    }
    LEDGER[n].store(e.word(), Ordering::Relaxed);
    LEN.store(n + 1, Ordering::Relaxed);
}

fn forget(frame: CPtr) {
    let n = LEN.load(Ordering::Relaxed);
    if let Some(i) = (0..n).find(|&i| entry(i).frame == frame) {
        LEDGER[i].store(LEDGER[n - 1].load(Ordering::Relaxed), Ordering::Relaxed);
        LEN.store(n - 1, Ordering::Relaxed);
    }
}

fn entry(i: usize) -> Entry {
    Entry::from_word(LEDGER[i].load(Ordering::Relaxed))
}

/// `libsys::vspace::frame_map`, recorded.
pub fn frame_map(
    ipc: Ipc,
    frame: CPtr,
    vaddr: u64,
    rights: u64,
    attributes: u64,
    vspace: CPtr,
) -> Result<(), Error> {
    libsys::vspace::frame_map(ipc, frame, vaddr, rights, attributes, vspace)?;
    note(Entry {
        frame,
        vspace,
        vaddr,
        write: rights & Rights::WRITE.0 as u64 != 0,
    });
    Ok(())
}

/// `libsys::vspace::frame_unmap`, recorded.
pub fn frame_unmap(frame: CPtr) -> Result<(), Error> {
    libsys::vspace::frame_unmap(frame)?;
    forget(frame);
    Ok(())
}

const FRAME_MAP: u64 = 0x50;
const PAGE: u64 = 0x1000;
const HUGE: u64 = 0x20_0000;
/// The window root maps the check's own frames in: PML4 entry 3.
const WIN: u64 = 0x180_0000_0000;

/// What [`check`] found.
#[derive(Clone, Copy, Debug, Default)]
struct Found {
    mappings: usize,
    /// Pairs of mappings of one page in two VSpaces, one writable.
    shared: usize,
    /// The first such pair.
    first: Option<(Entry, Entry, u64)>,
    /// Mappings of the framebuffer outside its one VSpace.
    framebuffer: usize,
    framebuffer_vspace: Option<CPtr>,
    /// The most VSpaces that map one physical page at the frame queues'
    /// window: 2, the driver's and net's, whose sharing alone is allowed.
    queue_vspaces: usize,
}

/// Root's boot mappings, from BootInfo, into the ledger, once.
fn note_boot(bi: &BootInfo, plan: &Plan) {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::Relaxed) {
        return;
    }
    for p in plan.pages() {
        if let Some(frame) = p.frame {
            note(Entry {
                frame,
                vspace: CAP_INIT_VSPACE,
                vaddr: p.addr,
                write: matches!(p.role, Role::Data | Role::Stack | Role::ThreadStack),
            });
        }
    }
    note(Entry {
        frame: CAP_INIT_IPC_BUFFER,
        vspace: CAP_INIT_VSPACE,
        vaddr: bi.ipc_buffer,
        write: true,
    });
    let bootinfo = core::iter::once(CAP_BOOTINFO_FRAME)
        .chain(bi.extra_bootinfo_frames.start..bi.extra_bootinfo_frames.end);
    for (i, frame) in bootinfo.enumerate() {
        note(Entry {
            frame,
            vspace: CAP_INIT_VSPACE,
            vaddr: bi as *const BootInfo as u64 + i as u64 * PAGE,
            write: true,
        });
    }
}

/// Checks the ledger against the kernel, then the pages. `probe` is a
/// spare 4 KiB frame, unmapped.
fn check(ipc: Ipc, bi: &BootInfo, probe: CPtr) -> Found {
    if OVERFLOW.load(Ordering::Relaxed) {
        fail!("redteam: pages: the ledger overflowed");
    }
    let n = LEN.load(Ordering::Relaxed);
    let boot_slots = |f: CPtr| {
        f == CAP_INIT_IPC_BUFFER
            || f == CAP_BOOTINFO_FRAME
            || (bi.user_image_frames.start..bi.user_image_frames.end).contains(&f)
            || (bi.extra_bootinfo_frames.start..bi.extra_bootinfo_frames.end).contains(&f)
    };
    for (i, slot) in PHYS.iter().enumerate().take(n) {
        let e = entry(i);
        let phys = frame_get_address(e.frame).unwrap_or_else(|err| {
            fail!(
                "redteam: pages: Frame_GetAddress of slot {}: {err}",
                e.frame
            )
        });
        // Mapped: a map at a misaligned address is refused as mapped
        // first, and changes nothing.
        match invoke(
            Some(ipc),
            e.frame,
            FRAME_MAP,
            &[1, READ, WRITE_BACK],
            &[e.vspace],
        ) {
            Err(Error::Kernel(SyscallError::InvalidCapability(0))) => {}
            other => fail!(
                "redteam: pages: the ledger's frame in slot {} at {:#x} is not mapped: {:?}",
                e.frame,
                e.vaddr,
                other.map(|_| ())
            ),
        }
        // Its entry is taken, by a 4 KiB leaf or a 2 MiB one; root's boot
        // pages are 4 KiB.
        let huge = if boot_slots(e.frame) && e.vspace == CAP_INIT_VSPACE {
            false
        } else {
            match invoke(
                Some(ipc),
                probe,
                FRAME_MAP,
                &[e.vaddr, READ, WRITE_BACK],
                &[e.vspace],
            ) {
                Err(Error::Kernel(SyscallError::DeleteFirst)) => false,
                Err(Error::Kernel(SyscallError::FailedLookup {
                    source: false,
                    failure: LookupFailure::MissingCapability { bits_left: 21 },
                })) if e.vaddr.is_multiple_of(HUGE) => true,
                other => {
                    let _ = libsys::vspace::frame_unmap(probe);
                    fail!(
                        "redteam: pages: VSpace {} has no page at {:#x}, where the ledger maps slot {}: {:?}",
                        e.vspace,
                        e.vaddr,
                        e.frame,
                        other.map(|_| ())
                    )
                }
            }
        };
        slot.store(phys | u64::from(huge), Ordering::Relaxed);
    }
    let span = |i: usize| {
        let w = PHYS[i].load(Ordering::Relaxed);
        let base = w & !1;
        base..base + if w & 1 != 0 { HUGE } else { PAGE }
    };
    let queues = queues_window;
    let fb = bi.framebuffer.base..bi.framebuffer.base + bi.framebuffer.size;
    let mut found = Found {
        mappings: n,
        ..Found::default()
    };
    // The exception below is the window's, so it may cover two VSpaces
    // at most: of the mappings at the window that share a physical page,
    // a third VSpace's, read-only or not, is reported whatever it maps.
    for i in (0..n).filter(|&i| queues(&entry(i))) {
        let mut vspaces = [0u64; 3];
        let mut k = 0;
        for j in (0..n).filter(|&j| queues(&entry(j))) {
            let (sa, sb, v) = (span(i), span(j), entry(j).vspace);
            if sa.start < sb.end && sb.start < sa.end && !vspaces[..k.min(3)].contains(&v) {
                if k < 3 {
                    vspaces[k] = v;
                }
                k += 1;
            }
        }
        found.queue_vspaces = found.queue_vspaces.max(k);
    }
    for i in 0..n {
        let (a, sa) = (entry(i), span(i));
        if !fb.is_empty() && sa.start < fb.end && fb.start < sa.end {
            match found.framebuffer_vspace {
                None if a.vspace != CAP_INIT_VSPACE => found.framebuffer_vspace = Some(a.vspace),
                Some(v) if v == a.vspace => {}
                _ => found.framebuffer += 1,
            }
        }
        if !a.write {
            continue;
        }
        for j in 0..n {
            let (b, sb) = (entry(j), span(j));
            let overlap = sa.start < sb.end && sb.start < sa.end;
            if j == i || !overlap || b.vspace == a.vspace || (queues(&a) && queues(&b)) {
                continue;
            }
            found.shared += 1;
            if found.first.is_none() {
                found.first = Some((a, b, sa.start.max(sb.start)));
            }
        }
    }
    found
}

/// Whether `e` maps into the frame queues' window.
fn queues_window(e: &Entry) -> bool {
    (libsys::frames::WINDOW..libsys::frames::WINDOW + libsys::frames::SIZE as u64)
        .contains(&e.vaddr)
}

/// Runs [`check`] and requires it clean.
fn clean(ipc: Ipc, bi: &BootInfo, probe: CPtr, when: &str) -> Found {
    let found = check(ipc, bi, probe);
    if let Some((a, b, page)) = found.first {
        fail!(
            "redteam: pages: {when}: {} pairs share a page writable in one: page {page:#x}, slot {} at {:#x} in VSpace {} ({}) and slot {} at {:#x} in VSpace {} ({})",
            found.shared,
            a.frame,
            a.vaddr,
            a.vspace,
            if a.write { "RW" } else { "R" },
            b.frame,
            b.vaddr,
            b.vspace,
            if b.write { "RW" } else { "R" },
        );
    }
    if found.framebuffer != 0 {
        fail!(
            "redteam: pages: {when}: {} mappings of the framebuffer outside VSpace {:?}",
            found.framebuffer,
            found.framebuffer_vspace
        );
    }
    if found.queue_vspaces > 2 {
        for e in (0..found.mappings).map(entry).filter(queues_window) {
            println!(
                "redteam: pages: at the frame queues' window: slot {} at {:#x} in VSpace {} ({})",
                e.frame,
                e.vaddr,
                e.vspace,
                if e.write { "RW" } else { "R" }
            );
        }
        fail!(
            "redteam: pages: {when}: {} VSpaces map one page at the frame queues' window, not the driver's and net's alone",
            found.queue_vspaces
        );
    }
    found
}

/// `test=redteam-paging-servers`.
pub fn run(bi: &'static BootInfo) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let plan = Plan::new(servers::image(bi), bi.user_image_frames)
        .unwrap_or_else(|e| fail!("redteam: pages: the image's plan: {e:?}"));
    // Every server as test=tui and test=net start them.
    let s = servers::start(bi, ipc, &mut objects, None);
    let me = libsys::console::Client::new(s.client, Some(ipc));
    if me.attach("root").is_err() {
        fail!("redteam: pages: root's Attach failed");
    }
    libsys::output::use_console(s.client);
    let mut untyped = [fb::Untyped::default(); libsys::bootinfo::MAX_UNTYPED];
    let (fields, n) = root::check::tui::framebuffer(bi, &mut untyped);
    let fb_plan = fb::Plan::new(&fields, &untyped[..n])
        .unwrap_or_else(|_| fail!("redteam: pages: no usable framebuffer"));
    let fbo = servers::framebuffer_objects(bi, ipc, &mut objects, &fb_plan);
    let d = objects
        .retype(ipc, ObjectType::Endpoint, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: pages: retyping D: {e}"));
    servers::start_terminal(bi, ipc, &mut objects, &s, &fb_plan, &fbo, d);
    let platform = servers::platform(bi);
    let config = net::Config::parse(bi.cmdline(), root::network::default_config(platform))
        .unwrap_or_else(|e| fail!("{e}"));
    servers::start_network(bi, ipc, &mut objects, &s, platform, Peer::Net(config));

    note_boot(bi, &plan);
    let probe = objects
        .retype(ipc, ObjectType::Frame4K, 0, 1)
        .unwrap_or_else(|e| fail!("redteam: pages: retyping the probe frame: {e}"));
    let found = clean(ipc, bi, probe, "the servers' set-up");
    let mut vspaces = [0u64; 64];
    let mut k = 0;
    for i in 0..found.mappings {
        let v = entry(i).vspace;
        if !vspaces[..k].contains(&v) && k < vspaces.len() {
            vspaces[k] = v;
            k += 1;
        }
    }
    println!(
        "redteam: pages: {} mappings in {k} VSpaces, each checked live; every page mapped writable is in one VSpace, but the frame queues'",
        found.mappings
    );
    match found.framebuffer_vspace {
        Some(v) => println!("redteam: pages: only VSpace {v} maps the framebuffer"),
        None => println!("redteam: pages: no VSpace maps the framebuffer"),
    }

    // The check checked: a copy of a server's data frame, mapped in root's
    // VSpace read-only, then read-write.
    let image = servers::image(bi);
    let Some(victim) = (0..LEN.load(Ordering::Relaxed)).map(entry).find(|e| {
        e.vspace != CAP_INIT_VSPACE
            && e.write
            && (image.data_start..image.data_end).contains(&e.vaddr)
    }) else {
        fail!("redteam: pages: no server data frame in the ledger")
    };
    let tables = [
        (ObjectType::Pdpt, 0x40u64),
        (ObjectType::PageDirectory, 0x42),
        (ObjectType::PageTable, 0x44),
    ];
    for (ty, label) in tables {
        let t = objects
            .retype(ipc, ty, 0, 1)
            .unwrap_or_else(|e| fail!("redteam: pages: retyping a {ty:?}: {e}"));
        invoke(Some(ipc), t, label, &[WIN], &[CAP_INIT_VSPACE])
            .unwrap_or_else(|e| fail!("redteam: pages: mapping a {ty:?}: {e}"));
    }
    let copy = objects
        .slots
        .alloc(1)
        .unwrap_or_else(|| fail!("redteam: pages: no free slot"));
    cnode_copy(
        ipc,
        Slot::root_cnode(copy),
        Slot::root_cnode(victim.frame),
        Rights::ALL,
    )
    .unwrap_or_else(|e| fail!("redteam: pages: copying slot {}: {e}", victim.frame));
    for (rights, what) in [(READ, "read-only"), (READ_WRITE, "read-write")] {
        frame_map(ipc, copy, WIN, rights, WRITE_BACK, CAP_INIT_VSPACE)
            .unwrap_or_else(|e| fail!("redteam: pages: mapping the copy: {e}"));
        let found = check(ipc, bi, probe);
        match found.first {
            Some((a, b, page)) if found.shared > 0 && [a.frame, b.frame].contains(&copy) => {
                println!(
                    "redteam: pages: a copy of VSpace {}'s data frame at {:#x}, mapped {what} in root's VSpace: caught ({} pairs, page {page:#x})",
                    victim.vspace, victim.vaddr, found.shared
                )
            }
            other => fail!(
                "redteam: pages: a copy of a server's data frame mapped {what} in root's VSpace went unseen: {other:x?}"
            ),
        }
        frame_unmap(copy).unwrap_or_else(|e| fail!("redteam: pages: unmapping the copy: {e}"));
        clean(ipc, bi, probe, "the copy unmapped");
    }
    // And the frame queues' exception: a copy of the queues' frame mapped
    // at their window in a third VSpace, root's, read-only, then
    // read-write.
    // The queues' frame is the one two VSpaces map at the window (term
    // maps the framebuffer at the same address in its own).
    let len = LEN.load(Ordering::Relaxed);
    let at = |e: &Entry| frame_get_address(e.frame).ok();
    let Some(q) = (0..len).map(entry).find(|e| {
        e.vspace != CAP_INIT_VSPACE
            && e.vaddr == libsys::frames::WINDOW
            && (0..len).map(entry).any(|o| {
                o.vspace != e.vspace && o.vaddr == libsys::frames::WINDOW && at(&o) == at(e)
            })
    }) else {
        fail!("redteam: pages: no frame queues in the ledger")
    };
    let qcopy = objects
        .slots
        .alloc(1)
        .unwrap_or_else(|| fail!("redteam: pages: no free slot"));
    cnode_copy(
        ipc,
        Slot::root_cnode(qcopy),
        Slot::root_cnode(q.frame),
        Rights::ALL,
    )
    .unwrap_or_else(|e| fail!("redteam: pages: copying slot {}: {e}", q.frame));
    for (rights, what) in [(READ, "read-only"), (READ_WRITE, "read-write")] {
        frame_map(
            ipc,
            qcopy,
            libsys::frames::WINDOW,
            rights,
            WRITE_BACK,
            CAP_INIT_VSPACE,
        )
        .unwrap_or_else(|e| fail!("redteam: pages: mapping the queues' copy: {e}"));
        let found = check(ipc, bi, probe);
        if found.queue_vspaces != 3 {
            fail!(
                "redteam: pages: a copy of the frame queues mapped {what} at their window in root's VSpace went unseen: {} VSpaces there",
                found.queue_vspaces
            );
        }
        println!(
            "redteam: pages: a copy of the frame queues mapped {what} at their window in root's VSpace: caught (3 VSpaces there)"
        );
        frame_unmap(qcopy)
            .unwrap_or_else(|e| fail!("redteam: pages: unmapping the queues' copy: {e}"));
        clean(ipc, bi, probe, "the queues' copy unmapped");
    }
    println!("redteam: pages: I2 holds by physical identity");
    println!("TEST PASS");
    libsys::debug_halt(0)
}
