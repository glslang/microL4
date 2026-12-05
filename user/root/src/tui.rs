//! `test=tui`: M8's done-when on QEMU with the selftest kernel
//! (`docs/design.md`, "Scenarios" under "Framebuffer, terminal and TUI").
//! A TUI app runs inside a terminal emulator that draws to the
//! framebuffer, its keys typed by the harness.
//!
//! The root task starts `watch`, `uart` and `console`, attaches as client
//! 1 and points its output at console; checks the framebuffer and prints
//! its `fb:` line; runs the write-combining check [H10], timing a full
//! clear of the visible area mapped uncached and then write-combining in
//! its own VSpace; starts `term` (125) and `tui` (100) in spaces of their
//! own, term with the framebuffer mapped write-combining in its VSpace
//! alone; shows every framebuffer frame it holds mapped, and prints the
//! priorities it set with the MCPs it reads back; and waits on endpoint D
//! for tui's report, which comes once tui has quit. It checks that tui read
//! exactly the bytes typed for client 4, prints them, prints term's
//! `Stats` and requires no sequence ignored and no byte dropped, then
//! reads one line as client 1, so the run waits for the last screendump.
//!
//! `test=term_fault` and `test=tui_fault` (review tests of
//! `docs/design.md`'s "Failures" under "Framebuffer, terminal and TUI")
//! start the same way, then read a line as client 1, which the harness
//! types once tui has drawn its first frame, and make one of the two fault
//! at its next instruction: suspended, its `rip` written 0 and resumed, it
//! fetches from page 0, which nothing maps. A term fault goes to `watch`,
//! which ends the run with failure; a tui fault comes on D, where root
//! reports it through console and fails the test.
//!
//! From M12 (`docs/design.md`, "Root" under "Keyboard and video (M12)")
//! the keyboard driver starts with term, `ps2` on QEMU and `hvkbd` on
//! Hyper-V, console's client 7. On Hyper-V, unless `video=gop`, `synthvid`
//! starts too, and root asks it for the mode (`Mode`) before it checks
//! the framebuffer: the geometry synthvid set replaces the GOP's, and
//! term gets the damage page and slot 6. `test=tui` then prints uart's,
//! the keyboard's and synthvid's `Stats` after term's.
//!
//! `test=damage` runs `test=tui`'s flow with root playing `synthvid`: root
//! maps the damage page in its own VSpace, gives term slot 6 to a
//! notification of its own, bound to its TCB, and takes the page's word
//! at each signal while it waits on D, requiring the first rectangle to be
//! the whole screen and every later one inside it; then it prints the
//! count and the union of the rest.

use libsys::bootinfo::{CAP_INIT_TCB, CAP_INIT_VSPACE, MAX_UNTYPED};
use libsys::console::Client;
use libsys::invoke::{
    cnode_copy, invoke, tcb_bind_notification, tcb_set_priority, tcb_suspend, tcb_write_registers,
};
use libsys::mem::Shared;
use libsys::proto::{
    self, DAMAGE, HvkbdStats, MAX_BYTES, Ps2Stats, Refusal, SynthvidStats, VmbusStats, label,
    take_damage,
};
use libsys::vspace::{READ_WRITE, Table, UNCACHED, WRITE_BACK, WRITE_COMBINING};
use libsys::{
    BootInfo, CPtr, Error, Event, Ipc, ObjectAlloc, ObjectType, Received, Registers, Rights, Slot,
    SyscallError, UserReg, call, println, recv,
};
use root::check::console::ROOT;
use root::check::keys::Damage;
use root::check::net::{BadReply, reply};
use root::check::tui::{
    self as check, Clear, FbLine, Mapped, NoFb, OnD, Priorities, ReadLine, Sched, Started,
    StatsLine,
};
use root::devices::{KEYBOARD_CLIENT, Keyboard, ModeLine, NotSet, SYNTHVID_PRIORITY, with_mode};
use root::network::Platform;
use root::video::{self, Video};

use crate::fail;
use crate::servers::{
    self, CONSOLE_PRIORITY, Devices, FbObjects, KeyboardServer, TERM_PRIORITY, TUI_PRIORITY,
    TermDamage, VideoServer,
};

/// `Frame_Remap`'s label (`docs/abi.md`, "Invocation labels" under
/// "Address spaces"), which libsys does not wrap.
const FRAME_REMAP: u64 = 0x52;

/// Which test's flow [`start`] runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    /// `test=tui`, `term_fault` and `tui_fault`.
    Tui,
    /// `test=damage`: root plays `synthvid`.
    Damage,
}

/// Root's half of the damage page in `test=damage`: the page, mapped at
/// `synthvid::layout::DAMAGE` in root's VSpace, and the rectangles taken.
struct RootDamage {
    page: Shared,
    taken: Damage,
}

/// What runs once term and tui have started.
struct Running {
    ipc: Ipc,
    /// The root task as console's client 1.
    me: Client,
    t: servers::Terminal,
    /// Endpoint D: tui's report and its faults.
    d: CPtr,
    /// From M12: endpoint U with badge 2, the keyboard driver and synthvid.
    uart_stats: CPtr,
    devices: Devices,
    /// Whether synthvid set a mode, which term draws at.
    mode: bool,
    /// `test=damage`'s page.
    damage: Option<RootDamage>,
}

pub fn run(bi: &BootInfo) -> ! {
    let mut r = start(bi, Flow::Tui);
    read_report(&mut r);
    stats_lines(&r);

    // The screen holds still while the harness takes the last screendump:
    // tui waits in its report, term in its receive, root here.
    println!("root: the TUI has quit; Ctrl-T 1 and Enter end the test");
    let mut line = [0u8; libsys::console::MAX_LINE];
    r.me.read_line(&mut line)
        .unwrap_or_else(|e| fail!("tui: root's Read: {e}"));
    println!("TEST PASS");
    libsys::exit(0)
}

/// `test=damage`: `test=tui`'s flow, root taking term's damage as
/// `synthvid` would, then the damage line once tui has reported.
pub fn damage(bi: &BootInfo) -> ! {
    let mut r = start(bi, Flow::Damage);
    read_report(&mut r);
    stats_lines(&r);
    let Some(d) = &mut r.damage else {
        fail!("damage: no damage page")
    };
    // A frame drawn after the last signal root took, if any.
    d.taken
        .take(take_damage(&d.page))
        .unwrap_or_else(|e| fail!("{e}"));
    let line = d.taken.line().unwrap_or_else(|e| fail!("{e}"));
    println!("{line}");
    println!("TEST PASS");
    libsys::exit(0)
}

/// tui's report, printed and checked; then term's `Stats`, printed and
/// checked.
fn read_report(r: &mut Running) {
    let mut bytes = [0u8; MAX_BYTES];
    let n = report(r, &mut bytes);
    let read = &bytes[..n];
    println!("{}", ReadLine(read));
    check::report(read).unwrap_or_else(|e| fail!("tui: {e}"));

    let stats = libsys::term::Client::new(r.t.stats, Some(r.ipc))
        .stats()
        .unwrap_or_else(|e| fail!("tui: term's Stats: {e}"));
    println!("{}", StatsLine(stats));
    check::stats(&stats).unwrap_or_else(|e| fail!("tui: {e}"));
}

/// From M12, after term's `Stats`: uart's, the keyboard driver's, when it
/// set a mode synthvid's, and on Hyper-V vmbus's, so that the keyboard
/// scenarios can require that nothing came over COM1 and the owner's
/// check can read what the host did.
fn stats_lines(r: &Running) {
    let uart = libsys::uart::Client::new(r.uart_stats, Some(r.ipc))
        .stats()
        .unwrap_or_else(|e| fail!("tui: uart's Stats: {e}"));
    println!("uart: stats: {uart}");
    keyboard_stats(r.ipc, &r.devices.keyboard);
    if let (Some(v), true) = (&r.devices.video, r.mode) {
        let s = stats::<{ SynthvidStats::WORDS }>(r.ipc, v.sv, label::SYNTHVID_STATS)
            .map(SynthvidStats::from_words)
            .unwrap_or_else(|e| fail!("tui: synthvid's Stats: {e}"));
        println!("synthvid: stats: {s}");
    }
    if let Some(bus) = r.devices.bus_stats {
        let s = stats::<{ VmbusStats::WORDS }>(r.ipc, bus, label::VMBUS_STATS)
            .map(VmbusStats::from_words)
            .unwrap_or_else(|e| fail!("tui: vmbus's Stats: {e}"));
        println!("vmbus: stats: {s}");
    }
}

/// Prints the keyboard driver's `Stats` line: `ps2: stats: ...` or
/// `hvkbd: stats: ...`.
pub(crate) fn keyboard_stats(ipc: Ipc, k: &KeyboardServer) {
    let name = k.kind.name();
    let failed = |e: BadReply| -> ! { fail!("{name}'s Stats: {e}") };
    match k.kind {
        Keyboard::Ps2 => {
            let s = stats::<{ Ps2Stats::WORDS }>(ipc, k.stats, label::PS2_STATS)
                .map(Ps2Stats::from_words)
                .unwrap_or_else(|e| failed(e));
            println!("{name}: stats: {s}");
        }
        Keyboard::Hvkbd => {
            let s = stats::<{ HvkbdStats::WORDS }>(ipc, k.stats, label::HVKBD_STATS)
                .map(HvkbdStats::from_words)
                .unwrap_or_else(|e| failed(e));
            println!("{name}: stats: {s}");
        }
    }
}

/// Returns once the keyboard driver answers a `Stats` call, which it does
/// only after its set-up: `ps2` flushes the controller there, and so would
/// drop a key the harness typed before. Prints nothing.
pub(crate) fn keyboard_ready(ipc: Ipc, k: &KeyboardServer) {
    let name = k.kind.name();
    let answered = match k.kind {
        Keyboard::Ps2 => stats::<{ Ps2Stats::WORDS }>(ipc, k.stats, label::PS2_STATS).map(drop),
        Keyboard::Hvkbd => {
            stats::<{ HvkbdStats::WORDS }>(ipc, k.stats, label::HVKBD_STATS).map(drop)
        }
    };
    answered.unwrap_or_else(|e| fail!("{name}'s Stats: {e}"));
}

/// A `Stats` call on `cap` with `label`: `N` words, label 0.
fn stats<const N: usize>(ipc: Ipc, cap: CPtr, label: u64) -> Result<[u64; N], BadReply> {
    let answer = call(cap, &ipc.compose(label, &[], &[]));
    let info = answer.info;
    reply::<N>(info.label(), info.length(), |i| {
        ipc.received_word(&answer, i)
    })
}

/// The thread `test=term_fault` or `test=tui_fault` makes fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Victim {
    Term,
    Tui,
}

/// `test=term_fault` and `test=tui_fault`: once tui has drawn its first
/// frame, the victim's next instruction fetch is from address 0.
pub fn fault(bi: &BootInfo, victim: Victim) -> ! {
    let (test, name) = match victim {
        Victim::Term => ("term_fault", "term"),
        Victim::Tui => ("tui_fault", "tui"),
    };
    let mut r = start(bi, Flow::Tui);
    // The harness types Enter for root, which has focus, once tui has
    // drawn its first frame: tui then waits in term's Read, saved, and
    // term in its receive on T.
    let mut line = [0u8; libsys::console::MAX_LINE];
    r.me.read_line(&mut line)
        .unwrap_or_else(|e| fail!("{test}: root's Read: {e}"));
    println!("{test}: suspending {name}, setting its rip to 0 and resuming it");
    // Every byte so far on the wire before the fault's line.
    r.me.sync()
        .unwrap_or_else(|e| fail!("{test}: root's Sync: {e}"));
    let tcb = match victim {
        Victim::Term => r.t.term_tcb,
        Victim::Tui => r.t.tui_tcb,
    };
    // Suspended, it leaves its receive or its call; resumed, it fetches
    // from address 0, which no VSpace maps, and faults with a VMFault.
    tcb_suspend(tcb)
        .and_then(|()| {
            tcb_write_registers(r.ipc, tcb, true, &Registers::ZERO, UserReg::Rip.index() + 1)
        })
        .unwrap_or_else(|e| fail!("{test}: making {name} fault: {e}"));
    match victim {
        Victim::Term => {
            // term faults before it receives this; watch ends the run.
            let s = libsys::term::Client::new(r.t.stats, Some(r.ipc)).stats();
            println!("term_fault: term answered Stats after its rip was set to 0: {s:?}");
            fail!("term_fault: watch did not end the run")
        }
        Victim::Tui => {
            // tui's fault comes on D, where root fails the test.
            let mut bytes = [0u8; MAX_BYTES];
            report(&mut r, &mut bytes);
            fail!("tui_fault: tui reported after its rip was set to 0")
        }
    }
}

/// Starts the servers and the keyboard driver (and on Hyper-V with video
/// synthvid, asking it for the mode), checks the framebuffer, runs the
/// write-combining check, starts term and tui, and shows the frames
/// mapped and the priorities, printing a line for each.
fn start(bi: &BootInfo, flow: Flow) -> Running {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let s = servers::start(bi, ipc, &mut objects, None, KEYBOARD_CLIENT);
    let me = Client::new(s.client, Some(ipc));
    match me.attach("root") {
        Ok(ROOT) => {}
        other => fail!("tui: root's Attach gave {other:?}, not client 1"),
    }
    // From here print! goes through console.
    libsys::output::use_console(s.client);

    // M12: the keyboard driver, and on Hyper-V synthvid unless video=gop
    // (or in test=damage, where root plays it).
    let platform = servers::platform(bi);
    let video = video::parse(
        bi.cmdline(),
        platform == Platform::HyperV,
        bi.framebuffer.size,
    )
    .unwrap_or_else(|e| fail!("{e}"));
    let video = match flow {
        Flow::Tui => video,
        Flow::Damage => Video::Gop,
    };
    let devices = servers::start_devices(bi, ipc, &mut objects, &s, platform, video);
    // Keys are typed once tui has drawn; the driver's set-up is long over
    // by then, and this makes it so: ps2 has flushed the controller, and
    // hvkbd's channel is open.
    keyboard_ready(ipc, &devices.keyboard);
    let mode = devices
        .video
        .as_ref()
        .and_then(|v| synthvid_mode(ipc, v, video.asked()));

    let mut untyped = [fb::Untyped::default(); MAX_UNTYPED];
    let (fields, n) = check::framebuffer(bi, &mut untyped);
    let fields = match mode {
        Some(g) => with_mode(fields, g),
        None => fields,
    };
    let plan = match fb::Plan::new(&fields, &untyped[..n]) {
        Ok(p) => p,
        Err(why) => {
            println!("{}", NoFb(why));
            fail!("tui: no usable framebuffer, so no term and no tui")
        }
    };
    println!("{}", FbLine(&plan));
    let fbo = servers::framebuffer_objects(bi, ipc, &mut objects, &plan);
    let clear = write_combining_check(ipc, &plan, &fbo, bi.tsc_hz);
    println!("{clear}");

    let d = objects
        .retype(ipc, ObjectType::Endpoint, 0, 1)
        .unwrap_or_else(|e| fail!("tui: retyping D: {e}"));
    // term's damage page: synthvid's when it set a mode, root's own in
    // test=damage, else none.
    let (term_damage, damage) = match flow {
        Flow::Damage => {
            let (td, page) = root_damage(ipc, &mut objects);
            let g = plan.geometry();
            let (w, h) = (
                u16::try_from(g.width()).unwrap_or(u16::MAX),
                u16::try_from(g.height()).unwrap_or(u16::MAX),
            );
            (
                Some(td),
                Some(RootDamage {
                    page,
                    taken: Damage::new(w, h),
                }),
            )
        }
        Flow::Tui => (mode.and(devices.video.as_ref()).map(|v| v.damage), None),
    };
    let t = servers::start_terminal(bi, ipc, &mut objects, &s, &plan, &fbo, d, term_damage);
    let slots = 1u64 << bi.root_cnode_bits;
    println!(
        "{}",
        Started {
            used: slots - objects.slots.remaining(),
            slots
        }
    );

    // Every frame is mapped, somewhere: in term's VSpace, by review.
    for i in 0..fbo.frames {
        let frame = fbo.first_frame + i;
        let map = libsys::vspace::frame_map(
            ipc,
            frame,
            fb::WINDOW + 1,
            READ_WRITE,
            WRITE_COMBINING,
            CAP_INIT_VSPACE,
        );
        let remap = invoke(None, frame, FRAME_REMAP, &[0, WRITE_COMBINING], &[]).map(|_| ());
        check::mapped(&map, &remap)
            .unwrap_or_else(|e| fail!("tui: framebuffer frame {i} (slot {frame}): {e}"));
    }
    println!("{}", Mapped(fbo.frames));

    let sched = |priority, tcb| Sched {
        priority,
        mcp: mcp(ipc, tcb),
    };
    let k = devices.keyboard;
    let p = Priorities {
        console: sched(CONSOLE_PRIORITY, s.console_tcb),
        term: sched(TERM_PRIORITY, t.term_tcb),
        tui: sched(TUI_PRIORITY, t.tui_tcb),
        keyboard: Some((k.kind.name(), sched(k.kind.priority(), k.tcb))),
        synthvid: devices
            .video
            .as_ref()
            .map(|v| sched(SYNTHVID_PRIORITY, v.tcb)),
    };
    println!("{p}");
    check::priorities(&p).unwrap_or_else(|e| fail!("tui: {e}"));

    Running {
        ipc,
        me,
        t,
        d,
        uart_stats: s.uart_stats,
        devices,
        mode: mode.is_some(),
        damage,
    }
}

/// synthvid's `Mode` (M12), which it answers once it has set the mode or
/// given up: the geometry term then draws at, printed; `None` when it
/// answered `Unavailable` and no mode was asked for, which root prints.
/// A mode asked for and not set, or any other answer, fails the test.
fn synthvid_mode(ipc: Ipc, v: &VideoServer, asked: Option<(u32, u32)>) -> Option<fb::Geometry> {
    let answer = call(v.sv, &ipc.compose(label::SYNTHVID_MODE, &[], &[]));
    let info = answer.info;
    if info.label() == 0 && info.length() == 3 {
        let words = core::array::from_fn(|i| ipc.received_word(&answer, i));
        let Some(g) = fb::Geometry::from_words(words) else {
            fail!(
                "servers: synthvid's Mode gave a geometry fb refuses: {:#x} {:#x} {:#x}",
                words[0],
                words[1],
                words[2]
            )
        };
        if let Some((w, h)) = asked
            && (g.width(), g.height()) != (w, h)
        {
            fail!(
                "servers: synthvid set {}x{}, not the {w}x{h} video= asked for",
                g.width(),
                g.height()
            );
        }
        println!("{}", ModeLine::Set(g));
        return Some(g);
    }
    if Refusal::from_label(info.label()) != Some(Refusal::Unavailable) {
        fail!(
            "servers: synthvid's Mode: {}",
            BadReply {
                label: info.label(),
                length: info.length()
            }
        );
    }
    if let Some((w, h)) = asked {
        fail!("{}", NotSet(w, h));
    }
    println!("{}", ModeLine::Unavailable);
    None
}

/// `test=damage`'s damage page: a fresh page mapped in root's own VSpace
/// at `synthvid::layout::DAMAGE`, under a page table of its own, its copy
/// for term, and a notification of root's, bound to root's TCB, for
/// term's slot 6.
fn root_damage(ipc: Ipc, objects: &mut ObjectAlloc) -> (TermDamage, Shared) {
    let mut retype = |ty, what| {
        objects
            .retype(ipc, ty, 0, 1)
            .unwrap_or_else(|e| fail!("damage: retyping {what}: {e}"))
    };
    let page = retype(ObjectType::Frame4K, "the damage page");
    let table = retype(ObjectType::PageTable, "its page table");
    let ntfn = retype(ObjectType::Notification, "the notification");
    let copy = objects
        .slots
        .alloc(1)
        .unwrap_or_else(|| fail!("damage: no free slot"));
    let root = Slot::root_cnode;
    cnode_copy(ipc, root(copy), root(page), Rights::ALL)
        .unwrap_or_else(|e| fail!("damage: copying the damage page: {e}"));
    let at = synthvid::layout::DAMAGE;
    libsys::vspace::map_table(ipc, table, Table::PageTable, at, CAP_INIT_VSPACE)
        .and_then(|()| {
            libsys::vspace::frame_map(ipc, page, at, READ_WRITE, WRITE_BACK, CAP_INIT_VSPACE)
        })
        .unwrap_or_else(|e| fail!("damage: mapping the damage page at {at:#x}: {e}"));
    tcb_bind_notification(ipc, CAP_INIT_TCB, ntfn)
        .unwrap_or_else(|e| fail!("damage: binding root's notification: {e}"));
    // SAFETY: the page was just mapped read-write and write-back at `at`
    // in root's VSpace, its only mapping here, and stays mapped for the
    // rest of the run; term writes its copy behind the compiler's back,
    // so nothing holds a reference into it: root reaches it only through
    // `Shared`'s atomic accesses.
    let shared = unsafe { Shared::new(at as *mut u8, synthvid::layout::DAMAGE_SIZE) };
    (TermDamage { page: copy, ntfn }, shared)
}

/// A thread's MCP, read back: `TCB_SetPriority` of the thread to 256,
/// with itself as the authority, is refused with a `RangeError` from 0 to
/// the authority's MCP (`docs/abi.md`, "`TCB_SetPriority`") and changes
/// nothing. No invocation reads a priority back.
fn mcp(ipc: Ipc, tcb: CPtr) -> u64 {
    match tcb_set_priority(ipc, tcb, tcb, 256) {
        Err(Error::Kernel(SyscallError::RangeError { min: 0, max })) => max,
        other => fail!("tui: TCB_SetPriority to 256 of TCB slot {tcb} gave {other:?}"),
    }
}

/// tui's report on D, decoded into `bytes`: how many. Anything else on D,
/// a fault of tui's among them, fails the test. In `test=damage` root's
/// notification's signals arrive here too, root's TCB being bound to it:
/// each takes the page's word.
fn report(r: &mut Running, bytes: &mut [u8; MAX_BYTES]) -> usize {
    let m = loop {
        let got = recv(r.d);
        let Some(d) = &mut r.damage else {
            break got;
        };
        match Event::classify(got, DAMAGE) {
            Event::Signal(_) => d
                .taken
                .take(take_damage(&d.page))
                .unwrap_or_else(|e| fail!("{e}")),
            Event::Message(m) => break m,
        }
    };
    report_message(r, m, bytes)
}

fn report_message(r: &Running, m: Received, bytes: &mut [u8; MAX_BYTES]) -> usize {
    let info = m.msg.info;
    if info.label() != label::TUI_REPORT || m.badge != servers::TUI_BADGE {
        fail!(
            "{}",
            OnD {
                badge: m.badge,
                label: info.label(),
                mr: m.msg.mr
            }
        );
    }
    proto::decode(
        info.length() as usize,
        |i| r.ipc.received_word(&m.msg, i),
        tui::REPORT,
        bytes,
    )
    .unwrap_or_else(|e| fail!("tui: its report does not decode: {e}"))
}

/// The write-combining check [H10] (`docs/design.md`, "`fb`"): maps every
/// framebuffer frame in the root task's own VSpace at `fb::WINDOW`, first
/// uncached, clears the visible area once and times it with the TSC,
/// unmaps, then the same write-combining. The page tables end unmapped and
/// empty, ready for term's VSpace; no frame is mapped twice at once.
fn write_combining_check(ipc: Ipc, plan: &fb::Plan<'_>, fbo: &FbObjects, tsc_hz: u64) -> Clear {
    fbo.map_tables(ipc, plan, CAP_INIT_VSPACE);
    let mut ticks = [0; 2];
    for (t, cache) in ticks.iter_mut().zip([UNCACHED, WRITE_COMBINING]) {
        fbo.map_frames(ipc, plan, CAP_INIT_VSPACE, cache);
        *t = clear(plan.geometry());
        fbo.unmap_frames();
    }
    fbo.unmap_tables();
    Clear {
        uncached: ticks[0],
        write_combining: ticks[1],
        tsc_hz,
    }
}

/// Fills the visible area with 0 through the window as it is mapped now,
/// ending with `sfence`, and returns the TSC ticks it took.
fn clear(g: fb::Geometry) -> u64 {
    // SAFETY: `write_combining_check` has just mapped `fb::Plan`'s frames,
    // which cover the visible bytes, read-write at `fb::WINDOW` + (their
    // address - `base` rounded down to 2 MiB) in this VSpace, the only
    // mapping of each frame; `g.offset()` is `base` mod 2 MiB, so the
    // `stride x height` pixels from `fb::WINDOW + offset` are the visible
    // bytes, 4-byte aligned. No other thread in this VSpace names them,
    // and the slice is gone before they are unmapped. Every bit pattern
    // is a valid `u32`.
    let pixels = unsafe {
        core::slice::from_raw_parts_mut((fb::WINDOW + g.offset()) as *mut u32, g.pixels())
    };
    let mut surface =
        fb::Surface::new(g, pixels).unwrap_or_else(|| fail!("tui: the window's pixels"));
    let start = tsc();
    surface.fill(fb::Rgb(0));
    libsys::cpu::store_fence();
    tsc().wrapping_sub(start)
}

/// The TSC, read as a compiler barrier: `libsys::rdtsc` is `nomem`, so the
/// compiler may move the clear's stores across it, out of the timed
/// stretch; this `asm!` may touch memory as far as the compiler knows, so
/// no store moves across it, as none moves across `store_fence`.
fn tsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: `rdtsc` writes only EAX and EDX, reads and writes no memory,
    // needs no stack and leaves the flags alone; with CR4.TSD clear it
    // cannot fault in ring 3. Leaving out `nomem` keeps the compiler from
    // moving memory accesses across it.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nostack, preserves_flags),
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}
