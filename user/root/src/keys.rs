//! `test=keys` (M12, `docs/design.md`, "Root" under "Keyboard and video
//! (M12)"): the keyboard driver alone, `ps2` on QEMU or `hvkbd` on
//! Hyper-V, with no term, so on Hyper-V no `synthvid` either and the
//! screen stays the firmware's.
//!
//! Root starts `uart`, `console` with the keyboard as client 7, and the
//! keyboard driver. It holds console's raw client 4 itself, attached as
//! `keys`, and notification NT, which console signals with `KEYS`, as its
//! own. Once the keyboard driver answers a first `Stats`, after its
//! set-up, it prints `keys: type; Ctrl-D ends`, then on each signal reads the
//! raw queue (`ReadRaw`) and appends the bytes. The harness focuses client
//! 4 with Ctrl-T 4, typed on the keyboard like every other key. Once the
//! bytes end in Ctrl-D, root prints them, escaped as tui's report is, the
//! keyboard driver's `Stats` line, and `TEST PASS`.

use libsys::console::{Client, MAX_RAW};
use libsys::invoke::cnode_mint;
use libsys::proto::CONSOLE_RAW_CLIENT;
use libsys::{BootInfo, Ipc, ObjectAlloc, Rights, Slot, println};
use root::check::console::ROOT;
use root::check::keys::{PROMPT, ReadLine, Transcript};
use root::devices::KEYBOARD_CLIENT;
use root::network::Platform;
use root::video::{self, Video};

use crate::fail;
use crate::servers;

pub fn run(bi: &BootInfo) -> ! {
    let ipc = Ipc::root();
    let mut objects = ObjectAlloc::new(bi);
    let s = servers::start(bi, ipc, &mut objects, None, KEYBOARD_CLIENT);
    let me = Client::new(s.client, Some(ipc));
    match me.attach("root") {
        Ok(ROOT) => {}
        other => fail!("keys: root's Attach gave {other:?}, not client 1"),
    }
    // From here print! goes through console.
    libsys::output::use_console(s.client);

    // video= is checked as test=tui checks it, then has no say: the
    // keyboard's kind alone.
    let platform = servers::platform(bi);
    video::parse(
        bi.cmdline(),
        platform == Platform::HyperV,
        bi.framebuffer.size,
    )
    .unwrap_or_else(|e| fail!("{e}"));

    // Console's raw client 4, root's own, attached before any key comes.
    let cap = objects
        .slots
        .alloc(1)
        .unwrap_or_else(|| fail!("keys: no free slot"));
    let w_gr = Rights(Rights::WRITE.0 | Rights::GRANT_REPLY.0);
    cnode_mint(
        ipc,
        Slot::root_cnode(cap),
        Slot::root_cnode(s.console_ep),
        w_gr,
        CONSOLE_RAW_CLIENT,
    )
    .unwrap_or_else(|e| fail!("keys: minting console's raw client: {e}"));
    let raw = Client::new(cap, Some(ipc));
    match raw.attach("keys") {
        Ok(CONSOLE_RAW_CLIENT) => {}
        other => fail!("keys: the raw client's Attach gave {other:?}, not client 4"),
    }

    let devices = servers::start_devices(bi, ipc, &mut objects, &s, platform, Video::Gop);
    // The harness types once the prompt is out: not before the driver's
    // set-up is done.
    crate::tui::keyboard_ready(ipc, &devices.keyboard);
    println!("{PROMPT}");
    let mut t = Transcript::new();
    let mut buf = [0u8; MAX_RAW];
    while !t.ended() {
        libsys::notification::wait(s.nt);
        let n = raw
            .read_raw(&mut buf)
            .unwrap_or_else(|e| fail!("keys: console ReadRaw: {e}"));
        t.push(&buf[..n]).unwrap_or_else(|e| fail!("{e}"));
    }
    println!("{}", ReadLine(t.bytes()));
    crate::tui::keyboard_stats(ipc, &devices.keyboard);
    println!("TEST PASS");
    libsys::exit(0)
}
