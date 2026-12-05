//! The server loop, on the user target: hvkbd's thread, which the root
//! task starts in a VSpace and CSpace of its own with the keyboard's
//! channel frame at [`layout::CHANNEL`](crate::layout::CHANNEL), bound to
//! notification NK, which `vmbus` signals with `CHANNEL`.

use core::fmt::{Display, Write};

use libsys::console::{Buffered, Client};
use libsys::hyperv;
use libsys::mem::Memory;
use libsys::proto::{HvkbdStats, MAX_BYTES, Refusal};
use libsys::{Event, Ipc, Message, MessageInfo, Received, Slot, recv, reply_recv};

use crate::{AttachError, CHANNEL, Keyboard, Signal, Status, Typist, request, slot};

/// The restricted Hypervisor capability in slot 6.
struct Host;

impl Signal for Host {
    fn signal_event(&mut self, connection: u32) -> Result<Status, libsys::Error> {
        hyperv::signal_event(slot::HYPERVISOR, connection, 0)
    }
}

/// console's `Type`, on the keyboard's client.
struct Console<'a>(&'a Client);

impl Typist for Console<'_> {
    fn type_bytes(&mut self, bytes: &[u8]) {
        self.0
            .type_bytes(bytes)
            .unwrap_or_else(|e| panic!("hvkbd: console Type: {e}"));
    }
}

/// One line through console.
fn say(console: &Client, line: impl Display) {
    let mut b = Buffered::new(MAX_BYTES, |p: &[u8]| console.write(p));
    let _ = writeln!(b, "{line}");
    b.finish()
        .unwrap_or_else(|e| panic!("hvkbd: console Write: {e}"));
}

/// The answer to a message on KB.
fn answer(ipc: Ipc, m: Received, stats: HvkbdStats) -> Message {
    let info = m.msg.info;
    match request(info.label(), info.length() as usize) {
        Ok(()) => ipc.compose(0, &stats.to_words(), &[]),
        Err(r) => Message::new(MessageInfo::new(r.label(), 0, 0, 0), [0; 4]),
    }
}

/// hvkbd's thread: its slots are [`slot`]'s; `channel` is the window root
/// mapped. It never returns.
///
/// It blocks in its `Attach` call until vmbus has opened the channel or
/// given up on it, then only in its receive on KB and in calls to
/// console, which always answer. With no channel it says so and answers
/// `Stats` alone.
pub fn run<M: Memory>(channel: M) -> ! {
    // The statics are a copy of the root task's, which name its slots.
    libsys::output::reset();
    let ipc = Ipc::root();
    let console = Client::new(slot::CONSOLE, Some(ipc));
    console
        .attach("hvkbd")
        .unwrap_or_else(|e| panic!("hvkbd: console Attach: {e}"));

    let own = Slot::new(
        slot::CNODE,
        slot::HYPERVISOR,
        slot::RADIX + slot::GUARD_BITS,
    );
    let mut kb = match vmchan::attach(ipc, slot::VMBUS, own) {
        Ok(a) => Some(Keyboard::new(a, channel)),
        Err(AttachError::Refused(Refusal::Unavailable)) => {
            say(&console, "hvkbd: no keyboard channel");
            None
        }
        Err(e) => panic!("hvkbd: {e}"),
    };
    let mut host = Host;
    if let Some(kb) = &mut kb {
        kb.start(&mut host);
        while let Some(n) = kb.note() {
            say(&console, n);
        }
    }
    let mut r = recv(slot::ENDPOINT);
    loop {
        r = match Event::classify(r, CHANNEL) {
            Event::Signal(_) => {
                if let Some(kb) = &mut kb {
                    kb.on_signal(&mut host, &mut Console(&console));
                    while let Some(n) = kb.note() {
                        say(&console, n);
                    }
                }
                recv(slot::ENDPOINT)
            }
            Event::Message(m) => {
                let stats = kb
                    .as_ref()
                    .map_or_else(HvkbdStats::default, Keyboard::stats);
                reply_recv(slot::ENDPOINT, &answer(ipc, m, stats))
            }
        };
    }
}
