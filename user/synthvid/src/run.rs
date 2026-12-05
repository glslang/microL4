//! The server loop, on the user target: synthvid's thread, which the root
//! task starts in a VSpace and CSpace of its own with the video's channel
//! frame at [`layout::CHANNEL`](crate::layout::CHANNEL) and term's damage
//! page at [`layout::DAMAGE`](crate::layout::DAMAGE), bound to
//! notification NSV, which `vmbus` signals with `CHANNEL` and term with
//! `DAMAGE`.

use core::fmt::{Display, Write};

use libsys::console::{Buffered, Client};
use libsys::hyperv;
use libsys::invoke::{Slot, cnode_save_caller};
use libsys::mem::Memory;
use libsys::proto::{MAX_BYTES, Refusal, SynthvidStats};
use libsys::{Event, Ipc, Message, MessageInfo, recv, reply_recv, send};

use crate::{Answer, AttachError, CHANNEL, DAMAGE, Request, Signal, Start, Status, Video};
use crate::{request, slot};

/// The restricted Hypervisor capability in slot 6.
struct Host;

impl Signal for Host {
    fn signal_event(&mut self, connection: u32) -> Result<Status, libsys::Error> {
        hyperv::signal_event(slot::HYPERVISOR, connection, 0)
    }
}

/// A slot in synthvid's CNode, named through slot 1.
fn own(index: u64) -> Slot {
    Slot::new(slot::CNODE, index, slot::RADIX + slot::GUARD_BITS)
}

/// One line through console.
fn say(console: &Client, line: impl Display) {
    let mut b = Buffered::new(MAX_BYTES, |p: &[u8]| console.write(p));
    let _ = writeln!(b, "{line}");
    b.finish()
        .unwrap_or_else(|e| panic!("synthvid: console Write: {e}"));
}

/// The reply an answer sends.
fn message(ipc: Ipc, a: Answer) -> Message {
    match a {
        Answer::Mode(g) => ipc.compose(0, &g.to_words(), &[]),
        Answer::Stats(s) => ipc.compose(0, &s.to_words(), &[]),
        Answer::Refused(r) => Message::new(MessageInfo::new(r.label(), 0, 0, 0), [0; 4]),
        Answer::Saved => unreachable!("a saved Mode has no reply yet"),
    }
}

/// synthvid's thread: its slots are [`slot`]'s; `start` is root's
/// arguments, checked by [`Start::from_words`]; `channel` and `damage` are
/// the windows root mapped. It never returns.
///
/// It blocks in its `Attach` call until vmbus has opened the channel or
/// given up on it, then only in its receive on SV and in calls to
/// console, which always answer. It answers root's `Mode` by `ReplyRecv`,
/// or once saved by `Send` on slot 7, never waiting for root. With no
/// channel it says so, answers `Mode` with `Unavailable` and serves
/// `Stats`.
pub fn run<M: Memory, D: Memory>(start: Start, channel: M, damage: D) -> ! {
    // The statics are a copy of the root task's, which name its slots.
    libsys::output::reset();
    let ipc = Ipc::root();
    let console = Client::new(slot::CONSOLE, Some(ipc));
    console
        .attach("synthvid")
        .unwrap_or_else(|e| panic!("synthvid: console Attach: {e}"));

    let mut video = match vmchan::attach(ipc, slot::VMBUS, own(slot::HYPERVISOR)) {
        Ok(a) => Some(Video::new(a, start, channel, damage)),
        Err(AttachError::Refused(Refusal::Unavailable)) => {
            say(&console, "synthvid: no video channel");
            None
        }
        Err(e) => panic!("synthvid: {e}"),
    };
    let mut host = Host;
    if let Some(v) = &mut video {
        v.start(&mut host);
        while let Some(n) = v.note() {
            say(&console, n);
        }
    }
    let mut r = recv(slot::ENDPOINT);
    loop {
        let answer = match Event::classify(r, CHANNEL | DAMAGE) {
            Event::Signal(bits) => {
                if let Some(v) = &mut video {
                    v.on_signal(bits, &mut host);
                    while let Some(n) = v.note() {
                        say(&console, n);
                    }
                }
                None
            }
            Event::Message(m) => {
                let info = m.msg.info;
                Some(
                    match request(info.label(), info.length() as usize, m.badge) {
                        Ok(req) => match &mut video {
                            Some(v) => {
                                v.request(req, || cnode_save_caller(own(slot::SAVED)).is_ok())
                            }
                            None if req == Request::Mode => Answer::Refused(Refusal::Unavailable),
                            None => Answer::Stats(SynthvidStats::default()),
                        },
                        Err(refused) => Answer::Refused(refused),
                    },
                )
            }
        };
        if let Some(a) = video.as_mut().and_then(Video::release) {
            send(slot::SAVED, &message(ipc, a));
        }
        r = match answer {
            None | Some(Answer::Saved) => recv(slot::ENDPOINT),
            Some(a) => reply_recv(slot::ENDPOINT, &message(ipc, a)),
        };
    }
}
