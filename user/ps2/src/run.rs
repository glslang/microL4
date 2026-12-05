//! The server loop, on the user target: ps2's thread, which the root task
//! starts in a VSpace and CSpace of its own, bound to notification NP,
//! which IRQ 1's handler signals with `IRQ`.

use libsys::console::Client;
use libsys::device::{ioport_in8, ioport_out8, irq_handler_ack};
use libsys::proto::{IRQ, Refusal};
use libsys::{CPtr, Event, Ipc, Message, MessageInfo, recv, reply_recv};

use crate::{Controller, DATA, Irq, Ports, STATUS, Typist, request, slot};

/// The controller through ps2's two IOPort capabilities, and IRQ 1's
/// handler.
struct Device {
    data: CPtr,
    status: CPtr,
    irq: CPtr,
}

impl Device {
    fn read(cap: CPtr, port: u16) -> u8 {
        ioport_in8(cap, port).unwrap_or_else(|e| panic!("ps2: IOPort_In8 at {port:#x}: {e}"))
    }

    fn write(cap: CPtr, port: u16, value: u8) {
        ioport_out8(cap, port, value)
            .unwrap_or_else(|e| panic!("ps2: IOPort_Out8 at {port:#x}: {e}"))
    }
}

impl Ports for Device {
    fn status(&mut self) -> u8 {
        Device::read(self.status, STATUS)
    }

    fn read_data(&mut self) -> u8 {
        Device::read(self.data, DATA)
    }

    fn command(&mut self, c: u8) {
        Device::write(self.status, STATUS, c)
    }

    fn write_data(&mut self, b: u8) {
        Device::write(self.data, DATA, b)
    }
}

impl Irq for Device {
    fn ack(&mut self) {
        irq_handler_ack(self.irq).unwrap_or_else(|e| panic!("ps2: IRQHandler_Ack: {e}"));
    }
}

/// console's `Type`, on the keyboard's client.
struct Console<'a>(&'a Client);

impl Typist for Console<'_> {
    fn type_bytes(&mut self, bytes: &[u8]) {
        self.0
            .type_bytes(bytes)
            .unwrap_or_else(|e| panic!("ps2: console Type: {e}"));
    }
}

/// ps2's thread: sets the controller up, then loops for ever, receiving
/// on PS. Its slots are [`slot`]'s. It blocks only in its receive and in
/// calls to console, which always answer.
pub fn run() -> ! {
    // The statics are a copy of the root task's, which name its slots.
    libsys::output::reset();
    let ipc = Ipc::root();
    let console = Client::new(slot::CONSOLE, Some(ipc));
    console
        .attach("ps2")
        .unwrap_or_else(|e| panic!("ps2: console Attach: {e}"));
    let mut dev = Device {
        data: slot::DATA,
        status: slot::STATUS,
        irq: slot::IRQ,
    };
    let mut ps2 =
        Controller::start(&mut dev, &mut Console(&console)).unwrap_or_else(|e| panic!("{e}"));
    let mut r = recv(slot::ENDPOINT);
    loop {
        r = match Event::classify(r, IRQ) {
            Event::Signal(_) => {
                ps2.on_interrupt(&mut dev, &mut Console(&console));
                recv(slot::ENDPOINT)
            }
            Event::Message(m) => {
                let info = m.msg.info;
                let reply = match request(info.label(), info.length() as usize) {
                    Ok(()) => ipc.compose(0, &ps2.stats().to_words(), &[]),
                    Err(r) => refusal(r),
                };
                reply_recv(slot::ENDPOINT, &reply)
            }
        };
    }
}

fn refusal(r: Refusal) -> Message {
    Message::new(MessageInfo::new(r.label(), 0, 0, 0), [0; 4])
}
