//! M10 red team, brief 8 (`docs/redteam/briefs/8-hyperv.md`): what a
//! hostile VMBus host can make of netvsc, beyond `hostile.rs`.
//!
//! - **Sums past 32 bits:** RNDIS offsets and lengths near `2^32`, each
//!   alone and in pairs whose sum wraps a `u32`, refused by the check
//!   that names them, never followed.
//! - **The double fetch:** the host rewrites a data packet's length, data
//!   offset and data length in the receive buffer right after netvsc has
//!   read and checked them: netvsc delivers the frame it checked, read
//!   once.
//! - **A racing host:** the host rewrites words of the inbound ring's data
//!   and of the receive buffer before netvsc's reads of them, at random,
//!   through setup and traffic both ways: netvsc never panics (a setup it
//!   refuses is a `Failure`, which `run` makes a panic by design), never
//!   writes the receive buffer or the inbound ring's data, and writes
//!   only its own outbound ring, the inbound ring's read index, its
//!   request page and its send buffer.

use core::cell::{Cell, RefCell};
use std::rc::Rc;

use hvmock::netvsc::{packet_msg, words};
use libsys::frames::{Driver, Net};

use super::*;
use crate::rndis::{Bad, Data};

use super::e2e::preempt::{Access, At, Hook, Preempt};

// ---------------------------------------------------------------------------
// RNDIS sums past 32 bits
// ---------------------------------------------------------------------------

/// A packet message's fields near `2^32`, alone and in pairs whose sums
/// wrap a `u32`: each refused, the check naming it, and nothing read
/// outside the message (the window would panic).
#[test]
fn rndis_offsets_and_lengths_whose_sums_wrap_are_refused() {
    let f = frame(MAC, 60, 3);
    let base = packet_msg(&f, true);
    let check = |m: &[u8]| rndis::packet(&Ram::from_bytes(m));
    let set = |pairs: &[(usize, u32)]| {
        let mut m = base.clone();
        for &(at, v) in pairs {
            m[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        m
    };
    let top = u32::MAX - 3;
    // Header: len 4, data offset 8, data len 12, oob offset 16, oob len
    // 20, pktinfo offset 28, pktinfo len 32.
    for (what, m, want) in [
        ("len 2^32 - 1", set(&[(4, u32::MAX)]), Bad::Length(u32::MAX)),
        (
            "data len wrapping the oob and pktinfo lengths",
            set(&[(12, u32::MAX), (20, 1)]),
            Bad::Lengths,
        ),
        (
            "oob len 2^32 - 4",
            set(&[(16, 60), (20, top)]),
            Bad::Lengths,
        ),
        (
            "pktinfo len wrapping with the data's",
            set(&[(32, u32::MAX - 59)]),
            Bad::Lengths,
        ),
        ("data offset 2^32 - 4", set(&[(8, top)]), Bad::Data(top)),
        (
            "data offset 2^32 - 1",
            set(&[(8, u32::MAX)]),
            Bad::Data(u32::MAX),
        ),
        (
            "an oob offset wrapping onto the data",
            set(&[(16, top), (20, 8)]),
            Bad::Oob(top),
        ),
        (
            "a pktinfo offset 2^32 - 4",
            set(&[(28, top)]),
            Bad::Pktinfo(top),
        ),
        (
            "a pktinfo offset at 2^32 - 8, length 8",
            set(&[(28, u32::MAX - 7), (32, 8)]),
            Bad::Pktinfo(u32::MAX - 7),
        ),
        (
            "an element of size 2^32 - 4",
            set(&[(44, top)]),
            Bad::Pktinfo(36),
        ),
        (
            "an element whose data offset is 2^32 - 1",
            set(&[(52, u32::MAX)]),
            Bad::Pktinfo(36),
        ),
        (
            "an element of size 0 at offset 0",
            set(&[(44, 0), (52, 0)]),
            Bad::Pktinfo(36),
        ),
    ] {
        assert_eq!(check(&m), Err(want), "{what}");
    }
    // The message as sent is taken.
    assert_eq!(
        check(&base),
        Ok(Data {
            offset: 76,
            len: 60
        })
    );
    // A query's answer at an offset whose sum with its length wraps.
    let mut q = words(&[0x8000_0004, 40, 2 << 16, 0, 6, u32::MAX - 2]);
    q.resize(40, 0);
    let qm = Ram::from_bytes(&q);
    let c = rndis::completion(&qm).expect("a header");
    assert_eq!(
        rndis::query_cmplt(&qm, &c, 6),
        Err(Bad::InfoOffset(u32::MAX - 2))
    );
}

// ---------------------------------------------------------------------------
// A world whose channel frame the host may rewrite under netvsc
// ---------------------------------------------------------------------------

/// The parties: the mock host and its device, vmbus, netvsc over its
/// channel frame through `hook`, and the test as `net`.
struct Racing<'m> {
    m: &'m Machine,
    host: Host<'m>,
    bus: vmbus::Bus<Page<'m>>,
    sys: Sys,
    nic: Netvsc,
    a: Adapter<Preempt<'m, Page<'m>>, &'m Ram>,
    cap: Restriction,
    net: Net<&'m Ram>,
    attached: bool,
    to_netvsc: bool,
    to_net: bool,
    received: Vec<Vec<u8>>,
    failure: Option<Failure>,
    signals: u64,
}

impl<'m> Racing<'m> {
    fn new(m: &'m Machine, q: &'m Ram, hook: Rc<Hook<'m>>) -> Racing<'m> {
        let nic = Netvsc::new(nic::Config::default());
        let mut host = Host::new(m, hvmock::Config::default());
        host.attach(NETVSC, Box::new(nic.clone()));
        let mut bus = vmbus::Bus::new(vmbus_start(), m.sim(), m.sief());
        let mut sys = Sys::default();
        bus.start(&mut Hyp(&mut host), &mut sys);
        for _ in 0..1000 {
            let mut did = false;
            if m.take_interrupt() {
                bus.on_signal(&mut Hyp(&mut host), &mut sys);
                did = true;
            }
            if !(did | host.step()) {
                break;
            }
        }
        let attach = bus
            .attached(vmbus::Kind::Netvsc)
            .expect("vmbus opened netvsc's channel");
        let cap = Restriction::from_data(sys.mints[0]).expect("a restriction");
        sys.netvsc = false;
        let start = Start {
            channel: machine::CHANNEL,
            mnf: false,
        };
        let window = Preempt::new(channel(m), hook);
        let a = Adapter::new(start, attach, window, None, Driver::new(q)).expect("an adapter");
        Racing {
            m,
            host,
            bus,
            sys,
            nic,
            a,
            cap,
            net: Net::new(q),
            attached: false,
            to_netvsc: false,
            to_net: false,
            received: Vec::new(),
            failure: None,
            signals: 0,
        }
    }

    fn took(&mut self, r: Result<bool, Failure>) {
        match r {
            Ok(wake) => self.to_net |= wake,
            Err(f) => self.failure = Some(f),
        }
        while self.a.note().is_some() {}
    }

    fn start(&mut self) {
        let cap = self.cap;
        let r = self.a.start(&mut Cap {
            host: &mut self.host,
            cap,
            signals: &mut self.signals,
            status: Status::SUCCESS,
            revoked: self.sys.revoked,
        });
        self.took(r.map(|()| false));
    }

    fn turn(&mut self) -> bool {
        let mut did = false;
        if self.m.take_interrupt() {
            self.bus.on_signal(&mut Hyp(&mut self.host), &mut self.sys);
            did = true;
        }
        let mut bits = 0;
        if std::mem::take(&mut self.sys.netvsc) {
            bits |= CHANNEL;
        }
        if std::mem::take(&mut self.to_netvsc) {
            bits |= FRAMES;
        }
        if bits != 0 && self.failure.is_none() {
            let cap = self.cap;
            let r = self.a.on_signal(
                bits,
                &mut Cap {
                    host: &mut self.host,
                    cap,
                    signals: &mut self.signals,
                    status: Status::SUCCESS,
                    revoked: self.sys.revoked,
                },
            );
            self.took(r);
            did = true;
        }
        if std::mem::take(&mut self.to_net) {
            if !self.attached {
                // A link block netvsc never wrote is a test failure only if
                // netvsc says it is up.
                if self.net.attach().is_err() {
                    return true;
                }
                self.attached = true;
            }
            let mut buf = [0u8; frames::MAX_FRAME];
            while let Some(n) = self.net.take_rx(&mut buf) {
                self.received.push(buf[..n].to_vec());
            }
            self.net.reclaim();
            if self.net.end_batch() {
                self.to_netvsc = true;
            }
            did = true;
        }
        did | self.host.step()
    }

    /// Turns until nothing happens, at most `n`.
    fn run(&mut self, n: usize) {
        for _ in 0..n {
            if !self.turn() && !self.m.interrupt_pending() {
                return;
            }
        }
    }
}

/// The parts of the channel frame netvsc may write: its outbound ring,
/// the inbound ring's control page (its read index), the request page and
/// the send buffer.
fn netvsc_may_write(offset: usize) -> bool {
    let inbound_control = layout::INBOUND..layout::INBOUND + layout::PAGE;
    let outbound = layout::OUTBOUND..layout::OUTBOUND + layout::OUTBOUND_PAGES * layout::PAGE;
    let request = layout::REQUEST..layout::REQUEST + layout::PAGE;
    let send = layout::SEND..layout::SEND + layout::SEND_SIZE;
    outbound.contains(&offset)
        || inbound_control.contains(&offset)
        || request.contains(&offset)
        || send.contains(&offset)
}

/// Offsets the host writes and netvsc only reads: the inbound ring's data
/// and the receive buffer.
fn host_writes(offset: usize) -> bool {
    let inbound_data =
        layout::INBOUND + layout::PAGE..layout::INBOUND + layout::INBOUND_PAGES * layout::PAGE;
    let receive = layout::RECEIVE..layout::RECEIVE + layout::RECEIVE_SIZE;
    inbound_data.contains(&offset) || receive.contains(&offset)
}

/// The host rewrites the length, data offset and data length of the data
/// packet netvsc is reading in the receive buffer, right after netvsc has
/// read all three, to a frame of 1,514 bytes at offset 36 in a message of
/// 4,000: netvsc delivers the 60-byte frame it checked, byte for byte, and
/// reads nothing past the message it checked.
#[test]
fn a_data_packet_rewritten_after_its_check_is_delivered_as_checked() {
    let m = Machine::new();
    let q = queues();
    let hook = Rc::new(Hook::new());
    let mut r = Racing::new(&m, &q, hook.clone());
    r.start();
    r.run(100_000);
    assert_eq!(r.failure, None);
    assert_eq!(r.a.step(), Step::Up);
    // The message's start: the first 4-byte read in the receive buffer of
    // a batch (`rndis::kind_of`); then, at the read after the data
    // length's (offset 12), the rewrite.
    let msg: Rc<Cell<Option<usize>>> = Rc::new(Cell::new(None));
    let rewrites = Rc::new(Cell::new(0u32));
    let past = Rc::new(Cell::new(0u32));
    let chan = channel(&m);
    {
        let (msg, rewrites, past) = (msg.clone(), rewrites.clone(), past.clone());
        let receive = layout::RECEIVE..layout::RECEIVE + layout::RECEIVE_SIZE;
        hook.set(move |at: At| {
            if !receive.contains(&at.offset) {
                return;
            }
            let Access::Read(n) = at.access else {
                return;
            };
            match msg.get() {
                None if n == 4 && chan.load32(at.offset, Relaxed) == rndis::kind::PACKET => {
                    msg.set(Some(at.offset));
                }
                Some(start) if at.offset == start + 16 && rewrites.get() == 0 => {
                    for (field, v) in [(4, 4000u32), (8, 36), (12, 1514)] {
                        chan.write(start + field, &v.to_le_bytes());
                    }
                    rewrites.set(1);
                }
                // The frame's bytes, once: 60 from offset 8 + 36 + 32
                // (after the per-packet information), and nothing past.
                Some(start) if rewrites.get() == 1 && at.offset + n > start + 76 + 60 => {
                    past.set(past.get() + 1);
                }
                _ => {}
            }
        });
    }
    let f = frame(MAC, 60, 11);
    r.nic.deliver(&f);
    r.run(100_000);
    assert!(msg.get().is_some(), "no data packet read");
    assert_eq!(rewrites.get(), 1, "the host never rewrote the packet");
    assert_eq!(past.get(), 0, "netvsc read past the frame it checked");
    assert_eq!(r.received, vec![f]);
    assert_eq!(r.a.stats().received, 1);
}

/// The host rewrites words of the inbound ring's data and of the receive
/// buffer before netvsc's reads of them, at random rates, through setup
/// and frames both ways: netvsc never panics, never writes what the host
/// writes, and writes only its own parts of the frame; every frame it
/// delivers is one net can take. A setup the race breaks is a `Failure`,
/// which `run` turns into a panic by design.
#[test]
fn a_host_racing_netvsc_s_reads_never_makes_it_panic_or_write_outside_its_parts() {
    let seeds = if cfg!(miri) { 2 } else { 120 };
    let mut ups = 0;
    let mut total_rewrites = 0;
    for seed in 0..seeds {
        let m = Machine::new();
        let q = queues();
        let hook = Rc::new(Hook::new());
        let bad_writes: Rc<RefCell<Vec<At>>> = Rc::new(RefCell::new(Vec::new()));
        let rewrites = Rc::new(Cell::new(0u64));
        {
            let chan = channel(&m);
            let bad = bad_writes.clone();
            let rewrites = rewrites.clone();
            let mut rng = Rng::new(seed);
            let rate = [5, 30, 200][seed as usize % 3];
            hook.set(move |at: At| {
                let write = matches!(
                    at.access,
                    Access::Store(_) | Access::Write(_) | Access::Swap(_) | Access::Or(_)
                );
                if write && (!netvsc_may_write(at.offset) || host_writes(at.offset)) {
                    bad.borrow_mut().push(at);
                }
                if write || !host_writes(at.offset) || rng.below(1000) >= rate {
                    return;
                }
                // A word at, before or after the one read.
                let w = (at.offset & !7) as i64 + 8 * (rng.below(5) as i64 - 2);
                let w = w as usize;
                if host_writes(w) && host_writes(w + 7) {
                    let v = match rng.below(4) {
                        0 => rng.next(),
                        1 => rng.next() & 0xFFFF_FFFF,
                        2 => u64::MAX,
                        _ => 0,
                    };
                    chan.store64(w, v, Relaxed);
                    rewrites.set(rewrites.get() + 1);
                }
            });
        }
        let mut r = Racing::new(&m, &q, hook.clone());
        r.start();
        r.run(20_000);
        if r.a.step() == Step::Up {
            ups += 1;
            for i in 0..20 {
                r.nic
                    .deliver(&frame(MAC, 14 + (i * 97) % 1500, seed + i as u64));
                if r.attached && i % 3 == 0 {
                    let _ = r.net.send(&frame(PEER, 60 + i, i as u64));
                    if r.net.end_batch() {
                        r.to_netvsc = true;
                    }
                }
                r.run(20_000);
            }
        }
        assert!(
            bad_writes.borrow().is_empty(),
            "seed {seed}: netvsc wrote {:x?}",
            &bad_writes.borrow()[..bad_writes.borrow().len().min(4)]
        );
        for f in &r.received {
            assert!(
                (frames::MIN_FRAME..=frames::MAX_FRAME).contains(&f.len()),
                "seed {seed}: a frame of {} bytes",
                f.len()
            );
        }
        total_rewrites += rewrites.get();
    }
    assert!(ups > seeds / 4, "{ups} of {seeds} runs came up");
    assert!(total_rewrites > seeds, "{total_rewrites} rewrites");
}

// ---------------------------------------------------------------------------
// Hardened: a rescind stops netvsc quietly (R25,
// docs/redteam/m10-netvsc-rescind-panic.md)
// ---------------------------------------------------------------------------

/// The host rescinds netvsc's channel mid-traffic; vmbus revokes netvsc's
/// capability (`vmbus::Bus`'s rescind, which the rig's `Sys::revoke`
/// records), so netvsc's next `SignalEvent` finds its slot empty. Before
/// R25's hardening `run` made that a panic, which ended the run; now
/// netvsc says once that the channel is gone, signals no more, drops and
/// counts what `net` sends, whose transmit buffers keep coming back, and
/// still answers `Stats`.
#[test]
fn a_rescind_mid_traffic_stops_netvsc_quietly() {
    let m = Machine::new();
    let q = queues();
    let mut r = up(&m, &q, Setup::default());
    let f = frame(PEER, 60, 5);
    r.send(&f);
    r.run();
    assert_eq!(r.failure, None);
    assert_eq!(r.nic.take_sent(), vec![f.clone()]);
    r.host.rescind(NETVSC);
    r.run();
    assert!(r.sys.revoked, "vmbus revoked netvsc's capability");
    let lines = r.lines.len();
    // The frame whose signal finds the slot empty is lost with the channel.
    r.send(&f);
    r.run();
    let gone = Failure::Revoked {
        connection: NETVSC,
        error: EMPTY_SLOT,
    };
    assert_eq!(
        (r.failure, r.a.failed(), r.a.gone()),
        (None, None, Some(gone))
    );
    assert_eq!(
        r.lines[lines..],
        [String::from(
            "netvsc: SignalEvent on connection 14: InvalidCapability(0); the channel is gone: stopping, and dropping what net sends"
        )]
    );
    // More frames than net has transmit buffers: each is dropped and its
    // buffer comes back, or `send` finds none.
    let signals = r.signals;
    let more = 3 * frames::BUFFERS as u64;
    for i in 0..more {
        r.send(&frame(PEER, 60, i));
        r.run();
    }
    assert_eq!(r.signals, signals, "a signal after the channel was gone");
    assert_eq!(r.nic.take_sent(), Vec::<Vec<u8>>::new());
    let s = r.a.stats();
    assert_eq!((s.sent, s.gone), (1, 1 + more));
    assert_eq!(r.lines.len(), lines + 1, "the note came more than once");
    assert_eq!(r.failure, None);
}
