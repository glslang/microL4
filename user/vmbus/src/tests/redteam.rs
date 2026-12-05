//! M10 red team, brief 8 (`docs/redteam/briefs/8-hyperv.md`): what a
//! hostile VMBus host can make of vmbus, beyond `hostile.rs`.
//!
//! - **R4 re-tested:** the only capability vmbus mints carries `signal`
//!   alone, whatever connection the host's netvsc offer names: the
//!   message connection 1, 0, `2^24 - 1`, or another offer's (R20); a
//!   connection of `2^24` or more is refused at the offer, so the Mint's
//!   word is never built from it.
//! - **The double fetch:** the host rewrites SINT 2's slot (its type, its
//!   size, its flags, its payload) between any two of `synic::take`'s
//!   reads of it: every field is read once, the copy's size is the size
//!   read, nothing past the slot or past that size is read, and vmbus never
//!   panics or loops.
//! - **A rescind during teardown:** setup refused, the host's teardown
//!   answer held, the channel rescinded meanwhile: vmbus stops without a
//!   panic, and the late answer is ignored.

use core::cell::{Cell, RefCell};
use core::sync::atomic::Ordering;

use hvmock::{OfferSpec, REFUSED, Restriction};
use libsys::mem::{Memory, Width};
use libsys::proto::Refusal;

use super::*;
use crate::synic::{SLOT, SLOT_SIZE};

// ---------------------------------------------------------------------------
// R4: no capability with `post` leaves vmbus
// ---------------------------------------------------------------------------

/// Brings vmbus up on a host whose first netvsc offer is `first`, after
/// the mock's storvsc on channel 1 and connection 1; returns the Mint
/// data words vmbus used and its lines.
fn mints_for(first: OfferSpec) -> (Vec<u64>, Vec<String>, bool) {
    let m = Machine::new();
    let cfg = Config {
        offers: vec![OfferSpec::storvsc(1, 1), first, OfferSpec::netvsc(15, 15)],
        ..Config::default()
    };
    let mut r = Rig::new(&m, cfg);
    r.start();
    let up = r.bus.attached(Kind::Netvsc).is_some();
    (r.sys.mints.clone(), r.sys.lines.clone(), up)
}

/// Whatever connection the host's first netvsc offer names, vmbus mints
/// netvsc one capability, restricted to that connection with `signal`
/// alone: bit 24 (`post`) is never set and the word is never 0, which
/// would copy the unrestricted capability. That holds for the VMBus
/// message connection itself (1), for connection 0, for `2^24 - 1`, and
/// for another offer's connection (R20: the host's choice). A connection
/// of `2^24` is refused at the offer, so the next netvsc offer wins and
/// `mint_data` never panics. And the minted capability, on the mock host,
/// can signal only its connection and post nowhere.
#[test]
fn no_capability_with_post_ever_leaves_vmbus() {
    for (what, first, want) in [
        ("the message connection", OfferSpec::netvsc(14, 1), 1),
        ("connection 0", OfferSpec::netvsc(14, 0), 0),
        (
            "the last connection",
            OfferSpec::netvsc(14, 0xFF_FFFF),
            0xFF_FFFF,
        ),
        ("storvsc's connection", OfferSpec::netvsc(14, 1), 1),
        ("reserved bits", OfferSpec::netvsc(14, 1 << 24), 15),
        (
            "a reserved high bit",
            OfferSpec::netvsc(14, 1 << 31 | 7),
            15,
        ),
    ] {
        let (mints, lines, up) = mints_for(first);
        assert!(up, "{what}: {lines:?}");
        assert_eq!(mints.len(), 1, "{what}");
        let d = mints[0];
        assert_eq!(d, u64::from(want) | 1 << 25, "{what}");
        assert_eq!(d & 1 << 24, 0, "{what}: post");
        assert_ne!(d, 0, "{what}: a copy of the unrestricted capability");
        assert_eq!(d >> 26, 0, "{what}: reserved bits");
        let cap = Restriction::from_data(d).expect("a restriction");
        assert_eq!(
            cap,
            Restriction {
                connection: want,
                post: false,
                signal: true
            }
        );
        assert_eq!(Bus::<Page<'_>>::mint_data(want), d);
    }
}

/// vmbus mints once per channel brought up, never again: a rescind
/// revokes it, and a fresh netvsc offer after that, even of the same
/// channel on the message connection, opens nothing and mints nothing.
#[test]
fn a_re_offer_after_a_rescind_mints_nothing() {
    let m = Machine::new();
    let mut r = Rig::new(&m, Config::default());
    r.start();
    assert_eq!(r.sys.mints.len(), 1);
    r.host.rescind(NETVSC);
    r.run();
    assert_eq!(r.sys.revokes, 1);
    let posted = r.host.posts().len();
    r.host.offer(OfferSpec::netvsc(NETVSC, 1));
    r.host.offer(OfferSpec::netvsc(20, 20));
    r.run();
    assert_eq!(r.sys.mints.len(), 1);
    assert_eq!(
        r.host.posts().len(),
        posted,
        "vmbus posted after the rescind"
    );
    assert!(r.bus.stopped(Kind::Netvsc));
    assert_eq!(
        r.bus
            .request(Request::Attach(Kind::Netvsc), |_| panic!("saved")),
        Answer::Refused(Refusal::Unavailable)
    );
}

// ---------------------------------------------------------------------------
// A rescind during teardown
// ---------------------------------------------------------------------------

/// The host refuses the receive buffer's GPADL, holds its answer to the
/// teardown that follows, and rescinds the channel meanwhile: vmbus stops
/// without touching the channel it no longer has, and ignores the late
/// answer.
#[test]
fn a_rescind_during_teardown_stops_vmbus_without_a_panic() {
    let m = Machine::new();
    // The ring's GPADL is requests 2 and 3, CHOPEN 4, the receive
    // buffer's GPADL 5 to 14; then CHCLOSE and the ring's GPADL_DISCONN.
    let cfg = Config {
        gpadl_status: vec![0, REFUSED],
        hold_from: Some(15),
        ..Config::default()
    };
    let mut r = Rig::new(&m, cfg);
    r.start();
    assert!(r.host.held() >= 1, "{:?}", r.kinds());
    assert!(r.bus.stopped(Kind::Netvsc));
    r.host.rescind(NETVSC);
    r.run();
    r.host.resume();
    r.run();
    assert!(r.bus.stopped(Kind::Netvsc));
    assert!(r.sys.mints.is_empty());
    assert_eq!(r.sys.revokes, 0);
    assert!(
        r.lines().contains(&"vmbus: netvsc channel 14 rescinded"),
        "{:?}",
        r.lines()
    );
}

// ---------------------------------------------------------------------------
// The double fetch: SINT 2's slot rewritten between vmbus's reads
// ---------------------------------------------------------------------------

/// One access vmbus made to the SIM, and what a load returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seen {
    offset: usize,
    width: usize,
    load: Option<u64>,
}

/// The SIM page, whose host rewrites SINT 2's slot before each of the
/// guest's accesses to it, from a seed; every access is recorded.
struct Racy<'m> {
    inner: Page<'m>,
    rng: RefCell<Rng>,
    /// Rewrites per mille before each access.
    rate: u64,
    seen: RefCell<Vec<Seen>>,
    rewrites: Cell<u64>,
}

impl<'m> Racy<'m> {
    fn new(inner: Page<'m>, seed: u64, rate: u64) -> Racy<'m> {
        Racy {
            inner,
            rng: RefCell::new(Rng::new(seed)),
            rate,
            seen: RefCell::new(Vec::new()),
            rewrites: Cell::new(0),
        }
    }

    /// The host, on its own processor: a new type, size, flags or payload
    /// word in the slot, at random.
    fn race(&self) {
        let mut rng = self.rng.borrow_mut();
        if rng.below(1000) >= self.rate {
            return;
        }
        self.rewrites.set(self.rewrites.get() + 1);
        let ram = &self.inner;
        match rng.below(5) {
            0 => {
                let t = [0, 1, 2, 0x8000_0010, u32::MAX][rng.below(5) as usize];
                ram.store32(SLOT, t, Ordering::Relaxed);
            }
            1 => ram.store8(SLOT + 4, rng.next() as u8, Ordering::Relaxed),
            2 => ram.store8(SLOT + 5, rng.next() as u8, Ordering::Relaxed),
            3 => {
                let at = SLOT + 8 * rng.below(32) as usize;
                ram.store64(at, rng.next(), Ordering::Relaxed);
            }
            _ => {
                // A whole fresh message: type 1, a size up to 255.
                let size = rng.below(256);
                ram.store64(SLOT, 1 | size << 32, Ordering::Relaxed);
            }
        }
    }

    fn note(&self, offset: usize, width: usize, load: Option<u64>) {
        self.seen.borrow_mut().push(Seen {
            offset,
            width,
            load,
        });
    }
}

impl Memory for Racy<'_> {
    fn len(&self) -> usize {
        self.inner.len()
    }
    fn load(&self, offset: usize, width: Width, order: Ordering) -> u64 {
        self.race();
        let v = self.inner.load(offset, width, order);
        self.note(offset, width.bytes(), Some(v));
        v
    }
    fn store(&self, offset: usize, width: Width, value: u64, order: Ordering) {
        self.race();
        self.note(offset, width.bytes(), None);
        self.inner.store(offset, width, value, order)
    }
    fn swap(&self, offset: usize, width: Width, value: u64, order: Ordering) -> u64 {
        self.race();
        self.note(offset, width.bytes(), None);
        self.inner.swap(offset, width, value, order)
    }
    fn or(&self, offset: usize, width: Width, bits: u64, order: Ordering) -> u64 {
        self.race();
        self.note(offset, width.bytes(), None);
        self.inner.or(offset, width, bits, order)
    }
    fn read(&self, offset: usize, out: &mut [u8]) {
        self.race();
        self.note(offset, out.len(), None);
        self.inner.read(offset, out)
    }
    fn write(&self, offset: usize, bytes: &[u8]) {
        self.race();
        self.note(offset, bytes.len(), None);
        self.inner.write(offset, bytes)
    }
    fn fence(&self, order: Ordering) {
        self.inner.fence(order)
    }
}

/// `Eom`s, for `take`.
#[derive(Default)]
struct Eoms(u64);

impl Hypervisor for Eoms {
    fn post_message(&mut self, _: u32, _: u32, _: &[u8]) -> Status {
        panic!("take posted");
    }
    fn signal_event(&mut self, _: u32, _: u16) -> Status {
        panic!("take signalled");
    }
    fn eom(&mut self) {
        self.0 += 1;
    }
    fn vp_index(&mut self) -> u32 {
        0
    }
}

/// The host rewrites SINT 2's slot before any of `take`'s accesses, at
/// random: each take reads the slot's 64-bit header once and takes the
/// size, the type and the flags from that one read; it reads the payload
/// words that size covers (at most 30) and no more, the origination once,
/// nothing outside the slot; its copy's bytes past the size are 0, and a
/// size over 240 gives no payload. Nothing panics, and the slot is
/// emptied each time.
#[test]
fn every_slot_field_is_read_once_under_a_racing_host() {
    let seeds = if cfg!(miri) { 20 } else { 4000 };
    let mut takes = 0;
    for seed in 0..seeds {
        let m = Machine::new();
        let sim = Racy::new(m.sim(), seed, [50, 300, 1000][seed as usize % 3]);
        let mut hv = Eoms::default();
        for _ in 0..8 {
            // A message in the slot, as the hypervisor delivers one.
            let size = (seed * 37) % 256;
            sim.inner
                .store64(SLOT, 1 | size << 32 | 1 << 40, Ordering::Relaxed);
            sim.seen.borrow_mut().clear();
            let Some(t) = synic::take(&sim, &mut hv) else {
                continue;
            };
            takes += 1;
            let seen = sim.seen.borrow().clone();
            for s in &seen {
                assert!(
                    s.offset >= SLOT && s.offset + s.width <= SLOT + SLOT_SIZE,
                    "seed {seed}: an access outside slot 2: {s:?}"
                );
            }
            let heads: Vec<u64> = seen
                .iter()
                .filter(|s| s.offset == SLOT && s.width == 8)
                .filter_map(|s| s.load)
                .collect();
            assert_eq!(heads.len(), 1, "seed {seed}: {seen:x?}");
            let head = heads[0];
            assert_eq!(t.message.kind, head as u32, "seed {seed}");
            assert_eq!(t.message.size, (head >> 32) as u8, "seed {seed}");
            assert_eq!(t.message.flags, (head >> 40) as u8, "seed {seed}");
            let size = usize::from(t.message.size);
            let words = size.min(240).div_ceil(8);
            let payload: Vec<usize> = seen
                .iter()
                .filter(|s| s.offset >= SLOT + 16 && s.load.is_some())
                .map(|s| s.offset)
                .collect();
            let want: Vec<usize> = (0..words).map(|i| SLOT + 16 + 8 * i).collect();
            assert_eq!(payload, want, "seed {seed}: payload words for size {size}");
            let origins = seen
                .iter()
                .filter(|s| s.offset == SLOT + 8 && s.load.is_some())
                .count();
            assert_eq!(origins, 1, "seed {seed}");
            assert!(t.message.bytes[size.min(240)..].iter().all(|&b| b == 0));
            assert_eq!(t.message.payload().is_none(), size > 240);
            // Emptied: a store of 0 to MessageType.
            assert!(seen.iter().any(|s| s.offset == SLOT && s.load.is_none()));
        }
    }
    assert!(takes > seeds, "{takes} takes");
}

/// The whole bus over a SIM the host rewrites at random while vmbus reads
/// it, on top of the mock host's honest messages: vmbus never panics but
/// in the one way its design chooses (a host that, as vmbus reads it,
/// takes none of the three versions), never loops (each signal ends), and
/// never names a page outside root's (the mock fails any other); it may
/// count messages as ignored, or not come up at all. Only a signal-only
/// capability is ever minted.
#[test]
fn the_bus_survives_a_host_racing_its_slot() {
    let seeds = if cfg!(miri) { 2 } else { 300 };
    let mut designed = 0;
    for seed in 0..seeds {
        let run = std::panic::catch_unwind(|| {
            let m = Machine::new();
            let mut host = Host::new(&m, Config::default());
            let sim = Racy::new(m.sim(), seed, 20 + seed % 200);
            let sief = Racy::new(m.sief(), seed, 0);
            let mut bus = Bus::new(START, sim, sief);
            let mut sys = Recorder::default();
            bus.start(&mut host, &mut sys);
            for _ in 0..2000 {
                let mut did = false;
                if m.take_interrupt() {
                    bus.on_signal(&mut host, &mut sys);
                    did = true;
                }
                if !(did | host.step()) {
                    break;
                }
            }
            sys.mints
        });
        match run {
            Ok(mints) => {
                for d in mints {
                    assert_eq!(d & 1 << 24, 0, "seed {seed}");
                    assert_eq!(d >> 25, 1, "seed {seed}");
                }
            }
            Err(e) => {
                let why = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).into()))
                    .unwrap_or_default();
                assert!(
                    why.contains("the host accepts none of VMBus"),
                    "seed {seed}: {why}"
                );
                designed += 1;
            }
        }
    }
    assert!(designed < seeds, "every run refused contact");
}
