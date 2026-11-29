//! M10 red team, brief 7, attack 7 (`docs/redteam/briefs/7-interrupts-ports-dma.md`):
//! a hostile device against the driver (I5) and the frame queues' rules
//! kept on the driver's side (I8).
//!
//! - [`a_hostile_device_is_never_followed`]: once the model device has
//!   set the driver up, the device turns hostile and writes only the used
//!   rings: random elements (an `id` past 64, used twice, never posted;
//!   lengths from 0 to `u32::MAX`), used indices that jump ahead, go back
//!   or wrap, and the used flags, between the driver's signals and `net`'s
//!   sends and takes. The driver never panics, never changes a
//!   descriptor's address, gives each receive descriptor back to the
//!   device after every signal, gives `net` only frames of a length the
//!   queues allow, and keeps the frame queues' owners' rule, with no bad
//!   entry on either side.
//! - [`each_used_field_is_read_once_and_used_as_read`]: the double fetch.
//!   The driver's DMA memory rewrites a used element's `id` or `len` with
//!   a new value after every read of it, as a device racing the driver
//!   would; so does a used index, after every read. Between two reads of
//!   a queue's used index the driver reads each field of each element at
//!   most once, and every frame it gives `net` is as long as a `len` it
//!   read, less the header.

use std::cell::{Cell, RefCell};
use std::vec::Vec;

use proptest::prelude::*;

use libsys::frames::{self, MAX_FRAME, MIN_FRAME, Pool};
use libsys::mem::{Memory, Ram, Width};

use super::device::{Config, Device};
use super::{BASE, Mem, args, frame};
use crate::layout::{self, BUFFER_SIZE, QUEUE_SIZE};
use crate::virtq::off;
use crate::{Driver, HEADER};

/// Where queue `q`'s used ring's fields lie in the DMA frame.
fn used_idx(q: u16) -> usize {
    layout::ring(q) + off::USED_IDX
}

fn used_elem(q: u16, k: u16) -> usize {
    layout::ring(q) + off::used_elem(k)
}

/// Every descriptor still names its own buffer, with a length that fits
/// it.
fn descriptors_unchanged(dma: &Ram) {
    for q in 0..2 {
        for i in 0..QUEUE_SIZE {
            let d = layout::ring(q) + off::desc(i);
            let addr = dma.load64(d + off::DESC_ADDR, core::sync::atomic::Ordering::Relaxed);
            let len = dma.load32(d + off::DESC_LEN, core::sync::atomic::Ordering::Relaxed);
            assert_eq!(
                addr,
                BASE + layout::buffer(q, i) as u64,
                "queue {q} descriptor {i}"
            );
            assert!(
                len as usize <= BUFFER_SIZE,
                "queue {q} descriptor {i} length {len}"
            );
        }
    }
}

#[derive(Clone, Debug)]
enum Op {
    /// The device writes used element `k` of queue `q`.
    Elem { q: u16, k: u16, id: u32, len: u32 },
    /// The device moves queue `q`'s used index by `delta`.
    Idx { q: u16, delta: u16 },
    /// The device sets or clears queue `q`'s `NO_NOTIFY`.
    Flags { q: u16, flags: u16 },
    /// The driver runs, as on any signal.
    Signal,
    /// `net` sends `n` frames.
    Send { n: usize, len: usize },
    /// `net` takes what `RX_FILLED` holds.
    Take,
}

fn id() -> impl Strategy<Value = u32> {
    prop_oneof![6 => 0u32..64, 1 => 64u32..70, 1 => Just(u32::MAX), 1 => any::<u32>()]
}

fn len() -> impl Strategy<Value = u32> {
    let h = HEADER as u32;
    prop_oneof![
        4 => (h + MIN_FRAME as u32)..=(h + MAX_FRAME as u32),
        1 => prop_oneof![
            Just(0u32),
            Just(h - 1),
            Just(h),
            Just(h + MIN_FRAME as u32 - 1),
            Just(h + MAX_FRAME as u32 + 1),
            Just(BUFFER_SIZE as u32),
            Just(BUFFER_SIZE as u32 + 1),
            Just(u32::MAX),
        ],
        1 => any::<u32>(),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0u16..2, any::<u16>(), id(), len()).prop_map(|(q, k, id, len)| Op::Elem { q, k, id, len }),
        3 => (0u16..2, prop_oneof![4 => 1u16..=8, 1 => 60u16..=70, 1 => Just(0xFFFF), 1 => any::<u16>()])
            .prop_map(|(q, delta)| Op::Idx { q, delta }),
        1 => (0u16..2, 0u16..4).prop_map(|(q, flags)| Op::Flags { q, flags }),
        5 => Just(Op::Signal),
        2 => (1usize..=40, 14usize..=1514).prop_map(|(n, len)| Op::Send { n, len }),
        2 => Just(Op::Take),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 2 } else { 256 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn a_hostile_device_is_never_followed(
        ops in prop::collection::vec(op(), 1..if cfg!(miri) { 16 } else { 120 })
    ) {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        let mem = Mem::new();
        let dev = Device::new(&mem.dma, BASE, Config::qemu());
        let mut w = super::World::up(&dev, &mem);
        // From here only the ops write the used rings; the model device is
        // not asked again, since a hostile device breaks its own view.
        let mut bad = w.driver.counters().bad_used;
        let mut seq = 0;
        for op in &ops {
            match *op {
                Op::Elem { q, k, id, len } => {
                    let e = used_elem(q, k);
                    mem.dma.store32(e + off::USED_ID, id, Relaxed);
                    mem.dma.store32(e + off::USED_LEN, len, Relaxed);
                }
                Op::Idx { q, delta } => {
                    let i = mem.dma.load16(used_idx(q), Relaxed);
                    mem.dma.store16(used_idx(q), i.wrapping_add(delta), Release);
                }
                Op::Flags { q, flags } => {
                    mem.dma.store16(layout::ring(q) + off::USED_FLAGS, flags, Relaxed);
                }
                Op::Signal => {
                    w.driver.on_signal(&mut w.queues);
                    prop_assert_eq!(
                        w.driver.queues()[0].posted(),
                        u64::MAX,
                        "every receive descriptor the device's again"
                    );
                }
                Op::Send { n, len } => {
                    for _ in 0..n {
                        seq += 1;
                        let _ = w.net.send(&frame(len, seq));
                    }
                    let _ = w.net.end_batch();
                }
                Op::Take => {
                    for f in w.net_take() {
                        prop_assert!((MIN_FRAME..=MAX_FRAME).contains(&f.len()), "{}", f.len());
                    }
                }
            }
            descriptors_unchanged(&mem.dma);
            for pool in Pool::ALL {
                let (d, n) = (w.queues.owned(pool).0, w.net.owned(pool).0);
                prop_assert_eq!(d & n, 0, "a {:?} buffer with two owners", pool);
            }
            prop_assert_eq!(w.queues.counters().bad, 0);
            prop_assert_eq!(w.net.counters().bad, 0);
            let now = w.driver.counters().bad_used;
            prop_assert!(now >= bad);
            bad = now;
        }
    }
}

/// One load the driver made of a used ring: its offset and the value it
/// got.
#[derive(Clone, Copy, Debug)]
struct Load {
    offset: usize,
    value: u64,
}

/// The driver's view of the DMA frame: the frame itself, except that
/// every read of a used ring's index or of an element's `id` or `len`
/// is logged and then overwritten with a new value, as a device that
/// writes between any two of the driver's reads would.
struct Racing<'a> {
    ram: &'a Ram,
    rng: Cell<u64>,
    log: RefCell<Vec<Load>>,
}

impl Racing<'_> {
    fn next(&self) -> u64 {
        let mut x = self.rng.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng.set(x);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Whether `offset` is a used ring's index or an element's field.
    fn raced(offset: usize) -> bool {
        (0..2).any(|q| {
            let used = layout::ring(q) + layout::USED;
            offset == used + 2 || (used + 4..used + layout::USED_SIZE).contains(&offset)
        })
    }
}

impl Memory for Racing<'_> {
    fn len(&self) -> usize {
        self.ram.len()
    }
    fn load(&self, offset: usize, width: Width, order: core::sync::atomic::Ordering) -> u64 {
        let v = self.ram.load(offset, width, order);
        if Self::raced(offset) {
            self.log.borrow_mut().push(Load { offset, value: v });
            // Mostly a plausible value, so that elements are taken: an
            // index a little ahead, an id the driver posted, a length that
            // fits; else anything.
            let plausible = !self.next().is_multiple_of(4);
            let is_id = width == Width::Dword && (offset - layout::USED - 4) % 8 == off::USED_ID;
            // The index always moves a little ahead: one jump out of reach
            // would leave the driver taking nothing for good, which the
            // proptest above covers.
            let new = match (plausible, width) {
                (_, Width::Word) => v.wrapping_add(1 + self.next() % 8),
                (false, _) => self.next(),
                (true, _) if is_id => self.next() % u64::from(QUEUE_SIZE),
                (true, _) => {
                    let span = (MAX_FRAME - MIN_FRAME + 1) as u64;
                    (HEADER + MIN_FRAME) as u64 + self.next() % span
                }
            };
            self.ram
                .store(offset, width, new, core::sync::atomic::Ordering::Relaxed);
        }
        v
    }
    fn store(&self, offset: usize, width: Width, value: u64, order: core::sync::atomic::Ordering) {
        self.ram.store(offset, width, value, order)
    }
    fn swap(
        &self,
        offset: usize,
        width: Width,
        value: u64,
        order: core::sync::atomic::Ordering,
    ) -> u64 {
        self.ram.swap(offset, width, value, order)
    }
    fn or(
        &self,
        offset: usize,
        width: Width,
        bits: u64,
        order: core::sync::atomic::Ordering,
    ) -> u64 {
        self.ram.or(offset, width, bits, order)
    }
    fn read(&self, offset: usize, out: &mut [u8]) {
        assert!(
            !(offset..offset + out.len()).any(Self::raced),
            "a used ring read as bytes at {offset:#x}"
        );
        self.ram.read(offset, out)
    }
    fn write(&self, offset: usize, bytes: &[u8]) {
        self.ram.write(offset, bytes)
    }
}

#[test]
fn each_used_field_is_read_once_and_used_as_read() {
    let mem = Mem::new();
    let dev = Device::new(&mem.dma, BASE, Config::qemu());
    let racing = Racing {
        ram: &mem.dma,
        rng: Cell::new(0xD0_0B1E_FE7C),
        log: RefCell::new(Vec::new()),
    };
    let mut queues = frames::Driver::new(&mem.queues);
    let mut driver: Driver<_, &Racing<'_>> =
        Driver::start(&args(), dev.regions(), &racing, &mut queues)
            .unwrap_or_else(|e| panic!("refused: {e}"));
    let mut net = frames::Net::new(&mem.queues);
    queues.end_batch();
    net.attach().expect("the link block");
    net.end_batch();
    let rounds = if cfg!(miri) { 4 } else { 400 };
    let mut buf = [0u8; MAX_FRAME];
    let mut seq = 0;
    for round in 0..rounds {
        racing.log.borrow_mut().clear();
        // net keeps the driver busy on both queues.
        for _ in 0..(round % 5) {
            seq += 1;
            let _ = net.send(&frame(60 + (seq % 1400) as usize, seq));
        }
        net.end_batch();
        driver.on_signal(&mut queues);
        assert_eq!(driver.queues()[0].posted(), u64::MAX, "round {round}");
        descriptors_unchanged(&mem.dma);
        let log = racing.log.borrow().clone();
        // Between two reads of a queue's used index, each field once.
        for q in 0..2u16 {
            let mut seen: Vec<usize> = Vec::new();
            for l in &log {
                if l.offset == used_idx(q) {
                    seen.clear();
                } else if (used_elem(q, 0)..used_elem(q, 0) + 8 * QUEUE_SIZE as usize)
                    .contains(&l.offset)
                {
                    assert!(
                        !seen.contains(&l.offset),
                        "round {round}: queue {q}'s used field at {:#x} read twice",
                        l.offset
                    );
                    seen.push(l.offset);
                }
            }
        }
        // Every frame net gets is as long as a len the driver read.
        let lens: Vec<u64> = log
            .iter()
            .filter(|l| {
                let base = used_elem(0, 0);
                (base..base + 8 * QUEUE_SIZE as usize).contains(&l.offset)
                    && (l.offset - base) % 8 == off::USED_LEN
            })
            .map(|l| l.value & 0xFFFF_FFFF)
            .collect();
        while let Some(n) = net.take_rx(&mut buf) {
            assert!(
                lens.contains(&((n + HEADER) as u64)),
                "round {round}: a frame of {n} bytes, but the lengths read were {lens:?}"
            );
        }
        net.end_batch();
        for pool in Pool::ALL {
            assert_eq!(queues.owned(pool).0 & net.owned(pool).0, 0);
        }
    }
    assert!(
        cfg!(miri) || driver.counters().received > 50,
        "the race delivered frames: {:?}",
        driver.counters()
    );
}
