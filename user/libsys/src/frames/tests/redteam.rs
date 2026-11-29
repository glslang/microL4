//! M10 red team, brief 7, attack 7 (`docs/redteam/briefs/7-interrupts-ports-dma.md`):
//! the double fetch on the frame queues (I8). One side's memory rewrites
//! every index and entry the other side writes, with a new value, right
//! after this side reads it, as a hostile peer racing it from another
//! address space would. Between two reads of a queue's `head` the side
//! reads each entry at most once; every frame it takes is as long as an
//! entry it read said; and it never panics. Run for `net`'s side against
//! a hostile driver and for the driver's against a hostile `net`.

use core::cell::{Cell, RefCell};
use core::sync::atomic::Ordering;
use std::vec::Vec;

use super::*;
use crate::mem::{Memory, Ram, Width};

/// One read of a raced word: its offset and the value it got.
#[derive(Clone, Copy, Debug)]
struct Load {
    offset: usize,
    value: u32,
}

/// A side's view of the frame: the frame itself, except that each read
/// of the peer's words (the `head` and entries of the queues this side
/// consumes, the `tail` of those it produces) is logged and then
/// overwritten.
struct Racing<'a> {
    ram: &'a Ram,
    /// The queues this side consumes.
    consumes: [Queue; 2],
    /// The queues it produces.
    produces: [Queue; 2],
    rng: Cell<u64>,
    log: RefCell<Vec<Load>>,
}

impl<'a> Racing<'a> {
    fn new(ram: &'a Ram, role: Role, seed: u64) -> Racing<'a> {
        let fills = role.fills();
        let empties = role.peer().fills();
        Racing {
            ram,
            consumes: [fills.free(), empties.filled()],
            produces: [fills.filled(), empties.free()],
            rng: Cell::new(seed),
            log: RefCell::new(Vec::new()),
        }
    }

    fn next(&self) -> u64 {
        let mut x = self.rng.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng.set(x);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// The queue whose entry `offset` is, if this side consumes it.
    fn entry_of(&self, offset: usize) -> Option<Queue> {
        self.consumes.into_iter().find(|q| {
            let e = q.entry(0);
            (e..e + 4 * BUFFERS).contains(&offset)
        })
    }

    fn raced(&self, offset: usize) -> bool {
        self.entry_of(offset).is_some()
            || self.consumes.iter().any(|q| q.head() == offset)
            || self.produces.iter().any(|q| q.tail() == offset)
    }

    /// The value the racing peer writes over a word just read: mostly a
    /// plausible one, so that the side takes entries.
    fn rewrite(&self, offset: usize, v: u32) -> u32 {
        let plausible = !self.next().is_multiple_of(4);
        if let Some(q) = self.entry_of(offset) {
            if !plausible {
                return self.next() as u32;
            }
            let index = (self.next() % BUFFERS as u64) as u16;
            let len = if q.is_filled() {
                (MIN_FRAME as u64 + self.next() % (MAX_FRAME - MIN_FRAME + 1) as u64) as u16
            } else {
                0
            };
            Entry { index, len }.word()
        } else if self.consumes.iter().any(|q| q.head() == offset) {
            // A head a little ahead; never one out of reach for good.
            v.wrapping_add(1 + (self.next() % 4) as u32)
        } else if plausible {
            // A tail the side's own head allows.
            v.wrapping_add((self.next() % 2) as u32)
        } else {
            self.next() as u32
        }
    }
}

impl Memory for Racing<'_> {
    fn len(&self) -> usize {
        self.ram.len()
    }
    fn load(&self, offset: usize, width: Width, order: Ordering) -> u64 {
        let v = self.ram.load(offset, width, order);
        if self.raced(offset) {
            assert_eq!(width, Width::Dword, "a raced word read at {width:?}");
            self.log.borrow_mut().push(Load {
                offset,
                value: v as u32,
            });
            let new = self.rewrite(offset, v as u32);
            self.ram.store(offset, width, new.into(), Ordering::Relaxed);
        }
        v
    }
    fn store(&self, offset: usize, width: Width, value: u64, order: Ordering) {
        self.ram.store(offset, width, value, order)
    }
    fn swap(&self, offset: usize, width: Width, value: u64, order: Ordering) -> u64 {
        self.ram.swap(offset, width, value, order)
    }
    fn or(&self, offset: usize, width: Width, bits: u64, order: Ordering) -> u64 {
        self.ram.or(offset, width, bits, order)
    }
    fn read(&self, offset: usize, out: &mut [u8]) {
        assert!(
            !(offset..offset + out.len()).any(|o| self.raced(o)),
            "a raced word read as bytes at {offset:#x}"
        );
        self.ram.read(offset, out)
    }
    fn write(&self, offset: usize, bytes: &[u8]) {
        self.ram.write(offset, bytes)
    }
}

/// Checks one round's reads: between two reads of a consumed queue's
/// `head`, each of its entries at most once; returns the lengths the
/// filled queue's entries read gave.
fn read_once(r: &Racing<'_>, round: usize) -> Vec<usize> {
    let log = r.log.borrow();
    let mut lens = Vec::new();
    for q in r.consumes {
        let mut seen: Vec<usize> = Vec::new();
        for l in log.iter() {
            if l.offset == q.head() {
                seen.clear();
            } else if r.entry_of(l.offset) == Some(q) {
                assert!(
                    !seen.contains(&l.offset),
                    "round {round}: {q:?}'s entry at {:#x} read twice between two heads",
                    l.offset
                );
                seen.push(l.offset);
                if q.is_filled() {
                    lens.push(usize::from(Entry::from_word(l.value).len));
                }
            }
        }
    }
    lens
}

#[test]
fn net_reads_each_entry_once_and_uses_it_as_read_against_a_racing_driver() {
    let ram = ram();
    let mut d = Driver::new(&ram);
    d.start(Link::new(MAC, true));
    d.end_batch();
    let racing = Racing::new(&ram, Role::Net, 0x0DD_F00D);
    let mut n = Net::new(&racing);
    n.attach().expect("the link block");
    n.end_batch();
    let mut out = [0u8; MAX_FRAME];
    let mut taken = 0;
    let rounds = if cfg!(miri) { 4 } else { 300 };
    for round in 0..rounds {
        racing.log.borrow_mut().clear();
        for i in 0..round % 6 {
            let _ = d.deliver(&frame(14 + (round * 37 + i * 101) % 1500, i as u8));
            let _ = n.send(&frame(60 + i, i as u8));
        }
        d.end_batch();
        let mut got = Vec::new();
        while let Some(len) = n.take_rx(&mut out) {
            got.push(len);
        }
        n.reclaim();
        n.end_batch();
        while d.take_tx(&mut out).is_some() {}
        d.reclaim();
        d.end_batch();
        let lens = read_once(&racing, round);
        for len in &got {
            assert!(
                lens.contains(len),
                "round {round}: net took {len} bytes, but its entries said {lens:?}"
            );
        }
        taken += got.len();
    }
    assert!(cfg!(miri) || taken > 100, "net took {taken} frames");
}

#[test]
fn the_driver_reads_each_entry_once_and_uses_it_as_read_against_a_racing_net() {
    let ram = ram();
    let racing = Racing::new(&ram, Role::Driver, 0xBAD_5EED);
    let mut d = Driver::new(&racing);
    d.start(Link::new(MAC, true));
    d.end_batch();
    let mut n = Net::new(&ram);
    n.attach().expect("the link block");
    n.end_batch();
    let mut out = [0u8; MAX_FRAME];
    let mut taken = 0;
    let rounds = if cfg!(miri) { 4 } else { 300 };
    for round in 0..rounds {
        racing.log.borrow_mut().clear();
        for i in 0..round % 6 {
            let _ = n.send(&frame(14 + (round * 53 + i * 97) % 1500, i as u8));
            let _ = d.deliver(&frame(60 + i, i as u8));
        }
        n.end_batch();
        let mut got = Vec::new();
        while let Some(len) = d.take_tx(&mut out) {
            got.push(len);
        }
        d.reclaim();
        d.end_batch();
        while n.take_rx(&mut out).is_some() {}
        n.reclaim();
        n.end_batch();
        let lens = read_once(&racing, round);
        for len in &got {
            assert!(
                lens.contains(len),
                "round {round}: the driver took {len} bytes, but its entries said {lens:?}"
            );
        }
        taken += got.len();
    }
    assert!(cfg!(miri) || taken > 100, "the driver took {taken} frames");
}
