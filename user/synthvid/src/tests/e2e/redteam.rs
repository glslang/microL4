//! M12 red team: what a racing VMBus host can make of synthvid's outbound
//! ring, beyond `e2e.rs`, in M10 brief 8's model of a host on its own
//! processor that writes the ring's control page between any two of the
//! driver's accesses to it (`preempt.rs`).

use std::sync::atomic::Ordering::SeqCst;

use libsys::mem::Memory;
use vmchan::ring;

use super::preempt::Access;
use super::*;

/// The outbound ring's data bytes: its pages less the control page.
const DATA: u32 = (layout::OUTBOUND_PAGES * layout::PAGE - ring::CONTROL) as u32;

/// More loads of the outbound read index than one `DAMAGE` signal makes
/// with any bound on its tries.
const LOADS: u64 = 10_000;

/// A host that moves its read index back: before each `Outbound::write`
/// synthvid finds the ring full (the read index 8 bytes past its write
/// index, which no honest host ever sets), and before each
/// `Outbound::ask_room` it finds the ring empty. netvsc gives up after
/// its second try and waits for the host's signal (`adapter.rs`, `write`);
/// synthvid's `Video::send` tries again for as long as the host keeps it
/// up, at priority 135, above term and tui. The hook panics past
/// [`LOADS`], so the test ends.
#[test]
#[ignore = "red team: synthvid's send retries without bound against a host that moves its read index back"]
fn a_host_that_moves_its_read_index_back_cannot_keep_synthvid_sending_for_ever() {
    let m = Machine::new();
    let d = page();
    let mut r = Rig::up(&m, &d, GOP);
    r.feature(true);
    assert_eq!(r.v.pending(), Rect::NONE);
    let dirts = r.dev.dirts().len();
    // The host's own view of the channel frame, outside the hook.
    let control = m.window(machine::VIDEO_CHANNEL, layout::CHANNEL_SIZE as u64);
    let read = layout::OUTBOUND + ring::READ_INDEX;
    let write = layout::OUTBOUND + ring::WRITE_INDEX;
    let loads = Rc::new(Cell::new(0u64));
    let counted = loads.clone();
    r.hook.set(move |at| {
        if at.offset != read || at.access != Access::Load {
            return;
        }
        let n = counted.get() + 1;
        counted.set(n);
        assert!(
            n <= LOADS,
            "synthvid read the outbound read index {n} times in one DAMAGE signal"
        );
        let w = control.load32(write, SeqCst);
        // Odd loads are write's, which find the ring full; even ones are
        // ask_room's, which find the room made.
        let to = if n % 2 == 1 { (w + 8) % DATA } else { w };
        control.store32(read, to, SeqCst);
    });
    let f = rect(8, 16, 16, 32);
    r.publish(f);
    r.signal(DAMAGE);
    // Bounded as netvsc's write is: two writes and two requests for room,
    // then the DIRT waits for the host's signal.
    assert!(loads.get() <= 4, "{} loads", loads.get());
    assert_eq!(r.v.pending(), f, "the DIRT waits");
    assert_eq!(r.dev.dirts().len(), dirts, "nothing was written");
}
