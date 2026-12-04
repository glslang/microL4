//! Multi-core (M11): the core limit, the IPI vectors, the remote calls'
//! mailbox words and the core masks (`docs/design.md`, "Multi-core (M11)";
//! ADR 0030).
//!
//! - [`MAX_CORES`]: the most cores the kernel starts, which sizes its
//!   per-core arrays.
//! - [`REMOTE_CALL_VECTOR`] and [`RESCHEDULE_VECTOR`], defined with the rest
//!   of the vector map in [`crate::trap`].
//! - [`RemoteCall`]: the request the lock holder writes to the shared
//!   mailbox, as two words, and reads back with a total decoder.
//! - [`CoreMask`]: a set of cores, for the remote call's `pending` mask and
//!   the reschedule mask.
//!
//! `arch` owns the mailbox, the masks' atomics and the IPIs; everything here
//! is plain values.

use core::fmt;

use crate::hyperv::SINTS;
use crate::irq::SintAction;
use crate::trap;
use crate::vspace::Flush;

/// The most cores the kernel starts: the BSP and up to seven APs
/// (`docs/design.md`, "Cores and their numbers"). Processors past the
/// eighth stay in wait-for-SIPI.
pub const MAX_CORES: usize = 8;

/// The remote-call IPI's vector, `0xF0` ("Remote calls").
pub const REMOTE_CALL_VECTOR: u8 = trap::REMOTE_CALL;
/// The reschedule IPI's vector, `0xF1` ("Per-core scheduling and
/// affinity").
pub const RESCHEDULE_VECTOR: u8 = trap::RESCHEDULE;

// ---------------------------------------------------------------------------
// Remote calls
// ---------------------------------------------------------------------------

/// The mailbox's kind word when it holds no request. [`RemoteCall::decode`]
/// gives `None` for it, as for every kind it does not know.
pub const KIND_NONE: u64 = 0;
/// `Flush(Flush::None)`: the argument word is 0.
pub const KIND_FLUSH_NONE: u64 = 1;
/// `Flush(Flush::Page(address))`: the argument word is the user address.
pub const KIND_FLUSH_PAGE: u64 = 2;
/// `Flush(Flush::All)`: the argument word is 0.
pub const KIND_FLUSH_ALL: u64 = 3;
/// `Unload(pml4)`: the argument word is the PML4's physical address.
pub const KIND_UNLOAD: u64 = 4;
/// `Stall(tcb)`: the argument word is the TCB's physical address.
pub const KIND_STALL: u64 = 5;
/// `Sint(SintAction::Issue { sint, vector })`: the argument word is
/// `sint | vector << 8`, the SINT below 16.
pub const KIND_SINT_ISSUE: u64 = 6;
/// `Sint(SintAction::Mask(sint))`: the argument word is the SINT, below 16.
pub const KIND_SINT_MASK: u64 = 7;

/// A request the lock holder sends other cores on [`REMOTE_CALL_VECTOR`]
/// and waits for (`docs/design.md`, "Remote calls"). Only the holder issues
/// one, one at a time; the targets serve it while they spin for the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteCall {
    /// Apply this flush: `invlpg` or a CR3 reload. Sent to every other core
    /// whose loaded VSpace is a user PML4 ("Translations").
    Flush(Flush),
    /// Load the kernel PML4 if this core's CR3 holds the PML4 at this
    /// physical address, and record it. Sent from the PML4's finalisation
    /// to every other core that has it loaded.
    Unload(u64),
    /// Hold nothing of the TCB at this physical address: save its
    /// registers if it is current, its FP state and its FS/GS bases into
    /// the TCB ("Stall").
    Stall(u64),
    /// Perform this SINT write on core 0, the only core whose SynIC the
    /// kernel sets up: `IRQControl_GetSint`, or the deletion of a SINT's
    /// last handler, on another core ("Interrupts and IPIs").
    Sint(SintAction),
}

impl RemoteCall {
    /// The mailbox's two words, `[kind, argument]`. Every value has its own
    /// encoding, and [`RemoteCall::decode`] gives the value back.
    pub const fn encode(self) -> [u64; 2] {
        match self {
            Self::Flush(Flush::None) => [KIND_FLUSH_NONE, 0],
            Self::Flush(Flush::Page(address)) => [KIND_FLUSH_PAGE, address],
            Self::Flush(Flush::All) => [KIND_FLUSH_ALL, 0],
            Self::Unload(pml4) => [KIND_UNLOAD, pml4],
            Self::Stall(tcb) => [KIND_STALL, tcb],
            Self::Sint(SintAction::Issue { sint, vector }) => {
                [KIND_SINT_ISSUE, sint as u64 | (vector as u64) << 8]
            }
            Self::Sint(SintAction::Mask(sint)) => [KIND_SINT_MASK, sint as u64],
        }
    }

    /// The request the mailbox's words hold, or `None` for [`KIND_NONE`],
    /// an unknown kind, or a non-zero argument to a kind that takes none.
    /// Total: whatever two words it is given, it returns, and whenever it
    /// gives `Some(c)`, `c.encode()` is those two words.
    pub const fn decode(words: [u64; 2]) -> Option<Self> {
        let [kind, arg] = words;
        Some(match kind {
            KIND_FLUSH_NONE if arg == 0 => Self::Flush(Flush::None),
            KIND_FLUSH_PAGE => Self::Flush(Flush::Page(arg)),
            KIND_FLUSH_ALL if arg == 0 => Self::Flush(Flush::All),
            KIND_UNLOAD => Self::Unload(arg),
            KIND_STALL => Self::Stall(arg),
            KIND_SINT_ISSUE if arg >> 16 == 0 && (arg & 0xFF) < SINTS as u64 => {
                Self::Sint(SintAction::Issue {
                    sint: arg as u8,
                    vector: (arg >> 8) as u8,
                })
            }
            KIND_SINT_MASK if arg < SINTS as u64 => Self::Sint(SintAction::Mask(arg as u8)),
            _ => return None,
        })
    }
}

impl fmt::Display for RemoteCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Flush(Flush::None) => f.write_str("flush nothing"),
            Self::Flush(Flush::Page(a)) => write!(f, "flush page {a:#x}"),
            Self::Flush(Flush::All) => f.write_str("flush all"),
            Self::Unload(pml4) => write!(f, "unload PML4 {pml4:#x}"),
            Self::Stall(tcb) => write!(f, "stall TCB {tcb:#x}"),
            Self::Sint(SintAction::Issue { sint, vector }) => {
                write!(f, "issue SINT {sint} on vector {vector:#04x}")
            }
            Self::Sint(SintAction::Mask(sint)) => write!(f, "mask SINT {sint}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Core masks
// ---------------------------------------------------------------------------

/// A set of cores, bit `n` for core `n`: the remote call's `pending` mask
/// and the reschedule mask (seL4's `ipiReschedulePending`). `arch` keeps a
/// shared one in an `AtomicU8` and moves [`CoreMask::bits`] in and out of
/// it.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct CoreMask(u8);

// One bit per core fits the `u8`.
const _: () = assert!(MAX_CORES <= u8::BITS as usize);

impl CoreMask {
    /// No core.
    pub const EMPTY: Self = Self(0);

    /// The mask with these bits; bit `n` is core `n`.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// The mask's bits, for an atomic.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Core `core` alone.
    ///
    /// # Panics
    ///
    /// If `core` is not below [`MAX_CORES`].
    pub const fn single(core: usize) -> Self {
        assert!(core < MAX_CORES, "core number out of range");
        Self(1 << core)
    }

    /// Cores `0` to `cores - 1`, at most [`MAX_CORES`] of them.
    pub const fn first(cores: usize) -> Self {
        if cores >= MAX_CORES {
            Self(u8::MAX >> (u8::BITS as usize - MAX_CORES))
        } else {
            Self(((1u16 << cores) - 1) as u8)
        }
    }

    /// Adds core `core`.
    ///
    /// # Panics
    ///
    /// If `core` is not below [`MAX_CORES`].
    pub const fn set(&mut self, core: usize) {
        self.0 |= Self::single(core).0;
    }

    /// Removes core `core`.
    ///
    /// # Panics
    ///
    /// If `core` is not below [`MAX_CORES`].
    pub const fn clear(&mut self, core: usize) {
        self.0 &= !Self::single(core).0;
    }

    /// Whether core `core` is in the mask; never for a number at or above
    /// [`MAX_CORES`].
    pub const fn contains(self, core: usize) -> bool {
        core < MAX_CORES && self.0 >> core & 1 == 1
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The number of cores in the mask.
    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    /// The cores in both masks.
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// The cores in either mask.
    pub const fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The cores in the mask, in increasing order.
    pub fn iter(self) -> impl Iterator<Item = usize> {
        (0..MAX_CORES).filter(move |&core| self.contains(core))
    }
}

impl fmt::Debug for CoreMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// Lists the cores, `0, 2, 3`, or `none`.
impl fmt::Display for CoreMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        for (i, core) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{core}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::string::ToString;
    use std::vec::Vec;

    #[test]
    fn vectors_are_the_vector_maps() {
        assert_eq!(REMOTE_CALL_VECTOR, 0xF0);
        assert_eq!(RESCHEDULE_VECTOR, 0xF1);
        for v in [REMOTE_CALL_VECTOR, RESCHEDULE_VECTOR] {
            assert_eq!(trap::kind(v), trap::Kind::Ipi);
            assert!(crate::apic::needs_eoi(v, false), "{v:#x} is EOI'd");
        }
    }

    #[test]
    fn remote_calls_encode_as_the_constants_say() {
        let cases = [
            (RemoteCall::Flush(Flush::None), [1, 0]),
            (
                RemoteCall::Flush(Flush::Page(0x7FFF_FFFF_F000)),
                [2, 0x7FFF_FFFF_F000],
            ),
            (RemoteCall::Flush(Flush::Page(0)), [2, 0]),
            (RemoteCall::Flush(Flush::All), [3, 0]),
            (RemoteCall::Unload(0x12_3456_6000), [4, 0x12_3456_6000]),
            (RemoteCall::Stall(0x8_0000_0800), [5, 0x8_0000_0800]),
            (RemoteCall::Stall(u64::MAX), [5, u64::MAX]),
            (
                RemoteCall::Sint(SintAction::Issue {
                    sint: 2,
                    vector: 0x31,
                }),
                [6, 0x3102],
            ),
            (
                RemoteCall::Sint(SintAction::Issue {
                    sint: 15,
                    vector: 0xEF,
                }),
                [6, 0xEF0F],
            ),
            (RemoteCall::Sint(SintAction::Mask(0)), [7, 0]),
            (RemoteCall::Sint(SintAction::Mask(15)), [7, 15]),
        ];
        for (call, words) in cases {
            assert_eq!(call.encode(), words, "{call}");
            assert_eq!(RemoteCall::decode(words), Some(call), "{call}");
        }
    }

    #[test]
    fn decoding_refuses_what_no_call_encodes_to() {
        for words in [
            [KIND_NONE, 0],
            [KIND_NONE, 5],
            [KIND_FLUSH_NONE, 1],
            [KIND_FLUSH_ALL, 0x1000],
            [KIND_SINT_ISSUE, 16],
            [KIND_SINT_ISSUE, 0x1_0002],
            [KIND_SINT_MASK, 16],
            [KIND_SINT_MASK, 0x100],
            [8, 0],
            [0xFF, 0],
            [u64::MAX, 0],
            [1 << 32 | KIND_STALL, 0x800],
        ] {
            assert_eq!(RemoteCall::decode(words), None, "{words:x?}");
        }
    }

    #[test]
    fn remote_calls_display() {
        assert_eq!(
            RemoteCall::Flush(Flush::Page(0x40_1000)).to_string(),
            "flush page 0x401000"
        );
        assert_eq!(RemoteCall::Flush(Flush::All).to_string(), "flush all");
        assert_eq!(RemoteCall::Flush(Flush::None).to_string(), "flush nothing");
        assert_eq!(
            RemoteCall::Unload(0x20_0000).to_string(),
            "unload PML4 0x200000"
        );
        assert_eq!(RemoteCall::Stall(0x800).to_string(), "stall TCB 0x800");
        assert_eq!(
            RemoteCall::Sint(SintAction::Issue {
                sint: 2,
                vector: 0x31
            })
            .to_string(),
            "issue SINT 2 on vector 0x31"
        );
        assert_eq!(
            RemoteCall::Sint(SintAction::Mask(2)).to_string(),
            "mask SINT 2"
        );
    }

    #[test]
    fn core_masks() {
        let mut m = CoreMask::EMPTY;
        assert!(m.is_empty());
        assert_eq!(m.len(), 0);
        assert_eq!(m.iter().count(), 0);
        m.set(0);
        m.set(3);
        m.set(7);
        m.set(3);
        assert_eq!(m.bits(), 0b1000_1001);
        assert_eq!(m.iter().collect::<Vec<_>>(), [0, 3, 7]);
        assert_eq!(m.len(), 3);
        assert!(m.contains(0) && m.contains(3) && m.contains(7));
        assert!(!m.contains(1) && !m.contains(8) && !m.contains(usize::MAX));
        m.clear(3);
        m.clear(5);
        assert_eq!(m, CoreMask::from_bits(0b1000_0001));
        assert_eq!(m.to_string(), "0, 7");
        assert_eq!(std::format!("{m:?}"), "{0, 7}");
        assert_eq!(CoreMask::EMPTY.to_string(), "none");
        m.clear(0);
        m.clear(7);
        assert!(m.is_empty());
        assert_eq!(m, CoreMask::default());
    }

    #[test]
    fn single_first_and_set_operations() {
        for core in 0..MAX_CORES {
            assert_eq!(CoreMask::single(core).bits(), 1 << core);
            assert_eq!(CoreMask::single(core).iter().collect::<Vec<_>>(), [core]);
        }
        assert_eq!(CoreMask::first(0), CoreMask::EMPTY);
        assert_eq!(CoreMask::first(1).bits(), 0b1);
        assert_eq!(CoreMask::first(4).bits(), 0b1111);
        assert_eq!(CoreMask::first(MAX_CORES).bits(), 0xFF);
        assert_eq!(CoreMask::first(100).bits(), 0xFF);
        let a = CoreMask::from_bits(0b0110);
        let b = CoreMask::from_bits(0b0011);
        assert_eq!(a.and(b).bits(), 0b0010);
        assert_eq!(a.or(b).bits(), 0b0111);
    }

    #[test]
    #[should_panic(expected = "core number out of range")]
    fn setting_core_8_panics() {
        let mut m = CoreMask::EMPTY;
        m.set(MAX_CORES);
    }

    #[test]
    #[should_panic(expected = "core number out of range")]
    fn clearing_core_8_panics() {
        CoreMask::from_bits(0xFF).clear(MAX_CORES);
    }

    fn config() -> ProptestConfig {
        ProptestConfig {
            cases: if cfg!(miri) { 16 } else { 4096 },
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn remote_call() -> impl Strategy<Value = RemoteCall> {
        prop_oneof![
            Just(RemoteCall::Flush(Flush::None)),
            any::<u64>().prop_map(|a| RemoteCall::Flush(Flush::Page(a))),
            Just(RemoteCall::Flush(Flush::All)),
            any::<u64>().prop_map(RemoteCall::Unload),
            any::<u64>().prop_map(RemoteCall::Stall),
            (0u8..16, any::<u8>())
                .prop_map(|(sint, vector)| RemoteCall::Sint(SintAction::Issue { sint, vector })),
            (0u8..16).prop_map(|sint| RemoteCall::Sint(SintAction::Mask(sint))),
        ]
    }

    proptest! {
        #![proptest_config(config())]

        /// Every call survives the mailbox.
        #[test]
        fn encoding_round_trips(call in remote_call()) {
            prop_assert_eq!(RemoteCall::decode(call.encode()), Some(call));
        }

        /// Any two words decode without panicking, and what decodes
        /// encodes back to the same words: no two encodings share a call.
        #[test]
        fn decoding_is_total_and_exact(
            kind in prop_oneof![0u64..10, any::<u64>()],
            arg in prop_oneof![Just(0u64), 0u64..0x2_0000, any::<u64>()],
        ) {
            if let Some(call) = RemoteCall::decode([kind, arg]) {
                prop_assert_eq!(call.encode(), [kind, arg]);
            } else {
                prop_assert!(
                    !(1..=7).contains(&kind)
                        || (arg != 0 && (kind == 1 || kind == 3))
                        || (kind == 6 && (arg >> 16 != 0 || arg & 0xFF >= 16))
                        || (kind == 7 && arg >= 16)
                );
            }
        }

        /// A mask behaves as the set of its bits.
        #[test]
        fn masks_are_sets(bits in any::<u8>(), core in 0..MAX_CORES) {
            let m = CoreMask::from_bits(bits);
            let listed: Vec<usize> = m.iter().collect();
            let expected: Vec<usize> = (0..8).filter(|&c| bits >> c & 1 == 1).collect();
            prop_assert_eq!(&listed, &expected);
            prop_assert_eq!(m.len(), listed.len());
            prop_assert_eq!(m.is_empty(), bits == 0);
            let (mut with, mut without) = (m, m);
            with.set(core);
            without.clear(core);
            prop_assert!(with.contains(core) && !without.contains(core));
            for other in (0..MAX_CORES).filter(|&c| c != core) {
                prop_assert_eq!(with.contains(other), m.contains(other));
                prop_assert_eq!(without.contains(other), m.contains(other));
            }
        }
    }
}
