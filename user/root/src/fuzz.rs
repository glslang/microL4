//! `test=redteam-fuzz`'s generator (M10 brief 6): the invocations the
//! fuzzer thread F issues, from a SplitMix64 stream, and F's model of its
//! CSpace C, built for the host as well, where `cargo test -p root --lib`
//! checks the distributions and the model. The ring-3 side is
//! `redteam/fuzz.rs`; the host fuzzer over `l4core`'s dispatch
//! (`core/src/syscall/redteam.rs`) has a generator of its own, so the two
//! find different things.
//!
//! C is a radix-8 CNode with a 48-bit guard of 0: `CPtr` `n << 8` is slot
//! `n` when it holds no CNode, and slot 1 holds C again with no guard, so
//! `0x100 | n` names slot `n` exactly, a CNode included, and a CNode
//! invocation on C at `0x101` takes slot `n` as index `n`, depth 8.

/// Slots of C that W fills at every epoch (`docs/redteam/briefs/6-syscall-fuzzer.md`,
/// "What F holds").
pub mod slot {
    /// C itself, with no guard.
    pub const C: u64 = 1;
    /// A copy of F's fault endpoint.
    pub const FAULT_EP: u64 = 2;
    /// The arena untyped F retypes.
    pub const ARENA: u64 = 3;
    /// Two endpoints, then badged copies with fewer rights.
    pub const EP: u64 = 4;
    pub const EP_BADGED: u64 = 6;
    /// Two notifications, then badged copies with fewer rights.
    pub const NTFN: u64 = 8;
    pub const NTFN_BADGED: u64 = 10;
    /// A radix-4 CNode with a 4-bit guard, holding copies.
    pub const CNODE_A: u64 = 12;
    /// A radix-4 CNode with a 60-bit guard: the arena threads' CSpace.
    pub const CNODE_B: u64 = 13;
    /// Two arena threads.
    pub const TCB: u64 = 14;
    /// The mapped arena VSpace: PML4, PDPT, page directory, page table,
    /// two mapped frames and the threads' IPC buffer frame.
    pub const PML4: u64 = 16;
    pub const MAPPED: u64 = 20;
    pub const BUFFER: u64 = 22;
    /// An unmapped PML4, PDPT, page directory and page table.
    pub const PML4_FREE: u64 = 23;
    /// Four 4 KiB frames and a 2 MiB frame.
    pub const FRAME: u64 = 27;
    pub const FRAME_2M: u64 = 31;
    /// A 64 KiB child untyped.
    pub const UNTYPED: u64 = 32;
    /// Copies of an IRQHandler from `GetMSI` and one for GSI 5.
    pub const HANDLER: u64 = 33;
    /// A copy of an IOPort over `0x2F8` to `0x2FF`.
    pub const IOPORT: u64 = 35;
    /// F's own TCB, in every fourth epoch.
    pub const SELF_TCB: u64 = 36;
    /// The first slot W leaves empty.
    pub const FREE: u64 = 37;
}

/// The `CPtr` that names slot `n` of C exactly.
pub const fn exact(n: u64) -> u64 {
    0x100 | (n & 0xFF)
}

/// What F's model says a slot holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    Empty = 0,
    /// Something, F cannot tell what.
    Unknown,
    Untyped,
    Tcb,
    Endpoint,
    Notification,
    CNode,
    Frame,
    PageTable,
    PageDirectory,
    Pdpt,
    Pml4,
    IrqHandler,
    IoPort,
    Reply,
}

/// Kinds, for the outcome table.
pub const KINDS: usize = 15;

impl Kind {
    pub const ALL: [Kind; KINDS] = [
        Kind::Empty,
        Kind::Unknown,
        Kind::Untyped,
        Kind::Tcb,
        Kind::Endpoint,
        Kind::Notification,
        Kind::CNode,
        Kind::Frame,
        Kind::PageTable,
        Kind::PageDirectory,
        Kind::Pdpt,
        Kind::Pml4,
        Kind::IrqHandler,
        Kind::IoPort,
        Kind::Reply,
    ];

    /// Whether a `Call` on it gets the kernel's reply.
    pub const fn is_kernel_object(self) -> bool {
        !matches!(
            self,
            Kind::Empty | Kind::Unknown | Kind::Endpoint | Kind::Notification | Kind::Reply
        )
    }

    /// The kind an object type number retypes into (`docs/abi.md`,
    /// Untyped_Retype).
    pub const fn of_object_type(ty: u64) -> Kind {
        match ty {
            0 => Kind::Untyped,
            1 => Kind::Tcb,
            2 => Kind::Endpoint,
            3 => Kind::Notification,
            4 => Kind::CNode,
            5 | 6 => Kind::Frame,
            7 => Kind::PageTable,
            8 => Kind::PageDirectory,
            9 => Kind::Pdpt,
            10 => Kind::Pml4,
            _ => Kind::Unknown,
        }
    }

    /// Its invocation labels (`docs/abi.md`, Invocation label index).
    pub const fn labels(self) -> &'static [u64] {
        match self {
            Kind::Untyped => &[0x01],
            Kind::CNode => &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
            Kind::Tcb => &[
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2A, 0x2B, 0x2C,
                0x2D,
            ],
            Kind::Pdpt => &[0x40, 0x41],
            Kind::PageDirectory => &[0x42, 0x43],
            Kind::PageTable => &[0x44, 0x45],
            Kind::Frame => &[0x50, 0x51, 0x52, 0x53],
            Kind::IrqHandler => &[0x68, 0x69, 0x6A],
            Kind::IoPort => &[0x71, 0x72, 0x73, 0x74, 0x75, 0x76],
            // Endpoints, notifications and reply capabilities take any
            // label as data; a PML4 has none; an unknown slot gets any.
            _ => &[0x00, 0x01, 0x13, 0x21, 0x50, 0x69, 0x71, 0x2A, 0x99],
        }
    }
}

/// F's model of C, slot by slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Model {
    pub slots: [Kind; 256],
}

impl Model {
    /// What W puts in C at an epoch's start; `self_tcb` in every fourth.
    pub fn start(self_tcb: bool) -> Model {
        use slot::*;
        let mut slots = [Kind::Empty; 256];
        let fill = |s: &mut [Kind; 256], at: u64, n: u64, k: Kind| {
            for i in at..at + n {
                s[i as usize] = k;
            }
        };
        fill(&mut slots, C, 1, Kind::CNode);
        fill(&mut slots, FAULT_EP, 1, Kind::Endpoint);
        fill(&mut slots, ARENA, 1, Kind::Untyped);
        fill(&mut slots, EP, 4, Kind::Endpoint);
        fill(&mut slots, NTFN, 4, Kind::Notification);
        fill(&mut slots, CNODE_A, 2, Kind::CNode);
        fill(&mut slots, TCB, 2, Kind::Tcb);
        let paging = [Kind::Pml4, Kind::Pdpt, Kind::PageDirectory, Kind::PageTable];
        for (i, k) in paging.into_iter().enumerate() {
            slots[(PML4 + i as u64) as usize] = k;
            slots[(PML4_FREE + i as u64) as usize] = k;
        }
        fill(&mut slots, MAPPED, 3, Kind::Frame);
        fill(&mut slots, FRAME, 5, Kind::Frame);
        fill(&mut slots, UNTYPED, 1, Kind::Untyped);
        fill(&mut slots, HANDLER, 2, Kind::IrqHandler);
        fill(&mut slots, IOPORT, 1, Kind::IoPort);
        if self_tcb {
            slots[SELF_TCB as usize] = Kind::Tcb;
        }
        Model { slots }
    }

    pub fn get(&self, n: u64) -> Kind {
        self.slots[(n & 0xFF) as usize]
    }

    /// Records what slot `n` now holds. Slot 1 is C's self-reference only
    /// as W left it: a CNode a call puts there may be another one (A,
    /// rotated in), so the model stops resolving through it until the next
    /// epoch (Codex's finding on cb3089d).
    fn set(&mut self, n: u64, k: Kind) {
        let k = if n & 0xFF == slot::C && k != Kind::Empty {
            Kind::Unknown
        } else {
            k
        };
        self.slots[(n & 0xFF) as usize] = k;
    }

    /// Slots that hold something, by the model.
    pub fn full(&self) -> impl Iterator<Item = u64> + '_ {
        (0..256).filter(|&i| self.slots[i as usize] != Kind::Empty)
    }

    /// The slot index a `CPtr` names, if the model can tell: `0x100 | n`
    /// while slot 1 is C, or `n << 8` for a slot that holds no CNode.
    pub fn resolve(&self, cptr: u64) -> Option<u64> {
        if cptr >> 16 != 0 {
            return None;
        }
        let (hi, lo) = (cptr >> 8, cptr & 0xFF);
        let at_hi = self.get(hi);
        if hi == slot::C && at_hi == Kind::CNode {
            Some(lo)
        } else if lo == 0 && !matches!(at_hi, Kind::CNode | Kind::Unknown) {
            Some(hi)
        } else {
            None
        }
    }
}

/// An invocation F makes: every register it sets and the buffer words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inv {
    pub number: u64,
    pub rdi: u64,
    pub rsi: u64,
    /// MR0 to MR7; MR4 and up go in the IPC buffer.
    pub mrs: [u64; 8],
    /// `caps_or_badges`.
    pub caps: [u64; 3],
    /// The receive slot's CNode, index and depth.
    pub recv: [u64; 3],
    /// `rax`, `rbx`, `rbp`, `r12`, `r13`, `r14`.
    pub other: [u64; 6],
    /// A value for RSP around the call, saved and put back after.
    pub rsp: Option<u64>,
    /// RFLAGS bits to set before the call: TF, AC, DF or NT.
    pub flags: u64,
}

impl Inv {
    pub const NONE: Inv = Inv {
        number: 0,
        rdi: 0,
        rsi: 0,
        mrs: [0; 8],
        caps: [0; 3],
        recv: [0; 3],
        other: [0; 6],
        rsp: None,
        flags: 0,
    };

    /// The `MessageInfo` fields: label, extra caps, length.
    pub const fn label(&self) -> u64 {
        self.rsi >> 12
    }

    pub const fn extra(&self) -> u64 {
        (self.rsi >> 7) & 3
    }

    pub const fn length(&self) -> u64 {
        self.rsi & 0x7F
    }
}

/// A `MessageInfo` word (`docs/abi.md`, Messages).
pub const fn info(label: u64, extra: u64, length: u64) -> u64 {
    (label << 12) | ((extra & 3) << 7) | (length & 0x7F)
}

/// SplitMix64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rng(pub u64);

impl Rng {
    pub fn bits(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.bits() % n
    }

    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    pub fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }

    /// The M4 fuzzer's boundary words, plus 255, 256, guard patterns and
    /// addresses at the user range's edge.
    pub fn boundary(&mut self) -> u64 {
        const B: [u64; 24] = [
            0,
            1,
            2,
            4,
            42,
            47,
            63,
            64,
            65,
            255,
            256,
            257,
            4095,
            1 << 32,
            1 << 47,
            1 << 63,
            (1 << 63) + 1,
            u64::MAX - 1,
            u64::MAX,
            0x1FF,
            0xFFFF_FFFF_FFFF_0000,
            0x0000_8000_0000_0000,
            0x0000_7FFF_FFFF_F000,
            0xFFFF_8000_0000_0000,
        ];
        if self.chance(1, 4) {
            self.bits()
        } else {
            self.pick(&B)
        }
    }

    /// 70% `natural`, 20% a boundary word, 10% random.
    pub fn word(&mut self, natural: u64) -> u64 {
        match self.below(10) {
            0..=6 => natural,
            7 | 8 => self.boundary(),
            _ => self.bits(),
        }
    }
}

/// Numbers that name no system call (`docs/abi.md`, System calls).
const UNKNOWN: [u64; 15] = [
    0,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    19,
    20,
    25,
    31,
    32,
    1 << 63,
    u64::MAX,
];

/// The fuzzer's generator: its stream and the last 32 calls that returned
/// `NoError`, for mutation.
#[derive(Clone, Copy, Debug)]
pub struct Gen {
    pub rng: Rng,
    /// Whether the kernel lacks `debug`: then 16, 17 and 18 are issued as
    /// numbers that name nothing (A21).
    pub release: bool,
    /// Whether 18 (`DebugDumpScheduler`) was issued this epoch.
    pub dumped: bool,
    pub good: [Inv; GOOD],
    pub goods: usize,
    /// The cores `TCB_SetAffinity` (M11) names, which it issues only when
    /// this is not 0 (`test=smp-fuzz`); 0 keeps M10's stream.
    pub cores: u64,
    /// The first port of the IOPort in slot [`slot::IOPORT`]: one of
    /// [`IO_BASES`].
    pub io_base: u64,
}

/// The ports of the IOPort each of `test=smp-fuzz`'s fuzzers holds, eight
/// from each: COM2's, which `test=redteam-fuzz` uses, then COM3's, COM4's
/// and LPT2's, none a device the machine has but COM2, and none the PIT's,
/// COM1's, the keyboard controller's, PCI's or an exit port.
pub const IO_BASES: [u64; 4] = [0x2F8, 0x3E8, 0x2E8, 0x278];

/// Fuzzer `world`'s seed in a run whose seed is `seed`: `seed` itself for
/// the first, so `test=redteam-fuzz`'s seeds replay as world 0's, and the
/// others apart.
pub const fn world_seed(seed: u64, world: u64) -> u64 {
    seed ^ world.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// `TCB_SetAffinity`'s label (`docs/abi.md`, M11).
pub const SET_AFFINITY: u64 = 0x2E;

/// Successes kept for mutation.
pub const GOOD: usize = 32;

/// Number weights in percent: Call 55, Send 8, NBSend 8, NBRecv 8, Recv
/// 4, ReplyRecv 4, Reply 4, Yield 2, none 7.
pub fn number(r: &mut Rng, release: bool, dumped: &mut bool) -> u64 {
    match r.below(100) {
        0..=54 => 1,
        55..=62 => 3,
        63..=70 => 4,
        71..=78 => 8,
        79..=82 => 5,
        83..=86 => 2,
        87..=90 => 6,
        91 | 92 => 7,
        _ => {
            if release && r.chance(1, 4) {
                r.pick(&[16, 17, 18])
            } else if !release && !*dumped && r.chance(1, 200) {
                *dumped = true;
                18
            } else {
                r.pick(&UNKNOWN)
            }
        }
    }
}

impl Gen {
    pub const fn new(seed: u64, release: bool) -> Gen {
        Gen {
            rng: Rng(seed),
            release,
            dumped: false,
            good: [Inv::NONE; GOOD],
            goods: 0,
            cores: 0,
            io_base: IO_BASES[0],
        }
    }

    /// Itself for one of several fuzzers on a machine with `cores` cores
    /// (`test=smp-fuzz`): it issues `TCB_SetAffinity` too, and names the
    /// ports from `io_base` on.
    pub const fn smp(mut self, cores: u64, io_base: u64) -> Gen {
        self.cores = cores;
        self.io_base = io_base;
        self
    }

    /// Records a call that returned `NoError`.
    pub fn succeeded(&mut self, inv: Inv) {
        self.good[self.goods % GOOD] = inv;
        self.goods += 1;
    }

    /// A slot the model says holds one of `kinds` (any kind if empty), 90%
    /// of the time; any slot otherwise.
    fn slot_of(&mut self, m: &Model, kinds: &[Kind]) -> u64 {
        let r = &mut self.rng;
        let n = m
            .full()
            .filter(|&i| kinds.is_empty() || kinds.contains(&m.get(i)))
            .count() as u64;
        if n == 0 || r.chance(1, 10) {
            return r.below(256);
        }
        let k = r.below(n);
        m.full()
            .filter(|&i| kinds.is_empty() || kinds.contains(&m.get(i)))
            .nth(k as usize)
            .unwrap_or(0)
    }

    fn free_slot(&mut self, m: &Model) -> u64 {
        let r = &mut self.rng;
        let n = (slot::FREE..256)
            .filter(|&i| m.get(i) == Kind::Empty)
            .count() as u64;
        if n == 0 || r.chance(1, 10) {
            return r.below(256);
        }
        let k = r.below(n);
        (slot::FREE..256)
            .filter(|&i| m.get(i) == Kind::Empty)
            .nth(k as usize)
            .unwrap_or(slot::FREE)
    }

    /// A `CPtr` to a slot holding one of `kinds`, through slot 1 or as
    /// `n << 8`.
    fn cptr_of(&mut self, m: &Model, kinds: &[Kind]) -> u64 {
        let n = self.slot_of(m, kinds);
        let r = &mut self.rng;
        let c = if m.get(n) == Kind::CNode || r.chance(7, 10) {
            exact(n)
        } else {
            n << 8
        };
        r.word(c)
    }

    /// A user address near a boundary.
    fn vaddr(&mut self) -> u64 {
        let r = &mut self.rng;
        let base: u64 = r.pick(&[
            0,
            0x1000,
            0x20_0000,
            0x40_0000,
            0x60_0000,
            0x4000_0000,
            0x80_0000_0000,
            0x7FFF_FFFF_F000,
            0x7FFF_FFE0_0000,
            0x0000_8000_0000_0000,
            0x10_0000,
        ]);
        let jitter = r.pick(&[0, 0, 0, 0x1000, 0x400, 1, 0x20_0000]);
        r.word(base.wrapping_add(jitter))
    }

    /// The message words and extra capabilities of invocation `label` on a
    /// slot of kind `k`: the words F's model says are natural for it.
    fn args(&mut self, m: &Model, label: u64) -> ([u64; 8], [u64; 3], u64, u64) {
        let mut w = [0u64; 8];
        let mut caps = [0u64; 3];
        let c = exact(slot::C);
        macro_rules! x {
            ($v:expr) => {{
                let v = $v;
                self.rng.word(v)
            }};
        }
        let (len, extra) = match label {
            0x01 => {
                let ty = self.rng.below(11);
                let size = match ty {
                    0 => self.rng.pick(&[4, 5, 12, 16, 20, 21, 25]),
                    4 => self.rng.pick(&[1, 2, 4, 8, 9]),
                    _ => self.rng.pick(&[0, 0, 0, 1, 12]),
                };
                let free = self.free_slot(m);
                w[0] = x!(ty);
                w[1] = x!(size);
                if self.rng.chance(3, 10) {
                    w[2] = slot::C;
                    w[3] = 8;
                }
                w[4] = x!(free);
                w[5] = x!(1 + self.rng.below(2));
                caps[0] = if self.rng.chance(8, 10) {
                    c
                } else {
                    self.cptr_of(m, &[Kind::CNode])
                };
                (6, 1)
            }
            0x10..=0x12 => {
                let s = self.slot_of(m, &[]);
                w[0] = x!(s);
                w[1] = x!(8);
                (2, 0)
            }
            0x18 => {
                let s = self.free_slot(m);
                w[0] = x!(s);
                w[1] = x!(8);
                (2, 0)
            }
            0x13..=0x16 => {
                let dst = self.free_slot(m);
                let src = self.slot_of(m, &[]);
                w[0] = x!(dst);
                w[1] = x!(8);
                w[2] = x!(src);
                w[3] = x!(8);
                let data = match self.rng.below(4) {
                    0 => self.rng.below(16),
                    1 => self.rng.below(64) | (self.rng.below(4) << 6),
                    2 => self.rng.below(1 << 24) | self.rng.pick(&[0, 1 << 24, 1 << 25, 1 << 26]),
                    _ => self.rng.boundary(),
                };
                caps[0] = c;
                match label {
                    0x13 => {
                        w[4] = x!(self.rng.below(16));
                        (5, 1)
                    }
                    0x14 => {
                        w[4] = x!(self.rng.below(16));
                        w[5] = data;
                        (6, 1)
                    }
                    0x16 => {
                        w[4] = data;
                        (5, 1)
                    }
                    _ => (4, 1),
                }
            }
            0x17 => {
                let dst = self.free_slot(m);
                let p = self.slot_of(m, &[]);
                let s = self.slot_of(m, &[]);
                w = [
                    x!(dst),
                    8,
                    self.rng.below(256),
                    x!(p),
                    8,
                    self.rng.below(256),
                    x!(s),
                    8,
                ];
                caps = [c, c, 0];
                (8, 2)
            }
            0x20 => {
                w[0] = x!(self.rng.below(2));
                w[1] = x!(1 + self.rng.below(20));
                (2, 0)
            }
            0x21 => {
                // Only the first six register words travel: rip, rsp,
                // rflags and three more; the rest are zero.
                let count = self.rng.below(7);
                w[0] = x!(self.rng.below(2));
                w[1] = x!(count);
                w[2] = 0x40_0000 + self.rng.below(0x8000);
                w[3] = 0x7FFF_0000 + self.rng.below(0x1000);
                w[4] = self.rng.pick(&[0x202, 0x302, 0x40202, 0x246, u64::MAX]);
                w[5] = self.rng.boundary();
                w[6] = self.rng.boundary();
                w[7] = self.rng.boundary();
                (2 + count, 0)
            }
            0x22 => {
                w[0] = x!(self.rng.below(16));
                caps[0] = self.cptr_of(m, &[Kind::Tcb]);
                (1, 1)
            }
            0x23 | 0x28 => {
                w[0] = x!(self.rng.pick(&[
                    slot::FAULT_EP << 8,
                    slot::EP << 8,
                    slot::EP_BADGED << 8,
                    0
                ]));
                w[1] = x!(self.rng.pick(&[0, 0, 48, 60 | (1 << 6)]));
                caps[0] = self.cptr_of(m, &[Kind::CNode]);
                caps[1] = self.cptr_of(m, &[Kind::Pml4]);
                if label == 0x23 {
                    w[2] = x!(self.rng.pick(&[0, 0x10_0000, 0x10_0400, 0x10_0200]));
                    caps[2] = self.cptr_of(m, &[Kind::Frame]);
                    (3, 3)
                } else {
                    (2, 2)
                }
            }
            0x24 | 0x25 => {
                w[0] = x!(self
                    .rng
                    .pick(&[0, 1, 50, 100, 149, 150, 151, 200, 255, 256]));
                caps[0] = self.cptr_of(m, &[Kind::Tcb]);
                (1, 1)
            }
            0x26 => {
                w[0] = x!(self.rng.below(256));
                w[1] = x!(self.rng.below(256));
                caps[0] = self.cptr_of(m, &[Kind::Tcb]);
                (2, 1)
            }
            0x27 => {
                w[0] = x!(self.rng.pick(&[0, 0x10_0000, 0x10_0C00, 0x123]));
                caps[0] = self.cptr_of(m, &[Kind::Frame]);
                (1, 1)
            }
            0x2B | 0x69 => {
                caps[0] = self.cptr_of(m, &[Kind::Notification]);
                (0, 1)
            }
            0x2D => {
                w[0] = x!(0x7000_0000);
                (1, 0)
            }
            // A core, or the first past the last; with no cores, the last
            // arm's words, as M10's stream has them.
            SET_AFFINITY if self.cores > 0 => {
                w[0] = x!(self.rng.below(self.cores + 1));
                (1, 0)
            }
            0x40 | 0x42 | 0x44 => {
                w[0] = self.vaddr();
                caps[0] = self.cptr_of(m, &[Kind::Pml4]);
                (1, 1)
            }
            0x50 => {
                w[0] = self.vaddr();
                w[1] = x!(self.rng.below(4));
                w[2] = x!(self.rng.below(32));
                caps[0] = self.cptr_of(m, &[Kind::Pml4]);
                (3, 1)
            }
            0x52 => {
                w[0] = x!(self.rng.below(4));
                w[1] = x!(self.rng.below(32));
                (2, 0)
            }
            0x71..=0x73 => {
                w[0] = x!(self.io_base + self.rng.below(10));
                (1, 0)
            }
            0x74..=0x76 => {
                w[0] = x!(self.io_base - 2 + self.rng.below(12));
                w[1] = self.rng.bits();
                (2, 0)
            }
            // The rest take no words: Ack, Clear, the Unmaps, GetAddress,
            // Suspend, Resume, Unbind, and the labels of no invocation.
            _ => {
                let n = self.rng.below(3);
                for v in w.iter_mut().take(n as usize) {
                    *v = self.rng.boundary();
                }
                (n, 0)
            }
        };
        (w, caps, len, extra)
    }

    /// The next invocation, by the brief's weights, on model `m`.
    pub fn next(&mut self, m: &Model) -> Inv {
        let mut inv = if self.goods > 0 && self.rng.chance(1, 4) {
            self.mutation()
        } else {
            self.fresh(m)
        };
        for o in inv.other.iter_mut() {
            *o = self.rng.bits();
        }
        if self.rng.chance(1, 100) {
            inv.rsp = Some(self.rng.boundary());
        } else if self.rng.chance(1, 99) {
            inv.flags = self.rng.pick(&[1 << 8, 1 << 18, 1 << 10, 1 << 14]);
        }
        inv
    }

    /// One of the last successes with one word changed.
    fn mutation(&mut self) -> Inv {
        let n = self.goods.min(GOOD) as u64;
        let mut inv = self.good[self.rng.below(n) as usize];
        let v = self.rng.boundary();
        match self.rng.below(14) {
            0 => inv.rdi = v,
            1 => inv.rsi ^= 1 << self.rng.below(64),
            2 => inv.number = self.rng.pick(&[1, 3, 4, 2]),
            i @ 3..=10 => inv.mrs[(i - 3) as usize] = v,
            i => inv.caps[((i - 11) % 3) as usize] = v,
        }
        inv.rsp = None;
        inv.flags = 0;
        inv
    }

    fn fresh(&mut self, m: &Model) -> Inv {
        let number = number(&mut self.rng, self.release, &mut self.dumped);
        let mut kind = Kind::Empty;
        let rdi = match self.rng.below(10) {
            0..=7 => {
                let n = self.slot_of(m, &[]);
                kind = m.get(n);
                if matches!(kind, Kind::CNode | Kind::Unknown) || self.rng.chance(8, 10) {
                    exact(n)
                } else {
                    n << 8
                }
            }
            8 => exact(self.free_slot(m)),
            _ => match self.rng.below(4) {
                0 => self.rng.boundary(),
                1 => (self.rng.below(256) << 8) | self.rng.below(256),
                2 => self.rng.boundary() << 8,
                _ => self.rng.bits(),
            },
        };
        let label = match self.rng.below(20) {
            0..=16 => self.rng.pick(kind.labels()),
            17 | 18 => self.rng.below(0x90),
            _ => self.rng.bits() >> 12,
        };
        // One TCB call in four moves the thread, on more than one core;
        // on none the stream draws nothing here.
        let label = if self.cores > 0 && kind == Kind::Tcb && self.rng.chance(1, 4) {
            SET_AFFINITY
        } else {
            label
        };
        let (mrs, mut caps, len, extra) = self.args(m, label);
        for c in caps.iter_mut().skip(extra as usize) {
            *c = self.cptr_of(m, &[]);
        }
        let extra = if self.rng.chance(9, 10) {
            extra
        } else {
            self.rng.below(4)
        };
        let len = match self.rng.below(20) {
            0..=16 => len,
            17 => (len + self.rng.below(5)).saturating_sub(2),
            18 => 0,
            _ => self.rng.pick(&[120, 121, 127]),
        };
        let rsi = info(label & ((1 << 52) - 1), extra.min(3), len.min(127));
        let rsi = if self.rng.chance(1, 50) {
            self.rng.bits()
        } else {
            rsi
        };
        let recv = match self.rng.below(10) {
            0..=6 => [exact(slot::C), self.free_slot(m), 8],
            7 => [exact(slot::CNODE_A), self.rng.below(16), 8],
            8 => [exact(slot::EP), 1, 8],
            _ => [self.rng.boundary(), self.rng.boundary(), self.rng.below(66)],
        };
        Inv {
            number,
            rdi,
            rsi,
            mrs,
            caps,
            recv,
            other: [0; 6],
            rsp: None,
            flags: 0,
        }
    }
}

/// What a call left, for the model: the reply's label and length when the
/// kernel answered, and whether a message with capabilities arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Result {
    pub number: u64,
    pub rdi: u64,
    pub rsi: u64,
}

/// Updates the model after `inv` returned `res`, from what can be known:
/// a kernel object's `NoError` reply to a `Call` on C's slots fills,
/// moves or empties them; a received message with capabilities may fill
/// the receive slot; anything F cannot tell is unknown.
pub fn update(m: &mut Model, inv: &Inv, res: &Result) {
    let label = inv.label();
    let code = res.rsi >> 12;
    let target = m.resolve(inv.rdi).map(|n| (n, m.get(n)));
    // A received message's capabilities land in the receive slot.
    let received = matches!(inv.number, 1 | 2 | 5 | 8) && (res.rsi >> 7) & 3 != 0;
    // Whatever its root and depth: an alias of C may be the root.
    if received {
        m.set(inv.recv[1], Kind::Unknown);
    }
    // A call through a CPtr the model cannot name, or to a slot whose kind
    // it has lost, may still reach C through an alias (a copy of C in
    // another CNode), so whatever it could write is unknown, unless the
    // kernel answered with an error, which changes nothing (Codex's
    // finding on 95c9dbf).
    let error = inv.number == 1 && res.rdi == 0 && code != 0;
    let Some((n, kind)) = target.filter(|&(_, k)| k != Kind::Unknown) else {
        if matches!(inv.number, 1 | 3 | 4) && !error {
            unfollowed(m, inv);
        }
        return;
    };
    if inv.number != 1 || !kind.is_kernel_object() || code != 0 || res.rdi != 0 {
        // A Send or NBSend may have done it too, unseen.
        if matches!(inv.number, 3 | 4) && kind.is_kernel_object() {
            unfollowed(m, inv);
        }
        return;
    }
    let on_c = n == slot::C && kind == Kind::CNode;
    let ix = |w: u64| (w & 0xFF, w);
    match label {
        0x01 => {
            let to_c = is_c(m, inv.caps[0])
                && (inv.mrs[3] == 0 || (inv.mrs[2] == slot::C && inv.mrs[3] == 8));
            let k = Kind::of_object_type(inv.mrs[0]);
            if to_c {
                for i in 0..inv.mrs[5].min(256) {
                    m.set(inv.mrs[4].wrapping_add(i), k);
                }
            } else {
                unfollowed(m, inv);
            }
        }
        0x10 if on_c && inv.mrs[1] == 8 => {
            // Every capability derived from it is gone, wherever it was.
            let k = m.get(inv.mrs[0]);
            revoked(m, k);
            // The revoked slot keeps its capability, C's own included.
            m.slots[(inv.mrs[0] & 0xFF) as usize] = k;
        }
        0x11 if on_c && inv.mrs[1] == 8 => m.set(inv.mrs[0], Kind::Empty),
        0x13 | 0x14 if on_c && inv.mrs[1] == 8 && inv.mrs[3] == 8 => {
            let (src, _) = ix(inv.mrs[2]);
            let k = if is_c(m, inv.caps[0]) {
                m.get(src)
            } else {
                Kind::Unknown
            };
            m.set(inv.mrs[0], k);
        }
        0x15 | 0x16 if on_c && inv.mrs[1] == 8 && inv.mrs[3] == 8 => {
            let (src, _) = ix(inv.mrs[2]);
            let k = if is_c(m, inv.caps[0]) {
                let k = m.get(src);
                m.set(src, Kind::Empty);
                k
            } else {
                // The source root may be C through an alias.
                m.set(src, Kind::Unknown);
                Kind::Unknown
            };
            m.set(inv.mrs[0], k);
        }
        0x17 if on_c
            && [inv.mrs[1], inv.mrs[4], inv.mrs[7]] == [8; 3]
            && is_c(m, inv.caps[0])
            && is_c(m, inv.caps[1]) =>
        {
            // The pivot's capability to the destination, the source's to
            // the pivot; the source is empty unless it is the destination
            // (a swap). Data changes badges and guards, not kinds.
            let (dest, pivot, src) = (inv.mrs[0], inv.mrs[3], inv.mrs[6]);
            let (kp, ks) = (m.get(pivot), m.get(src));
            if dest & 0xFF != src & 0xFF {
                m.set(src, Kind::Empty);
            }
            m.set(pivot, ks);
            m.set(dest, kp);
        }
        0x12 => {}
        0x10..=0x18 | 0x60..=0x63 | 0x70 => unfollowed(m, inv),
        _ => {}
    }
}

/// Whether `cptr`, a capability argument's root, names C itself as the
/// model knows it: C's own CPtr while slot 1 still holds C as W left it.
/// Once a call writes slot 1, `0x101` may name another CNode (Codex's
/// finding on ef3ad03), and every root is taken as an alias of C's.
fn is_c(m: &Model, cptr: u64) -> bool {
    cptr == exact(slot::C) && m.get(slot::C) == Kind::CNode
}

/// After a call that may have changed C's slots in a way the model cannot
/// follow (a `Send` or `NBSend`, which runs but returns no reply, or a
/// `Call` it does not model, through a target it can name or not), marks
/// unknown every slot a label that writes slots could have written, below
/// `slot::FREE` too: the destination and source words of
/// its label's layout (`docs/abi.md`), taken as slots of C whichever CNode
/// they resolve in, since a copy of C has C's slots; a Retype's whole
/// destination range; and, for a Revoke, every slot that could descend
/// from the revoked one. Then [`forget`]'s words.
fn unfollowed(m: &mut Model, inv: &Inv) {
    if !matches!(
        inv.label(),
        0x01 | 0x10 | 0x11 | 0x13..=0x18 | 0x60..=0x63 | 0x70
    ) {
        return;
    }
    let w = inv.mrs;
    let mut unknown = |n: u64| m.set(n, Kind::Unknown);
    match inv.label() {
        0x01 => {
            for i in 0..w[5].min(256) {
                unknown(w[4].wrapping_add(i));
            }
        }
        0x11 | 0x13 | 0x14 | 0x18 | 0x62 => unknown(w[0]),
        0x15 | 0x16 => {
            unknown(w[0]);
            unknown(w[2]);
        }
        0x17 => {
            unknown(w[0]);
            unknown(w[3]);
            unknown(w[6]);
        }
        0x60 | 0x63 => unknown(w[1]),
        0x61 => unknown(w[3]),
        0x70 => unknown(w[2]),
        0x10 => {
            // The revoked slot keeps its capability, C's own included.
            let k = m.get(w[0]);
            revoked(m, k);
            m.slots[(w[0] & 0xFF) as usize] = k;
        }
        _ => {}
    }
    forget(m, inv);
}

/// After a revoke of a slot of kind `k`, which stays, marks unknown every
/// slot that could have held a descendant: those of kind `k`, and every
/// slot if `k` is an untyped or unknown, whose children may be anything.
fn revoked(m: &mut Model, k: Kind) {
    for s in m.slots.iter_mut() {
        if *s == k || matches!(k, Kind::Untyped | Kind::Unknown) || *s == Kind::Unknown {
            *s = Kind::Unknown;
        }
    }
}

/// Marks every slot a call could have changed unknown: the ones its words
/// name.
fn forget(m: &mut Model, inv: &Inv) {
    for &w in inv.mrs.iter().take(6) {
        if (slot::FREE..256).contains(&w) {
            m.set(w, Kind::Unknown);
        }
    }
}

/// Error codes, plus one for a fault and one for a call that returned with
/// no kernel reply: the outcome table's columns.
pub const OUTCOMES: usize = 13;
pub const FAULTED: usize = 11;
pub const NO_REPLY: usize = 12;

/// Checks a kernel's reply to a `Call` (`docs/abi.md`, Errors): `rdi` 0,
/// no capabilities, an error code with its detail words' count, words in
/// their ranges, and MR0 to MR3 past the length as F left them. `mrs` is
/// what came back in the registers, `sent` what F put there. Returns the
/// code.
pub fn check_reply(
    rdi: u64,
    rsi: u64,
    mrs: [u64; 4],
    sent: [u64; 4],
) -> core::result::Result<u64, &'static str> {
    let (code, len) = (rsi >> 12, rsi & 0x7F);
    if rdi != 0 {
        return Err("a kernel reply with rdi not 0");
    }
    if (rsi >> 7) & 0x1F != 0 {
        return Err("a kernel reply with capabilities");
    }
    let ok = match code {
        0 => len <= 20,
        1 | 2 | 10 => len == 1,
        3 | 5 | 7 | 8 | 9 => len == 0,
        4 => len == 2,
        6 => (2..=5).contains(&len),
        _ => false,
    };
    if !ok {
        return Err("a kernel reply's length does not match its code");
    }
    match code {
        1 if mrs[0] > 8 => return Err("InvalidArgument names no argument"),
        2 if mrs[0] > 3 => return Err("InvalidCapability names no capability"),
        4 if mrs[0] > mrs[1] => return Err("RangeError's minimum above its maximum"),
        6 if mrs[0] > 1 || !(1..=4).contains(&mrs[1]) => {
            return Err("FailedLookup with no lookup failure type");
        }
        _ => {}
    }
    for i in (len as usize).min(4)..4 {
        if mrs[i] != sent[i] {
            return Err("a register past the reply's length changed");
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_numbers_follow_the_briefs_weights() {
        let mut r = Rng(1);
        let mut d = false;
        let mut count = [0u64; 8];
        let n = 100_000;
        for _ in 0..n {
            let k = match number(&mut r, false, &mut d) {
                1 => 0,
                3 | 4 | 8 => 1,
                5 | 2 | 6 => 2,
                7 => 3,
                16 | 17 => 7,
                18 => 4,
                _ => 5,
            };
            count[k] += 1;
        }
        let pct = |c: u64| c * 100 / n;
        assert!((53..=57).contains(&pct(count[0])), "Call {}", count[0]);
        assert!((22..=26).contains(&pct(count[1])), "Send, NBSend, NBRecv");
        assert!((10..=14).contains(&pct(count[2])), "Recv, ReplyRecv, Reply");
        assert!((1..=3).contains(&pct(count[3])), "Yield");
        assert!((6..=8).contains(&pct(count[5])), "none");
        assert_eq!(count[7], 0, "16 or 17 on a debug kernel");
        assert!(count[4] <= 1, "18 more than once an epoch");
        // A release kernel gets 16, 17 and 18 among the numbers that are
        // none.
        let mut seen = [false; 3];
        for _ in 0..n {
            let x = number(&mut r, true, &mut d);
            if (16..=18).contains(&x) {
                seen[(x - 16) as usize] = true;
            }
        }
        assert_eq!(seen, [true; 3]);
    }

    #[test]
    fn most_calls_name_a_capability_with_its_types_labels() {
        let m = Model::start(false);
        let mut g = Gen::new(3, false);
        let (mut named, mut labelled) = (0, 0);
        let n = 20_000;
        for _ in 0..n {
            let before = g.goods;
            let inv = g.next(&m);
            if let Some(s) = m.resolve(inv.rdi) {
                let k = m.get(s);
                if k != Kind::Empty {
                    named += 1;
                    if k.labels().contains(&inv.label()) {
                        labelled += 1;
                    }
                }
            }
            // Pretend every fifth call succeeded.
            if before.is_multiple_of(5) {
                g.succeeded(inv);
            }
        }
        assert!(named * 100 / n >= 55, "{named} of {n} name a capability");
        assert!(
            labelled * 100 / named >= 60,
            "{labelled} of {named} with its labels"
        );
    }

    #[test]
    fn the_stream_is_a_function_of_the_seed() {
        let m = Model::start(true);
        let (mut a, mut b) = (Gen::new(9, false), Gen::new(9, false));
        for _ in 0..1000 {
            let (x, y) = (a.next(&m), b.next(&m));
            assert_eq!(x, y);
            a.succeeded(x);
            b.succeeded(y);
        }
    }

    #[test]
    fn the_m10_stream_is_unchanged_by_the_smp_fields() {
        // `test=redteam-fuzz`'s generator is `smp`'s on COM2 with no
        // cores: no label-0x2E words of SetAffinity's, and the same
        // stream as M10's generator, whose hash this is (taken from it
        // before M11's fields).
        let mut m = Model::start(false);
        let (mut a, mut b) = (Gen::new(1, false), Gen::new(1, false).smp(0, 0x2F8));
        let mut h = 0u64;
        for i in 0..20_000u64 {
            let (x, y) = (a.next(&m), b.next(&m));
            assert_eq!(x, y);
            let words = [
                x.number,
                x.rdi,
                x.rsi,
                x.mrs[0],
                x.mrs[1],
                x.mrs[7],
                x.caps[0],
                x.recv[1],
                x.other[2],
                x.rsp.unwrap_or(1),
                x.flags,
            ];
            for w in words {
                h = (h ^ w).wrapping_mul(0x100_0000_01B3);
            }
            if i % 3 == 0 {
                a.succeeded(x);
                b.succeeded(y);
            }
            if i % 1000 == 999 {
                m = Model::start(i % 2000 == 999);
            }
        }
        assert_eq!(h, 0x258_243C_A5C5_37E8);
    }

    #[test]
    fn smp_streams_move_tcbs_and_name_their_own_ports() {
        let m = Model::start(true);
        for (w, &base) in IO_BASES.iter().enumerate() {
            let mut g = Gen::new(world_seed(3, w as u64), false).smp(4, base);
            let (mut moves, mut in_range, mut ports) = (0, 0, 0);
            for _ in 0..20_000 {
                let inv = g.next(&m);
                if inv.label() == SET_AFFINITY && inv.number == 1 {
                    moves += 1;
                    in_range += u32::from(inv.mrs[0] < 4);
                }
                if matches!(inv.label(), 0x71..=0x76) && inv.mrs[0] >> 3 == base >> 3 {
                    ports += 1;
                }
                g.succeeded(inv);
            }
            assert!(moves >= 20, "world {w}: {moves} SetAffinity calls");
            assert!(
                in_range * 2 >= moves,
                "world {w}: {in_range} of {moves} in range"
            );
            assert!(ports >= 20, "world {w}: {ports} calls on its ports");
        }
    }

    #[test]
    fn the_worlds_ports_and_seeds_are_apart() {
        assert_eq!(world_seed(7, 0), 7);
        for (i, &a) in IO_BASES.iter().enumerate() {
            assert_eq!(a % 8, 0);
            // Not COM1, the PIT, the keyboard controller, PCI or an exit
            // port.
            for bad in [0x3F8, 0x40, 0x60, 0x64, 0xCF8, 0xCFC, 0x501, 0xF4] {
                assert!(!(a..a + 8).contains(&bad), "{a:#x}");
            }
            for (j, &b) in IO_BASES.iter().enumerate().skip(i + 1) {
                assert!(a + 8 <= b || b + 8 <= a, "{a:#x} and {b:#x}");
                assert_ne!(world_seed(1, i as u64), world_seed(1, j as u64));
            }
        }
    }

    #[test]
    fn the_model_follows_copies_moves_deletes_and_retypes() {
        let mut m = Model::start(false);
        let ok = Result {
            number: 1,
            rdi: 0,
            rsi: 0,
        };
        let mut inv = Inv::NONE;
        inv.number = 1;
        inv.rdi = exact(slot::C);
        inv.caps[0] = exact(slot::C);
        // Copy slot 4 (an endpoint) to 40.
        inv.rsi = info(0x13, 1, 5);
        inv.mrs[..5].copy_from_slice(&[40, 8, slot::EP, 8, 15]);
        update(&mut m, &inv, &ok);
        assert_eq!(m.get(40), Kind::Endpoint);
        // Move it to 41.
        inv.rsi = info(0x15, 1, 4);
        inv.mrs[..4].copy_from_slice(&[41, 8, 40, 8]);
        update(&mut m, &inv, &ok);
        assert_eq!((m.get(40), m.get(41)), (Kind::Empty, Kind::Endpoint));
        // Delete it.
        inv.rsi = info(0x11, 0, 2);
        inv.mrs[..2].copy_from_slice(&[41, 8]);
        update(&mut m, &inv, &ok);
        assert_eq!(m.get(41), Kind::Empty);
        // Retype two notifications into 50 and 51, with depth 0.
        inv.rdi = exact(slot::ARENA);
        inv.rsi = info(0x01, 1, 6);
        inv.mrs[..6].copy_from_slice(&[3, 0, 0, 0, 50, 2]);
        update(&mut m, &inv, &ok);
        assert_eq!(
            (m.get(50), m.get(51), m.get(52)),
            (Kind::Notification, Kind::Notification, Kind::Empty)
        );
        // An error reply changes nothing.
        let mut before = m;
        let err = Result {
            number: 1,
            rdi: 0,
            rsi: 8 << 12,
        };
        inv.mrs[4] = 60;
        update(&mut m, &inv, &err);
        assert_eq!(m, before);
        // A received capability makes the receive slot unknown.
        inv.number = 5;
        inv.recv = [exact(slot::C), 70, 8];
        update(
            &mut m,
            &inv,
            &Result {
                number: 5,
                rdi: 0,
                rsi: 1 << 7,
            },
        );
        before.slots[70] = Kind::Unknown;
        assert_eq!(m, before);
    }

    /// Codex's case on cf218c5: a Rotate on C moves the pivot's capability
    /// to the destination and the source's to the pivot, and empties the
    /// source, below `slot::FREE` too; one the model cannot follow leaves
    /// every slot of C it names unknown, the source in MR6 included.
    #[test]
    fn the_model_follows_rotates() {
        let mut m = Model::start(false);
        let ok = Result {
            number: 1,
            rdi: 0,
            rsi: 0,
        };
        let mut inv = Inv::NONE;
        inv.number = 1;
        inv.rdi = exact(slot::C);
        inv.caps[0] = exact(slot::C);
        inv.caps[1] = exact(slot::C);
        inv.rsi = info(0x17, 2, 8);
        // Source 12 (a CNode) through pivot 27 (a frame) into empty 37.
        assert_eq!(
            (m.get(slot::CNODE_A), m.get(slot::FRAME), m.get(slot::FREE)),
            (Kind::CNode, Kind::Frame, Kind::Empty)
        );
        inv.mrs = [slot::FREE, 8, 0, slot::FRAME, 8, 0, slot::CNODE_A, 8];
        update(&mut m, &inv, &ok);
        assert_eq!(
            (m.get(slot::CNODE_A), m.get(slot::FRAME), m.get(slot::FREE)),
            (Kind::Empty, Kind::CNode, Kind::Frame)
        );
        // The destination the source: a swap of 37 and 27.
        inv.mrs = [slot::FREE, 8, 0, slot::FRAME, 8, 0, slot::FREE, 8];
        update(&mut m, &inv, &ok);
        assert_eq!(
            (m.get(slot::FRAME), m.get(slot::FREE)),
            (Kind::Frame, Kind::CNode)
        );
        // A source depth the model does not follow: all three unknown.
        inv.mrs = [40, 8, 0, slot::EP, 8, 0, slot::NTFN, 16];
        update(&mut m, &inv, &ok);
        assert_eq!(
            (m.get(40), m.get(slot::EP), m.get(slot::NTFN)),
            (Kind::Unknown, Kind::Unknown, Kind::Unknown)
        );
    }

    /// Codex's case on cb3089d: whatever a call puts in slot 1 may be
    /// another CNode, so the model stops resolving through it; a revoke of
    /// slot 1 leaves C there.
    #[test]
    fn the_model_trusts_slot_1_only_as_w_left_it() {
        let mut m = Model::start(false);
        let ok = Result {
            number: 1,
            rdi: 0,
            rsi: 0,
        };
        let mut inv = Inv::NONE;
        inv.number = 1;
        inv.rdi = exact(slot::C);
        // A revoke of slot 1 keeps C there.
        inv.rsi = info(0x10, 0, 2);
        inv.mrs[..2].copy_from_slice(&[slot::C, 8]);
        update(&mut m, &inv, &ok);
        assert_eq!(m.resolve(exact(slot::FRAME)), Some(slot::FRAME));
        // Swap slots 1 and 12 by a Rotate through 12, from the start: CNode
        // A is in slot 1.
        let mut m = Model::start(false);
        inv.caps[..2].copy_from_slice(&[exact(slot::C); 2]);
        inv.rsi = info(0x17, 2, 8);
        inv.mrs = [slot::C, 8, 0, slot::CNODE_A, 8, 0, slot::C, 8];
        update(&mut m, &inv, &ok);
        assert_eq!(m.resolve(exact(slot::FRAME)), None);
        assert_eq!(m.resolve(exact(slot::C)), None);
    }

    /// Codex's case on 0bf1c97: a CNode call by `NBSend` runs but returns
    /// no reply, so the model cannot tell whether it did anything; every
    /// slot it could have written is unknown afterwards, below
    /// `slot::FREE` too.
    #[test]
    fn calls_the_model_cannot_follow_leave_their_slots_unknown() {
        let mut m = Model::start(false);
        let none = Result {
            number: 4,
            rdi: 0,
            rsi: 0,
        };
        let mut inv = Inv::NONE;
        inv.number = 4;
        inv.rdi = exact(slot::C);
        inv.caps[0] = exact(slot::C);
        // NBSend: delete slot 27 (a frame), then copy slot 8 into it.
        inv.rsi = info(0x11, 0, 2);
        inv.mrs[..2].copy_from_slice(&[slot::FRAME, 8]);
        update(&mut m, &inv, &none);
        assert_eq!(m.get(slot::FRAME), Kind::Unknown);
        let mut m = Model::start(false);
        inv.rsi = info(0x13, 1, 5);
        inv.mrs[..5].copy_from_slice(&[slot::FRAME, 8, slot::NTFN, 8, 15]);
        update(&mut m, &inv, &none);
        assert_eq!(m.get(slot::FRAME), Kind::Unknown);
        assert_eq!(
            m.get(slot::NTFN),
            Kind::Notification,
            "a Copy's source keeps it"
        );
        // An NBSend Move empties its source and fills its destination.
        let mut m = Model::start(false);
        inv.rsi = info(0x15, 1, 4);
        inv.mrs[..4].copy_from_slice(&[40, 8, slot::EP, 8]);
        update(&mut m, &inv, &none);
        assert_eq!((m.get(40), m.get(slot::EP)), (Kind::Unknown, Kind::Unknown));
        // An NBSend revoke of an untyped may delete anything derived from it.
        let mut m = Model::start(false);
        inv.rsi = info(0x10, 0, 2);
        inv.mrs[..2].copy_from_slice(&[slot::ARENA, 8]);
        update(&mut m, &inv, &none);
        assert_eq!(m.get(slot::FRAME), Kind::Unknown);
        assert_eq!(m.get(slot::ARENA), Kind::Untyped, "the revoked slot stays");
    }

    /// Codex's case on 95c9dbf: a call through a CPtr the model cannot
    /// resolve may still reach C (a copy of C in A's slot 15, named
    /// `0xc0f`), so a success there leaves the slots it names unknown; an
    /// error reply leaves the model as it was.
    #[test]
    fn calls_through_targets_the_model_cannot_name_leave_their_slots_unknown() {
        let mut m = Model::start(false);
        assert_eq!(m.resolve(0xc0f), None);
        let mut inv = Inv::NONE;
        inv.number = 1;
        inv.rdi = 0xc0f;
        inv.rsi = info(0x11, 0, 2);
        inv.mrs[..2].copy_from_slice(&[slot::FRAME, 8]);
        let before = m;
        let err = Result {
            number: 1,
            rdi: 0,
            rsi: 3 << 12,
        };
        update(&mut m, &inv, &err);
        assert_eq!(m, before);
        let ok = Result {
            number: 1,
            rdi: 0,
            rsi: 0,
        };
        update(&mut m, &inv, &ok);
        assert_eq!(m.get(slot::FRAME), Kind::Unknown);
        // And through a slot whose kind the model has lost.
        let mut m = Model::start(false);
        m.set(40, Kind::Unknown);
        inv.rdi = exact(40);
        inv.number = 4;
        update(&mut m, &inv, &ok);
        assert_eq!(m.get(slot::FRAME), Kind::Unknown);
        // A label that writes no slot changes nothing.
        let mut m = Model::start(false);
        let before = m;
        inv.rsi = info(0x12, 0, 2);
        update(&mut m, &inv, &ok);
        assert_eq!(m, before);
    }

    /// Codex's case on ef3ad03: once slot 1 holds another CNode, `0x101`
    /// as a root may name it, so a Retype, Copy, Mint, Move or Mutate
    /// whose root is `0x101` is followed only while slot 1 is still C;
    /// otherwise what it could have written is unknown.
    #[test]
    fn roots_named_0x101_are_c_only_while_slot_1_is() {
        let mut m = Model::start(false);
        let ok = Result {
            number: 1,
            rdi: 0,
            rsi: 0,
        };
        let mut inv = Inv::NONE;
        inv.number = 1;
        inv.rdi = exact(slot::C);
        inv.caps[..2].copy_from_slice(&[exact(slot::C); 2]);
        // Swap A into slot 1.
        inv.rsi = info(0x17, 2, 8);
        inv.mrs = [slot::C, 8, 0, slot::CNODE_A, 8, 0, slot::C, 8];
        update(&mut m, &inv, &ok);
        assert_eq!(m.get(slot::C), Kind::Unknown);
        // A frame retyped from the arena, named 0x300 (which does not go
        // through slot 1), into root 0x101, depth 0, at 8: the kernel may
        // have made it in A.
        inv.rdi = slot::ARENA << 8;
        assert_eq!(m.resolve(inv.rdi), Some(slot::ARENA));
        inv.rsi = info(0x01, 1, 6);
        inv.mrs = [5, 0, 0, 0, slot::NTFN, 1, 0, 0];
        update(&mut m, &inv, &ok);
        assert_eq!(m.get(slot::NTFN), Kind::Unknown);
        // A Move into 40 whose source root is not C's own CPtr may still
        // move one of C's slots, through an alias.
        let mut m = Model::start(false);
        inv.rdi = exact(slot::C);
        inv.caps[0] = 0xc0f;
        inv.rsi = info(0x15, 1, 4);
        inv.mrs[..4].copy_from_slice(&[40, 8, slot::EP, 8]);
        update(&mut m, &inv, &ok);
        assert_eq!((m.get(40), m.get(slot::EP)), (Kind::Unknown, Kind::Unknown));
    }

    #[test]
    fn the_model_resolves_cptrs_as_the_kernel_would() {
        let m = Model::start(false);
        assert_eq!(m.resolve(exact(slot::CNODE_A)), Some(slot::CNODE_A));
        assert_eq!(m.resolve(slot::EP << 8), Some(slot::EP));
        // `n << 8` on a CNode goes on into it.
        assert_eq!(m.resolve(slot::CNODE_A << 8), None);
        assert_eq!(m.resolve(1 << 20), None);
    }

    #[test]
    fn reply_checks() {
        assert_eq!(check_reply(0, 0, [1, 2, 3, 4], [1, 2, 3, 4]), Ok(0));
        assert_eq!(
            check_reply(0, 1 << 12 | 1, [0, 2, 3, 4], [9, 2, 3, 4]),
            Ok(1)
        );
        assert!(check_reply(0, 1 << 12 | 1, [9, 2, 3, 4], [9, 2, 3, 4]).is_err());
        assert!(check_reply(0, 3 << 12, [0, 2, 3, 4], [1, 2, 3, 4]).is_err());
        assert!(check_reply(5, 0, [1, 2, 3, 4], [1, 2, 3, 4]).is_err());
        assert!(check_reply(0, 11 << 12, [1, 2, 3, 4], [1, 2, 3, 4]).is_err());
    }
}
