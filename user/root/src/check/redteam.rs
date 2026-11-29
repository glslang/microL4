//! M10 red team, brief 7, attack 10 (`docs/redteam/briefs/7-interrupts-ports-dma.md`):
//! a compromised server against root, the TCB. Root decodes what servers
//! send it: the `Stats` replies of `uart`, `term`, `virtio-net`, `vmbus`,
//! `netvsc` and `net` (`check::net::reply`, then each `from_words`),
//! tui's report on D (`libsys::proto::decode`, `check::tui::report`, and
//! `OnD` for anything else there), a fault on F (`process::FaultLine`,
//! `watch`'s line), the console clients' reports (`check::console::Report`)
//! and, in `test=virtio_net`, the frames `virtio-net` delivers to root's
//! own probe (`network::arp_reply`) and the probe's MR0 to MR3
//! (`network::ProbeReport`). Every word, label, length and byte a hostile
//! server could send goes through each decoder, its verdict and its
//! line's `Display`; none may panic, and each decoder reads only the
//! words the length it was given covers.
//!
//! What root must not take from a server, it does not: tui's report is
//! taken only with tui's badge, which the kernel writes, and a fault's
//! "who" is its badge's name, so a server can end the run (as faulting
//! would) but cannot speak as another; root names no receive slot in any
//! call to a server (`servers.rs`, `net.rs`, `tui.rs`, `console.rs`), so a
//! reply can carry no capability into root's CSpace.

use std::format;
use std::string::String;
use std::vec::Vec;

use libsys::frames::Mac;
use libsys::proto::{self, NetvscStats, TermStats, UartStats, VirtioNetStats, VmbusStats};
use net::Ip;

use crate::check::{self, console, net as cnet, tui};
use crate::network::{ProbeReport, arp_reply};
use crate::process::{Fault, FaultLine};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn word(&mut self) -> u64 {
        match self.below(6) {
            0 => [
                0,
                1,
                u64::MAX,
                u64::MAX - 1,
                1 << 63,
                1 << 48,
                0xFFFF_FFFF,
                255,
            ][self.below(8) as usize],
            1 => self.below(300),
            2 => self.next() >> self.below(64),
            _ => self.next(),
        }
    }

    fn words<const N: usize>(&mut self) -> [u64; N] {
        core::array::from_fn(|_| self.word())
    }
}

const CASES: usize = if cfg!(miri) { 50 } else { 20_000 };

#[test]
fn every_stats_reply_decodes_judges_and_prints_without_panicking() {
    let mut rng = Rng(0x57A7_5000);
    let mut out = String::new();
    for _ in 0..CASES {
        // The reply's shape: only label 0 and exactly N words decode,
        // and only those N words are read.
        let (label, length) = match rng.below(4) {
            0 => (rng.word(), rng.word()),
            1 => (0, rng.below(130)),
            _ => (0, VirtioNetStats::WORDS as u64),
        };
        let words: [u64; 64] = rng.words();
        let read = core::cell::Cell::new(0usize);
        let r = cnet::reply::<{ VirtioNetStats::WORDS }>(label, length, |i| {
            assert!(
                (i as u64) < length,
                "word {i} of a {length}-word reply read"
            );
            read.set(read.get().max(i + 1));
            words[i]
        });
        match r {
            Ok(w) => {
                assert_eq!((label, length), (0, VirtioNetStats::WORDS as u64));
                let s = VirtioNetStats::from_words(w);
                out.clear();
                out += &format!("{}", cnet::DriverLine(s));
                let _ = cnet::virtio_net(&s).map_err(|e| format!("{e}"));
                let _ = cnet::probe(&s).map_err(|e| format!("{e}"));
            }
            Err(e) => {
                assert_eq!(read.get(), 0, "a bad reply's words read");
                out += &format!("{e}");
            }
        }
        let uart = UartStats::from_words(rng.words());
        out += &format!("{uart}");
        let _ = console::stats(&uart, rng.word()).map_err(|e| format!("{e}"));
        let term = TermStats::from_words(rng.words());
        out += &format!("{}", tui::StatsLine(term));
        let _ = tui::stats(&term).map_err(|e| format!("{e}"));
        let bus = VmbusStats::from_words(rng.words());
        let nic = NetvscStats::from_words(rng.words());
        let report = cnet::Report::from_words(rng.words());
        out += &format!(
            "{} {} {}",
            cnet::VmbusLine(bus),
            cnet::NetvscLine(nic),
            cnet::NetLine(report)
        );
        let driver = VirtioNetStats::from_words(rng.words());
        for v in [
            cnet::net(&driver, &report),
            cnet::stack(&report, rng.word()),
            cnet::vmbus(&bus),
            cnet::netvsc(&nic),
            cnet::hyperv(&bus, &nic, &report),
        ] {
            let _ = v.map_err(|e| format!("{e}"));
        }
        out.clear();
    }
}

#[test]
fn every_report_on_d_and_fault_on_f_decodes_or_is_refused_without_panicking() {
    let mut rng = Rng(0xD0_F00D);
    for _ in 0..CASES {
        let length = match rng.below(3) {
            0 => rng.below(128) as usize,
            _ => 1 + rng.below(16) as usize,
        };
        let mut words: Vec<u64> = (0..length).map(|_| rng.word()).collect();
        if !words.is_empty() && rng.below(2) == 0 {
            words[0] = rng.below(130);
        }
        let mut bytes = [0u8; proto::MAX_BYTES];
        let r = proto::decode(
            length,
            |i| {
                assert!(i < length, "word {i} of a {length}-word report read");
                words[i]
            },
            ::tui::REPORT,
            &mut bytes,
        );
        if let Ok(n) = r {
            assert!(n <= ::tui::REPORT && n <= bytes.len());
            let _ = format!("{}", tui::ReadLine(&bytes[..n]));
            let _ = tui::report(&bytes[..n]).map_err(|e| format!("{e}"));
        }
        let mut line = [0u8; 255];
        let _ = console::Report::decode(length, |i| {
            assert!(i < length, "word {i} of a {length}-word report read");
            words[i]
        })
        .map(|rep| line[..rep.len].copy_from_slice(rep.line()));
        // Anything else on D, and a fault on F with any badge.
        let mr: [u64; 4] = rng.words();
        let (badge, label) = (rng.word(), rng.word());
        let _ = format!("{}", tui::OnD { badge, label, mr });
        let _ = format!("{}", FaultLine { badge, label, mr });
        let _ = format!(
            "{}",
            Fault {
                who: "x",
                label,
                mr
            }
        );
        let _ = ProbeReport::from_words(mr).map(|p| format!("{:?}", p.result));
    }
}

#[test]
fn any_frame_the_driver_delivers_to_roots_probe_is_parsed_without_panicking() {
    let mut rng = Rng(0xA2_9F00);
    let mac = Mac([0x52, 0x54, 0, 0x12, 0x34, 0x56]);
    let (ours, gateway) = (Ip([10, 0, 2, 15]), Ip([10, 0, 2, 2]));
    let request = crate::network::arp_request(mac, ours, gateway);
    let mut found = 0;
    for _ in 0..CASES {
        let len = match rng.below(3) {
            0 => rng.below(1515) as usize,
            _ => rng.below(64) as usize,
        };
        let mut frame: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Often a reply-shaped frame with a few bytes changed.
        if rng.below(2) == 0 && len >= 42 {
            let mut r = request.to_vec();
            r.truncate(len.min(r.len()));
            r[..6].copy_from_slice(&mac.0);
            r[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
            if r.len() > 21 {
                r[21] = 2;
            }
            if r.len() >= 42 {
                r[22..28].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
                r[28..32].copy_from_slice(&gateway.0);
                r[32..38].copy_from_slice(&mac.0);
                r[38..42].copy_from_slice(&ours.0);
            }
            for _ in 0..rng.below(3) {
                let i = rng.below(r.len() as u64) as usize;
                r[i] = rng.next() as u8;
            }
            frame = r;
        }
        if let Some(m) = arp_reply(&frame, mac, ours, gateway) {
            assert!(m.is_unicast());
            found += 1;
        }
    }
    assert!(cfg!(miri) || found > 0, "no frame parsed as the reply");
}

#[test]
fn a_reply_with_extra_words_or_no_label_zero_is_bad_and_reads_nothing() {
    for (label, length) in [(1, 9), (0, 8), (0, 10), (0, 127), (u64::MAX, 9), (0, 0)] {
        let r = check::net::reply::<9>(label, length, |i| panic!("word {i} read"));
        assert_eq!(r, Err(cnet::BadReply { label, length }));
    }
}
