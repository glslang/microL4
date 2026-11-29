//! M10 red team, brief 7, attack 8 (`docs/redteam/briefs/7-interrupts-ports-dma.md`):
//! the wire against `Stack::input` (I9). Each hostile frame is counted
//! once under the outcome named here, makes the stack send at most what
//! is named, and every frame it sends passes the proptest's checks
//! (`props::check_sent`, `props::check_state`): IHL and total-length
//! extremes, IP options, fragments, UDP lengths 0, 7, 8 and past the
//! payload, odd ICMP lengths, ARP with wrong types and sizes, and a flood.
//!
//! ARP has no authentication: [`an_arp_reply_rebinds_the_gateway`]
//! records what `net` then does (the next echo beyond the gateway goes to
//! whoever answered last), which RFC 826 allows and every stack without
//! static entries shares; it is not a finding.

use std::vec::Vec;

use super::Wire;
use super::props::{check_sent, check_state};
use super::wire::{V4, arp, csum, eth, get16, icmp_echo, put16, udp};
use crate::{Config, Mac, Outcome, Stack};

const US: [u8; 4] = [10, 0, 2, 15];
const GW: [u8; 4] = [10, 0, 2, 2];
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GW_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
const PEER: [u8; 4] = [10, 0, 2, 3];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 3];
const EVIL_MAC: [u8; 6] = [0x02, 0xBA, 0xD0, 0, 0, 1];
const FAR: [u8; 4] = [8, 8, 8, 8];

/// A stack whose gateway and peer have resolved.
fn up() -> (Stack, Wire) {
    let mut s = Stack::new(Config::QEMU, Mac(MAC));
    let mut w = Wire::new();
    s.start(&mut w);
    for (ip, mac) in [(GW, GW_MAC), (PEER, PEER_MAC)] {
        s.input(&eth(MAC, mac, 0x0806, &arp(2, mac, ip, MAC, US)), &mut w);
    }
    w.take();
    while s.event().is_some() {}
    (s, w)
}

/// Feeds `frame` and checks the invariants: counted once, as `outcome`;
/// at most `max_sent` frames, each one the stack may send.
fn feed(
    s: &mut Stack,
    w: &mut Wire,
    what: &str,
    frame: &[u8],
    outcome: Outcome,
    max_sent: usize,
) -> Vec<Vec<u8>> {
    let before = *s.stats();
    s.input(frame, w);
    let sent = w.take();
    let after = s.stats();
    assert!(sent.len() <= max_sent, "{what}: {} frames sent", sent.len());
    assert_eq!(
        after.outcome(outcome),
        before.outcome(outcome) + 1,
        "{what}: not counted as {outcome:?}"
    );
    for f in &sent {
        check_sent(f).unwrap_or_else(|e| panic!("{what}: {e}"));
    }
    check_state(s, after.frames_in).unwrap_or_else(|e| panic!("{what}: {e}"));
    while s.event().is_some() {}
    sent
}

/// An IPv4 header of `ihl` words, its total length `total`, flags and
/// offset `frag`, a valid checksum, then `payload`.
fn raw_ip(ihl: u8, total: u16, frag: u16, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let hl = 4 * usize::from(ihl).max(5);
    let mut p = std::vec![0u8; hl];
    p[0] = 0x40 | ihl;
    put16(&mut p, 2, total);
    put16(&mut p, 4, 0x4242);
    put16(&mut p, 6, frag);
    p[8] = 64;
    p[9] = protocol;
    p[12..16].copy_from_slice(&PEER);
    p[16..20].copy_from_slice(&US);
    // Options: NOPs, then the end of the list.
    for b in p.iter_mut().skip(20) {
        *b = 1;
    }
    if hl > 20 {
        p[hl - 1] = 0;
    }
    let c = csum(&p[..4 * usize::from(ihl).clamp(5, 15)]);
    put16(&mut p, 10, c);
    p.extend_from_slice(payload);
    p
}

fn from_peer(ip: &[u8]) -> Vec<u8> {
    eth(MAC, PEER_MAC, 0x0800, ip)
}

#[test]
fn ihl_and_total_length_extremes_are_dropped_or_answered_once() {
    let (mut s, mut w) = up();
    let echo = icmp_echo(8, 1, 1, &[0xAB; 32]);
    for ihl in 0..5u8 {
        let mut p = raw_ip(5, 20 + echo.len() as u16, 0x4000, 1, &echo);
        p[0] = 0x40 | ihl;
        feed(
            &mut s,
            &mut w,
            &std::format!("IHL {ihl}"),
            &from_peer(&p),
            Outcome::IpMalformed,
            0,
        );
    }
    // Every IHL with options, which the stack reads past and answers
    // without.
    for ihl in 5..=15u8 {
        let hl = 4 * u16::from(ihl);
        let p = raw_ip(ihl, hl + echo.len() as u16, 0x4000, 1, &echo);
        let sent = feed(
            &mut s,
            &mut w,
            &std::format!("IHL {ihl}"),
            &from_peer(&p),
            Outcome::IcmpAnswered,
            1,
        );
        assert_eq!(sent.len(), 1, "IHL {ihl} answered");
        assert_eq!(
            &sent[0][14 + 28..14 + 28 + 32],
            &[0xAB; 32][..],
            "IHL {ihl}: the data echoed"
        );
    }
    // A header longer than the total length, or the frame.
    let p = raw_ip(15, 40, 0x4000, 1, &echo);
    feed(
        &mut s,
        &mut w,
        "IHL 15, total 40",
        &from_peer(&p),
        Outcome::IpMalformed,
        0,
    );
    let mut p = raw_ip(15, 60 + echo.len() as u16, 0x4000, 1, &[]);
    p.truncate(40);
    feed(
        &mut s,
        &mut w,
        "IHL 15 in a 40-byte packet",
        &from_peer(&p),
        Outcome::IpMalformed,
        0,
    );
    for total in [0u16, 1, 19] {
        let p = raw_ip(5, total, 0x4000, 1, &echo);
        feed(
            &mut s,
            &mut w,
            &std::format!("total {total}"),
            &from_peer(&p),
            Outcome::IpMalformed,
            0,
        );
    }
    for total in [20 + echo.len() as u16 + 1, 1501, 0xFFFF] {
        let p = raw_ip(5, total, 0x4000, 1, &echo);
        feed(
            &mut s,
            &mut w,
            &std::format!("total {total}"),
            &from_peer(&p),
            Outcome::IpMalformed,
            0,
        );
    }
    // A total length of 20 leaves no ICMP header.
    let p = raw_ip(5, 20, 0x4000, 1, &echo);
    feed(
        &mut s,
        &mut w,
        "total 20",
        &from_peer(&p),
        Outcome::IcmpShort,
        0,
    );
}

#[test]
fn fragments_are_never_answered() {
    let (mut s, mut w) = up();
    let d = udp(PEER, US, 4000, 7, b"fragment", true);
    for frag in [0x2000u16, 0x0001, 0x4001, 0x6000, 0x3FFF, 0x1FFF, 0xE000] {
        let p = raw_ip(5, 20 + d.len() as u16, frag, 17, &d);
        let what = std::format!("flags and offset {frag:#06x}");
        // The reserved flag alone is not a fragment.
        let outcome = if frag & 0x3FFF == 0 {
            Outcome::IpMalformed
        } else {
            Outcome::IpFragment
        };
        let before = *s.stats();
        s.input(&from_peer(&p), &mut w);
        assert!(w.take().is_empty(), "{what}: answered");
        let after = s.stats();
        assert!(
            after.outcome(Outcome::IpFragment) + after.outcome(Outcome::IpMalformed)
                == before.outcome(Outcome::IpFragment) + before.outcome(Outcome::IpMalformed) + 1,
            "{what}: not counted as a fragment or malformed (wanted {outcome:?})"
        );
        check_state(&s, after.frames_in).unwrap();
    }
}

#[test]
fn udp_lengths_below_the_header_and_past_the_payload_are_dropped() {
    let (mut s, mut w) = up();
    let good = udp(PEER, US, 4000, 7, b"0123456789", true);
    for len in [0u16, 1, 7, 19, 0xFFFF] {
        let mut d = good.clone();
        put16(&mut d, 4, len);
        put16(&mut d, 6, 0);
        let p = V4::new(PEER, US, 17).packet(&d);
        feed(
            &mut s,
            &mut w,
            &std::format!("UDP length {len}"),
            &from_peer(&p),
            Outcome::UdpLength,
            0,
        );
    }
    // Exactly the header: an empty datagram, echoed empty.
    let d = udp(PEER, US, 4000, 7, b"", true);
    let sent = feed(
        &mut s,
        &mut w,
        "UDP length 8",
        &from_peer(&V4::new(PEER, US, 17).packet(&d)),
        Outcome::UdpReceived,
        1,
    );
    assert_eq!(sent.len(), 1);
    assert_eq!(get16(&sent[0], 14 + 20 + 4), 8, "an empty echo");
    // A length short of the payload: the rest is a trailer, not echoed.
    let mut d = good.clone();
    put16(&mut d, 4, 12);
    put16(&mut d, 6, 0);
    let sent = feed(
        &mut s,
        &mut w,
        "UDP length 12 of 18",
        &from_peer(&V4::new(PEER, US, 17).packet(&d)),
        Outcome::UdpReceived,
        1,
    );
    assert_eq!(
        get16(&sent[0], 14 + 20 + 4),
        12,
        "only the length's bytes echoed"
    );
}

#[test]
fn odd_icmp_lengths_are_answered_with_a_checksum_that_verifies() {
    let (mut s, mut w) = up();
    for n in [0usize, 1, 3, 7, 9, 255, 1471, 1472] {
        let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
        let p = V4::new(PEER, US, 1).packet(&icmp_echo(8, 9, n as u16, &data));
        let sent = feed(
            &mut s,
            &mut w,
            &std::format!("ICMP data {n}"),
            &from_peer(&p),
            Outcome::IcmpAnswered,
            1,
        );
        assert_eq!(sent.len(), 1, "ICMP data {n} answered");
    }
    // An ICMP message shorter than its header.
    for n in [0usize, 1, 7] {
        let m = &icmp_echo(8, 9, 1, &[])[..n];
        let p = V4::new(PEER, US, 1).packet(m);
        feed(
            &mut s,
            &mut w,
            &std::format!("ICMP of {n} bytes"),
            &from_peer(&p),
            Outcome::IcmpShort,
            0,
        );
    }
}

#[test]
fn arp_with_wrong_types_or_sizes_is_malformed() {
    let (mut s, mut w) = up();
    let good = arp(1, PEER_MAC, PEER, [0; 6], US);
    let bad: [(&str, usize, &[u8]); 9] = [
        ("hardware type 6", 0, &[0, 6]),
        ("protocol IPv6", 2, &[0x86, 0xDD]),
        ("hardware size 0", 4, &[0]),
        ("hardware size 5", 4, &[5]),
        ("hardware size 7", 4, &[7]),
        ("hardware size 255", 4, &[255]),
        ("protocol size 0", 5, &[0]),
        ("protocol size 3", 5, &[3]),
        ("protocol size 16", 5, &[16]),
    ];
    for (what, at, bytes) in bad {
        let mut a = good.clone();
        a[at..at + bytes.len()].copy_from_slice(bytes);
        feed(
            &mut s,
            &mut w,
            what,
            &eth([0xFF; 6], PEER_MAC, 0x0806, &a),
            Outcome::ArpMalformed,
            0,
        );
    }
    // Cut short of its addresses.
    let a = &good[..27];
    feed(
        &mut s,
        &mut w,
        "27 bytes",
        &eth([0xFF; 6], PEER_MAC, 0x0806, a),
        Outcome::ArpMalformed,
        0,
    );
}

/// The record ARP's lack of authentication asks for: a reply for the
/// gateway's address from another station rebinds it, and the next echo
/// to an address beyond the gateway goes to that station.
#[test]
fn an_arp_reply_rebinds_the_gateway() {
    let (mut s, mut w) = up();
    let reply = arp(2, EVIL_MAC, GW, MAC, US);
    s.input(&eth(MAC, EVIL_MAC, 0x0806, &reply), &mut w);
    assert!(w.take().is_empty());
    let d = udp(FAR, US, 4000, 7, b"through the gateway", true);
    let p = V4::new(FAR, US, 17).packet(&d);
    let sent = feed(
        &mut s,
        &mut w,
        "an echo beyond the gateway",
        &eth(MAC, GW_MAC, 0x0800, &p),
        Outcome::UdpReceived,
        1,
    );
    assert_eq!(sent.len(), 1);
    assert_eq!(
        &sent[0][..6],
        &EVIL_MAC[..],
        "the gateway's address rebound by an unauthenticated reply"
    );
}

/// A flood: 20,000 frames, a queue's depth at a time, of every kind the
/// stack answers, from more stations than its cache holds. Each input
/// sends at most three frames and the bounds hold throughout.
#[test]
fn a_flood_at_the_queues_depth_stays_bounded() {
    let (mut s, mut w) = up();
    let n = if cfg!(miri) { 200 } else { 20_000 };
    let mut sent = 0;
    for i in 0..n {
        let station = [10, 0, 2, 3 + (i % 40) as u8];
        let mac = [0x02, 0, 0, 0, 1, (i % 40) as u8];
        let frame = match i % 4 {
            0 => eth(
                MAC,
                mac,
                0x0800,
                &V4::new(station, US, 1).packet(&icmp_echo(8, 1, i as u16, &[0; 56])),
            ),
            1 => eth(
                MAC,
                mac,
                0x0800,
                &V4::new(station, US, 17).packet(&udp(station, US, 5000, 7, &[1; 64], true)),
            ),
            2 => eth([0xFF; 6], mac, 0x0806, &arp(1, mac, station, [0; 6], US)),
            _ => eth(
                MAC,
                mac,
                0x0800,
                &V4::new(FAR, US, 17).packet(&udp(FAR, US, 5000, 7, &[2; 64], true)),
            ),
        };
        // A queue's depth at a time (less under Miri), then no transmit
        // buffer for a while.
        let depth = if cfg!(miri) { 16 } else { 128 };
        w.free = if (i / depth) % 4 == 3 { Some(0) } else { None };
        s.input(&frame, &mut w);
        let out = w.take();
        assert!(out.len() <= 3, "frame {i}: {} sent", out.len());
        for f in &out {
            check_sent(f).unwrap_or_else(|e| panic!("frame {i}: {e}"));
        }
        sent += out.len();
        check_state(&s, s.stats().frames_in).unwrap();
        while s.event().is_some() {}
    }
    assert!(sent > n / 2, "the flood was answered: {sent} of {n}");
    assert!(s.stats().tx_full > 0, "and found the transmit side full");
}
