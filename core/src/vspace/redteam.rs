//! M10 red team, brief 4 (`docs/redteam/briefs/4-address-spaces.md`): the
//! paging rules attacked from the host, through [`crate::invoke::invoke`]
//! and the capability core, in the [`testkit`](super::testkit) world whose
//! hooks call the paging code as `arch` does and whose TLB model caches
//! every translation of the loaded PML4 before each step and hook.
//!
//! - Attack 3, tables still in use: frames unmapped, remapped and deleted
//!   through an orphaned page table, the orphan mapped elsewhere (refused
//!   until its own Unmap), its frames mapped again; upper structures
//!   deleted with tables mapped under them.
//! - Attack 4, aliases: copies of a mapped frame at a second address and in
//!   a second VSpace, a mapped frame mapped again, and Copy and Mint of
//!   each table type.
//! - Attack 5, relocation: mapped frames and tables moved, mutated and
//!   rotated into a CNode whose deletion swaps them through its Zombie.
//! - Attack 6, ranges and rights: every edge the brief names, for 4 KiB and
//!   2 MiB frames and the table maps; each cache type on a 2 MiB frame,
//!   whose PAT bit is bit 12; Remap never widening rights.
//! - The STATUS.md item "`Kernel::finalise` gets no slot": the testkit's
//!   `finalise` hook now checks, at every finalisation every test makes,
//!   the `vspace` proptest's included, that no other slot holds the
//!   capability being finalised; the last test shows what the check
//!   guards against.
//!
//! Every step ends in [`check`]: L1 to L3, the tree shape, the entry
//! formats (user, not global, rights within the capability's, the cache
//! type its memory allows), every PML4's kernel half, and the TLB model.

use super::paging::{self, Flush, PagingStore, USER_MIN, USER_TOP};
use super::testkit::*;
use super::{CacheType, P, PAGE_2M, PAGE_4K, PAT_2M, PCD, PS, PWT, RW, label};
use crate::cap::CapType;
use crate::cdt;
use crate::cnode;
use crate::error::{LookupFailure, SyscallError};

const PDPT_MAP: u64 = label::PDPT_MAP;
const PD_MAP: u64 = label::PAGE_DIRECTORY_MAP;
const PT_MAP: u64 = label::PAGE_TABLE_MAP;
const PD_UNMAP: u64 = label::PAGE_DIRECTORY_UNMAP;
const PT_UNMAP: u64 = label::PAGE_TABLE_UNMAP;
const MAP: u64 = label::FRAME_MAP;
const UNMAP: u64 = label::FRAME_UNMAP;
const REMAP: u64 = label::FRAME_REMAP;

/// Rights words: Read, Write, both.
const R: u64 = 2;
const W: u64 = 1;
const RWX: u64 = 3;
/// Attributes words.
const WB: u64 = 0;
const X: u64 = paging::Attributes::EXECUTE;
const UC: u64 = 3;
const WC: u64 = 4;

/// Where `stocked` maps its page table, and a 2 MiB slot beside it.
const V: u64 = 0x40_0000;
const V2: u64 = 0x60_0000;

const MAPPED: SyscallError = SyscallError::InvalidCapability(0);
const RANGE: SyscallError = SyscallError::InvalidArgument(0);

/// PDPT0, PD0 and PT0 mapped under PML4 A over `V`, F0 at `V` read-write,
/// and PML4 A loaded.
fn stocked() -> World {
    let mut w = World::new();
    w.ok(PDPT0, PDPT_MAP, &[V], &[PML4_A]);
    w.ok(PD0, PD_MAP, &[V], &[PML4_A]);
    w.ok(PT0, PT_MAP, &[V], &[PML4_A]);
    w.ok(F0, MAP, &[V, RWX, WB], &[PML4_A]);
    w.load(PML4_A);
    w
}

fn object(w: &World, slot: u64) -> u64 {
    w.root(slot).object()
}

/// `check` after a step the test made through the capability core.
fn checked(w: &World) {
    check(&w.k).unwrap_or_else(|e| panic!("{e}"));
}

/// Deletes root slot `slot` after caching every translation, then checks.
fn delete(w: &mut World, slot: u64) {
    w.k.fill_tlb();
    w.k.flushes.clear();
    cnode::delete(&mut w.k, rs(slot)).unwrap();
    checked(w);
}

/// Attack 3: a page table orphaned by its directory's Unmap keeps its
/// entries, unreachable. Its frames unmap, remap and delete through it,
/// each with the page's flush and nothing reaching them; neither it nor
/// its frames map elsewhere until its own Unmap empties it; then both do.
/// A copy of one of its frames, mapped in another VSpace, never changes.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri, and safe code: run natively")]
fn an_orphan_tables_frames_unmap_remap_and_delete_through_it() {
    let mut w = stocked();
    let pt = object(&w, PT0);
    w.ok(F0 + 1, MAP, &[V + PAGE_4K, RWX, WB], &[PML4_A]);
    w.ok(FR, MAP, &[V + 2 * PAGE_4K, RWX, X], &[PML4_A]);
    // A copy of F0, mapped in PML4 B.
    cnode::copy(&mut w.k, rs(F0), rs(FREE), RWX).unwrap();
    w.ok(PDPT1, PDPT_MAP, &[V], &[PML4_B]);
    w.ok(PD1, PD_MAP, &[V], &[PML4_B]);
    w.ok(PT1, PT_MAP, &[V], &[PML4_B]);
    w.ok(FREE, MAP, &[V, RWX, WB], &[PML4_B]);

    w.ok(PD0, PD_UNMAP, &[], &[]);
    assert_eq!(w.k.flushes, [Flush::All]);
    assert_eq!(w.root(PT0).data, 0, "the orphan is unmapped");
    for slot in [F0, F0 + 1, FR] {
        assert_ne!(w.root(slot).data, 0, "root slot {slot} stays mapped");
    }
    for v in [V, V + PAGE_4K, V + 2 * PAGE_4K] {
        assert_eq!(w.translate(PML4_A, v), None);
    }
    // Remap through the orphan: its entry changes, with the page's flush,
    // and still nothing translates. A read-only capability stays read-only.
    w.ok(F0, REMAP, &[R, X], &[]);
    assert_eq!(w.k.flushes, [Flush::Page(V)]);
    assert_eq!(w.k.mem.entry(pt, 0) & RW, 0);
    w.ok(FR, REMAP, &[RWX, WB], &[]);
    assert_eq!(w.k.mem.entry(pt, 2) & RW, 0, "Remap widened Read to Write");
    assert_eq!(w.translate(PML4_A, V), None);
    // Unmap and delete through it.
    w.ok(F0 + 1, UNMAP, &[], &[]);
    assert_eq!(w.k.flushes, [Flush::Page(V + PAGE_4K)]);
    delete(&mut w, FR);
    assert_eq!(w.k.flushes, [Flush::Page(V + 2 * PAGE_4K)]);
    // Neither the orphan nor its frame maps elsewhere yet.
    w.fails(PT0, PT_MAP, &[V2], &[PML4_B], MAPPED);
    w.fails(F0, MAP, &[V + PAGE_4K, RWX, WB], &[PML4_B], MAPPED);
    // The copy in B is untouched.
    let t = w.translate(PML4_B, V).unwrap();
    assert_eq!((t.phys, t.write), (RAM_4K, true));
    // The orphan's own Unmap empties it; then both map again, in B, so
    // that B maps the page twice through two copies.
    w.ok(PT0, PT_UNMAP, &[], &[]);
    assert_eq!(w.k.flushes, [Flush::All]);
    assert_eq!(w.root(F0).data, 0);
    assert!(w.k.mem.used(pt).is_empty());
    w.ok(PT0, PT_MAP, &[V2], &[PML4_B]);
    w.ok(F0, MAP, &[V2, R, WB], &[PML4_B]);
    assert_eq!(w.translate(PML4_B, V2).unwrap().phys, RAM_4K);
    assert_eq!(w.translate(PML4_B, V).unwrap().phys, RAM_4K);
    delete(&mut w, FREE);
    assert_eq!(w.translate(PML4_B, V), None);
    assert_eq!(w.translate(PML4_B, V2).unwrap().phys, RAM_4K);
}

/// Attack 3: deleting a PDPT with a directory, a page table, a 4 KiB and
/// a 2 MiB frame under it orphans the directory with both kept; each level
/// below is then emptied by its own Unmap or deletion, never reached.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri, and safe code: run natively")]
fn deleting_upper_structures_with_tables_under_them() {
    let mut w = stocked();
    w.ok(G0, MAP, &[V2, RWX, WB], &[PML4_A]);
    let pd = object(&w, PD0);
    delete(&mut w, PDPT0);
    assert_eq!(w.k.flushes, [Flush::All]);
    assert_eq!(w.root(PD0).data, 0);
    assert_ne!(w.root(PT0).data, 0, "the orphan directory keeps its table");
    assert_ne!(w.root(G0).data, 0, "and its 2 MiB frame");
    assert_eq!(w.translate(PML4_A, V), None);
    assert_eq!(w.translate(PML4_A, V2), None);
    w.ok(PDPT1, PDPT_MAP, &[V], &[PML4_A]);
    w.fails(PD0, PD_MAP, &[V], &[PML4_A], MAPPED);
    // The directory's own Unmap: the table and the 2 MiB frame unmap, and
    // the table keeps F0, an orphan of an orphan.
    w.ok(PD0, PD_UNMAP, &[], &[]);
    assert_eq!(w.k.flushes, [Flush::All]);
    assert!(w.k.mem.used(pd).is_empty());
    assert_eq!((w.root(PT0).data, w.root(G0).data), (0, 0));
    assert_ne!(w.root(F0).data, 0);
    w.ok(PD0, PD_MAP, &[V], &[PML4_A]);
    w.ok(G0, MAP, &[V2, R, WB], &[PML4_A]);
    // Deleting the page table unmaps F0.
    delete(&mut w, PT0);
    assert_eq!(w.k.flushes, [Flush::All]);
    assert_eq!(w.root(F0).data, 0);
    let no_table = SyscallError::FailedLookup {
        source: false,
        failure: LookupFailure::MissingCapability { bits_left: 21 },
    };
    w.fails(F0, MAP, &[V, RWX, WB], &[PML4_A], no_table);
}

/// Attack 4: a frame capability maps once, whatever else maps the page;
/// copies map at another address and in another VSpace, and unmapping or
/// deleting one leaves the others. No table capability copies or mints.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri, and safe code: run natively")]
fn copies_of_a_mapped_frame_map_once_each_anywhere() {
    let mut w = stocked();
    cnode::copy(&mut w.k, rs(F0), rs(FREE), RWX).unwrap();
    cnode::mint(&mut w.k, rs(F0), rs(FREE + 1), R, 0x55).unwrap();
    assert_eq!((w.cap(rs(FREE)).data, w.cap(rs(FREE + 1)).data), (0, 0));
    checked(&w);
    w.ok(FREE, MAP, &[V + PAGE_4K, RWX, WB], &[PML4_A]);
    w.ok(PDPT1, PDPT_MAP, &[V], &[PML4_B]);
    w.ok(PD1, PD_MAP, &[V], &[PML4_B]);
    w.ok(PT1, PT_MAP, &[V], &[PML4_B]);
    w.ok(FREE + 1, MAP, &[V, RWX, WB], &[PML4_B]);
    let t = w.translate(PML4_B, V).unwrap();
    assert_eq!((t.phys, t.write), (RAM_4K, false));
    for slot in [F0, FREE, FREE + 1] {
        w.fails(slot, MAP, &[V + 3 * PAGE_4K, R, WB], &[PML4_A], MAPPED);
    }
    w.ok(F0, UNMAP, &[], &[]);
    assert_eq!(w.translate(PML4_A, V), None);
    assert_eq!(w.translate(PML4_A, V + PAGE_4K).unwrap().phys, RAM_4K);
    delete(&mut w, FREE);
    assert_eq!(w.k.flushes, [Flush::Page(V + PAGE_4K)]);
    assert_eq!(w.translate(PML4_B, V).unwrap().phys, RAM_4K);
    delete(&mut w, FREE + 1);
    assert_eq!(w.translate(PML4_B, V), None);
    // Each table type, mapped or not: Copy and Mint refuse it.
    for slot in [PDPT0, PD0, PT0, PDPT1, PT2] {
        for r in [
            cnode::copy(&mut w.k, rs(slot), rs(FREE + 2), RWX),
            cnode::mint(&mut w.k, rs(slot), rs(FREE + 2), RWX, 1),
        ] {
            assert_eq!(r, Err(SyscallError::IllegalOperation), "root slot {slot}");
        }
        assert!(w.cap(rs(FREE + 2)).is_null());
    }
    checked(&w);
}

/// Attack 5: mapped frames and tables moved, mutated and rotated (a
/// swap and a three-slot rotate) into a small CNode, whose deletion swaps
/// them through its Zombie: each unmaps from where it is, the links follow
/// every move, and nothing stays reachable.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri, and safe code: run natively")]
fn relocated_mapped_capabilities_unmap_from_where_they_are() {
    let mut w = stocked();
    w.ok(G0, MAP, &[V2, RWX, WB], &[PML4_A]);
    w.ok(F0 + 1, MAP, &[V + PAGE_4K, RWX, WB], &[PML4_A]);
    cnode::mutate(&mut w.k, rs(F0), cs(C0, 0), 0x1234).unwrap();
    checked(&w);
    cnode::move_cap(&mut w.k, rs(PT0), cs(C0, 1)).unwrap();
    checked(&w);
    // A swap of the 2 MiB frame with the page table, then a rotate of the
    // page table on to C0's slot 2 and the 2 MiB frame back to the pivot.
    cnode::rotate(&mut w.k, cs(C0, 1), 0, rs(G0), 0, cs(C0, 1)).unwrap();
    checked(&w);
    assert_eq!(w.cap(cs(C0, 1)).cap_type(), CapType::Frame);
    cnode::rotate(&mut w.k, cs(C0, 2), 0, rs(G0), 9, cs(C0, 1)).unwrap();
    checked(&w);
    assert_eq!(w.cap(cs(C0, 2)).cap_type(), CapType::PageTable);
    assert_eq!(w.cap(rs(G0)).cap_type(), CapType::Frame);
    // The 2 MiB frame unmaps from root slot G0, where it is now.
    w.ok(G0, UNMAP, &[], &[]);
    assert_eq!(w.translate(PML4_A, V2), None);
    w.ok(G0, MAP, &[V2, RWX, WB], &[PML4_A]);
    cnode::move_cap(&mut w.k, rs(G0), cs(C0, 3)).unwrap();
    checked(&w);
    // Deleting C0's last capability clears it from its last slot down:
    // the 2 MiB frame, the page table (whose deletion unmaps F1), then F0.
    delete(&mut w, SC0);
    for v in [V, V + PAGE_4K, V2] {
        assert_eq!(w.translate(PML4_A, v), None, "{v:#x}");
    }
    assert_eq!(w.root(F0 + 1).data, 0);
    assert!(w.k.tlb.leaves.is_empty());
    // Inside a CNode deleted from another one's slot, the nested deletion
    // swaps the inner CNode's Zombie into its slot 0, carrying what was
    // there: a mapped page directory, whose deletion unmaps everything.
    w.ok(PD1, PD_MAP, &[1 << 30], &[PML4_A]);
    w.ok(PT1, PT_MAP, &[1 << 30], &[PML4_A]);
    w.ok(F0 + 2, MAP, &[1 << 30, RWX, WB], &[PML4_A]);
    cnode::move_cap(&mut w.k, rs(PD1), cs(C1, 0)).unwrap();
    cnode::move_cap(&mut w.k, rs(SC1), rs(FREE)).unwrap();
    checked(&w);
    // A CNode holding C1's last capability, so C1 dies nested: C0's
    // memory is free, so remake C0 at it as a retype would.
    cdt::insert_root(
        &mut w.k,
        rs(SC0),
        crate::cap::Cap::cnode(C0, SUB_RADIX, 0, 0),
    );
    cnode::move_cap(&mut w.k, rs(FREE), cs(C0, 0)).unwrap();
    checked(&w);
    delete(&mut w, SC0);
    // The Zombie swap's `moved` hooks flush nothing; the directory's
    // deletion reloads CR3.
    assert!(w.k.flushes.ends_with(&[Flush::All]), "{:?}", w.k.flushes);
    assert_eq!(w.translate(PML4_A, 1 << 30), None);
    assert_eq!(w.root(PT1).data, 0);
    assert_ne!(w.root(F0 + 2).data, 0, "the orphan page table keeps F2");
    assert_eq!(w.cap(cs(C1, 0)).cap_type(), CapType::Zombie);
}

/// Attack 6: the edges of the user range for each size, and the table
/// maps' low bits, which are ignored; nothing maps at or past `USER_TOP`,
/// and no PML4 entry above 255 is written (`check` compares the kernel
/// half after each step).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri, and safe code: run natively")]
fn every_map_at_the_range_edges() {
    let mut w = World::new();
    // Tables at both ends: B over [0, 2 MiB), A over the top 2 MiB and the
    // 2 MiB below it (for a 2 MiB frame).
    w.ok(PDPT1, PDPT_MAP, &[0], &[PML4_B]);
    w.ok(PD1, PD_MAP, &[0x3FFF_FFFF], &[PML4_B]);
    w.ok(PT1, PT_MAP, &[0xFFF], &[PML4_B]);
    let top_pt = USER_TOP & !(PAGE_2M - 1);
    w.ok(PDPT0, PDPT_MAP, &[USER_TOP], &[PML4_A]);
    w.ok(PD0, PD_MAP, &[(1 << 47) - 1], &[PML4_A]);
    w.ok(PT0, PT_MAP, &[USER_TOP | 0xFFF], &[PML4_A]);
    assert_eq!(object(&w, PT0), {
        let pd = object(&w, PD0);
        w.k.mem.entry(pd, 511) & super::ADDR_4K
    });
    let f = F0 + 1;
    for (vaddr, e) in [
        (USER_MIN - 1, SyscallError::AlignmentError),
        (0, RANGE),
        ((1 << 47) - 1, SyscallError::AlignmentError),
    ] {
        w.fails(f, MAP, &[vaddr, RWX, WB], &[PML4_B], e);
    }
    w.ok(f, MAP, &[USER_MIN, RWX, WB], &[PML4_B]);
    assert_eq!(
        w.translate(PML4_B, USER_MIN).unwrap().phys,
        RAM_4K + PAGE_4K
    );
    for vaddr in [
        USER_TOP,
        1 << 47,
        0xFFFF_8000_0000_0000,
        0xFFFF_FFFF_8000_0000,
        0xFFFF_FFFF_FFFF_F000,
    ] {
        w.fails(f + 1, MAP, &[vaddr, RWX, WB], &[PML4_A], RANGE);
    }
    w.ok(f + 1, MAP, &[USER_TOP - PAGE_4K, RWX, WB], &[PML4_A]);
    assert!(w.translate(PML4_A, USER_TOP - 8).is_some());
    // 2 MiB: the highest that fits maps; the one ending at 2^47, the
    // unaligned ones near the top and the one where address plus size
    // wraps to 0 do not.
    for (vaddr, e) in [
        (USER_TOP - PAGE_2M, SyscallError::AlignmentError),
        (USER_TOP - PAGE_4K, SyscallError::AlignmentError),
        (top_pt, RANGE),
        (0xFFFF_FFFF_FFE0_0000, RANGE),
        (1 << 47, RANGE),
    ] {
        w.fails(G0, MAP, &[vaddr, RWX, WB], &[PML4_A], e);
    }
    w.ok(G0, MAP, &[top_pt - PAGE_2M, RWX, WB], &[PML4_A]);
    // Table maps whose base is at or past `USER_TOP`, low bits or not.
    for vaddr in [
        1 << 47,
        (1 << 47) | 0x1F_FFFF,
        0xFFFF_8000_0000_0FFF,
        u64::MAX,
    ] {
        w.fails(PT2, PT_MAP, &[vaddr], &[PML4_A], RANGE);
    }
    // The page table covering the last page is taken, whatever low bits.
    w.fails(
        PT2,
        PT_MAP,
        &[USER_TOP - 1],
        &[PML4_A],
        SyscallError::DeleteFirst,
    );
    let none = SyscallError::FailedLookup {
        source: false,
        failure: LookupFailure::MissingCapability { bits_left: 39 },
    };
    w.fails(PT2, PT_MAP, &[0x0000_7F00_0000_0000], &[PML4_B], none);
}

/// Attack 6: a 2 MiB frame carries its cache type in PAT (bit 12), PCD and
/// PWT, with PS (bit 7) always set; each type its memory allows maps and
/// remaps, the others are refused, and the entry's address never takes in
/// bit 12, so every later use of the link finds the frame.
#[test]
fn a_two_mib_frame_carries_each_cache_type_in_bit_12() {
    let mut w = stocked();
    let pd = object(&w, PD0);
    let i = super::index(V2, 1);
    w.ok(DG, MAP, &[V2, RWX, WC], &[PML4_A]);
    let e = w.k.mem.entry(pd, i);
    assert_eq!(e & (P | PS | PAT_2M | PCD | PWT), P | PS | PAT_2M);
    let t = w.translate(PML4_A, V2 + 0x1_F000).unwrap();
    assert_eq!(
        (t.phys, t.cache),
        (DEV_2M + 0x1_F000, CacheType::WriteCombining)
    );
    for (attrs, cache) in [
        (UC, CacheType::Uncached),
        (WC | X, CacheType::WriteCombining),
        (UC | X, CacheType::Uncached),
    ] {
        w.ok(DG, REMAP, &[RWX, attrs], &[]);
        assert_eq!(w.k.flushes, [Flush::Page(V2)]);
        let e = w.k.mem.entry(pd, i);
        assert_eq!(e & PS, PS);
        assert_eq!(e & PAT_2M != 0, cache == CacheType::WriteCombining);
        assert_eq!(w.translate(PML4_A, V2).unwrap().cache, cache);
    }
    for attrs in [WB, WB | X, 1, 2, 5, 6, 7] {
        w.fails(
            DG,
            REMAP,
            &[RWX, attrs],
            &[],
            SyscallError::InvalidArgument(1),
        );
    }
    w.ok(DG, UNMAP, &[], &[]);
    // A RAM 2 MiB frame: write-back only, executable or not.
    for attrs in [UC, WC, UC | X, WC | X, 1, 2] {
        w.fails(
            G0,
            MAP,
            &[V2, RWX, attrs],
            &[PML4_A],
            SyscallError::InvalidArgument(2),
        );
    }
    w.ok(G0, MAP, &[V2, RWX, WB | X], &[PML4_A]);
    let e = w.k.mem.entry(pd, i);
    assert_eq!(e & (PS | PAT_2M | PCD | PWT), PS);
    for attrs in [UC, WC] {
        w.fails(
            G0,
            REMAP,
            &[RWX, attrs],
            &[],
            SyscallError::InvalidArgument(1),
        );
    }
    w.ok(G0, REMAP, &[R, WB], &[]);
    delete(&mut w, G0);
    assert_eq!(w.k.flushes, [Flush::Page(V2)]);
}

/// Attack 6: rights never grow. A read-only capability asked for Write,
/// at Map or at Remap, maps read-only; execute never makes an entry
/// writable; a rights word without Read (write-only, or none) is refused
/// at both.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri, and safe code: run natively")]
fn rights_never_widen_through_remap_or_execute() {
    let mut w = stocked();
    let pt = object(&w, PT0);
    // A read-only copy of a read-write frame, and the read-only frame.
    cnode::copy(&mut w.k, rs(F0 + 1), rs(FREE), R).unwrap();
    for (slot, at) in [(FREE, V + PAGE_4K), (FR, V + 2 * PAGE_4K)] {
        for rights in [W, 0, 4, 0xFFFF_FFFF_FFFF_FFFD] {
            w.fails(
                slot,
                MAP,
                &[at, rights, X],
                &[PML4_A],
                SyscallError::InvalidArgument(1),
            );
        }
        w.ok(slot, MAP, &[at, u64::MAX, X], &[PML4_A]);
        for (rights, attrs) in [(RWX, WB), (RWX, X), (u64::MAX, X)] {
            w.ok(slot, REMAP, &[rights, attrs], &[]);
            let t = w.translate(PML4_A, at).unwrap();
            assert!(!t.write && t.user && !t.global, "{slot}: {t:x?}");
            assert_eq!(w.k.mem.entry(pt, super::index(at, 0)) & RW, 0);
        }
        for rights in [W, 0] {
            w.fails(slot, REMAP, &[rights, WB], &[], RANGE);
        }
    }
    // The read-write frame: Remap may drop Write and give it back, never
    // more than the capability's.
    w.ok(F0, REMAP, &[R, X], &[]);
    assert!(!w.translate(PML4_A, V).unwrap().write);
    w.ok(F0, REMAP, &[RWX, WB], &[]);
    assert!(w.translate(PML4_A, V).unwrap().write);
}

/// The STATUS.md item "`Kernel::finalise` gets no slot". `finalise` finds
/// a mapped capability's slot through its back-reference and checks that
/// the slot holds exactly the capability. Capabilities equal in every bit
/// carry the same mapping record, so the back-reference's slot holds the
/// same entry's capability: the check can pick another slot only if two
/// slots hold the same mapped capability, and even then it clears the
/// same entry, never another mapping. Two such slots break L3 (one
/// back-reference, two records naming it), and no operation makes them:
/// `derive` clears a frame's record and refuses the tables, and moves
/// leave the source empty. The testkit's `finalise` hook checks that at
/// every finalisation, so the `vspace` proptest's random sequences of
/// maps, copies, moves, rotates, swaps, preempted revokes and Zombie swaps
/// check it too.
///
/// A twin planted by hand, which no invocation can make, is what the hook
/// catches.
#[test]
#[should_panic(expected = "finalise: ")]
fn a_twin_of_a_mapped_capability_is_caught_at_finalisation() {
    let mut w = stocked();
    let twin = w.root(F0);
    assert_ne!(twin.data, 0);
    cdt::insert_root(&mut w.k, rs(FREE), twin);
    let _ = cnode::delete(&mut w.k, rs(FREE));
}

/// And without the hook's check, `paging::finalise` on the twin clears
/// the entry both name, the only one either could: it unmaps no other
/// mapping. The capability left behind in the back-reference's slot is
/// unmapped, and the twin, still in its slot, names an entry that is gone,
/// which `check` reports.
#[test]
fn a_twin_unmaps_only_the_entry_both_name() {
    let mut w = stocked();
    w.ok(F0 + 1, MAP, &[V + PAGE_4K, RWX, WB], &[PML4_A]);
    let twin = w.root(F0);
    cdt::insert_root(&mut w.k, rs(FREE), twin);
    let flush = paging::finalise(&mut w.k, twin, false);
    assert_eq!(flush, Flush::Page(V));
    assert_eq!(w.root(F0).data, 0);
    assert_eq!(w.translate(PML4_A, V), None);
    assert!(
        w.translate(PML4_A, V + PAGE_4K).is_some(),
        "another mapping"
    );
    assert!(check(&w.k).is_err());
}
