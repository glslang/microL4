//! M10 red team, brief 9 (`docs/redteam/briefs/9-scheduler.md`), attack
//! 5's converse: no interrupt rate livelocks a preemptible call. With
//! every preemption point reporting an interrupt, as under a PIT at its
//! highest rate or a level pin held high, which a thread above the
//! restarting one keeps acknowledging, each restart of a reset, a revoke
//! and a deletion must change the objects before it polls, so the call
//! ends after at most one restart per unit of work (K10, T4).

use super::*;

/// Runs a call, every attempt preempted at its first preemption point,
/// until it ends; each preempted attempt must have changed memory. Returns
/// the result and the attempts it took.
fn grind(
    w: &mut World,
    invoked: SlotAddr,
    label: u64,
    mrs: &[u64],
    extra: &[SlotAddr],
) -> (Result<Reply, InvokeError>, u32) {
    let mut attempts = 0;
    loop {
        let before = w.k.mem.clone();
        attempts += 1;
        let r = w.attempt(invoked, label, mrs, extra, Some(0));
        if r != Err(InvokeError::Preempted) {
            return (r, attempts);
        }
        assert!(
            w.k.mem != before,
            "attempt {attempts} of {label:#x} {mrs:x?} polled before doing any work"
        );
        assert!(attempts < 10_000, "no progress");
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "audits all fake memory after every call; l4core has no unsafe"
)]
fn every_restart_makes_progress_when_every_poll_preempts() {
    // A reset: a 16 KiB untyped dirtied by four frames and revoked clears
    // in four chunks, one an attempt, the last without a poll.
    let mut w = World::new();
    make(&mut w, S_UT, ObjectType::Untyped, 14, 20, 1);
    make(&mut w, 20, ObjectType::Frame4K, 0, 21, 4);
    assert_eq!(w.root_call(REVOKE, &[r(20).0, 8]), Ok(Reply::EMPTY));
    let (res, n) = grind(
        &mut w,
        rs(20),
        RETYPE,
        &rt(ObjectType::Endpoint, 0, SELF, 21, 1),
        &[rs(S_ROOT)],
    );
    assert_eq!((res, n), (Ok(Reply::EMPTY), 4), "the reset");

    // A revoke of 30 copies: at most one attempt each, and one more.
    let mut w = World::new();
    make(&mut w, S_UT, ObjectType::Endpoint, 0, 20, 1);
    for i in 21..51 {
        let copy = w.root_call(COPY, &[r(i).0, 8, r(20).0, 8, 0xF]);
        assert_eq!(copy, Ok(Reply::EMPTY));
    }
    let (res, n) = grind(&mut w, rs(S_ROOT), REVOKE, &[r(20).0, 8], &[]);
    assert_eq!(res, Ok(Reply::EMPTY));
    assert!(n <= 31, "the revoke took {n} attempts");
    assert!(!cdt::has_children(&w.k, rs(20)));

    // A deletion of a CNode that holds TCBs, an endpoint and a CNode with
    // a TCB of its own: every Zombie step is a unit of work.
    let mut w = World::new();
    make(&mut w, S_UT, ObjectType::CNode, 3, 20, 1);
    let into = |ty, bits, offset, n| rt(ty, bits, r(20), offset, n);
    for mrs in [
        into(ObjectType::Tcb, 0, 0, 3),
        into(ObjectType::Endpoint, 0, 3, 1),
        into(ObjectType::CNode, 1, 4, 1),
    ] {
        let made = w.attempt(rs(S_UT), RETYPE, &mrs, &[rs(S_ROOT)], None);
        assert_eq!(made, Ok(Reply::EMPTY));
    }
    // Slot 4 of the CNode holds the inner one, which takes the TCB.
    let at = through(r(20), w.cap(rs(20)), 4).unwrap();
    let made = w.attempt(
        rs(S_UT),
        RETYPE,
        &rt(ObjectType::Tcb, 0, at, 0, 1),
        &[rs(S_ROOT)],
        None,
    );
    assert_eq!(made, Ok(Reply::EMPTY));
    let (res, n) = grind(&mut w, rs(S_ROOT), DELETE, &[r(20).0, 8], &[]);
    assert_eq!(res, Ok(Reply::EMPTY));
    assert!(w.cap(rs(20)).is_null());
    assert!(n > 4 && n < 64, "the deletion took {n} attempts");
}
