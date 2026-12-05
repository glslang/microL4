//! [`Bus`]: contact, offers, the channels of each [`Kind`] root asked for
//! and the vmbus protocol, as a state machine driven by SINT 2's signals
//! and by requests.
//!
//! Each request to the host waits for its answer before the next, as
//! FreeBSD's do: CONNECT for each version until one is taken, CHREQUEST
//! and the offers until CHOFFER_DONE, then, kind by kind in [`Kind::ALL`]'s
//! order, for its first primary offer the ring's GPADL, CHOPEN, for netvsc
//! the receive buffer's GPADL and the send buffer's, then the Mint of the
//! kind's capability. An answer is taken only in the step that waits for
//! it and only with that step's IDs; anything else is counted and
//! ignored. With no timer, a host that never answers leaves vmbus
//! waiting, and the last `vmbus:` line says where.
//!
//! A host that refuses a step of a kind's channel (a non-zero status)
//! stops that kind's setup: vmbus tears down what it built, in FreeBSD's
//! order (the buffers' GPADLs, then CHCLOSE, then the ring's GPADL, each
//! GPADL waiting for its GPADL_DISCONNRESP), answers the kind's `Attach`
//! with `Unavailable`, and starts the next kind. A CHRESCIND of a kind's
//! channel revokes the capability vmbus minted for it and stops that kind
//! alone; nothing more is sent on a rescinded channel, and if its set-up
//! was running, the next kind starts.

use core::fmt;

use libsys::hyperv::Restriction;
use libsys::mem::Memory;
use libsys::proto::{Refusal, VmbusAttach, VmbusStats, VmbusVersion, label};

use crate::gpadl::{self, Handles, Pages};
use crate::msg::{self, Msg};
use crate::offer::{Offer, Offers};
use crate::{
    DOUBLE_BELOW_MS, FIRST_BACK_OFF_MS, Hypervisor, Kind, MAX_POSTS, Start, Status, System,
    VERSIONS, layout, synic,
};

/// A step of a channel's set-up that waits for the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The ring's GPADL.
    Ring,
    /// CHOPEN.
    Open,
    /// The receive buffer's GPADL: netvsc's only.
    Receive,
    /// The send buffer's GPADL: netvsc's only.
    Send,
}

impl Step {
    const fn what(self) -> &'static str {
        match self {
            Step::Ring => "the ring's GPADL",
            Step::Open => "the open",
            Step::Receive => "the receive buffer's GPADL",
            Step::Send => "the send buffer's GPADL",
        }
    }
}

/// A line vmbus prints, through console on the target. M9's netvsc lines
/// keep their text; the other kinds' put their name where it has
/// `netvsc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// `vmbus: version 4.0`: the host took this version.
    Version(u32),
    /// `vmbus: offer <id>: <name>, connection <c>`: an offer kept.
    Offer(Offer),
    /// `vmbus: netvsc channel <id> rescinded`, or for a channel of no
    /// kind `vmbus: offer <id> rescinded`.
    Rescinded { channel: u32, kind: Option<Kind> },
    /// `vmbus: no netvsc offer`: CHOFFER_DONE came with none of the
    /// kind's kept, or the last was rescinded before its turn.
    NoOffer(Kind),
    /// `vmbus: netvsc channel <id> open, connection <c>`.
    Open {
        kind: Kind,
        channel: u32,
        connection: u32,
    },
    /// The host refused a step, and the kind's setup stopped.
    Refused {
        kind: Kind,
        channel: u32,
        step: Step,
        status: u32,
    },
    /// What the refused setup built is torn down.
    TornDown { kind: Kind, channel: u32 },
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Note::Version(v) => write!(f, "vmbus: version {}", VmbusVersion(v)),
            Note::Offer(ref o) => write!(f, "{o}"),
            Note::Rescinded {
                channel,
                kind: Some(k),
            } => write!(f, "vmbus: {k} channel {channel} rescinded"),
            Note::Rescinded {
                channel,
                kind: None,
            } => write!(f, "vmbus: offer {channel} rescinded"),
            Note::NoOffer(k) => write!(f, "vmbus: no {k} offer"),
            Note::Open {
                kind,
                channel,
                connection,
            } => write!(
                f,
                "vmbus: {kind} channel {channel} open, connection {connection}"
            ),
            Note::Refused {
                kind,
                channel,
                step,
                status,
            } => write!(
                f,
                "vmbus: {kind} channel {channel}: the host refused {} (status {status:#x}); setup stopped",
                step.what()
            ),
            Note::TornDown { kind, channel } => {
                write!(f, "vmbus: {kind} channel {channel}: its GPADLs torn down")
            }
        }
    }
}

/// A request on endpoint VB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// A driver's, by its badge ([`Kind::badge`]): its channel, once open.
    Attach(Kind),
    /// The counters, any badge.
    Stats,
}

/// Decodes a request: its label, then its badge. Neither takes words, so
/// any sent are ignored.
pub fn decode(label: u64, badge: u64) -> Result<Request, Refusal> {
    match label {
        label::VMBUS_ATTACH => Kind::from_badge(badge)
            .map(Request::Attach)
            .ok_or(Refusal::BadBadge),
        label::VMBUS_STATS => Ok(Request::Stats),
        _ => Err(Refusal::BadLabel),
    }
}

/// A request's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// `Attach`'s nine words; the reply carries the kind's minted
    /// capability ([`Kind::minted`]).
    Attach(Kind, VmbusAttach),
    /// `Stats`'s eleven words.
    Stats(VmbusStats),
    /// A refusal: the label, no words.
    Refused(Refusal),
    /// The `Attach` is saved in the kind's slot ([`Kind::saved`]) and
    /// [`Bus::release`] answers it.
    Saved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Before [`Bus::start`].
    Idle,
    /// CONNECT posted with `VERSIONS[i]`.
    Contact(usize),
    /// CHREQUEST posted: offers until CHOFFER_DONE.
    Offers,
    /// Waiting for the host's answer to the kind's step.
    Setup(Kind, Step),
    /// Tearing down the kind's refused setup: waiting for the
    /// GPADL_DISCONNRESP of the undo list's head.
    Teardown(Kind),
    /// Every kind asked for is up or stopped.
    Done,
}

/// Where a kind stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Asked for, and not yet up or stopped.
    Waiting,
    /// Its channel is open and its capability minted.
    Up,
    /// Not asked for; no offer; a refusal; or a rescind.
    Stopped,
}

/// What a refused setup undoes, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Undo {
    Gpadl(u32),
    Close,
}

/// A kind's channel as vmbus sets it up.
#[derive(Clone, Copy, Debug)]
struct Channel {
    offer: Offer,
    ring: u32,
    rx: u32,
    tx: u32,
}

/// A kind's part of vmbus.
#[derive(Clone, Copy, Debug)]
struct Slot {
    state: State,
    /// Its channel, from its set-up's start until a rescind.
    chan: Option<Channel>,
    /// The channel whose events go to its driver: from CHOPEN until its
    /// setup stops or the channel is rescinded.
    relay: Option<u32>,
    /// An `Attach` is saved in its saved slot.
    saved: bool,
    /// Its minted slot holds its driver's capability.
    minted: bool,
}

/// vmbus.
pub struct Bus<M> {
    sim: M,
    sief: M,
    start: Start,
    vp: u32,
    phase: Phase,
    offers: Offers,
    kinds: [Slot; 3],
    handles: Handles,
    /// The handle the current GPADL step waits for.
    pending: u32,
    undo: [Undo; 3],
    undo_len: usize,
    undo_at: usize,
    stats: VmbusStats,
}

impl<M: Memory> Bus<M> {
    /// vmbus over the SIM and SIEF pages, with root's arguments. Panics if
    /// either window is smaller than a page.
    pub fn new(start: Start, sim: M, sief: M) -> Bus<M> {
        assert!(
            sim.len() >= synic::PAGE && sief.len() >= synic::PAGE,
            "vmbus: a SynIC window under a page"
        );
        Bus {
            sim,
            sief,
            start,
            vp: 0,
            phase: Phase::Idle,
            offers: Offers::default(),
            kinds: Kind::ALL.map(|k| Slot {
                state: if start.kinds.has(k) {
                    State::Waiting
                } else {
                    State::Stopped
                },
                chan: None,
                relay: None,
                saved: false,
                minted: false,
            }),
            handles: Handles::default(),
            pending: 0,
            undo: [Undo::Close; 3],
            undo_len: 0,
            undo_at: 0,
            stats: VmbusStats::default(),
        }
    }

    /// Reads the VP index, posts CONNECT with VMBus 4.0, then services the
    /// event flags and the message slot once, as after every signal.
    /// Panics if called twice.
    pub fn start<H: Hypervisor, S: System>(&mut self, hv: &mut H, sys: &mut S) {
        assert_eq!(self.phase, Phase::Idle, "vmbus: started twice");
        self.vp = hv.vp_index();
        self.connect(0, hv, sys);
        self.on_signal(hv, sys);
    }

    /// A SINT 2 signal: relays the event flags, then takes every message
    /// in the slot and handles each.
    pub fn on_signal<H: Hypervisor, S: System>(&mut self, hv: &mut H, sys: &mut S) {
        self.events(sys);
        while let Some(t) = synic::take(&self.sim, hv) {
            self.stats.messages += 1;
            self.stats.eoms += u64::from(t.eom);
            if !self.message(&t.message, hv, sys) {
                self.stats.ignored += 1;
            }
        }
    }

    /// Answers a request; `save` saves the caller's reply capability in
    /// the kind's saved slot (`CNode_SaveCaller`), and says whether it
    /// did. A kind not asked for, or stopped, is `Unavailable` at once; a
    /// second `Attach` while one is saved is `Busy`.
    pub fn request(&mut self, req: Request, save: impl FnOnce(Kind) -> bool) -> Answer {
        match req {
            Request::Stats => Answer::Stats(self.stats),
            Request::Attach(k) => {
                let s = self.kinds[k.index()];
                match s.state {
                    State::Up => Answer::Attach(k, self.attach_words(k)),
                    State::Stopped => Answer::Refused(Refusal::Unavailable),
                    State::Waiting if s.saved => Answer::Refused(Refusal::Busy),
                    State::Waiting if save(k) => {
                        self.kinds[k.index()].saved = true;
                        Answer::Saved
                    }
                    State::Waiting => Answer::Refused(Refusal::Busy),
                }
            }
        }
    }

    /// A saved `Attach`'s answer, once it is due, with its kind: its
    /// words once the kind's channel is open, `Unavailable` once its setup
    /// has stopped. The caller sends it on the kind's saved slot, and
    /// calls again until there is none.
    pub fn release(&mut self) -> Option<(Kind, Answer)> {
        for k in Kind::ALL {
            let s = self.kinds[k.index()];
            if !s.saved {
                continue;
            }
            let a = match s.state {
                State::Up => Answer::Attach(k, self.attach_words(k)),
                State::Stopped => Answer::Refused(Refusal::Unavailable),
                State::Waiting => continue,
            };
            self.kinds[k.index()].saved = false;
            return Some((k, a));
        }
        None
    }

    pub fn stats(&self) -> VmbusStats {
        self.stats
    }

    /// The offers kept.
    pub fn offers(&self) -> &Offers {
        &self.offers
    }

    /// `kind`'s `Attach` words, once its channel is open.
    pub fn attached(&self, kind: Kind) -> Option<VmbusAttach> {
        (self.kinds[kind.index()].state == State::Up).then(|| self.attach_words(kind))
    }

    /// Whether `kind`'s setup has stopped: not asked for, no offer, a
    /// refusal, or a rescind; its `Attach` is `Unavailable`.
    pub fn stopped(&self, kind: Kind) -> bool {
        self.kinds[kind.index()].state == State::Stopped
    }

    /// Whether every kind asked for is up or stopped.
    pub fn done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// The Mint data word of a kind's capability: `connection`, with
    /// `signal` (bit 25) alone (`docs/abi.md`, "Mint data word"). Every
    /// kept offer's connection is below 2^24.
    pub const fn mint_data(connection: u32) -> u64 {
        match Restriction::signal_only(connection).data() {
            Some(w) => w,
            None => panic!("vmbus: a connection of 2^24 or more"),
        }
    }

    fn attach_words(&self, kind: Kind) -> VmbusAttach {
        let c = self.kinds[kind.index()].chan.expect("an open channel");
        VmbusAttach {
            channel: c.offer.channel,
            connection: c.offer.connection,
            ring_gpadl: c.ring,
            rx_gpadl: c.rx,
            tx_gpadl: c.tx,
            version: low(self.stats.version),
            flags1: c.offer.flags1,
            montrig: c.offer.montrig,
            flags2: c.offer.flags2,
            vp_index: self.vp,
            mmio: c.offer.mmio,
        }
    }

    /// Sets the kind's channel in the counters.
    fn count_channel(&mut self, kind: Kind, channel: u32) {
        let id = u64::from(channel);
        match kind {
            Kind::Netvsc => self.stats.netvsc_channel = id,
            Kind::Keyboard => self.stats.keyboard_channel = id,
            Kind::Video => self.stats.video_channel = id,
        }
    }

    fn events<S: System>(&mut self, sys: &mut S) {
        let words = synic::words_for(self.offers.max_channel().unwrap_or(0));
        let relays = self.kinds.map(|s| s.relay);
        let mut hits = [0u64; 3];
        let mut stray = 0;
        synic::events(&self.sief, words, |id| {
            match relays.iter().position(|&r| r == Some(id)) {
                Some(i) => hits[i] += 1,
                None => stray += 1,
            }
        });
        self.stats.events += hits.iter().sum::<u64>();
        self.stats.stray += stray;
        for k in Kind::ALL {
            if hits[k.index()] != 0 {
                sys.signal(k);
            }
        }
    }

    /// Handles a message copied from the slot; false if it is ignored.
    fn message<H: Hypervisor, S: System>(
        &mut self,
        m: &synic::Message,
        hv: &mut H,
        sys: &mut S,
    ) -> bool {
        if m.kind != msg::MESSAGE_TYPE {
            return false;
        }
        let Some(Ok(msg)) = m.payload().map(Msg::decode) else {
            return false;
        };
        match (self.phase, msg) {
            (Phase::Contact(i), Msg::ConnectResp { done }) => {
                self.contact(i, done, hv, sys);
                true
            }
            // Before contact, nothing but CONNECT_RESP answers anything.
            (Phase::Idle | Phase::Contact(_), _) => false,
            (_, Msg::ChOffer(o)) => self.offer(o, sys),
            (_, Msg::ChRescind { channel }) => self.rescind(channel, hv, sys),
            (Phase::Offers, Msg::ChOfferDone) => {
                self.next(None, hv, sys);
                true
            }
            (
                Phase::Setup(k, step @ (Step::Ring | Step::Receive | Step::Send)),
                Msg::GpadlConnResp {
                    channel,
                    gpadl,
                    status,
                },
            ) if self.is_channel(k, channel) && gpadl == self.pending => {
                self.gpadl_made(k, step, gpadl, status, hv, sys);
                true
            }
            (
                Phase::Setup(k, Step::Open),
                Msg::ChOpenResp {
                    channel,
                    open_id,
                    status,
                },
            ) if self.is_channel(k, channel) && open_id == channel => {
                self.opened(k, status, hv, sys);
                true
            }
            (Phase::Teardown(k), Msg::GpadlDisconnResp { gpadl })
                if self.undo[..self.undo_len].get(self.undo_at) == Some(&Undo::Gpadl(gpadl)) =>
            {
                self.undo_at += 1;
                self.teardown(k, hv, sys);
                true
            }
            _ => false,
        }
    }

    fn is_channel(&self, kind: Kind, channel: u32) -> bool {
        self.kinds[kind.index()]
            .chan
            .is_some_and(|c| c.offer.channel == channel)
    }

    fn connect<H: Hypervisor, S: System>(&mut self, i: usize, hv: &mut H, sys: &mut S) {
        self.phase = Phase::Contact(i);
        let m = Msg::Connect {
            version: VERSIONS[i],
            event_flags: self.start.event_flags,
            monitor1: self.start.monitor,
            monitor2: self.start.monitor2(),
        };
        self.post(&m, hv, sys);
    }

    fn contact<H: Hypervisor, S: System>(&mut self, i: usize, done: bool, hv: &mut H, sys: &mut S) {
        if done {
            self.stats.version = VERSIONS[i].into();
            sys.say(&Note::Version(VERSIONS[i]));
            self.phase = Phase::Offers;
            self.post(&Msg::ChRequest, hv, sys);
        } else if i + 1 < VERSIONS.len() {
            self.connect(i + 1, hv, sys);
        } else {
            panic!("vmbus: the host accepts none of VMBus 4.0, 3.0, 2.4");
        }
    }

    fn offer<S: System>(&mut self, o: Offer, sys: &mut S) -> bool {
        if self.offers.add(o).is_err() {
            return false;
        }
        self.stats.offers = self.offers.len() as u64;
        sys.say(&Note::Offer(o));
        true
    }

    fn rescind<H: Hypervisor, S: System>(&mut self, channel: u32, hv: &mut H, sys: &mut S) -> bool {
        if self.offers.remove(channel).is_none() {
            return false;
        }
        self.stats.offers = self.offers.len() as u64;
        let kind = Kind::ALL.into_iter().find(|&k| self.is_channel(k, channel));
        sys.say(&Note::Rescinded { channel, kind });
        let Some(k) = kind else {
            return true;
        };
        let s = &mut self.kinds[k.index()];
        s.relay = None;
        if s.minted {
            sys.revoke(k);
            s.minted = false;
        }
        s.chan = None;
        s.state = State::Stopped;
        self.count_channel(k, 0);
        // The answers its set-up or teardown still waits for are ignored
        // from now on: they name its channel or its GPADLs, which no other
        // kind's step does.
        if matches!(self.phase, Phase::Setup(c, _) | Phase::Teardown(c) if c == k) {
            self.next(Some(k), hv, sys);
        }
        true
    }

    /// Starts the set-up of the first kind asked for after `after` (from
    /// the first with `None`) that has a primary offer, saying so for each
    /// that has none; with none left, vmbus is done.
    fn next<H: Hypervisor, S: System>(&mut self, after: Option<Kind>, hv: &mut H, sys: &mut S) {
        let kinds = self
            .start
            .kinds
            .iter()
            .filter(|&k| after.is_none_or(|a| k > a));
        for k in kinds {
            match self.offers.primary(k.guid()) {
                Some(&offer) => {
                    self.kinds[k.index()].chan = Some(Channel {
                        offer,
                        ring: 0,
                        rx: 0,
                        tx: 0,
                    });
                    self.count_channel(k, offer.channel);
                    self.make_gpadl(k, Step::Ring, layout::RING, hv, sys);
                    return;
                }
                None => {
                    sys.say(&Note::NoOffer(k));
                    self.kinds[k.index()].state = State::Stopped;
                }
            }
        }
        self.phase = Phase::Done;
    }

    /// Posts a GPADL of `pages` of the kind's channel frame and waits for
    /// it.
    fn make_gpadl<H: Hypervisor, S: System>(
        &mut self,
        kind: Kind,
        step: Step,
        pages: Pages,
        hv: &mut H,
        sys: &mut S,
    ) {
        let channel = self.channel(kind).offer.channel;
        let gpadl = self.handles.take();
        let phys = Pages {
            first: self.start.frame_page(kind, pages.first),
            count: pages.count,
        };
        let messages = gpadl::messages(channel, gpadl, phys).expect("the layout's GPADLs fit");
        self.pending = gpadl;
        self.phase = Phase::Setup(kind, step);
        for m in messages {
            self.post(&m, hv, sys);
        }
    }

    fn channel(&self, kind: Kind) -> Channel {
        self.kinds[kind.index()].chan.expect("a channel")
    }

    fn gpadl_made<H: Hypervisor, S: System>(
        &mut self,
        kind: Kind,
        step: Step,
        gpadl: u32,
        status: u32,
        hv: &mut H,
        sys: &mut S,
    ) {
        let mut c = self.channel(kind);
        if status != 0 {
            let undo: &[Undo] = match step {
                Step::Receive => &[Undo::Close, Undo::Gpadl(c.ring)],
                Step::Send => &[Undo::Gpadl(c.rx), Undo::Close, Undo::Gpadl(c.ring)],
                Step::Ring | Step::Open => &[],
            };
            self.refuse(kind, step, status, undo, hv, sys);
            return;
        }
        match step {
            Step::Ring => {
                c.ring = gpadl;
                let s = &mut self.kinds[kind.index()];
                s.chan = Some(c);
                s.relay = Some(c.offer.channel);
                self.phase = Phase::Setup(kind, Step::Open);
                let m = Msg::ChOpen {
                    channel: c.offer.channel,
                    open_id: c.offer.channel,
                    gpadl,
                    vp: self.vp,
                    outbound_pages: layout::OUTBOUND_PAGES,
                };
                self.post(&m, hv, sys);
            }
            Step::Receive => {
                c.rx = gpadl;
                self.kinds[kind.index()].chan = Some(c);
                self.make_gpadl(kind, Step::Send, layout::SEND, hv, sys);
            }
            Step::Send => {
                c.tx = gpadl;
                self.kinds[kind.index()].chan = Some(c);
                self.up(kind, hv, sys);
            }
            Step::Open => unreachable!("CHOPEN has no GPADL"),
        }
    }

    fn opened<H: Hypervisor, S: System>(
        &mut self,
        kind: Kind,
        status: u32,
        hv: &mut H,
        sys: &mut S,
    ) {
        if status != 0 {
            let ring = self.channel(kind).ring;
            self.refuse(kind, Step::Open, status, &[Undo::Gpadl(ring)], hv, sys);
            return;
        }
        match kind {
            Kind::Netvsc => self.make_gpadl(kind, Step::Receive, layout::RECEIVE, hv, sys),
            Kind::Keyboard | Kind::Video => self.up(kind, hv, sys),
        }
    }

    /// The kind's channel is open with every GPADL it needs: its
    /// capability is minted, and the next kind starts.
    fn up<H: Hypervisor, S: System>(&mut self, kind: Kind, hv: &mut H, sys: &mut S) {
        let c = self.channel(kind);
        sys.mint(kind, Self::mint_data(c.offer.connection));
        let s = &mut self.kinds[kind.index()];
        s.minted = true;
        s.state = State::Up;
        sys.say(&Note::Open {
            kind,
            channel: c.offer.channel,
            connection: c.offer.connection,
        });
        self.next(Some(kind), hv, sys);
    }

    /// The host refused the kind's `step`: its setup stops, and what it
    /// built is torn down before the next kind starts.
    fn refuse<H: Hypervisor, S: System>(
        &mut self,
        kind: Kind,
        step: Step,
        status: u32,
        undo: &[Undo],
        hv: &mut H,
        sys: &mut S,
    ) {
        let channel = self.channel(kind).offer.channel;
        sys.say(&Note::Refused {
            kind,
            channel,
            step,
            status,
        });
        let s = &mut self.kinds[kind.index()];
        s.relay = None;
        s.state = State::Stopped;
        self.undo[..undo.len()].copy_from_slice(undo);
        self.undo_len = undo.len();
        self.undo_at = 0;
        self.teardown(kind, hv, sys);
    }

    /// Does the undo list from `undo_at`: CHCLOSE at once, a GPADL's
    /// teardown waiting for its answer; then the next kind starts.
    fn teardown<H: Hypervisor, S: System>(&mut self, kind: Kind, hv: &mut H, sys: &mut S) {
        let channel = self.channel(kind).offer.channel;
        while let Some(&u) = self.undo[..self.undo_len].get(self.undo_at) {
            match u {
                Undo::Close => {
                    self.post(&Msg::ChClose { channel }, hv, sys);
                    self.undo_at += 1;
                }
                Undo::Gpadl(gpadl) => {
                    self.phase = Phase::Teardown(kind);
                    self.post(&Msg::GpadlDisconn { channel, gpadl }, hv, sys);
                    return;
                }
            }
        }
        if self.undo_len != 0 {
            sys.say(&Note::TornDown { kind, channel });
        }
        self.next(Some(kind), hv, sys);
    }

    /// Posts `m` on connection 1, at most [`MAX_POSTS`] times whatever
    /// the failure, as FreeBSD does: waiting [`FIRST_BACK_OFF_MS`] after
    /// the first failure and twice as long after each while the wait is
    /// under [`DOUBLE_BELOW_MS`]. The last post's failure is a panic.
    fn post<H: Hypervisor, S: System>(&mut self, m: &Msg, hv: &mut H, sys: &mut S) {
        let mut b = [0u8; msg::MAX];
        let n = m.encode(&mut b);
        let mut wait = FIRST_BACK_OFF_MS;
        let mut posts = 0;
        loop {
            let s = hv.post_message(msg::CONNECTION, msg::MESSAGE_TYPE, &b[..n]);
            if s == Status::SUCCESS {
                return;
            }
            posts += 1;
            if posts == MAX_POSTS {
                panic!(
                    "vmbus: PostMessage of {}: {s}, after {posts} posts",
                    m.name()
                );
            }
            self.stats.retries += 1;
            sys.back_off(wait);
            if wait < DOUBLE_BELOW_MS {
                wait *= 2;
            }
        }
    }
}

/// A word's low 32 bits.
const fn low(w: u64) -> u32 {
    w as u32
}
