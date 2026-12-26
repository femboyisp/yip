//! Changing the XDP mode at runtime: `yipctl xdp set <mode>` (#564).
//!
//! The thread that started the shards ([`crate::sharding::run_sharded`])
//! does the change, so no shard blocks while another one drains:
//!
//! 1. It detaches the redirect program. If that fails, it refuses the
//!    change and nothing else happens: the program and its sockets stay as
//!    they were. From then on the NIC hands every frame to the kernel stack,
//!    and the shards' kernel UDP sockets carry the tunnel.
//! 2. Each shard sends new datagrams on its kernel socket, reads what is
//!    left on its RX rings, lets what it already sent complete (for at most
//!    [`DRAIN`]), closes its AF_XDP sockets and says so. Until then a queue
//!    cannot be bound again (`EBUSY`).
//! 3. It opens the data path again in the new mode: sockets bound for that
//!    mode (a queue still busy is bound again within [`OPEN_BUDGET`]),
//!    the program attached in it. If that fails it opens the previous mode
//!    again; if that fails too, yipd's program is not attached and the
//!    kernel sockets go on carrying the tunnel. The interface is never left
//!    with a program that redirects to sockets nobody reads.
//! 4. It hands each shard its new sockets and waits until every shard has
//!    taken them (shard 0 publishes the new state for `yipctl xdp status`
//!    first). Only then does it answer, with how long AF_XDP was off.
//!
//! Peer sessions live in the shards' peer managers, not in the data path,
//! so they carry on across the change.

use std::io;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use crate::control::{ControlResponse, XdpMode};

/// A `yipctl xdp set` for the thread that runs the shards.
pub struct SwitchRequest {
    pub mode: XdpMode,
    /// Where the answer goes (the control connection waiting for it).
    pub reply: Sender<ControlResponse>,
    /// Its place with the switch ([`forward`]), given back when dropped:
    /// drop it before answering.
    pub slot: SwitchSlot,
}

/// How many `yipctl xdp set` the switch takes at once: one running and one
/// waiting. A third would wait for both, each up to [`worst_case_switch`],
/// past `yipctl`'s 15 s, so it is refused ([`SWITCH_QUEUE_FULL`]).
pub const MAX_QUEUED_SWITCHES: usize = 2;

/// The answer to a `yipctl xdp set` refused because the switch is full.
pub const SWITCH_QUEUE_FULL: &str = "a mode change (yipctl xdp set) is running and another is \
     waiting: the XDP mode was not changed; try again once they have answered";

/// A place with the switch: counted in the shared count it came from
/// until dropped.
#[derive(Debug)]
pub struct SwitchSlot(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl SwitchSlot {
    /// A place counted in `queued`, unless [`MAX_QUEUED_SWITCHES`] are
    /// taken already.
    pub fn take(queued: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        use std::sync::atomic::Ordering;
        // A compare-exchange loop, not `fetch_update`/`try_update`: the one
        // is deprecated on current toolchains, the other newer than the
        // workspace's rust-version.
        let mut n = queued.load(Ordering::Acquire);
        loop {
            if n >= MAX_QUEUED_SWITCHES {
                return None;
            }
            match queued.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(std::sync::Arc::clone(queued))),
                Err(now) => n = now,
            }
        }
    }
}

impl Drop for SwitchSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Hand `yipctl xdp set <mode>` to the switch on `tx`, answering on `reply`
/// at once when the switch is full ([`SWITCH_QUEUE_FULL`]) or gone (yipd is
/// shutting down). `queued` counts the requests with the switch.
pub fn forward(
    tx: &Sender<SwitchRequest>,
    queued: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    mode: XdpMode,
    reply: Sender<ControlResponse>,
) {
    let Some(slot) = SwitchSlot::take(queued) else {
        let _ = reply.send(ControlResponse::err(SWITCH_QUEUE_FULL));
        return;
    };
    if let Err(e) = tx.send(SwitchRequest { mode, reply, slot }) {
        let SwitchRequest { reply, slot, .. } = e.0;
        drop(slot);
        let _ = reply.send(ControlResponse::err(
            "yipd is shutting down: the XDP mode was not changed",
        ));
    }
}

/// How long a shard keeps reading its rings and waiting for its sends to
/// complete, once asked to close them, before it closes them anyway.
pub(crate) const DRAIN: Duration = Duration::from_millis(20);

/// How long the coordinator waits for every shard to close its sockets, and
/// again for every shard to take its new ones.
pub(crate) const RELEASE_WAIT: Duration = Duration::from_secs(2);

/// How long one open of a switch (the new mode, or the rollback, each its
/// own) may spend binding queues the kernel has not freed yet. With
/// [`RELEASE_WAIT`] twice it bounds a switch well inside `yipctl`'s 15 s
/// ([`worst_case_switch`]).
pub(crate) const OPEN_BUDGET: Duration = Duration::from_secs(1);

/// How a switch's open, starting at `now`, binds queues the kernel has not
/// freed yet again (`EBUSY`: a closed socket's queue is freed after the
/// close returns): 25 tries 20 ms apart per bind mode, and none after
/// [`OPEN_BUDGET`]. The rollback calls this again, so it always gets its own
/// share. A stop ends it early.
pub(crate) fn busy_retry(now: Instant) -> yip_io::af_xdp::BusyRetry {
    yip_io::af_xdp::BusyRetry {
        tries: 25,
        pause: Duration::from_millis(20),
        deadline: Some(now + OPEN_BUDGET),
    }
}

/// The longest a switch can take before it answers: every shard's release
/// ([`RELEASE_WAIT`]), the new mode's open and the rollback's (each
/// [`OPEN_BUDGET`], plus one bind that started just before its deadline and
/// the pause after it), and every shard taking its sockets
/// ([`RELEASE_WAIT`]). Detaching, attaching and the netlink setup take
/// milliseconds and are covered by the margin the test asks for.
pub(crate) fn worst_case_switch() -> Duration {
    let one_open = OPEN_BUDGET + busy_retry(Instant::now()).pause * 2;
    RELEASE_WAIT * 2 + one_open * 2
}

/// Why `xdp_mode=offload` is refused on `ifname`, whose driver is `driver`.
///
/// Offload runs the XDP program on the NIC itself, and yipd's program would
/// have to be loaded for that device and redirect into an XSKMAP from
/// there: no driver offloads XSKMAP redirects (`nfp`, the one offloading
/// driver in Linux, does not), so there are no hardware queues to report.
pub(crate) fn offload_refusal(ifname: &str, driver: Result<&str, &io::Error>) -> String {
    let driver = match driver {
        Ok(d) if !d.is_empty() => d.to_string(),
        Ok(_) => format!("the driver of {ifname}"),
        Err(e) => format!("the driver of {ifname} ({e})"),
    };
    format!(
        "xdp_mode=offload is not supported by {driver}: the AF_XDP redirect program cannot run \
         on the NIC (no driver offloads XSKMAP redirects); use native or generic"
    )
}

/// Why a switch is refused when yipd's program cannot be detached from
/// `ifname` (`e`): nothing changed, the mode open now (`prev`) stays.
pub(crate) fn detach_refusal(ifname: &str, prev: Option<XdpMode>, e: &io::Error) -> String {
    let kernel = if e.raw_os_error() == Some(libc::EINVAL) {
        "; detaching it needs Linux 5.7 or later (XDP_FLAGS_REPLACE)"
    } else {
        ""
    };
    let stays = prev.map_or_else(String::new, |p| format!(": xdp_mode={p} stays"));
    format!(
        "could not detach yipd's XDP program from {ifname} ({e}){kernel}; nothing changed{stays}"
    )
}

/// The answer when yipd stops during a switch.
const STOPPING: &str = "yipd is stopping";

/// What opening the data path in the new mode came to.
#[derive(Debug)]
pub(crate) enum Reopened<D> {
    /// Open in the new mode.
    Switched(D),
    /// The new mode failed (`error`); open in the previous mode again.
    RolledBack { data: D, error: io::Error },
    /// The new mode failed (`error`), and so did the previous one
    /// (`rollback`; `None` when nothing was open before): yipd's program is
    /// not attached and the kernel socket carries the tunnel.
    Off {
        error: io::Error,
        rollback: Option<io::Error>,
    },
}

/// Open the data path in `want` with `open`, and in `prev` (the mode that
/// was open, if any) when that fails.
pub(crate) fn reopen<D>(
    want: XdpMode,
    prev: Option<XdpMode>,
    mut open: impl FnMut(XdpMode) -> io::Result<D>,
) -> Reopened<D> {
    match open(want) {
        Ok(d) => Reopened::Switched(d),
        Err(error) => match prev {
            None => Reopened::Off {
                error,
                rollback: None,
            },
            Some(p) => match open(p) {
                Ok(data) => Reopened::RolledBack { data, error },
                Err(b) => Reopened::Off {
                    error,
                    rollback: Some(b),
                },
            },
        },
    }
}

/// What a data path opened by a switch is, for the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenedAs {
    pub mode: XdpMode,
    pub attached_mode: &'static str,
    pub bound_mode: String,
    pub prog_id: Option<u32>,
    pub multi_buffer: bool,
    /// Why native mode was refused, when `auto` fell back to generic.
    pub native_refused: Option<String>,
    /// Why a zero-copy bind was refused, when one was tried.
    pub zero_copy_refused: Option<String>,
    /// Why the frags-aware program was refused, when it was asked for.
    pub frags_refused: Option<String>,
}

impl OpenedAs {
    fn describe(&self) -> String {
        let id = self.prog_id.map_or_else(
            || "prog id unknown".to_string(),
            |id| format!("prog id {id}"),
        );
        let why = |label: &str, r: &Option<String>| {
            r.as_ref()
                .map_or_else(String::new, |e| format!("; {label} refused: {e}"))
        };
        format!(
            "XDP program attached in {} mode ({id}{}{}), sockets bound in {} mode ({}{})",
            self.attached_mode,
            why("native", &self.native_refused),
            why("frags-aware program", &self.frags_refused),
            self.bound_mode,
            if self.multi_buffer {
                "multi-buffer"
            } else {
                "single-buffer"
            },
            why("zero-copy", &self.zero_copy_refused),
        )
    }
}

/// The answer to `yipctl xdp set <want>` on `ifname`: what the switch came
/// to, and how long the AF_XDP path was off (`off`, until every shard held
/// its new sockets; the kernel socket carried the tunnel meanwhile). An
/// error unless the new mode took.
pub(crate) fn switch_answer(
    ifname: &str,
    want: XdpMode,
    prev: Option<XdpMode>,
    outcome: &Reopened<OpenedAs>,
    off: Duration,
) -> ControlResponse {
    let off = format!(
        "AF_XDP was off for {} ms, the kernel UDP socket carrying the tunnel meanwhile",
        off.as_millis()
    );
    match outcome {
        Reopened::Switched(o) => ControlResponse::Ack {
            ok: true,
            message: format!(
                "xdp_mode={want} on {ifname}: {}; {off} (not kept across a restart: set \
                 xdp_mode={want} in the config for that)",
                o.describe()
            ),
        },
        Reopened::RolledBack { data, error } => ControlResponse::err(format!(
            "xdp_mode={want} failed on {ifname} ({error}); rolled back to xdp_mode={}: {}; {off}",
            data.mode,
            data.describe()
        )),
        Reopened::Off { error, rollback } => {
            let back = match (prev, rollback) {
                (Some(p), Some(b)) => format!("; xdp_mode={p} failed again too ({b})"),
                _ => String::new(),
            };
            ControlResponse::err(format!(
                "xdp_mode={want} failed on {ifname} ({error}){back}; yipd's XDP program is not \
                 attached and the tunnel runs on the kernel UDP socket since ({off}; yipctl xdp \
                 set tries again)"
            ))
        }
    }
}

/// What asking the shards to close their sockets came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Released {
    /// Shards that did not say they had closed them in time.
    pub late: usize,
    /// yipd began to stop meanwhile.
    pub stopped: bool,
}

/// What a switch does to the kernel and to the shards. The daemon's
/// coordinator implements it over the real interface; the tests use a
/// fake.
pub(crate) trait SwitchOps {
    /// An open data path.
    type Opened;
    /// The interface's driver, for refusing offload.
    fn driver(&self) -> io::Result<String>;
    /// Whether yipd is stopping.
    fn stopping(&self) -> bool;
    /// Detach yipd's program, if attached. On an error the program, its
    /// sockets and the mode stay as they were.
    fn detach(&mut self) -> io::Result<()>;
    /// Have every shard close its AF_XDP sockets.
    fn release(&mut self) -> Released;
    /// Open the data path in `mode`.
    fn open(&mut self, mode: XdpMode) -> io::Result<Self::Opened>;
    /// What `opened` is, for the answer.
    fn opened_as(opened: &Self::Opened) -> OpenedAs;
    /// Hand every shard its part of `opened` (or, with the reason nothing
    /// opened, no sockets: the kernel socket only) and wait until each has
    /// taken it; `mode` is the mode to show. Returns how many shards did not
    /// in time.
    fn install(&mut self, opened: Result<Self::Opened, String>, mode: XdpMode) -> usize;
}

/// How long each step of a switch took, for the log: where the time off
/// went.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Phases {
    pub detach: Duration,
    pub release: Duration,
    /// Every open: the new mode's, and the rollback's if there was one.
    pub open: Duration,
    pub install: Duration,
}

impl std::fmt::Display for Phases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "detach {} ms, release {} ms, open {} ms, install {} ms",
            self.detach.as_millis(),
            self.release.as_millis(),
            self.open.as_millis(),
            self.install.as_millis()
        )
    }
}

/// What [`run_switch`] came to: the answer, what to log beside it, and how
/// long its steps took.
#[derive(Debug)]
pub(crate) struct SwitchDone {
    pub answer: ControlResponse,
    pub warnings: Vec<String>,
    pub phases: Phases,
}

impl SwitchDone {
    fn answer(answer: ControlResponse) -> Self {
        Self {
            answer,
            warnings: Vec::new(),
            phases: Phases::default(),
        }
    }
}

/// `yipctl xdp set <want>` on `ifname`, where `prev` is the mode open now
/// (if any): refuse offload, or detach (refusing if that fails), release,
/// open `want` (or `prev` again), install, and say what came of it.
pub(crate) fn run_switch<S: SwitchOps>(
    ops: &mut S,
    ifname: &str,
    want: XdpMode,
    prev: Option<XdpMode>,
) -> SwitchDone {
    if want == XdpMode::Offload {
        let driver = ops.driver();
        return SwitchDone::answer(ControlResponse::err(offload_refusal(
            ifname,
            driver.as_deref(),
        )));
    }
    if ops.stopping() {
        return SwitchDone::answer(ControlResponse::err(STOPPING));
    }
    let mut phases = Phases::default();
    let t = Instant::now();
    if let Err(e) = ops.detach() {
        return SwitchDone::answer(ControlResponse::err(detach_refusal(ifname, prev, &e)));
    }
    phases.detach = t.elapsed();
    let started = Instant::now();
    let released = ops.release();
    phases.release = started.elapsed();
    let mut warnings: Vec<String> = late_note(released.late).into_iter().collect();
    if released.stopped || ops.stopping() {
        return SwitchDone {
            answer: ControlResponse::err(format!(
                "{STOPPING}: xdp set {want} on {ifname} stopped after the XDP program was \
                 detached"
            )),
            warnings,
            phases,
        };
    }
    let t = Instant::now();
    let outcome = reopen(want, prev, |m| {
        if ops.stopping() {
            Err(io::Error::new(io::ErrorKind::Interrupted, STOPPING))
        } else {
            ops.open(m)
        }
    });
    let (opened, shown) = match outcome {
        Reopened::Switched(o) => {
            let v = S::opened_as(&o);
            (Ok(o), Reopened::Switched(v))
        }
        Reopened::RolledBack { data, error } => {
            let v = S::opened_as(&data);
            (Ok(data), Reopened::RolledBack { data: v, error })
        }
        Reopened::Off { error, rollback } => (
            Err(off_reason(want, prev, &error, rollback.as_ref())),
            Reopened::Off { error, rollback },
        ),
    };
    phases.open = t.elapsed();
    let mode = shown_mode(&shown, want);
    let t = Instant::now();
    let late = ops.install(opened, mode);
    phases.install = t.elapsed();
    if late != 0 {
        warnings.push(format!(
            "{late} shard(s) did not take their new AF_XDP sockets within {RELEASE_WAIT:?}"
        ));
    }
    let answer = switch_answer(ifname, want, prev, &shown, started.elapsed());
    SwitchDone {
        answer,
        warnings,
        phases,
    }
}

/// Why nothing is attached after `xdp set <want>` failed with `error` (and
/// the rollback to `prev` with `rollback`), for `yipctl xdp status`.
fn off_reason(
    want: XdpMode,
    prev: Option<XdpMode>,
    error: &io::Error,
    rollback: Option<&io::Error>,
) -> String {
    match (prev, rollback) {
        (Some(p), Some(b)) => {
            format!("xdp set {want} failed ({error}), and xdp_mode={p} failed again ({b})")
        }
        _ => format!("xdp set {want} failed ({error})"),
    }
}

/// The mode status shows after a switch: the one opened, or the one asked
/// for when none opened.
fn shown_mode(outcome: &Reopened<OpenedAs>, want: XdpMode) -> XdpMode {
    match outcome {
        Reopened::Switched(o) | Reopened::RolledBack { data: o, .. } => o.mode,
        Reopened::Off { .. } => want,
    }
}

/// The log line for shards that did not close their sockets in time.
pub(crate) fn late_note(late: usize) -> Option<String> {
    (late != 0).then(|| {
        format!(
            "{late} shard(s) did not close their AF_XDP sockets within {RELEASE_WAIT:?}; \
             their queues stay busy"
        )
    })
}

/// The log line for a switch's answer.
pub(crate) fn switch_note(answer: &ControlResponse) -> String {
    match answer {
        ControlResponse::Ack { message, .. } => message.clone(),
        ControlResponse::Err { error, .. } => format!("warning: {error}"),
        _ => String::new(),
    }
}

/// Wait (at most `wait`, by `now`) for `asked` acknowledgements from
/// `recv`, which waits at most the time it is given. Stops early once
/// `stopped` says so or every sender is gone. Returns how many did not
/// come.
pub(crate) fn wait_acks(
    asked: usize,
    wait: Duration,
    stopped: impl Fn() -> bool,
    now: impl Fn() -> Instant,
    mut recv: impl FnMut(Duration) -> Result<(), RecvTimeoutError>,
) -> usize {
    let deadline = now() + wait;
    let mut acked = 0;
    while acked < asked && !stopped() {
        let left = deadline.saturating_duration_since(now());
        if left.is_zero() {
            break;
        }
        match recv(left.min(Duration::from_millis(100))) {
            Ok(()) => acked += 1,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    asked - acked
}

/// A shard's pending "close your sockets": `ack` is told once nothing is
/// left to read or to complete, or [`DRAIN`] after the request, whichever
/// comes first.
pub(crate) struct PendingRelease<A> {
    until: Instant,
    pub(crate) ack: A,
}

impl<A> PendingRelease<A> {
    pub(crate) fn new(now: Instant, ack: A) -> Self {
        Self {
            until: now + DRAIN,
            ack,
        }
    }

    /// Whether to close the sockets now: nothing is left to read
    /// (`rx_ready`) or waiting to complete (`tx_in_flight`), or the drain
    /// time is up.
    pub(crate) fn due(&self, rx_ready: bool, tx_in_flight: bool, now: Instant) -> bool {
        !(rx_ready || tx_in_flight) || now >= self.until
    }
}

/// Shard k's sockets after a switch: `paths[k]`, or none for the shards
/// past the last queue's (one entry per each of `shards` shards).
pub(crate) fn sockets_per_shard<P>(paths: Vec<P>, shards: usize) -> Vec<Option<P>> {
    let mut paths: Vec<Option<P>> = paths.into_iter().map(Some).collect();
    paths.resize_with(shards, || None);
    paths
}

/// Serve requests from `rx` with `handle` (`Some(request)`), waking at
/// least every `poll` (`handle(None)` before each wait), until `stopped`
/// (shutdown) or `finished` (a shard has exited) says so or every sender
/// is gone.
pub(crate) fn serve<R>(
    rx: &Receiver<R>,
    poll: Duration,
    stopped: impl Fn() -> bool,
    finished: impl Fn() -> bool,
    mut handle: impl FnMut(Option<R>),
) {
    loop {
        if stopped() || finished() {
            break;
        }
        handle(None);
        match rx.recv_timeout(poll) {
            Ok(r) => handle(Some(r)),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// How often the coordinator checks that yipd's program is still attached.
pub(crate) const PROGRAM_CHECK: Duration = Duration::from_secs(1);

/// Whether the program check is due: never done, or [`PROGRAM_CHECK`] ago.
pub(crate) fn check_due(last: Option<Instant>, now: Instant) -> bool {
    last.is_none_or(|l| now.saturating_duration_since(l) >= PROGRAM_CHECK)
}

/// Whether yipd's program (`ours`, its id if known) is attached, given the
/// ids attached to the interface (`seen`), as an
/// `yip_io::af_xdp::PROGRAM_*` state; `prev` is the state found last time.
/// An interface that is gone (`ENODEV`) has no program. Any other error
/// says nothing new: a program found gone stays gone (its id is not shown
/// again), anything else is unknown.
pub(crate) fn program_state(prev: u8, ours: Option<u32>, seen: &io::Result<Vec<u32>>) -> u8 {
    use yip_io::af_xdp::{PROGRAM_ATTACHED, PROGRAM_GONE, PROGRAM_UNKNOWN};
    match (ours, seen) {
        (Some(id), Ok(ids)) if ids.contains(&id) => PROGRAM_ATTACHED,
        (Some(_), Ok(_)) => PROGRAM_GONE,
        (Some(_), Err(e)) if e.raw_os_error() == Some(libc::ENODEV) => PROGRAM_GONE,
        (Some(_), Err(_)) if prev == PROGRAM_GONE => PROGRAM_GONE,
        _ => PROGRAM_UNKNOWN,
    }
}

/// The switch sender a shard holds: shard 0 serves `yipctl`, so only it
/// gets one (when `driver=xdp` is in use).
pub(crate) fn switch_sender_for<T>(
    shard_id: usize,
    switch: Option<&Sender<T>>,
) -> Option<Sender<T>> {
    match (shard_id, switch) {
        (0, Some(tx)) => Some(tx.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_third_set_is_refused_while_one_runs_and_one_waits() {
        let (tx, rx) = std::sync::mpsc::channel();
        let queued: std::sync::Arc<std::sync::atomic::AtomicUsize> = std::sync::Arc::default();
        let ask = |mode| {
            let (reply, answer) = std::sync::mpsc::channel();
            forward(&tx, &queued, mode, reply);
            answer
        };
        let a1 = ask(XdpMode::Native);
        let a2 = ask(XdpMode::Generic);
        assert!(
            a1.try_recv().is_err() && a2.try_recv().is_err(),
            "both with the switch"
        );
        let a3 = ask(XdpMode::Auto);
        match a3.try_recv().expect("refused at once") {
            ControlResponse::Err { error, .. } => assert_eq!(error, SWITCH_QUEUE_FULL),
            r => panic!("{r:?}"),
        }
        let first: SwitchRequest = rx.try_recv().unwrap();
        assert_eq!(first.mode, XdpMode::Native);
        assert_eq!(
            rx.try_recv().unwrap().mode,
            XdpMode::Generic,
            "dropped: answered"
        );
        // Both answered (dropped): two places free again.
        drop(first);
        let a4 = ask(XdpMode::Auto);
        let a5 = ask(XdpMode::Auto);
        assert!(a4.try_recv().is_err() && a5.try_recv().is_err());
        assert_eq!(rx.try_iter().count(), 2);
        // The switch gone: refused, and the place given back.
        drop(rx);
        let a6 = ask(XdpMode::Native);
        assert!(matches!(a6.try_recv(), Ok(ControlResponse::Err { .. })));
        assert_eq!(queued.load(std::sync::atomic::Ordering::Acquire), 0);
    }

    #[test]
    fn the_new_mode_is_opened_and_nothing_else() {
        let mut asked = Vec::new();
        let r = reopen(XdpMode::Native, Some(XdpMode::Generic), |m| {
            asked.push(m);
            Ok(m)
        });
        assert!(matches!(r, Reopened::Switched(XdpMode::Native)));
        assert_eq!(asked, [XdpMode::Native]);
    }

    #[test]
    fn a_refused_mode_rolls_back_to_the_previous_one() {
        let mut asked = Vec::new();
        let r = reopen(XdpMode::Native, Some(XdpMode::Generic), |m| {
            asked.push(m);
            match m {
                XdpMode::Native => Err(io::Error::other("attach XDP program: Invalid argument")),
                m => Ok(m),
            }
        });
        assert_eq!(asked, [XdpMode::Native, XdpMode::Generic]);
        match r {
            Reopened::RolledBack { data, error } => {
                assert_eq!(data, XdpMode::Generic);
                assert!(error.to_string().contains("Invalid argument"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn when_both_modes_fail_the_path_is_off() {
        let r = reopen(XdpMode::Native, Some(XdpMode::Generic), |m| {
            Err::<(), _>(io::Error::other(format!("{m} refused")))
        });
        match r {
            Reopened::Off {
                error,
                rollback: Some(b),
            } => {
                assert_eq!(error.to_string(), "native refused");
                assert_eq!(b.to_string(), "generic refused");
            }
            other => panic!("{other:?}"),
        }
        // Nothing open before: nothing to roll back to.
        let mut n = 0;
        let r = reopen(XdpMode::Generic, None, |_| {
            n += 1;
            Err::<(), _>(io::Error::other("no such device"))
        });
        assert!(matches!(r, Reopened::Off { rollback: None, .. }));
        assert_eq!(n, 1);
    }

    #[test]
    fn a_switch_binds_busy_queues_within_its_budget() {
        let t0 = Instant::now();
        let r = busy_retry(t0);
        assert_eq!((r.tries, r.pause), (25, Duration::from_millis(20)));
        assert_eq!(r.deadline, Some(t0 + OPEN_BUDGET));
        // The rollback, starting later, gets its own full share.
        let later = t0 + OPEN_BUDGET;
        assert_eq!(busy_retry(later).deadline, Some(later + OPEN_BUDGET));
    }

    #[test]
    fn a_switch_answers_well_before_yipctl_gives_up() {
        // yipctl waits 15 s for `xdp set` (control::XDP_SET_TIMEOUT); the
        // switch, rollback included, must answer with time to spare.
        let limit = crate::control::XDP_SET_TIMEOUT;
        assert_eq!(limit, Duration::from_secs(15));
        let worst = worst_case_switch();
        assert!(worst <= Duration::from_secs(7), "{worst:?}");
        assert!(worst * 2 <= limit, "{worst:?} against {limit:?}");
    }

    #[test]
    fn offload_is_refused_naming_the_driver() {
        assert_eq!(
            offload_refusal("a0", Ok("veth")),
            "xdp_mode=offload is not supported by veth: the AF_XDP redirect program cannot run \
             on the NIC (no driver offloads XSKMAP redirects); use native or generic"
        );
        assert!(offload_refusal("a0", Ok("")).contains("not supported by the driver of a0:"));
        let e = io::Error::other("Operation not supported");
        assert!(offload_refusal("a0", Err(&e))
            .contains("not supported by the driver of a0 (Operation not supported):"));
    }

    #[test]
    fn a_failed_detach_is_refused_and_older_kernels_are_named() {
        let busy = io::Error::from_raw_os_error(libc::EBUSY);
        let r = detach_refusal("a0", Some(XdpMode::Generic), &busy);
        assert_eq!(
            r,
            format!(
                "could not detach yipd's XDP program from a0 ({busy}); nothing changed: \
                 xdp_mode=generic stays"
            )
        );
        let old = io::Error::from_raw_os_error(libc::EINVAL);
        let r = detach_refusal("a0", None, &old);
        assert!(
            r.ends_with(
                "; detaching it needs Linux 5.7 or later (XDP_FLAGS_REPLACE); nothing changed"
            ),
            "{r}"
        );
    }

    fn opened(mode: XdpMode, attached: &'static str) -> OpenedAs {
        OpenedAs {
            mode,
            attached_mode: attached,
            bound_mode: "copy".to_string(),
            prog_id: Some(42),
            multi_buffer: true,
            native_refused: None,
            zero_copy_refused: None,
            frags_refused: None,
        }
    }

    #[test]
    fn the_answer_says_what_took_what_did_not_and_how_long_af_xdp_was_off() {
        let off = Duration::from_millis(37);
        let ok = switch_answer(
            "a0",
            XdpMode::Native,
            Some(XdpMode::Generic),
            &Reopened::Switched(opened(XdpMode::Native, "native")),
            off,
        );
        assert_eq!(
            ok,
            ControlResponse::Ack {
                ok: true,
                message: "xdp_mode=native on a0: XDP program attached in native mode (prog id \
                          42), sockets bound in copy mode (multi-buffer); AF_XDP was off for 37 \
                          ms, the kernel UDP socket carrying the tunnel meanwhile (not kept \
                          across a restart: set xdp_mode=native in the config for that)"
                    .to_string()
            }
        );

        let back = switch_answer(
            "a0",
            XdpMode::Native,
            Some(XdpMode::Generic),
            &Reopened::RolledBack {
                data: opened(XdpMode::Generic, "generic"),
                error: io::Error::other("attach XDP program to a0: Invalid argument"),
            },
            off,
        );
        assert_eq!(
            back,
            ControlResponse::err(
                "xdp_mode=native failed on a0 (attach XDP program to a0: Invalid argument); \
                 rolled back to xdp_mode=generic: XDP program attached in generic mode \
                 (prog id 42), sockets bound in copy mode (multi-buffer); AF_XDP was off for \
                 37 ms, the kernel UDP socket carrying the tunnel meanwhile"
            )
        );

        let none = switch_answer(
            "a0",
            XdpMode::Native,
            Some(XdpMode::Generic),
            &Reopened::Off {
                error: io::Error::other("x"),
                rollback: Some(io::Error::other("y")),
            },
            off,
        );
        assert_eq!(
            none,
            ControlResponse::err(
                "xdp_mode=native failed on a0 (x); xdp_mode=generic failed again too (y); \
                 yipd's XDP program is not attached and the tunnel runs on the kernel UDP \
                 socket since (AF_XDP was off for 37 ms, the kernel UDP socket carrying the \
                 tunnel meanwhile; yipctl xdp set tries again)"
            )
        );
    }

    #[test]
    fn the_description_keeps_every_reason_a_feature_was_refused() {
        let o = OpenedAs {
            mode: XdpMode::Auto,
            attached_mode: "generic",
            bound_mode: "copy".to_string(),
            prog_id: None,
            multi_buffer: false,
            native_refused: Some("Numerical result out of range".into()),
            zero_copy_refused: Some("Operation not supported".into()),
            frags_refused: Some("Invalid argument".into()),
        };
        assert_eq!(
            o.describe(),
            "XDP program attached in generic mode (prog id unknown; native refused: Numerical \
             result out of range; frags-aware program refused: Invalid argument), sockets \
             bound in copy mode (single-buffer; zero-copy refused: Operation not supported)"
        );
    }

    /// A fake kernel and shards: records what the switch did, in order.
    struct Fake {
        log: Vec<String>,
        driver: io::Result<String>,
        detach: Option<i32>,
        released: Released,
        /// Stop once this many opens have been tried.
        stop_after_opens: Option<usize>,
        opens: std::collections::VecDeque<io::Result<OpenedAs>>,
        install_late: usize,
        installed: Vec<(Option<OpenedAs>, XdpMode)>,
        /// Why nothing was installed, for each install of nothing.
        reasons: Vec<String>,
        /// How long each open takes.
        open_takes: Duration,
    }

    impl Fake {
        fn new(opens: Vec<io::Result<OpenedAs>>) -> Self {
            Self {
                log: Vec::new(),
                driver: Ok("veth".to_string()),
                detach: None,
                released: Released {
                    late: 0,
                    stopped: false,
                },
                stop_after_opens: None,
                opens: opens.into(),
                install_late: 0,
                installed: Vec::new(),
                reasons: Vec::new(),
                open_takes: Duration::ZERO,
            }
        }

        fn opens_tried(&self) -> usize {
            self.log.iter().filter(|l| l.starts_with("open")).count()
        }
    }

    impl SwitchOps for Fake {
        type Opened = OpenedAs;
        fn driver(&self) -> io::Result<String> {
            match &self.driver {
                Ok(d) => Ok(d.clone()),
                Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
            }
        }
        fn stopping(&self) -> bool {
            self.released.stopped
                || self
                    .stop_after_opens
                    .is_some_and(|n| self.opens_tried() >= n)
        }
        fn detach(&mut self) -> io::Result<()> {
            self.log.push("detach".into());
            match self.detach {
                Some(errno) => Err(io::Error::from_raw_os_error(errno)),
                None => Ok(()),
            }
        }
        fn release(&mut self) -> Released {
            self.log.push("release".into());
            self.released
        }
        fn open(&mut self, mode: XdpMode) -> io::Result<OpenedAs> {
            self.log.push(format!("open {mode}"));
            std::thread::sleep(self.open_takes);
            self.opens
                .pop_front()
                .expect("an open the test did not expect")
        }
        fn opened_as(o: &OpenedAs) -> OpenedAs {
            o.clone()
        }
        fn install(&mut self, opened: Result<OpenedAs, String>, mode: XdpMode) -> usize {
            self.log.push(format!("install {mode}"));
            match opened {
                Ok(o) => self.installed.push((Some(o), mode)),
                Err(why) => {
                    self.installed.push((None, mode));
                    self.reasons.push(why);
                }
            }
            self.install_late
        }
    }

    fn error_of(d: &SwitchDone) -> &str {
        match &d.answer {
            ControlResponse::Err { error, .. } => error,
            other => panic!("not an error: {other:?}"),
        }
    }

    #[test]
    fn the_steps_times_put_the_opens_under_open() {
        let mut f = Fake::new(vec![
            Err(io::Error::other("refused")),
            Ok(opened(XdpMode::Generic, "skb")),
        ]);
        f.open_takes = Duration::from_millis(30);
        let d = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic));
        // The new mode's open and the rollback's.
        assert!(d.phases.open >= Duration::from_millis(60), "{:?}", d.phases);
        let shown = d.phases.to_string();
        assert!(shown.starts_with("detach "), "{shown}");
        assert!(shown.contains(" ms, open "), "{shown}");
        assert!(shown.ends_with(" ms"), "{shown}");

        // A refused detach takes no step.
        let mut f = Fake::new(vec![]);
        f.detach = Some(libc::EPERM);
        let d = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic));
        assert_eq!(d.phases, Phases::default());
    }

    #[test]
    fn offload_is_refused_before_anything_changes() {
        let mut f = Fake::new(vec![]);
        let d = run_switch(&mut f, "a0", XdpMode::Offload, Some(XdpMode::Generic));
        assert_eq!(
            d.answer,
            ControlResponse::err(offload_refusal("a0", Ok("veth")))
        );
        assert!(f.log.is_empty(), "{:?}", f.log);
    }

    #[test]
    fn a_switch_detaches_releases_opens_then_installs_and_answers() {
        let mut f = Fake::new(vec![Ok(opened(XdpMode::Native, "native"))]);
        f.released.late = 1;
        f.install_late = 2;
        let d = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic));
        assert_eq!(
            f.log,
            ["detach", "release", "open native", "install native"]
        );
        assert_eq!(f.installed[0].0, Some(opened(XdpMode::Native, "native")));
        let ControlResponse::Ack { message, .. } = &d.answer else {
            panic!("not an ack: {:?}", d.answer);
        };
        assert!(
            message.starts_with("xdp_mode=native on a0: XDP program attached in native mode"),
            "{message}"
        );
        assert_eq!(
            d.warnings,
            [
                late_note(1).unwrap(),
                format!("2 shard(s) did not take their new AF_XDP sockets within {RELEASE_WAIT:?}")
            ]
        );
    }

    #[test]
    fn a_failed_detach_refuses_the_switch_and_keeps_the_old_mode() {
        let mut f = Fake::new(vec![]);
        f.detach = Some(libc::EBUSY);
        let d = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic));
        assert_eq!(f.log, ["detach"], "no release, open or install");
        assert!(
            error_of(&d).contains("nothing changed: xdp_mode=generic stays"),
            "{d:?}"
        );
    }

    #[test]
    fn a_failed_switch_opens_the_previous_mode_and_installs_that() {
        let mut f = Fake::new(vec![
            Err(io::Error::other("No space left on device")),
            Ok(opened(XdpMode::Generic, "generic")),
        ]);
        let d = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic));
        assert_eq!(
            f.log,
            [
                "detach",
                "release",
                "open native",
                "open generic",
                "install generic"
            ]
        );
        assert_eq!(f.installed[0].0, Some(opened(XdpMode::Generic, "generic")));
        assert!(
            error_of(&d).contains("rolled back to xdp_mode=generic"),
            "{d:?}"
        );
        assert!(error_of(&d).contains("AF_XDP was off for"), "{d:?}");
        assert!(d.warnings.is_empty());
    }

    #[test]
    fn the_reason_nothing_is_attached_names_each_failure() {
        let e = io::Error::other("refused");
        assert_eq!(
            off_reason(XdpMode::Native, None, &e, None),
            "xdp set native failed (refused)"
        );
        let b = io::Error::other("busy");
        assert_eq!(
            off_reason(XdpMode::Native, Some(XdpMode::Generic), &e, Some(&b)),
            "xdp set native failed (refused), and xdp_mode=generic failed again (busy)"
        );
        // A previous mode but no rollback error: nothing more to say.
        assert_eq!(
            off_reason(XdpMode::Auto, Some(XdpMode::Generic), &e, None),
            "xdp set auto failed (refused)"
        );
    }

    #[test]
    fn both_modes_failing_leaves_the_kernel_socket_and_a_later_set_recovers() {
        // Another tool attached a program meanwhile: our attaches are
        // refused both ways.
        let mut f = Fake::new(vec![
            Err(io::Error::from_raw_os_error(libc::EBUSY)),
            Err(io::Error::from_raw_os_error(libc::EBUSY)),
        ]);
        let d = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic));
        assert_eq!(
            f.installed,
            [(None, XdpMode::Native)],
            "every shard told: no sockets"
        );
        // Status says why nothing is attached: both failures.
        let errno = io::Error::from_raw_os_error(libc::EBUSY).to_string();
        assert_eq!(
            f.reasons,
            [format!(
                "xdp set native failed ({errno}), and xdp_mode=generic failed again ({errno})"
            )]
        );
        assert!(
            error_of(&d).contains("yipd's XDP program is not attached"),
            "{d:?}"
        );
        // Nothing is open now (prev None): the next set opens its mode, with
        // nothing to roll back to.
        let mut f = Fake::new(vec![Ok(opened(XdpMode::Generic, "generic"))]);
        let d = run_switch(&mut f, "a0", XdpMode::Generic, None);
        assert_eq!(
            f.log,
            ["detach", "release", "open generic", "install generic"]
        );
        assert!(matches!(d.answer, ControlResponse::Ack { .. }), "{d:?}");
    }

    #[test]
    fn a_stop_during_a_switch_opens_nothing_more() {
        // Stopping before anything: refused.
        let mut f = Fake::new(vec![]);
        f.released.stopped = true;
        let d = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic));
        assert!(f.log.is_empty(), "{:?}", f.log);
        assert_eq!(error_of(&d), STOPPING);

        // Stopping while the shards released: no open, no install.
        struct StopsAtRelease(Fake);
        let mut s = StopsAtRelease(Fake::new(vec![]));
        impl SwitchOps for StopsAtRelease {
            type Opened = OpenedAs;
            fn driver(&self) -> io::Result<String> {
                self.0.driver()
            }
            fn stopping(&self) -> bool {
                self.0.log.iter().any(|l| l == "release")
            }
            fn detach(&mut self) -> io::Result<()> {
                self.0.detach()
            }
            fn release(&mut self) -> Released {
                self.0.release()
            }
            fn open(&mut self, mode: XdpMode) -> io::Result<OpenedAs> {
                self.0.open(mode)
            }
            fn opened_as(o: &OpenedAs) -> OpenedAs {
                o.clone()
            }
            fn install(&mut self, opened: Result<OpenedAs, String>, mode: XdpMode) -> usize {
                self.0.install(opened, mode)
            }
        }
        let d = run_switch(&mut s, "a0", XdpMode::Native, Some(XdpMode::Generic));
        assert_eq!(s.0.log, ["detach", "release"]);
        assert!(
            error_of(&d).starts_with("yipd is stopping: xdp set native"),
            "{d:?}"
        );

        // Stopping after the new mode failed: no rollback open.
        let mut f = Fake::new(vec![Err(io::Error::other("refused"))]);
        f.stop_after_opens = Some(1);
        let d = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic));
        assert_eq!(
            f.log,
            ["detach", "release", "open native", "install native"],
            "the shards still hear there are no sockets"
        );
        assert!(error_of(&d).contains(STOPPING), "{d:?}");
    }

    #[test]
    fn the_notes_say_what_happened() {
        assert_eq!(late_note(0), None);
        assert_eq!(
            late_note(2).as_deref(),
            Some("2 shard(s) did not close their AF_XDP sockets within 2s; their queues stay busy")
        );
        let ack = ControlResponse::Ack {
            ok: true,
            message: "switched".to_string(),
        };
        assert_eq!(switch_note(&ack), "switched");
        assert_eq!(
            switch_note(&ControlResponse::err("rolled back")),
            "warning: rolled back"
        );
    }

    /// A clock the fake receiver moves on by the time it waited.
    struct Clock(std::cell::Cell<Instant>);

    impl Clock {
        fn new() -> Self {
            Self(std::cell::Cell::new(Instant::now()))
        }
        fn now(&self) -> Instant {
            self.0.get()
        }
        fn pass(&self, d: Duration) {
            self.0.set(self.0.get() + d);
        }
    }

    #[test]
    fn every_ack_in_time_leaves_no_shard_late() {
        let clock = Clock::new();
        let mut calls = 0;
        let late = wait_acks(
            3,
            RELEASE_WAIT,
            || false,
            || clock.now(),
            |_| {
                calls += 1;
                Ok(())
            },
        );
        assert_eq!((late, calls), (0, 3), "one wait per shard, no more");
    }

    #[test]
    fn missing_acks_are_counted_once_the_wait_is_up() {
        let clock = Clock::new();
        let start = clock.now();
        let mut got = 0;
        let late = wait_acks(
            3,
            RELEASE_WAIT,
            || false,
            || clock.now(),
            |d| {
                assert!(d <= Duration::from_millis(100), "{d:?}");
                if got == 0 {
                    got += 1;
                    return Ok(());
                }
                clock.pass(d);
                Err(RecvTimeoutError::Timeout)
            },
        );
        assert_eq!(late, 2);
        assert_eq!(
            clock.now() - start,
            RELEASE_WAIT,
            "waited the whole time, no longer"
        );
    }

    #[test]
    fn a_shutdown_or_gone_shards_end_the_wait() {
        let clock = Clock::new();
        let late = wait_acks(
            2,
            RELEASE_WAIT,
            || true,
            || clock.now(),
            |_| panic!("waited during a shutdown"),
        );
        assert_eq!(late, 2);
        let mut first = true;
        let late = wait_acks(
            3,
            RELEASE_WAIT,
            || false,
            || clock.now(),
            |_| {
                if std::mem::take(&mut first) {
                    Ok(())
                } else {
                    Err(RecvTimeoutError::Disconnected)
                }
            },
        );
        assert_eq!(late, 2);
    }

    #[test]
    fn a_shard_closes_its_sockets_once_idle_or_once_the_drain_is_up() {
        let t0 = Instant::now();
        let p = PendingRelease::new(t0, ());
        assert!(p.due(false, false, t0), "idle: close now");
        assert!(!p.due(true, false, t0), "frames to read");
        assert!(!p.due(false, true, t0), "sends not completed");
        assert!(!p.due(true, true, t0 + DRAIN - Duration::from_millis(1)));
        assert!(p.due(true, false, t0 + DRAIN), "drain is up");
        assert!(p.due(false, true, t0 + DRAIN + Duration::from_millis(5)));
    }

    #[test]
    fn every_shard_gets_its_sockets_or_none() {
        assert_eq!(
            sockets_per_shard(vec!["q0", "q1"], 3),
            [Some("q0"), Some("q1"), None]
        );
        assert_eq!(sockets_per_shard(Vec::<&str>::new(), 2), [None, None]);
    }

    #[test]
    fn serving_stops_on_shutdown_on_a_finished_shard_or_with_no_senders() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(1).unwrap();
        let mut seen = Vec::new();
        serve(
            &rx,
            Duration::from_millis(1),
            || true,
            || false,
            |r| seen.push(r),
        );
        serve(
            &rx,
            Duration::from_millis(1),
            || false,
            || true,
            |r| seen.push(r),
        );
        assert!(seen.is_empty(), "served after a stop: {seen:?}");
        // Two requests at once are served one after the other, in order,
        // with a tick before each wait.
        tx.send(2).unwrap();
        drop(tx);
        serve(
            &rx,
            Duration::from_millis(1),
            || false,
            || false,
            |r| seen.push(r),
        );
        assert_eq!(seen, [None, Some(1), None, Some(2), None]);
    }

    #[test]
    fn two_sets_at_once_are_switched_one_after_the_other() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(XdpMode::Native).unwrap();
        tx.send(XdpMode::Generic).unwrap();
        drop(tx);
        let mut f = Fake::new(vec![
            Ok(opened(XdpMode::Native, "native")),
            Ok(opened(XdpMode::Generic, "generic")),
        ]);
        let mut prev = Some(XdpMode::Generic);
        let mut answers = Vec::new();
        serve(
            &rx,
            Duration::from_millis(1),
            || false,
            || false,
            |m| {
                if let Some(m) = m {
                    let d = run_switch(&mut f, "a0", m, prev);
                    prev = Some(m);
                    answers.push(d.answer);
                }
            },
        );
        assert_eq!(
            f.log,
            [
                "detach",
                "release",
                "open native",
                "install native",
                "detach",
                "release",
                "open generic",
                "install generic"
            ]
        );
        assert!(answers
            .iter()
            .all(|a| matches!(a, ControlResponse::Ack { .. })));
    }

    #[test]
    fn the_program_is_checked_once_a_second() {
        let t0 = Instant::now();
        assert!(check_due(None, t0));
        assert!(!check_due(
            Some(t0),
            t0 + PROGRAM_CHECK - Duration::from_millis(1)
        ));
        assert!(check_due(Some(t0), t0 + PROGRAM_CHECK));
    }

    #[test]
    fn the_program_is_gone_once_the_interface_shows_another_or_none() {
        use yip_io::af_xdp::{PROGRAM_ATTACHED, PROGRAM_GONE, PROGRAM_UNKNOWN};
        assert_eq!(
            program_state(PROGRAM_UNKNOWN, Some(7), &Ok(vec![7])),
            PROGRAM_ATTACHED
        );
        assert_eq!(
            program_state(PROGRAM_UNKNOWN, Some(7), &Ok(vec![3, 7])),
            PROGRAM_ATTACHED
        );
        assert_eq!(
            program_state(PROGRAM_UNKNOWN, Some(7), &Ok(vec![9])),
            PROGRAM_GONE
        );
        assert_eq!(
            program_state(PROGRAM_UNKNOWN, Some(7), &Ok(vec![])),
            PROGRAM_GONE
        );
        let gone = Err(io::Error::from_raw_os_error(libc::ENODEV));
        assert_eq!(program_state(PROGRAM_UNKNOWN, Some(7), &gone), PROGRAM_GONE);
        let other = Err(io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(
            program_state(PROGRAM_UNKNOWN, Some(7), &other),
            PROGRAM_UNKNOWN
        );
        assert_eq!(
            program_state(PROGRAM_UNKNOWN, None, &Ok(vec![7])),
            PROGRAM_UNKNOWN
        );
        // An error other than ENODEV: a program found gone stays gone, and
        // one seen attached is not claimed attached.
        assert_eq!(program_state(PROGRAM_GONE, Some(7), &other), PROGRAM_GONE);
        assert_eq!(
            program_state(PROGRAM_ATTACHED, Some(7), &other),
            PROGRAM_UNKNOWN
        );
        // Gone, then seen again: attached.
        assert_eq!(
            program_state(PROGRAM_GONE, Some(7), &Ok(vec![7])),
            PROGRAM_ATTACHED
        );
    }

    #[test]
    fn only_shard_0_gets_the_switch_sender() {
        let (tx, rx) = std::sync::mpsc::channel::<u8>();
        let s0 = switch_sender_for(0, Some(&tx)).expect("shard 0 serves yipctl");
        assert!(switch_sender_for(1, Some(&tx)).is_none());
        assert!(switch_sender_for::<u8>(0, None).is_none());
        s0.send(7).unwrap();
        assert_eq!(rx.recv().unwrap(), 7);
    }

    #[test]
    fn worst_case_switch_matches_budget_formula() {
        let expected = RELEASE_WAIT * 2 + (OPEN_BUDGET + Duration::from_millis(20) * 2) * 2;
        assert_eq!(worst_case_switch(), expected);
        assert!(worst_case_switch() > RELEASE_WAIT * 2);
    }
}
