//! Changing the XDP mode at runtime: `yipctl xdp set <mode>` (#564).
//!
//! The thread that started the shards ([`crate::sharding::run_sharded`])
//! does the change, so no shard blocks while another one drains:
//!
//! 1. It detaches the redirect program. From then on the NIC hands every
//!    frame to the kernel stack, and the shards' kernel UDP sockets carry
//!    the tunnel: nothing waits for the new path.
//! 2. Each shard reads what is left on its RX rings, lets its TX rings
//!    drain (for at most [`DRAIN`]), closes its AF_XDP sockets and says so.
//!    Until then a queue cannot be bound again (`EBUSY`).
//! 3. It opens the data path again in the new mode: sockets bound for that
//!    mode, the program attached in it. If that fails it opens the previous
//!    mode again; if that fails too, no program is attached and the kernel
//!    sockets go on carrying the tunnel. The interface is never left with a
//!    program that redirects to sockets nobody reads.
//! 4. It hands each shard its new sockets; shard 0 publishes the new state
//!    for `yipctl xdp status` and only then answers the request.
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
}

/// How long a shard keeps reading and sending on its rings, once asked to
/// close them, before it closes them anyway.
pub(crate) const DRAIN: Duration = Duration::from_millis(20);

/// How long the coordinator waits for every shard to close its sockets.
pub(crate) const RELEASE_WAIT: Duration = Duration::from_secs(2);

/// How often a bind or attach refused with `EBUSY` is tried again: the
/// kernel frees a closed socket's queue after the close returns.
pub(crate) const BUSY_TRIES: u32 = 25;
pub(crate) const BUSY_BACKOFF: Duration = Duration::from_millis(20);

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

/// What opening the data path in the new mode came to.
#[derive(Debug)]
pub(crate) enum Reopened<D> {
    /// Open in the new mode.
    Switched(D),
    /// The new mode failed (`error`); open in the previous mode again.
    RolledBack { data: D, error: io::Error },
    /// The new mode failed (`error`), and so did the previous one
    /// (`rollback`; `None` when nothing was open before): no program is
    /// attached and the kernel socket carries the tunnel.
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

/// `f`, tried again (after `wait`) while it fails with `EBUSY`, at most
/// `tries` times in all.
pub(crate) fn retry_busy<T>(
    tries: u32,
    mut wait: impl FnMut(),
    mut f: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let mut left = tries.max(1);
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy && left > 1 => {
                left -= 1;
                wait();
            }
            r => return r,
        }
    }
}

/// What a data path opened by a switch is, for the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenedAs {
    pub mode: XdpMode,
    pub attached_mode: &'static str,
    pub bound_mode: String,
    pub prog_id: Option<u32>,
}

impl OpenedAs {
    fn describe(&self) -> String {
        let id = self.prog_id.map_or_else(
            || "prog id unknown".to_string(),
            |id| format!("prog id {id}"),
        );
        format!(
            "XDP program attached in {} mode ({id}), sockets bound in {} mode",
            self.attached_mode, self.bound_mode
        )
    }
}

/// The answer to `yipctl xdp set <want>` on `ifname`: what the switch came
/// to, and how long the AF_XDP path was off (`off`, the kernel socket
/// carrying the tunnel meanwhile). An error unless the new mode took.
pub(crate) fn switch_answer(
    ifname: &str,
    want: XdpMode,
    prev: Option<XdpMode>,
    outcome: &Reopened<OpenedAs>,
    off: Duration,
) -> ControlResponse {
    let off_ms = off.as_millis();
    match outcome {
        Reopened::Switched(o) => ControlResponse::Ack {
            ok: true,
            message: format!(
                "xdp_mode={want} on {ifname}: {}; AF_XDP was off for {off_ms} ms, the kernel \
                 UDP socket carrying the tunnel meanwhile (not kept across a restart: set \
                 xdp_mode={want} in the config for that)",
                o.describe()
            ),
        },
        Reopened::RolledBack { data, error } => ControlResponse::err(format!(
            "xdp_mode={want} failed on {ifname} ({error}); rolled back to xdp_mode={}: {}",
            data.mode,
            data.describe()
        )),
        Reopened::Off { error, rollback } => {
            let back = match (prev, rollback) {
                (Some(p), Some(b)) => format!("; xdp_mode={p} failed again too ({b})"),
                _ => String::new(),
            };
            ControlResponse::err(format!(
                "xdp_mode={want} failed on {ifname} ({error}){back}; no XDP program is \
                 attached and the tunnel runs on the kernel UDP socket (yipctl xdp set tries \
                 again)"
            ))
        }
    }
}

/// What a switch does to the kernel and to the shards. The daemon's
/// coordinator implements it over the real interface; the tests use a
/// fake.
pub(crate) trait SwitchOps {
    /// An open data path.
    type Opened;
    /// The interface's driver, for refusing offload.
    fn driver(&self) -> io::Result<String>;
    /// Detach the attached program, if any (a failure is only logged: the
    /// open that follows says whether the program stayed).
    fn detach(&mut self);
    /// Have every shard close its AF_XDP sockets; how many did not in time.
    fn release(&mut self) -> usize;
    /// Open the data path in `mode`.
    fn open(&mut self, mode: XdpMode) -> io::Result<Self::Opened>;
    /// What `opened` is, for the answer.
    fn opened_as(opened: &Self::Opened) -> OpenedAs;
}

/// What [`run_switch`] came to.
#[derive(Debug)]
pub(crate) enum SwitchDone<O> {
    /// Refused before anything changed: send this answer, change nothing.
    Refused(ControlResponse),
    /// The program was detached and the sockets closed; `opened` (if any)
    /// goes to the shards, `answer` to the asker. `late` shards did not
    /// close their sockets in time.
    Done {
        opened: Option<O>,
        answer: ControlResponse,
        late: usize,
    },
}

/// `yipctl xdp set <want>` on `ifname`, where `prev` is the mode open now
/// (if any): refuse offload, or detach, release, open `want` (or `prev`
/// again) and say what came of it.
pub(crate) fn run_switch<S: SwitchOps>(
    ops: &mut S,
    ifname: &str,
    want: XdpMode,
    prev: Option<XdpMode>,
) -> SwitchDone<S::Opened> {
    if want == XdpMode::Offload {
        let driver = ops.driver();
        return SwitchDone::Refused(ControlResponse::err(offload_refusal(
            ifname,
            driver.as_deref(),
        )));
    }
    let started = Instant::now();
    ops.detach();
    let late = ops.release();
    let (opened, shown) = match reopen(want, prev, |m| ops.open(m)) {
        Reopened::Switched(o) => {
            let v = S::opened_as(&o);
            (Some(o), Reopened::Switched(v))
        }
        Reopened::RolledBack { data, error } => {
            let v = S::opened_as(&data);
            (Some(data), Reopened::RolledBack { data: v, error })
        }
        Reopened::Off { error, rollback } => (None, Reopened::Off { error, rollback }),
    };
    let answer = switch_answer(ifname, want, prev, &shown, started.elapsed());
    SwitchDone::Done {
        opened,
        answer,
        late,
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

/// A shard's pending "close your sockets": `ack` is told once the rings
/// are idle, or [`DRAIN`] after the request, whichever comes first.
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
    /// (`rx_ready`) or to send (`tx_pending`), or the drain time is up.
    pub(crate) fn due(&self, rx_ready: bool, tx_pending: bool, now: Instant) -> bool {
        !(rx_ready || tx_pending) || now >= self.until
    }
}

/// What each of `shards` shards is handed after a switch, in the order to
/// send it: shard k gets `paths[k]` (or no sockets), last shard first, and
/// only shard 0, which goes last, gets `reply` to send once it is set up.
pub(crate) fn plan_installs<P, R>(
    paths: Vec<P>,
    shards: usize,
    reply: R,
) -> Vec<(usize, Option<P>, Option<R>)> {
    let mut paths: Vec<Option<P>> = paths.into_iter().map(Some).collect();
    paths.resize_with(shards, || None);
    let mut reply = Some(reply);
    paths
        .into_iter()
        .enumerate()
        .rev()
        .map(|(k, p)| (k, p, if k == 0 { reply.take() } else { None }))
        .collect()
}

/// Serve requests from `rx` with `handle`, waking every `poll`, until
/// `stopped` (shutdown) or `finished` (a shard has exited) says so or every
/// sender is gone.
pub(crate) fn serve<R>(
    rx: &Receiver<R>,
    poll: Duration,
    stopped: impl Fn() -> bool,
    finished: impl Fn() -> bool,
    mut handle: impl FnMut(R),
) {
    loop {
        if stopped() || finished() {
            break;
        }
        match rx.recv_timeout(poll) {
            Ok(r) => handle(r),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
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

    fn busy() -> io::Error {
        io::Error::new(io::ErrorKind::ResourceBusy, "queue 0: busy")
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
    fn busy_queues_are_tried_again_and_other_errors_are_not() {
        let mut calls = 0;
        let mut waits = 0;
        let r = retry_busy(
            5,
            || waits += 1,
            || {
                calls += 1;
                if calls < 3 {
                    Err(busy())
                } else {
                    Ok(calls)
                }
            },
        );
        assert_eq!(r.unwrap(), 3);
        assert_eq!(waits, 2);

        let mut calls = 0;
        let r: io::Result<()> = retry_busy(
            4,
            || {},
            || {
                calls += 1;
                Err(busy())
            },
        );
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(calls, 4);

        let mut calls = 0;
        let r: io::Result<()> = retry_busy(
            4,
            || {},
            || {
                calls += 1;
                Err(io::Error::other("no"))
            },
        );
        assert!(r.is_err());
        assert_eq!(calls, 1);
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

    fn opened(mode: XdpMode, attached: &'static str) -> OpenedAs {
        OpenedAs {
            mode,
            attached_mode: attached,
            bound_mode: "copy".to_string(),
            prog_id: Some(42),
        }
    }

    #[test]
    fn the_answer_says_what_took_and_what_did_not() {
        let off = Duration::from_millis(37);
        let ok = switch_answer(
            "a0",
            XdpMode::Native,
            Some(XdpMode::Generic),
            &Reopened::Switched(opened(XdpMode::Native, "native")),
            off,
        );
        match ok {
            ControlResponse::Ack { ok: true, message } => assert_eq!(
                message,
                "xdp_mode=native on a0: XDP program attached in native mode (prog id 42), \
                 sockets bound in copy mode; AF_XDP was off for 37 ms, the kernel UDP socket \
                 carrying the tunnel meanwhile (not kept across a restart: set \
                 xdp_mode=native in the config for that)"
            ),
            other => panic!("{other:?}"),
        }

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
                 (prog id 42), sockets bound in copy mode"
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
                "xdp_mode=native failed on a0 (x); xdp_mode=generic failed again too (y); no \
                 XDP program is attached and the tunnel runs on the kernel UDP socket (yipctl \
                 xdp set tries again)"
            )
        );
    }

    /// A fake kernel and shards: records what the switch did, in order.
    struct Fake {
        log: Vec<String>,
        driver: io::Result<String>,
        late: usize,
        opens: std::collections::VecDeque<io::Result<OpenedAs>>,
    }

    impl Fake {
        fn new(opens: Vec<io::Result<OpenedAs>>) -> Self {
            Self {
                log: Vec::new(),
                driver: Ok("veth".to_string()),
                late: 0,
                opens: opens.into(),
            }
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
        fn detach(&mut self) {
            self.log.push("detach".into());
        }
        fn release(&mut self) -> usize {
            self.log.push("release".into());
            self.late
        }
        fn open(&mut self, mode: XdpMode) -> io::Result<OpenedAs> {
            self.log.push(format!("open {mode}"));
            self.opens
                .pop_front()
                .expect("an open the test did not expect")
        }
        fn opened_as(o: &OpenedAs) -> OpenedAs {
            o.clone()
        }
    }

    #[test]
    fn offload_is_refused_before_anything_changes() {
        let mut f = Fake::new(vec![]);
        let SwitchDone::Refused(r) =
            run_switch(&mut f, "a0", XdpMode::Offload, Some(XdpMode::Generic))
        else {
            panic!("offload was not refused");
        };
        assert_eq!(r, ControlResponse::err(offload_refusal("a0", Ok("veth"))));
        assert!(f.log.is_empty(), "{:?}", f.log);
    }

    #[test]
    fn a_switch_detaches_then_releases_then_opens_the_new_mode() {
        let mut f = Fake::new(vec![Ok(opened(XdpMode::Native, "native"))]);
        f.late = 1;
        let SwitchDone::Done {
            opened: o,
            answer,
            late,
        } = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic))
        else {
            panic!("native was refused");
        };
        assert_eq!(f.log, ["detach", "release", "open native"]);
        assert_eq!(o, Some(opened(XdpMode::Native, "native")));
        assert_eq!(late, 1);
        let ControlResponse::Ack { message, .. } = answer else {
            panic!("not an ack: {answer:?}");
        };
        assert!(
            message.starts_with("xdp_mode=native on a0: XDP program attached in native mode"),
            "{message}"
        );
    }

    #[test]
    fn a_failed_switch_opens_the_previous_mode_and_hands_that_on() {
        let mut f = Fake::new(vec![
            Err(io::Error::other("No space left on device")),
            Ok(opened(XdpMode::Generic, "generic")),
        ]);
        let SwitchDone::Done {
            opened: o,
            answer,
            late,
        } = run_switch(&mut f, "a0", XdpMode::Native, Some(XdpMode::Generic))
        else {
            panic!("native was refused");
        };
        assert_eq!(f.log, ["detach", "release", "open native", "open generic"]);
        assert_eq!(o, Some(opened(XdpMode::Generic, "generic")));
        assert_eq!(late, 0);
        assert!(
            matches!(&answer, ControlResponse::Err { error, .. }
                if error.contains("rolled back to xdp_mode=generic")),
            "{answer:?}"
        );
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
        assert!(!p.due(false, true, t0), "frames to send");
        assert!(!p.due(true, true, t0 + DRAIN - Duration::from_millis(1)));
        assert!(p.due(true, false, t0 + DRAIN), "drain is up");
        assert!(p.due(false, true, t0 + DRAIN + Duration::from_millis(5)));
    }

    #[test]
    fn installs_go_last_shard_first_and_only_shard_0_answers() {
        let plan = plan_installs(vec!["q0", "q1"], 3, "answer");
        assert_eq!(
            plan,
            [
                (2, None, None),
                (1, Some("q1"), None),
                (0, Some("q0"), Some("answer")),
            ]
        );
        // Nothing opened: every shard is told so, shard 0 still answers.
        let plan = plan_installs(Vec::<&str>::new(), 2, "answer");
        assert_eq!(plan, [(1, None, None), (0, None, Some("answer"))]);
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
        tx.send(2).unwrap();
        drop(tx);
        serve(
            &rx,
            Duration::from_millis(1),
            || false,
            || false,
            |r| seen.push(r),
        );
        assert_eq!(seen, [1, 2]);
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
}
