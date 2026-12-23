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
use std::sync::mpsc::Sender;
use std::time::Duration;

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
}
