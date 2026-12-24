//! Turning SIGTERM and SIGINT into a stop flag, so a daemon that holds state
//! only it can undo (an XDP program attached over netlink, #531; the host's
//! DNS settings) gets to do so on a normal stop, and SIGHUP into a reload flag.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

/// Seconds from the first stop signal until the kernel ends the process,
/// should it not be done by then. Longer than undoing the changes to the
/// host's DNS can take (a check beside those limits), and shorter than the 90 s
/// after which systemd kills a service.
pub const STOP_LIMIT_SECS: u32 = 45;

extern "C" fn on_signal(sig: libc::c_int) {
    if sig == libc::SIGHUP {
        RELOAD.store(true, Ordering::Relaxed);
        return;
    }
    STOP.store(true, Ordering::Relaxed);
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: signal(2) is async-signal-safe; SIG_DFL is a valid action.
        unsafe { libc::signal(sig, libc::SIG_DFL) };
    }
    // SAFETY: alarm(2) is async-signal-safe and has no other precondition.
    unsafe { libc::alarm(STOP_LIMIT_SECS) };
}

/// From here on the first SIGTERM or SIGINT sets [`stop_requested`] instead of
/// ending the process, and SIGHUP makes [`take_reload`] return true once. A
/// second SIGTERM or SIGINT, of either kind, ends the process at once, as does
/// taking longer than [`STOP_LIMIT_SECS`] after the first.
///
/// # Errors
///
/// If the kernel refuses a handler.
pub fn install() -> io::Result<()> {
    // SAFETY: SIG_DFL is a valid action. An ignored SIGALRM, which a parent
    // can leave behind, would leave the stop without its limit.
    unsafe { libc::signal(libc::SIGALRM, libc::SIG_DFL) };
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: an all-zero sigaction is a valid starting value; the
        // handler and flags are set below.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        sa.sa_flags = libc::SA_RESTART;
        // SAFETY: `sa.sa_mask` is a live sigset_t owned by `sa`.
        unsafe { libc::sigemptyset(&raw mut sa.sa_mask) };
        // SAFETY: `sa` is a fully initialised sigaction; the old action is
        // not wanted (null). `on_signal` only makes async-signal-safe calls.
        let rc = unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Whether a signal asked the process to stop (see [`install`]).
#[must_use]
pub fn stop_requested() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// Whether a SIGHUP came since the last call (see [`install`]).
#[must_use]
pub fn take_reload() -> bool {
    RELOAD.swap(false, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{run_pipeline, PassThrough, PipelineConfig, Stop};
    use crate::poll::{run_poll, Dispatch, DispatchOut, EgressDatagram};
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::net::UnixDatagram;
    use std::os::unix::process::ExitStatusExt;
    use std::time::Duration;

    const CHILD: &str = "YIP_TEST_SIGNAL_CHILD";

    fn raise(sig: libc::c_int) {
        // SAFETY: raise(2) has no memory-safety precondition.
        assert_eq!(unsafe { libc::raise(sig) }, 0);
    }

    /// What the child processes below run: the flags and actions are the
    /// whole process's, so not in this one.
    #[test]
    fn child() {
        let Ok(what) = std::env::var(CHILD) else {
            return;
        };
        install().unwrap();
        assert!(!stop_requested() && !take_reload());
        raise(libc::SIGHUP);
        assert!(!stop_requested() && take_reload() && !take_reload());
        raise(libc::SIGTERM);
        assert!(stop_requested() && !take_reload());
        // SAFETY: alarm(2) has no memory-safety precondition.
        let left = unsafe { libc::alarm(0) };
        assert!(
            (STOP_LIMIT_SECS - 1..=STOP_LIMIT_SECS).contains(&left),
            "{left}"
        );
        match what.as_str() {
            "stops" => {}
            "second" => raise(libc::SIGINT),
            "too slow" => {
                // SAFETY: as above.
                unsafe { libc::alarm(1) };
                std::thread::sleep(Duration::from_secs(60));
            }
            _ => panic!("{what}"),
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts processes")]
    fn the_first_signal_asks_and_a_second_or_the_limit_kills() {
        for (what, killed_by) in [
            ("stops", None),
            ("second", Some(libc::SIGINT)),
            ("too slow", Some(libc::SIGALRM)),
        ] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "signal::tests::child", "--nocapture"])
                .env(CHILD, what)
                .output()
                .unwrap();
            assert_eq!(out.status.signal(), killed_by, "{what}: {out:?}");
            assert_eq!(out.status.success(), killed_by.is_none(), "{what}: {out:?}");
        }
    }

    /// Asks its loop to stop after three ticks.
    struct StopAfterTicks(u32);

    impl Dispatch for StopAfterTicks {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            DispatchOut::None
        }
        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.0 += 1;
        }
        fn should_stop(&self) -> bool {
            self.0 >= 3
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "epoll and io_uring")]
    fn every_loop_returns_when_asked_to() {
        type Loop = fn(RawFd, RawFd, &mut StopAfterTicks) -> io::Result<()>;
        let loops: [(&str, Loop); 3] = [
            ("poll", |udp, tun, d| run_poll(udp, tun, false, false, d)),
            // Falls back to the poll loop without io_uring.
            ("uring", |udp, tun, d| crate::uring::run_uring(udp, tun, d)),
            ("pipeline", |udp, tun, d| {
                run_pipeline(
                    udp,
                    tun,
                    false,
                    false,
                    d,
                    &PipelineConfig { workers: 1 },
                    std::sync::Arc::new(PassThrough),
                    Stop::new(),
                )
            }),
        ];
        for (name, run) in loops {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
                let (tun, _app) = UnixDatagram::pair().unwrap();
                let mut d = StopAfterTicks(0);
                let res = run(udp.as_raw_fd(), tun.as_raw_fd(), &mut d);
                let _ = tx.send((res.is_ok(), d.0));
            });
            let got = rx.recv_timeout(Duration::from_secs(10));
            assert_eq!(got, Ok((true, 3)), "{name}");
        }
    }
}
