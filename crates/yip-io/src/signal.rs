//! Turning signals into flags a daemon's event loop reads.
//!
//! SIGTERM and SIGINT become a stop flag, so a daemon that holds state only
//! it can undo (an XDP program attached over netlink, #531; the host's DNS
//! settings) gets to do so on a normal stop. SIGHUP becomes a reload flag
//! (#567), so `kill -HUP` asks for a config reload instead of terminating.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

static STOP: AtomicBool = AtomicBool::new(false);
/// Set by the first [`install`]: a later one changes nothing.
static INSTALLED: AtomicBool = AtomicBool::new(false);
static HUP_FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

/// Seconds from the first stop signal until the kernel ends the process,
/// should it not be done by then. Longer than undoing the changes to the
/// host's DNS can take (a check beside those limits), and shorter than the
/// 50 s the packaged services allow before they kill yipd (`TimeoutStopSec=50`
/// in the systemd unit and the NixOS module, OpenRC's and procd's 50 s).
pub const STOP_LIMIT_SECS: u32 = 45;

extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: signal(2) is async-signal-safe; SIG_DFL is a valid action.
        unsafe { libc::signal(sig, libc::SIG_DFL) };
    }
    // SAFETY: alarm(2) is async-signal-safe and has no other precondition.
    unsafe { libc::alarm(STOP_LIMIT_SECS) };
}

extern "C" fn on_hup(_sig: libc::c_int) {
    let p = HUP_FLAG.load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: `p` came from a `&'static AtomicBool` in `reload_on_hup`,
        // so it is valid for the whole program; an atomic store is
        // async-signal-safe.
        unsafe { (*p).store(true, Ordering::Relaxed) };
    }
}

/// Install `handler` for `sig` with `flags` (plus an empty mask).
fn set_handler(
    sig: libc::c_int,
    handler: extern "C" fn(libc::c_int),
    flags: libc::c_int,
) -> io::Result<()> {
    // SAFETY: an all-zero sigaction is a valid starting value; the handler
    // and flags are set below.
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = handler as libc::sighandler_t;
    sa.sa_flags = flags;
    // SAFETY: `sa.sa_mask` is a live sigset_t owned by `sa`.
    unsafe { libc::sigemptyset(&raw mut sa.sa_mask) };
    // SAFETY: `sa` is a fully initialised sigaction; the old action is not
    // wanted (null). Every handler here only makes async-signal-safe calls.
    let rc = unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// From here on the first SIGTERM or SIGINT sets [`stop_requested`] instead of
/// ending the process (SIGHUP is [`reload_on_hup`]'s). A
/// second SIGTERM or SIGINT, of either kind, ends the process at once, as does
/// taking longer than [`STOP_LIMIT_SECS`] after the first.
///
/// Only the first call that succeeds installs the handlers; a later call
/// returns at once. Installing them again after a first signal had put back
/// the default action would make the second signal only ask again.
///
/// # Errors
///
/// If the kernel refuses a handler.
pub fn install() -> io::Result<()> {
    if INSTALLED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let installed = install_handlers();
    if installed.is_err() {
        INSTALLED.store(false, Ordering::Release);
    }
    installed
}

/// The handlers [`install`] puts in place.
fn install_handlers() -> io::Result<()> {
    // SAFETY: SIG_DFL is a valid action. An ignored SIGALRM, which a parent
    // can leave behind, would leave the stop without its limit.
    unsafe { libc::signal(libc::SIGALRM, libc::SIG_DFL) };
    for sig in [libc::SIGTERM, libc::SIGINT] {
        set_handler(sig, on_signal, libc::SA_RESTART)?;
    }
    Ok(())
}

/// Whether a signal asked the process to stop (see [`install`]).
#[must_use]
pub fn stop_requested() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// On SIGHUP, set `flag` instead of terminating; the event loop reads and
/// clears it, so several signals before it looks collapse into one. The
/// handler stays installed and restarts interrupted calls (`SA_RESTART`).
///
/// A caught signal, unlike an ignored or blocked one, goes back to its
/// default action across `execve`, so a child process the daemon starts
/// does not inherit a SIGHUP it cannot receive.
pub fn reload_on_hup(flag: &'static AtomicBool) -> io::Result<()> {
    HUP_FLAG.store(std::ptr::from_ref(flag).cast_mut(), Ordering::Release);
    set_handler(libc::SIGHUP, on_hup, libc::SA_RESTART)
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
        static HUP: AtomicBool = AtomicBool::new(false);
        install().unwrap();
        reload_on_hup(&HUP).unwrap();
        assert!(!stop_requested() && !KeepsTheDefault.should_stop());
        raise(libc::SIGHUP);
        assert!(!stop_requested() && HUP.swap(false, Ordering::Relaxed));
        raise(libc::SIGTERM);
        assert!(stop_requested() && !HUP.load(Ordering::Relaxed));
        // A loop's dispatcher stops on the signal unless it says otherwise.
        assert!(KeepsTheDefault.should_stop());
        // SAFETY: alarm(2) has no memory-safety precondition.
        let left = unsafe { libc::alarm(0) };
        assert!(
            (STOP_LIMIT_SECS - 1..=STOP_LIMIT_SECS).contains(&left),
            "{left}"
        );
        match what.as_str() {
            "stops" => {}
            "second" => raise(libc::SIGINT),
            // A later install (the sharded loop's, once XDP is open) must
            // not undo the first signal's reset to the default action.
            "installed again" => {
                install().unwrap();
                raise(libc::SIGINT);
            }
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
            ("installed again", Some(libc::SIGINT)),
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

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "raises a signal and starts a process")]
    fn sighup_sets_the_flag_stays_installed_and_is_not_inherited() {
        static FLAG: AtomicBool = AtomicBool::new(false);
        reload_on_hup(&FLAG).unwrap();
        for _ in 0..2 {
            // SAFETY: raise(2) delivers SIGHUP to this thread, whose handler
            // was just installed; without it the test process would die.
            assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
            assert!(FLAG.swap(false, Ordering::Relaxed));
        }
        // SAFETY: an all-zero sigaction is a valid out-parameter.
        let mut now: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: a null new action only queries SIGHUP's current one.
        let rc = unsafe { libc::sigaction(libc::SIGHUP, std::ptr::null(), &raw mut now) };
        assert_eq!(rc, 0);
        assert_eq!(
            now.sa_sigaction,
            on_hup as extern "C" fn(libc::c_int) as libc::sighandler_t
        );
        assert_eq!(now.sa_flags & libc::SA_RESETHAND, 0);
        assert_eq!(now.sa_flags & libc::SA_RESTART, libc::SA_RESTART);
        // A child starts with SIGHUP neither ignored, blocked nor caught.
        let out = std::process::Command::new("cat")
            .arg("/proc/self/status")
            .output()
            .expect("run cat");
        let status = String::from_utf8(out.stdout).unwrap();
        let hup_bit = 1u64 << (libc::SIGHUP - 1);
        for field in ["SigIgn:", "SigBlk:", "SigCgt:"] {
            let line = status
                .lines()
                .find(|l| l.starts_with(field))
                .unwrap_or_else(|| panic!("{field} in /proc/self/status"));
            let mask = u64::from_str_radix(line[field.len()..].trim(), 16).unwrap();
            assert_eq!(mask & hup_bit, 0, "child {line}");
        }
    }

    /// Keeps `Dispatch::should_stop` as the trait has it.
    struct KeepsTheDefault;

    impl Dispatch for KeepsTheDefault {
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
        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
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
