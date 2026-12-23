//! Turning signals into flags a daemon's event loop reads.
//!
//! SIGTERM and SIGINT become a stop flag, so a daemon that holds kernel
//! state only its destructors undo (an XDP program attached over netlink,
//! #531) gets to run them on a normal stop. SIGHUP becomes a reload flag
//! (#567), so `kill -HUP` asks for a config reload instead of terminating.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

static STOP_FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());
static HUP_FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

extern "C" fn on_term(_sig: libc::c_int) {
    let p = STOP_FLAG.load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: `p` came from a `&'static AtomicBool` in `stop_on_term`, so
        // it is valid for the whole program; an atomic store is
        // async-signal-safe.
        unsafe { (*p).store(true, Ordering::Relaxed) };
    }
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
fn install(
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
    // wanted (null). Every handler here only does an async-signal-safe
    // atomic store.
    let rc = unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// On SIGTERM or SIGINT, set `flag` instead of terminating. The handler is
/// one-shot (`SA_RESETHAND`): a second signal terminates the process as
/// usual, so a daemon that does not stop can still be killed.
pub fn stop_on_term(flag: &'static AtomicBool) -> io::Result<()> {
    STOP_FLAG.store(std::ptr::from_ref(flag).cast_mut(), Ordering::Release);
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // Disjoint flag bits: `+` is `|` here.
        install(sig, on_term, libc::SA_RESETHAND + libc::SA_RESTART)?;
    }
    Ok(())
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
    install(libc::SIGHUP, on_hup, libc::SA_RESTART)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "raises a signal")]
    fn first_sigterm_sets_the_flag() {
        static FLAG: AtomicBool = AtomicBool::new(false);
        stop_on_term(&FLAG).unwrap();
        // Both handlers are ours, one-shot, and restart interrupted calls.
        for sig in [libc::SIGTERM, libc::SIGINT] {
            // SAFETY: an all-zero sigaction is a valid out-parameter.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: a null new action only queries `sig`'s current one.
            let rc = unsafe { libc::sigaction(sig, std::ptr::null(), &raw mut old) };
            assert_eq!(rc, 0);
            assert_eq!(
                old.sa_sigaction,
                on_term as extern "C" fn(libc::c_int) as libc::sighandler_t
            );
            let want = libc::SA_RESETHAND | libc::SA_RESTART;
            assert_eq!(old.sa_flags & want, want, "signal {sig}");
        }
        // SAFETY: raise(2) delivers SIGTERM to this thread, whose handler
        // was just installed.
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        assert!(FLAG.load(Ordering::Relaxed));
        // One-shot: the first SIGTERM put the default action back.
        // SAFETY: an all-zero sigaction is a valid out-parameter.
        let mut now: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: a null new action only queries SIGTERM's current one.
        let rc = unsafe { libc::sigaction(libc::SIGTERM, std::ptr::null(), &raw mut now) };
        assert_eq!(rc, 0);
        assert_eq!(now.sa_sigaction, libc::SIG_DFL);
        // Restore the default for the rest of the test process (the handler
        // reset itself to the default already; SIGINT still has it).
        // SAFETY: resetting SIGINT to its default disposition.
        unsafe { libc::signal(libc::SIGINT, libc::SIG_DFL) };
    }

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
}
