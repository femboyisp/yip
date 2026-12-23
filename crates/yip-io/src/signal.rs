//! Turning SIGTERM and SIGINT into a stop flag, so a daemon that holds
//! kernel state only its destructors undo (an XDP program attached over
//! netlink, #531) gets to run them on a normal stop.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

static STOP_FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

extern "C" fn on_term(_sig: libc::c_int) {
    let p = STOP_FLAG.load(Ordering::Acquire);
    if !p.is_null() {
        // SAFETY: `p` came from a `&'static AtomicBool` in `stop_on_term`, so
        // it is valid for the whole program; an atomic store is
        // async-signal-safe.
        unsafe { (*p).store(true, Ordering::Relaxed) };
    }
}

/// On SIGTERM or SIGINT, set `flag` instead of terminating. The handler is
/// one-shot (`SA_RESETHAND`): a second signal terminates the process as
/// usual, so a daemon that does not stop can still be killed.
pub fn stop_on_term(flag: &'static AtomicBool) -> io::Result<()> {
    STOP_FLAG.store(std::ptr::from_ref(flag).cast_mut(), Ordering::Release);
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: an all-zero sigaction is a valid starting value; the
        // handler and flags are set below.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = on_term as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // Disjoint flag bits: `+` is `|` here.
        sa.sa_flags = libc::SA_RESETHAND + libc::SA_RESTART;
        // SAFETY: `sa.sa_mask` is a live sigset_t owned by `sa`.
        unsafe { libc::sigemptyset(&raw mut sa.sa_mask) };
        // SAFETY: `sa` is a fully initialised sigaction; the old action is
        // not wanted (null). `on_term` only does an async-signal-safe store.
        let rc = unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Whether [`stop_on_term`] has installed its handler in this process.
pub fn stop_flag_installed() -> bool {
    !STOP_FLAG.load(Ordering::Acquire).is_null()
}

/// Terminates the process by SIGTERM's default action, after a stop flag
/// set by [`stop_on_term`] let cleanup run: the handler was one-shot, so
/// the default is back in place and the process ends as a SIGTERM would
/// have ended it.
pub fn terminate() -> ! {
    // SAFETY: restoring SIGTERM's default disposition (no handler runs).
    unsafe { libc::signal(libc::SIGTERM, libc::SIG_DFL) };
    // SAFETY: raise(2) sends SIGTERM to this thread; its default action
    // ends the process.
    unsafe { libc::raise(libc::SIGTERM) };
    std::process::exit(143)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "raises a signal")]
    fn first_sigterm_sets_the_flag() {
        static FLAG: AtomicBool = AtomicBool::new(false);
        stop_on_term(&FLAG).unwrap();
        assert!(stop_flag_installed());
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
}
