//! Control socket peer credentials on FreeBSD (`LOCAL_PEERCRED`) and
//! OpenBSD (`getpeereid`, `getgrouplist`, `KERN_PROC_PID`). The rules they
//! apply, `cred_from_xucred` and `openbsd_groups`, live in `lib.rs` and are
//! tested on every platform; this file holds only the system calls.
//!
//! Only built on the BSDs, so the Linux mutation tests skip this file
//! (`.cargo/mutants.toml`); the BSD VM jobs run its tests.

#[cfg(any(target_os = "freebsd", target_os = "macos"))]
use crate::cred_from_xucred;
use crate::PeerCred;
#[cfg(target_os = "openbsd")]
use crate::{openbsd_groups, with_growing_buffer, LiveCred, PASSWD_BUF_MAX};

/// The credentials of a peer connected to a UNIX domain socket, from
/// `LOCAL_PEERCRED`: the effective uid and groups the peer had when it
/// connected (as Linux's `SO_PEERCRED`/`SO_PEERGROUPS`), at most
/// `XU_NGROUPS` (16) of them.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub fn get_unix_peer_cred(stream: &std::os::unix::net::UnixStream) -> std::io::Result<PeerCred> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `xucred` is integers and arrays of them: all-zero is valid.
    let mut xu: libc::xucred = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::xucred>();
    let mut len = libc::socklen_t::try_from(size).expect("size_of::<xucred>() fits socklen_t");
    // SAFETY: `xu` is a live, correctly sized buffer and `len` its size;
    // getsockopt writes at most `len` bytes into it.
    let res = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            std::ptr::from_mut(&mut xu).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if res != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if usize::try_from(len).ok() != Some(size) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "short xucred",
        ));
    }
    cred_from_xucred(
        xu.cr_version,
        libc::XUCRED_VERSION,
        xu.cr_uid,
        xu.cr_ngroups,
        &xu.cr_groups,
    )
}

/// The credentials of a peer connected to a UNIX domain socket, on OpenBSD:
/// `getpeereid` for the effective uid and gid it connected with, and as
/// supplementary groups those in both the group database for that user
/// (`getgrouplist`) and the peer process itself (`SO_PEERCRED` for its pid,
/// then `KERN_PROC_PID`), at most `KI_NGROUPS` (16) of them.
#[cfg(target_os = "openbsd")]
pub fn get_unix_peer_cred(stream: &std::os::unix::net::UnixStream) -> std::io::Result<PeerCred> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
    // SAFETY: both out-pointers are live locals.
    if unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let db = user_group_list(uid, gid);
    let proc = peer_pid(fd).and_then(kinfo_proc);
    let live = proc.as_ref().map(|k| LiveCred {
        uid: k.p_uid,
        gid: k.p_gid,
        groups: &k.p_groups[..usize::try_from(k.p_ngroups)
            .unwrap_or(0)
            .min(k.p_groups.len())],
    });
    Ok(PeerCred {
        uid,
        gid,
        groups: openbsd_groups(uid, gid, db.as_deref(), live),
    })
}

/// The pid of the peer on `fd` (`SO_PEERCRED`).
#[cfg(target_os = "openbsd")]
fn peer_pid(fd: std::os::unix::io::RawFd) -> Option<libc::pid_t> {
    // SAFETY: `sockpeercred` is integers: all-zero is valid.
    let mut pc: libc::sockpeercred = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockpeercred>()).ok()?;
    // SAFETY: `pc` is a live buffer of `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut pc).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    (rc == 0
        && usize::try_from(len).ok() == Some(std::mem::size_of::<libc::sockpeercred>())
        && pc.pid > 0)
        .then_some(pc.pid)
}

/// The process table entry of `pid`.
#[cfg(target_os = "openbsd")]
fn kinfo_proc(pid: libc::pid_t) -> Option<libc::kinfo_proc> {
    let size = std::mem::size_of::<libc::kinfo_proc>();
    let mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        pid,
        libc::c_int::try_from(size).ok()?,
        1,
    ];
    // SAFETY: `kinfo_proc` is integers and arrays: all-zero is valid.
    let mut kp: libc::kinfo_proc = unsafe { std::mem::zeroed() };
    let mut len = size;
    // SAFETY: `mib` names six levels; `kp` is a live buffer of `len` bytes.
    let rc = unsafe {
        libc::sysctl(
            mib.as_ptr(),
            6,
            std::ptr::from_mut(&mut kp).cast::<libc::c_void>(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == size && kp.p_pid == pid).then_some(kp)
}

/// The groups the group database gives user `uid` (with primary `gid`),
/// through `getpwuid_r` and `getgrouplist`; `None` if unknown.
#[cfg(target_os = "openbsd")]
fn user_group_list(uid: u32, gid: u32) -> Option<Vec<u32>> {
    let name = with_growing_buffer(1024, PASSWD_BUF_MAX, |buf| {
        // SAFETY: zeroed passwd is a valid out-parameter (pointers and ints).
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; buf's length is passed.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                std::ptr::addr_of_mut!(pwd),
                buf.as_mut_ptr(),
                buf.len(),
                std::ptr::addr_of_mut!(result),
            )
        };
        let name = (!result.is_null() && !pwd.pw_name.is_null()).then(|| {
            // SAFETY: a found entry's name is a NUL-terminated string in `buf`.
            unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }.to_owned()
        });
        (rc, name)
    })?;
    let mut room: libc::c_int = 32;
    for _ in 0..8 {
        let mut groups: Vec<libc::gid_t> = vec![0; usize::try_from(room).ok()?];
        let mut n = room;
        // SAFETY: `groups` holds `n` gids; getgrouplist writes at most that
        // many and sets `n` to the count (or what it needs).
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &raw mut n) };
        if rc == 0 {
            groups.truncate(usize::try_from(n).ok()?);
            return Some(groups);
        }
        room = room.checked_mul(4)?.max(n);
    }
    None
}

#[cfg(test)]
mod bsd_peer_tests {
    use super::*;
    use crate::get_current_uid;

    /// The calling process's effective gid and groups.
    fn own_groups() -> (u32, Vec<u32>) {
        // SAFETY: getegid has no preconditions.
        let gid = unsafe { libc::getegid() };
        let mut groups = vec![0 as libc::gid_t; 1024];
        // SAFETY: `groups` holds 1024 gids, the count passed.
        let n = unsafe { libc::getgroups(1024, groups.as_mut_ptr()) };
        groups.truncate(usize::try_from(n).unwrap());
        (gid, groups)
    }

    /// Both ends of a socket pair are this process: the peer's uid, gid
    /// and groups are ours, and no group we lack.
    #[test]
    fn a_peer_reports_this_processes_user_and_groups() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let cred = get_unix_peer_cred(&a).unwrap();
        assert_eq!(cred.uid, get_current_uid());
        let (gid, groups) = own_groups();
        assert_eq!(cred.gid, gid);
        for g in &cred.groups {
            assert!(groups.contains(g), "{g} not among {groups:?}");
        }
        #[cfg(target_os = "freebsd")]
        {
            // xucred carries every group (up to 16).
            let mut want: Vec<u32> = groups.iter().copied().filter(|g| *g != gid).collect();
            want.sort_unstable();
            want.dedup();
            // xucred may list the effective gid among the groups again.
            let mut got: Vec<u32> = cred.groups.iter().copied().filter(|g| *g != gid).collect();
            got.sort_unstable();
            got.dedup();
            if groups.len() <= 16 {
                assert_eq!(got, want);
            }
        }
    }

    /// A peer that has gone away still reports who connected, or an
    /// error: never someone else.
    #[test]
    fn a_closed_peer_reports_its_connector_or_nothing() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(b);
        if let Ok(c) = get_unix_peer_cred(&a) {
            assert_eq!(c.uid, get_current_uid());
        }
    }
}
