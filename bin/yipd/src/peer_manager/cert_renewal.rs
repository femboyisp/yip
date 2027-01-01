//! Online certificate renewal off the data-plane thread (#422).
//!
//! A renewal is a TCP round trip to the threshold CA plus a signing round,
//! so it runs on its own thread and hands its result back over a channel
//! that `PeerManager::tick` polls without blocking. Failures back off
//! (doubling, jittered) instead of retrying every tick check.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use yip_membership::Cert;

/// First retry after a failed renewal; each further failure doubles it.
pub(crate) const MIN_BACKOFF_MS: u64 = 5_000;
/// Longest wait between retries.
pub(crate) const MAX_BACKOFF_MS: u64 = 300_000;
/// Longest one renewal may take: connect, challenge and threshold signing.
pub const RENEWAL_TIMEOUT: Duration = Duration::from_secs(30);

/// What a renewal thread hands back: the new certificate, or why not.
pub(crate) type RenewalResult = Result<Cert, String>;

/// The state of online renewal for this node's certificate.
#[derive(Debug, Default)]
pub(crate) struct CertRenewal {
    in_flight: Option<Receiver<RenewalResult>>,
    failures: u32,
    next_attempt_ms: u64,
    /// Why the last attempt failed; cleared by a success.
    pub(crate) last_error: Option<String>,
    /// Renewals installed since the daemon started.
    pub(crate) renewals: u64,
    /// Why the last renewed certificate could not be saved, if it could not.
    pub(crate) last_save_error: Option<String>,
    /// The longest certificate lifetime this node has held since it
    /// started; each renewal asks for it. Deriving it from the current
    /// cert alone would let one short issue (a forged challenge limit, or a
    /// lowered `--max-ttl` raised again later) shorten every later one.
    pub(crate) lifetime_secs: u64,
    /// The save running on its own thread, if one is.
    saving: Option<Receiver<Result<(), String>>>,
    /// A renewed certificate waiting for the running save to finish.
    pending_save: Option<(PathBuf, Cert)>,
}

impl CertRenewal {
    /// Whether a renewal thread is running.
    pub(crate) fn in_progress(&self) -> bool {
        self.in_flight.is_some()
    }

    /// Whether an automatic attempt may start: none running, and any
    /// back-off since the last failure has passed.
    pub(crate) fn due(&self, now_ms: u64) -> bool {
        self.in_flight.is_none() && now_ms >= self.next_attempt_ms
    }

    /// Starts renewing `own_cert` with `ca` on a thread of its own.
    pub(crate) fn start(
        &mut self,
        ca: SocketAddr,
        signing_key: SigningKey,
        own_cert: Cert,
        ca_pubkeys: Vec<[u8; 32]>,
    ) -> Result<(), String> {
        if self.in_flight.is_some() {
            return Err("a renewal is already in progress".into());
        }
        let lifetime = own_cert.not_after.saturating_sub(own_cert.not_before);
        self.lifetime_secs = self.lifetime_secs.max(lifetime).max(1);
        let ttl_secs = self.lifetime_secs;
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("yipd-cert-renew".into())
            .spawn(move || {
                // Spawned from shard 0's thread, which may be pinned to a
                // busy-polling core.
                let _ = yip_io::unpin_current_thread();
                let _ = tx.send(renew(ca, &signing_key, own_cert, ttl_secs, &ca_pubkeys));
            })
            .map_err(|e| format!("cannot start the renewal thread: {e}"))?;
        self.in_flight = Some(rx);
        Ok(())
    }

    /// The running renewal's result, once there is one. Never blocks.
    pub(crate) fn poll(&mut self) -> Option<RenewalResult> {
        let rx = self.in_flight.as_ref()?;
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => {
                Err("the renewal thread stopped without a result".into())
            }
        };
        self.in_flight = None;
        Some(result)
    }

    /// Records an installed renewal: the back-off and last error reset.
    pub(crate) fn succeeded(&mut self) {
        self.failures = 0;
        self.next_attempt_ms = 0;
        self.last_error = None;
        self.renewals = self.renewals.saturating_add(1);
    }

    /// Records a failed attempt and schedules the next one; `jitter_permille`
    /// (0-200) shortens the wait so many nodes do not retry in step.
    /// Returns whether this error differs from the last one, so callers log
    /// each distinct failure once.
    pub(crate) fn failed(&mut self, now_ms: u64, error: String, jitter_permille: u64) -> bool {
        self.failures = self.failures.saturating_add(1);
        self.next_attempt_ms = now_ms.saturating_add(backoff_ms(self.failures, jitter_permille));
        let new = self.last_error.as_deref() != Some(error.as_str());
        self.last_error = Some(error);
        new
    }

    /// Makes `result` the finished renewal the next `poll` returns.
    #[cfg(test)]
    pub(crate) fn inject(&mut self, result: RenewalResult) {
        let (tx, rx) = mpsc::channel();
        tx.send(result).unwrap();
        self.in_flight = Some(rx);
    }

    /// Saves `cert` to `path` off the calling (data-plane) thread: two
    /// fsyncs can take a while. Saves run one at a time, in order; one
    /// queued behind a running save replaces any earlier one still waiting.
    pub(crate) fn queue_save(&mut self, path: PathBuf, cert: Cert) {
        self.last_save_error = None;
        self.pending_save = Some((path, cert));
        self.poll_save();
    }

    /// Collects a finished save and starts a waiting one. Never blocks.
    pub(crate) fn poll_save(&mut self) {
        if let Some(rx) = &self.saving {
            let result = match rx.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => {
                    Err("the save thread stopped without a result".into())
                }
            };
            self.saving = None;
            self.note_save(result);
        }
        let Some((path, cert)) = self.pending_save.take() else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("yipd-cert-save".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let result = save_cert(&path, &cert).map_err(|e| {
                    format!(
                        "cannot save the renewed certificate to {}: {e}",
                        path.display()
                    )
                });
                let _ = tx.send(result);
            });
        match spawned {
            Ok(_) => self.saving = Some(rx),
            Err(e) => self.note_save(Err(format!("cannot start the save thread: {e}"))),
        }
    }

    fn note_save(&mut self, result: Result<(), String>) {
        // One save per renewal: each failure is worth a line.
        if let Err(e) = &result {
            eprintln!("yipd: {e}; it is in use until the daemon restarts");
        }
        self.last_save_error = result.err();
    }

    /// Whether a save is running or waiting.
    pub(crate) fn save_in_progress(&self) -> bool {
        self.saving.is_some() || self.pending_save.is_some()
    }

    /// Waits until no save is running or waiting; panics after 10 s.
    #[cfg(test)]
    pub(crate) fn wait_for_save(&mut self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while self.save_in_progress() {
            assert!(
                std::time::Instant::now() < deadline,
                "the save never finished"
            );
            self.poll_save();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Milliseconds until the next automatic attempt may start.
    pub(crate) fn retry_in_ms(&self, now_ms: u64) -> u64 {
        self.next_attempt_ms.saturating_sub(now_ms)
    }
}

/// The wait after `failures` failed attempts in a row: 5 s, doubling to at
/// most 5 min, less up to 20% (`jitter_permille`, capped at 200).
pub(crate) fn backoff_ms(failures: u32, jitter_permille: u64) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    let base = MIN_BACKOFF_MS
        .saturating_mul(1u64 << doublings)
        .min(MAX_BACKOFF_MS);
    base - base * jitter_permille.min(200) / 1000
}

/// A warning when the CA issued a shorter certificate than asked for.
pub(crate) fn shortened_warning(lifetime_secs: u64, asked_secs: u64) -> Option<String> {
    (lifetime_secs < asked_secs).then(|| {
        format!(
            "the CA issued the certificate for {lifetime_secs} s, shorter than the \
             {asked_secs} s asked; later renewals keep asking for {asked_secs} s"
        )
    })
}

/// One renewal round trip, on the calling (renewal) thread.
fn renew(
    ca: SocketAddr,
    signing_key: &SigningKey,
    own_cert: Cert,
    ttl_secs: u64,
    ca_pubkeys: &[[u8; 32]],
) -> RenewalResult {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot build the renewal runtime: {e}"))?;
    // A renewal asks for what the current cert holds (keys, network, tags)
    // for `ttl_secs`, and proves it holds that cert's key.
    let mut request = yip_ca::enroll::CertRequest::renewal_of(&own_cert);
    request.ttl_secs = ttl_secs;
    rt.block_on(async {
        tokio::time::timeout(RENEWAL_TIMEOUT, async {
            let stream = crate::port::dial_async(&[ca])
                .await
                .map_err(|e| format!("connection error: {e}"))?;
            yip_ca::enroll::enroll_node_over(
                stream,
                signing_key,
                request,
                yip_ca::enroll::EnrollAuth::Renewal(own_cert),
                ca_pubkeys,
            )
            .await
        })
        .await
        .unwrap_or_else(|_| {
            Err(format!(
                "the CA did not answer within {} s",
                RENEWAL_TIMEOUT.as_secs()
            ))
        })
    })
}

/// Saves `cert` to `path` in the `cert=` file format (one line of hex),
/// replacing it atomically (see [`write_private_atomic`]).
pub(crate) fn save_cert(path: &Path, cert: &Cert) -> io::Result<()> {
    let mut encoded = Vec::new();
    cert.encode(&mut encoded);
    let mut line = String::with_capacity(encoded.len() * 2 + 1);
    for b in encoded {
        line.push_str(&format!("{b:02x}"));
    }
    line.push('\n');
    write_private_atomic(path, line.as_bytes())
}

/// Replaces `path` with `contents` atomically: a temporary file beside it,
/// written, synced and renamed over it, so a crash leaves the old contents
/// or the new, never a torn file. Mode 0600 on Unix.
///
/// A symlinked `path` is written through to the file it names, but on Unix
/// only through links the operator made (see [`resolve_destination`]):
/// every symlink met while resolving the path, the file's own and any
/// directory's, is checked. Otherwise the save fails with an error naming
/// the path and nothing is written, so someone who can write to a shared
/// state directory cannot plant `<state> -> /etc/shadow` and have a root
/// yipd overwrite the target. On Windows any link is followed, as before.
pub(crate) fn write_private_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_private_atomic_dated(path, contents, None)
}

/// [`write_private_atomic`], with the new file's modification time set to
/// `modified` (if given) before it takes the old one's place.
pub(crate) fn write_private_atomic_dated(
    path: &Path,
    contents: &[u8],
    modified: Option<std::time::SystemTime>,
) -> io::Result<()> {
    // Renaming over a symlink would replace the link, leaving its target
    // with the old contents, so the path is resolved first: on Unix once,
    // checking each link on the way, and the result is what is written.
    #[cfg(unix)]
    let resolved = resolve_destination(path)?;
    #[cfg(not(unix))]
    let resolved = std::fs::canonicalize(path).or_else(|_| std::path::absolute(path))?;
    let path = resolved.as_path();
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a file path"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".renew.{}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);

    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        // A fresh file: a stale one left by a crash, or anything planted
        // under the name, is removed first and never followed.
        let _ = std::fs::remove_file(&tmp);
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(contents)?;
        if let Some(t) = modified {
            file.set_modified(t)?;
        }
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return written;
    }
    // Make the rename itself durable. Best effort: not every platform lets
    // a directory be opened and synced (and a bare file name has an empty
    // parent, which fails to open).
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// The most links followed while resolving a save's path, like the
/// kernel's own limit on a path walk.
#[cfg(unix)]
const MAX_LINK_HOPS: usize = 40;

/// Resolves a save's `path` to the physical file it names, refusing a
/// path that leads through a symlink the operator may not have made. The
/// path is walked one component at a time, the way the kernel resolves it
/// (a `..` after a link climbs from the link's target), and every symlink
/// met, the file's own or a directory's, including those inside a link's
/// target, must pass [`link_may_be_followed`] for its owner and for the
/// owner and mode of the directory holding it. The first component that
/// is not there (a file not saved yet) ends the walk: it and the rest are
/// appended as given, refused if the rest holds a `..`. Any other error
/// reading a component is returned. The save writes the path returned, so the path is
/// resolved only once: a link planted at the file's name afterwards is
/// replaced by the rename, never followed.
///
/// Limits, on purpose:
/// - Only the directory holding each link is checked, not its ancestors,
///   and POSIX ACLs are not read: a directory's mode bits are taken as
///   who can change it.
/// - The directories of the returned path are not held open, so whoever
///   can write to one of their parents could still swap one before the
///   write; that is the ancestor check left out above.
/// - Under a root yipd, a link into a single-user Nix store (owned by an
///   ordinary user) is refused: that user can change the link.
#[cfg(unix)]
fn resolve_destination(path: &Path) -> io::Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let euid = yip_io::get_current_uid();
    // Components still to resolve, the next one last.
    let mut todo: Vec<std::ffi::OsString> = Vec::new();
    let push = |todo: &mut Vec<std::ffi::OsString>, p: &Path| {
        todo.extend(p.components().rev().map(|c| c.as_os_str().to_owned()));
    };
    push(&mut todo, &std::path::absolute(path)?);
    // The directory reached so far: real, no links left in it.
    let mut resolved = PathBuf::from("/");
    let mut hops_left = MAX_LINK_HOPS;
    while let Some(part) = todo.pop() {
        match Path::new(&part).components().next() {
            Some(Component::RootDir) => resolved = PathBuf::from("/"),
            Some(Component::ParentDir) => {
                resolved.pop();
            }
            Some(Component::Normal(name)) => {
                let next = resolved.join(name);
                let meta = match std::fs::symlink_metadata(&next) {
                    Ok(meta) => meta,
                    // Not there (yet): nothing further to follow, but a
                    // `..` below it could not be resolved, so it is refused.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        let climbs = todo.iter().any(|p| {
                            Path::new(p).components().next() == Some(Component::ParentDir)
                        });
                        if climbs {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "{}: `..` below {}, which does not exist",
                                    path.display(),
                                    next.display()
                                ),
                            ));
                        }
                        let mut rest = next;
                        rest.extend(todo.iter().rev());
                        return Ok(rest);
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!("{}: cannot read {}: {e}", path.display(), next.display()),
                        ))
                    }
                };
                if !meta.file_type().is_symlink() {
                    resolved = next;
                    continue;
                }
                hops_left = hops_left.checked_sub(1).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "{}: more than {MAX_LINK_HOPS} symlinks to follow",
                            path.display()
                        ),
                    )
                })?;
                let refuse = |why: String| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{}: refusing to write through the symlink {} ({why}); make it a \
                             plain file, or have yipd's user or root own the link and its \
                             directory, writable by no one else",
                            path.display(),
                            next.display(),
                        ),
                    )
                };
                let dir = std::fs::symlink_metadata(&resolved)
                    .map_err(|e| refuse(format!("cannot read {}: {e}", resolved.display())))?;
                if !link_may_be_followed(meta.uid(), dir.uid(), dir.mode(), euid) {
                    return Err(refuse(format!(
                        "owned by uid {}, in {} owned by uid {} with mode {:o}",
                        meta.uid(),
                        resolved.display(),
                        dir.uid(),
                        dir.mode() & 0o7777,
                    )));
                }
                let target = std::fs::read_link(&next).map_err(|e| refuse(e.to_string()))?;
                // Resolved from the link's directory; an absolute target
                // starts again from `/`.
                push(&mut todo, &target);
            }
            // `.` (only ever leading a link's target) changes nothing.
            _ => {}
        }
    }
    Ok(resolved)
}

/// Whether a save may follow a symlink owned by `link_uid`, in a directory
/// owned by `dir_uid` with mode `dir_mode`, when yipd runs as `euid`. Like
/// `fs.protected_symlinks` and sshd's StrictModes, both the link and its
/// directory must belong to yipd's euid or root, so nobody else made the
/// link or can swap it; and the directory must not be writable by group
/// or others, unless it is sticky: then only the link's owner, the
/// directory's owner or root can replace the link, all of them trusted.
#[cfg(unix)]
fn link_may_be_followed(link_uid: u32, dir_uid: u32, dir_mode: u32, euid: u32) -> bool {
    const GROUP_OR_OTHER_WRITE: u32 = 0o022;
    const STICKY: u32 = 0o1000;
    let trusted = |uid: u32| uid == euid || uid == 0;
    let only_owner_writes = dir_mode & GROUP_OR_OTHER_WRITE == 0;
    let sticky = dir_mode & STICKY != 0;
    trusted(link_uid) && trusted(dir_uid) && (only_owner_writes || sticky)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_from_5_s_to_5_min() {
        assert_eq!(backoff_ms(1, 0), 5_000);
        assert_eq!(backoff_ms(2, 0), 10_000);
        assert_eq!(backoff_ms(3, 0), 20_000);
        assert_eq!(backoff_ms(7, 0), 300_000);
        assert_eq!(backoff_ms(u32::MAX, 0), 300_000);
        // A count of 0 waits the minimum.
        assert_eq!(backoff_ms(0, 0), 5_000);
    }

    #[test]
    fn jitter_shortens_the_wait_by_at_most_a_fifth() {
        assert_eq!(backoff_ms(1, 200), 4_000);
        assert_eq!(backoff_ms(1, 1_000), 4_000);
        assert_eq!(backoff_ms(7, 100), 270_000);
    }

    #[test]
    fn a_failure_schedules_the_next_attempt_and_logs_each_error_once() {
        let mut r = CertRenewal::default();
        assert!(r.due(0));
        assert!(r.failed(1_000, "refused".into(), 0));
        assert!(!r.due(5_999));
        assert!(r.due(6_000));
        assert_eq!(r.retry_in_ms(1_000), 5_000);
        assert!(!r.failed(6_000, "refused".into(), 0), "same error: not new");
        assert!(r.due(16_000) && !r.due(15_999), "second failure waits 10 s");
        assert!(
            r.failed(16_000, "timeout".into(), 0),
            "a different error is new"
        );

        r.succeeded();
        assert!(r.due(0));
        assert_eq!(r.last_error, None);
        assert_eq!(r.renewals, 1);
        r.failed(0, "again".into(), 0);
        assert!(r.due(5_000), "back-off restarts at 5 s after a success");
    }

    #[test]
    fn a_thread_that_dies_without_a_result_is_a_failure() {
        let (tx, rx) = mpsc::channel::<RenewalResult>();
        let mut r = CertRenewal {
            in_flight: Some(rx),
            ..CertRenewal::default()
        };
        assert!(r.in_progress() && !r.due(0));
        assert!(r.poll().is_none(), "still running");
        drop(tx);
        assert!(r.poll().unwrap().unwrap_err().contains("without a result"));
        assert!(!r.in_progress());
    }

    /// A fresh directory with mode 0700.
    pub(crate) fn private_dir(path: &Path) {
        let _ = std::fs::remove_dir_all(path);
        std::fs::create_dir(path).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
    }

    #[test]
    fn a_shorter_issue_is_warned_about() {
        assert_eq!(shortened_warning(3_600, 3_600), None);
        assert_eq!(shortened_warning(7_200, 3_600), None);
        assert!(shortened_warning(3_599, 3_600).unwrap().contains("3599 s"));
    }

    fn test_cert(not_after: u64) -> Cert {
        Cert {
            version: 1,
            member_pubkey: [1; 32],
            member_sign_pubkey: [2; 32],
            network_id: [3; 16],
            not_before: 100,
            not_after,
            tags: vec![(2, vec![10, 0, 0, 1, 24])],
            ca_sig: [4; 64],
        }
    }

    fn read_back(path: &Path) -> Cert {
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.ends_with('\n'));
        let hex = text.trim();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        Cert::decode(&bytes).unwrap()
    }

    #[test]
    fn a_saved_cert_replaces_the_file_and_reads_back() {
        let dir = std::env::temp_dir().join(format!("yipd-save-cert-{}", std::process::id()));
        private_dir(&dir);
        let path = dir.join("node.cert");
        std::fs::write(&path, "old\n").unwrap();

        save_cert(&path, &test_cert(200)).unwrap();
        assert_eq!(read_back(&path), test_cert(200));
        save_cert(&path, &test_cert(300)).unwrap();
        assert_eq!(read_back(&path), test_cert(300));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("node.cert")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_save_that_cannot_write_fails() {
        let missing = std::env::temp_dir()
            .join(format!("yipd-save-fail-{}", std::process::id()))
            .join("no-such-dir")
            .join("node.cert");
        assert!(save_cert(&missing, &test_cert(200)).is_err());
        assert!(save_cert(Path::new("/"), &test_cert(200)).is_err());
    }

    /// A symlinked `cert=` is written through, not replaced, and a stale
    /// or planted temporary file is not followed.
    #[cfg(unix)]
    #[test]
    fn a_save_writes_through_a_symlink() {
        let dir = std::env::temp_dir().join(format!("yipd-save-link-{}", std::process::id()));
        private_dir(&dir);
        private_dir(&dir.join("real"));
        let target = dir.join("real").join("node.cert");
        std::fs::write(&target, "old\n").unwrap();
        let link = dir.join("node.cert");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // Something planted where the temporary file goes.
        let decoy = dir.join("decoy");
        std::fs::write(&decoy, "keep\n").unwrap();
        let tmp = dir
            .join("real")
            .join(format!(".node.cert.renew.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&decoy, &tmp).unwrap();

        save_cert(&link, &test_cert(200)).unwrap();
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(read_back(&target), test_cert(200));
        assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "keep\n");
        assert!(!tmp.exists() && std::fs::symlink_metadata(&tmp).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A link is followed only when yipd or root owns it and its directory,
    /// and nobody else can swap it: each case turns on one owner or one bit.
    #[cfg(unix)]
    #[test]
    fn only_an_operators_link_may_be_followed() {
        let (me, other) = (1000, 1001);
        // Link and directory owned by yipd's euid or root, private dir.
        assert!(link_may_be_followed(me, me, 0o700, me));
        assert!(link_may_be_followed(me, 0, 0o755, me));
        assert!(link_may_be_followed(0, me, 0o700, me));
        assert!(link_may_be_followed(0, 0, 0o755, me));
        assert!(link_may_be_followed(0, 0, 0o700, 0));
        // Another user's link.
        assert!(!link_may_be_followed(other, other, 0o700, me));
        assert!(!link_may_be_followed(other, me, 0o700, me));
        assert!(!link_may_be_followed(other, 0, 0o755, me));
        // A link in another user's directory: its owner could swap it.
        assert!(!link_may_be_followed(0, other, 0o755, me));
        assert!(!link_may_be_followed(me, other, 0o700, me));
        // Group or others can write the directory: refused.
        assert!(!link_may_be_followed(me, me, 0o720, me));
        assert!(!link_may_be_followed(me, me, 0o702, me));
        assert!(!link_may_be_followed(me, me, 0o777, me));
        assert!(!link_may_be_followed(0, 0, 0o775, me));
        // Sticky (like /tmp): only trusted users can replace the link.
        assert!(link_may_be_followed(me, 0, 0o1777, me));
        assert!(link_may_be_followed(0, 0, 0o1777, me));
        assert!(link_may_be_followed(0, me, 0o1777, me));
        assert!(!link_may_be_followed(me, other, 0o1777, me));
        assert!(!link_may_be_followed(0, other, 0o1777, me));
        assert!(!link_may_be_followed(other, 0, 0o1777, me));
        // Sticky alone does not make another user's link trusted.
        assert!(!link_may_be_followed(other, other, 0o1700, me));
    }

    /// A symlink in a directory others can write (`<state> -> /etc/shadow`
    /// planted in a shared state directory) is refused, naming the path,
    /// and its target is left as it was.
    #[cfg(unix)]
    #[test]
    fn a_save_refuses_a_link_others_could_have_planted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yipd-save-planted-{}", std::process::id()));
        private_dir(&dir);
        private_dir(&dir.join("real"));
        let target = dir.join("real").join("shadow");
        std::fs::write(&target, "old\n").unwrap();
        for mode in [0o770, 0o707, 0o777] {
            let shared = dir.join(format!("shared-{mode:o}"));
            std::fs::create_dir(&shared).unwrap();
            std::fs::set_permissions(&shared, PermissionsExt::from_mode(mode)).unwrap();
            let link = shared.join("node.cert");
            std::os::unix::fs::symlink(&target, &link).unwrap();

            let err = save_cert(&link, &test_cert(200)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
            assert!(
                err.to_string().contains(&link.display().to_string()),
                "{err}"
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "old\n");
            assert!(std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink());
            let names: Vec<_> = std::fs::read_dir(&shared)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names, vec![std::ffi::OsString::from("node.cert")]);
        }
        let names: Vec<_> = std::fs::read_dir(dir.join("real"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            vec![std::ffi::OsString::from("shadow")],
            "no temp file"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every link in a chain is checked: the operator's own link does not
    /// vouch for one it leads to in a shared directory.
    #[cfg(unix)]
    #[test]
    fn a_save_checks_each_link_in_a_chain() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yipd-save-chain-{}", std::process::id()));
        private_dir(&dir);
        private_dir(&dir.join("real"));
        let target = dir.join("real").join("shadow");
        std::fs::write(&target, "old\n").unwrap();
        let shared = dir.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, PermissionsExt::from_mode(0o777)).unwrap();
        std::os::unix::fs::symlink(&target, shared.join("hop")).unwrap();
        let link = dir.join("node.cert");
        // Relative, so it resolves against the link's own directory.
        std::os::unix::fs::symlink("shared/hop", &link).unwrap();

        // An absolute target leads to the same link.
        let absolute = dir.join("abs.cert");
        std::os::unix::fs::symlink(shared.join("hop"), &absolute).unwrap();

        for start in [&link, &absolute] {
            let err = save_cert(start, &test_cert(200)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("shared/hop"), "{err}");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "old\n");
        }

        // The same chain through private directories is written through.
        std::fs::set_permissions(&shared, PermissionsExt::from_mode(0o700)).unwrap();
        save_cert(&link, &test_cert(200)).unwrap();
        assert_eq!(read_back(&target), test_cert(200));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A directory link is checked like a file's: `shared/sub -> <elsewhere>`
    /// planted in a group-writable directory is refused for
    /// `shared/sub/node.cert`, and the file it leads to is untouched.
    #[cfg(unix)]
    #[test]
    fn a_save_refuses_a_planted_directory_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yipd-save-dirlink-{}", std::process::id()));
        private_dir(&dir);
        private_dir(&dir.join("elsewhere"));
        let target = dir.join("elsewhere").join("node.cert");
        std::fs::write(&target, "old\n").unwrap();
        let shared = dir.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, PermissionsExt::from_mode(0o770)).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), shared.join("sub")).unwrap();

        let err = save_cert(&shared.join("sub").join("node.cert"), &test_cert(200)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            err.to_string()
                .contains(&shared.join("sub").display().to_string()),
            "{err}"
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "old\n");
        let names: Vec<_> = std::fs::read_dir(dir.join("elsewhere"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("node.cert")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The operator's own directory link, in a private directory, is
    /// followed; a `..` after it climbs from the link's target, as the
    /// kernel resolves it, so a link found up there is checked too.
    #[cfg(unix)]
    #[test]
    fn a_save_follows_an_operators_directory_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yipd-save-oplink-{}", std::process::id()));
        private_dir(&dir);
        private_dir(&dir.join("real"));
        private_dir(&dir.join("real").join("sub"));
        std::os::unix::fs::symlink("real/sub", dir.join("certs")).unwrap();

        let path = dir.join("certs").join("node.cert");
        save_cert(&path, &test_cert(200)).unwrap();
        assert_eq!(read_back(&dir.join("real/sub/node.cert")), test_cert(200));

        // `certs/../node.cert` is `real/node.cert`, here a link in a
        // directory others can write: refused, never written through.
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "old\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("real/node.cert")).unwrap();
        std::fs::set_permissions(dir.join("real"), PermissionsExt::from_mode(0o770)).unwrap();
        let up = dir.join("certs").join("..").join("node.cert");
        let err = save_cert(&up, &test_cert(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("real/node.cert"), "{err}");
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "old\n");

        // Made private again, the same path is written through.
        std::fs::set_permissions(dir.join("real"), PermissionsExt::from_mode(0o700)).unwrap();
        save_cert(&up, &test_cert(300)).unwrap();
        assert_eq!(read_back(&elsewhere), test_cert(300));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Up to 40 links are followed, as by the kernel; the 41st is refused.
    #[cfg(unix)]
    #[test]
    fn a_save_follows_at_most_40_links() {
        let dir = std::env::temp_dir().join(format!("yipd-save-hops-{}", std::process::id()));
        private_dir(&dir);
        let target = dir.join("node.cert");
        std::fs::write(&target, "old\n").unwrap();
        // l1 -> node.cert, l2 -> l1, ..., l41 -> l40.
        let mut prev = target.clone();
        for i in 1..=41 {
            let link = dir.join(format!("l{i}"));
            std::os::unix::fs::symlink(&prev, &link).unwrap();
            prev = link;
        }
        save_cert(&dir.join("l40"), &test_cert(200)).unwrap();
        assert_eq!(read_back(&target), test_cert(200));
        let err = save_cert(&dir.join("l41"), &test_cert(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("more than 40 symlinks"), "{err}");
        assert_eq!(read_back(&target), test_cert(200));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The path a save writes is resolved once, here: through an
    /// operator's links it is the physical file, as `canonicalize` gives;
    /// a file not there yet is its resolved directory plus the name, and
    /// below a missing directory the rest is kept as given.
    #[cfg(unix)]
    #[test]
    fn the_destination_is_resolved_to_the_physical_path() {
        let dir = std::env::temp_dir().join(format!("yipd-save-resolve-{}", std::process::id()));
        private_dir(&dir);
        private_dir(&dir.join("real"));
        std::os::unix::fs::symlink("real", dir.join("certs")).unwrap();
        std::fs::write(dir.join("real/node.cert"), "old\n").unwrap();
        std::os::unix::fs::symlink("certs/node.cert", dir.join("link.cert")).unwrap();
        let real = std::fs::canonicalize(dir.join("real")).unwrap();

        for existing in [dir.join("certs/node.cert"), dir.join("link.cert")] {
            assert_eq!(
                resolve_destination(&existing).unwrap(),
                std::fs::canonicalize(&existing).unwrap()
            );
        }
        assert_eq!(
            resolve_destination(&dir.join("certs/new.cert")).unwrap(),
            real.join("new.cert")
        );
        assert_eq!(
            resolve_destination(&dir.join("certs/missing/x/new.cert")).unwrap(),
            real.join("missing/x/new.cert")
        );
        // A plain path with no links is itself.
        assert_eq!(
            resolve_destination(&real.join("node.cert")).unwrap(),
            real.join("node.cert")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An operator's dangling link is written through: it stays a link and
    /// the file it names is created. A dangling link planted where others
    /// can write is still refused, and nothing is created.
    #[cfg(unix)]
    #[test]
    fn a_save_writes_through_an_operators_dangling_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yipd-save-dangling-{}", std::process::id()));
        private_dir(&dir);
        private_dir(&dir.join("real"));
        let target = dir.join("real").join("node.cert");
        let link = dir.join("node.cert");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        save_cert(&link, &test_cert(200)).unwrap();
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(read_back(&target), test_cert(200));

        let shared = dir.join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, PermissionsExt::from_mode(0o770)).unwrap();
        let planted_target = dir.join("real").join("planted");
        let planted = shared.join("node.cert");
        std::os::unix::fs::symlink(&planted_target, &planted).unwrap();
        let err = save_cert(&planted, &test_cert(300)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(std::fs::symlink_metadata(&planted_target).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A `..` below a missing directory cannot be resolved, so it is
    /// refused; a path through a plain file fails rather than counting as
    /// missing.
    #[cfg(unix)]
    #[test]
    fn a_save_refuses_what_it_cannot_resolve() {
        let dir = std::env::temp_dir().join(format!("yipd-save-unres-{}", std::process::id()));
        private_dir(&dir);
        let up = dir.join("missing").join("..").join("node.cert");
        let err = resolve_destination(&up).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains(&up.display().to_string()), "{err}");
        assert!(save_cert(&up, &test_cert(200)).is_err());
        assert!(std::fs::symlink_metadata(dir.join("node.cert")).is_err());

        std::fs::write(dir.join("file"), "x").unwrap();
        let through = dir.join("file").join("node.cert");
        let err = resolve_destination(&through).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            err.to_string().contains(&through.display().to_string()),
            "{err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A link loop is refused rather than walked for ever.
    #[cfg(unix)]
    #[test]
    fn a_save_refuses_a_link_loop() {
        let dir = std::env::temp_dir().join(format!("yipd-save-loop-{}", std::process::id()));
        private_dir(&dir);
        std::os::unix::fs::symlink(dir.join("b"), dir.join("a")).unwrap();
        std::os::unix::fs::symlink(dir.join("a"), dir.join("b")).unwrap();
        let err = save_cert(&dir.join("a"), &test_cert(200)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("more than 40 symlinks"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// In a sticky directory (like `/tmp`) yipd's own link is still
    /// written through: only its owner or root could replace it.
    #[cfg(unix)]
    #[test]
    fn a_save_writes_through_its_own_link_in_a_sticky_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yipd-save-sticky-{}", std::process::id()));
        private_dir(&dir);
        private_dir(&dir.join("real"));
        let target = dir.join("real").join("node.cert");
        std::fs::write(&target, "old\n").unwrap();
        let sticky = dir.join("sticky");
        std::fs::create_dir(&sticky).unwrap();
        std::fs::set_permissions(&sticky, PermissionsExt::from_mode(0o1777)).unwrap();
        let link = sticky.join("node.cert");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        save_cert(&link, &test_cert(200)).unwrap();
        assert_eq!(read_back(&target), test_cert(200));
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Each renewal asks for the longest lifetime the node has held, so one
    /// short issue does not shorten every later one.
    #[test]
    fn renewals_ask_for_the_longest_lifetime_held() {
        let ca: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut r = CertRenewal::default();
        r.start(ca, key.clone(), test_cert(100 + 3_600), vec![])
            .unwrap();
        assert_eq!(r.lifetime_secs, 3_600);
        while r.poll().is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
        r.start(ca, key, test_cert(100 + 60), vec![]).unwrap();
        assert_eq!(r.lifetime_secs, 3_600, "a short cert does not lower it");
    }

    /// Saves run off the calling thread, one at a time; the last queued
    /// certificate is the one left on disk, and a failure is reported.
    #[test]
    fn saves_run_in_order_off_the_calling_thread() {
        let dir = std::env::temp_dir().join(format!("yipd-save-queue-{}", std::process::id()));
        private_dir(&dir);
        let path = dir.join("node.cert");
        let mut r = CertRenewal::default();
        r.queue_save(path.clone(), test_cert(200));
        assert!(r.save_in_progress());
        r.queue_save(path.clone(), test_cert(300));
        r.queue_save(path.clone(), test_cert(400));
        r.wait_for_save();
        assert!(!r.save_in_progress());
        assert_eq!(read_back(&path), test_cert(400));
        assert_eq!(r.last_save_error, None);

        std::fs::remove_dir_all(&dir).unwrap();
        r.queue_save(path.clone(), test_cert(500));
        r.wait_for_save();
        assert!(r
            .last_save_error
            .as_deref()
            .unwrap()
            .contains("cannot save"));
        // A later save clears the stale error immediately when queued.
        private_dir(&dir);
        r.queue_save(path.clone(), test_cert(600));
        assert_eq!(r.last_save_error, None);
        r.wait_for_save();
        assert_eq!(r.last_save_error, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
