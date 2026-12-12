//! Online certificate renewal off the data-plane thread (#422).
//!
//! A renewal is a TCP round trip to the threshold CA plus a signing round,
//! so it runs on its own thread and hands its result back over a channel
//! that `PeerManager::tick` polls without blocking. Failures back off
//! (doubling, jittered) instead of retrying every tick check.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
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
    ) -> Result<(), String> {
        if self.in_flight.is_some() {
            return Err("a renewal is already in progress".into());
        }
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("yipd-cert-renew".into())
            .spawn(move || {
                let _ = tx.send(renew(ca, &signing_key, own_cert));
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

/// One renewal round trip, on the calling (renewal) thread.
fn renew(ca: SocketAddr, signing_key: &SigningKey, own_cert: Cert) -> RenewalResult {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot build the renewal runtime: {e}"))?;
    // A renewal asks for exactly what the current cert holds (keys,
    // network, tags, lifetime) and proves it holds that cert's key.
    let request = yip_ca::enroll::CertRequest::renewal_of(&own_cert);
    rt.block_on(async {
        tokio::time::timeout(
            RENEWAL_TIMEOUT,
            yip_ca::enroll::enroll_node(
                ca,
                signing_key,
                request,
                yip_ca::enroll::EnrollAuth::Renewal(own_cert),
            ),
        )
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
/// replacing it atomically: a temporary file beside it, written, synced
/// and renamed over it, so a crash leaves the old certificate or the new
/// one, never a torn file. Mode 0600 on Unix.
pub(crate) fn save_cert(path: &Path, cert: &Cert) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a file path"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".renew.tmp");
    let tmp = path.with_file_name(tmp_name);

    let mut encoded = Vec::new();
    cert.encode(&mut encoded);
    let mut line = String::with_capacity(encoded.len() * 2 + 1);
    for b in encoded {
        line.push_str(&format!("{b:02x}"));
    }
    line.push('\n');

    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(line.as_bytes())?;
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
        std::fs::create_dir_all(&dir).unwrap();
        // Another test may hold a strict umask while this runs (control socket
        // binds use `yip_io::with_umask`); give the directory its mode outright.
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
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
}
