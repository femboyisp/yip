//! One writer per membership journal. The packet thread hands over a
//! snapshot and can close the session without waiting on storage.

use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use yip_membership::revocation::Revocations;

#[derive(Debug, Default)]
struct Pending {
    // Each snapshot includes all previous cutoffs. At most one waits
    // behind the snapshot currently being written.
    latest: Option<Arc<Revocations>>,
    stopping: bool,
}

#[derive(Debug)]
pub(super) struct JournalWriter {
    shared: Arc<(Mutex<Pending>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

impl JournalWriter {
    #[expect(
        clippy::expect_used,
        reason = "a poisoned journal queue means the writer thread already panicked"
    )]
    pub(super) fn spawn(
        retry: Duration,
        mut save: impl FnMut(&[u8]) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        let shared = Arc::new((Mutex::new(Pending::default()), Condvar::new()));
        let writer = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("yipd-revocations".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let (queue, wake) = &*writer;
                let mut failed = false;
                let mut pending = queue.lock().expect("journal queue");
                loop {
                    pending = wake
                        .wait_while(pending, |q| q.latest.is_none() && !q.stopping)
                        .expect("journal queue");
                    let Some(snapshot) = pending.latest.take() else {
                        return;
                    };
                    let final_attempt = pending.stopping;
                    drop(pending);
                    // No serialization, disk I/O or logging under the queue lock.
                    let result = save(&snapshot.journal());
                    if let Err(e) = &result {
                        if final_attempt {
                            eprintln!("yipd: final revocation journal save failed: {e}");
                            return;
                        }
                        if !failed {
                            eprintln!("yipd: cannot persist accepted revocations, retrying: {e}");
                        }
                    }
                    failed = result.is_err();
                    pending = queue.lock().expect("journal queue");
                    if failed {
                        // A newer snapshot supersedes a failed write. Throttle
                        // retries even when updates keep arriving, except at exit.
                        pending.latest.get_or_insert(snapshot);
                        (pending, _) = wake
                            .wait_timeout_while(pending, retry, |q| !q.stopping)
                            .expect("journal queue");
                    }
                }
            })?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }

    #[expect(
        clippy::expect_used,
        reason = "a poisoned journal queue means the writer thread already panicked"
    )]
    pub(super) fn queue(&self, set: &Arc<Revocations>) {
        let (queue, wake) = &*self.shared;
        queue.lock().expect("journal queue").latest = Some(Arc::clone(set));
        wake.notify_one();
    }
}

impl Drop for JournalWriter {
    #[expect(
        clippy::expect_used,
        reason = "a poisoned journal queue means the writer thread already panicked"
    )]
    fn drop(&mut self) {
        let (queue, wake) = &*self.shared;
        queue.lock().expect("journal queue").stopping = true;
        wake.notify_one();
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                eprintln!("yipd: revocation journal writer panicked");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn failed_writes_retry_without_another_notice() {
        let (tx, rx) = mpsc::channel();
        let mut first = true;
        let writer = JournalWriter::spawn(Duration::from_millis(10), move |bytes| {
            tx.send(bytes.to_vec()).unwrap();
            if std::mem::take(&mut first) {
                Err(io::Error::other("disk full"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        writer.queue(&Arc::default());
        let attempt = || rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(attempt(), attempt());
        drop(writer);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn shutdown_interrupts_backoff_and_bounds_retries_on_permanent_failure() {
        let (tx, rx) = mpsc::channel();
        let writer = JournalWriter::spawn(Duration::from_secs(60), move |_| {
            tx.send(()).unwrap();
            Err(io::Error::other("disk full"))
        })
        .unwrap();
        writer.queue(&Arc::default());
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let stop = thread::spawn(move || drop(writer));
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(10)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        stop.join().unwrap();
    }
}
