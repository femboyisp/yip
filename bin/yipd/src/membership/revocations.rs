//! Apply controller and peer notices through the same CA verification path.

use super::revocations_journal::JournalWriter;
use super::Membership;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use yip_membership::revocation::{Revocation, Revocations, MAX_REVOCATIONS};
use yip_membership::{Cert, GossipMsg};

#[derive(Debug, Default)]
pub(super) struct PeerRevocations {
    pub(super) set: Arc<Revocations>,
    pub(super) writer: Option<JournalWriter>,
    // A handshake may precede a gossip record. Remember the certificate
    // it actually admitted, including when a key is later re-enrolled.
    admitted: BTreeMap<[u8; 32], ([u8; 32], u64)>,
    evicted: BTreeSet<[u8; 32]>,
    recent: VecDeque<(Revocation, u8)>,
    next_push_ms: u64,
    cursor: usize,
}

impl PeerRevocations {
    pub(super) fn denies(&self, cert: &Cert) -> bool {
        self.set.denies_cert(cert)
    }
}

impl Membership {
    pub(crate) fn remember_admission(&mut self, cert: &Cert) {
        self.revocations.admitted.insert(
            cert.member_pubkey,
            (
                cert.member_sign_pubkey,
                cert.first_issued().unwrap_or(cert.not_before),
            ),
        );
        self.revocations.evicted.remove(&cert.member_pubkey);
    }

    pub(crate) fn forget_admission(&mut self, member: &[u8; 32]) {
        self.revocations.admitted.remove(member);
    }

    pub(super) fn admission_revoked(&self, member: &[u8; 32]) -> bool {
        self.revocations
            .admitted
            .get(member)
            .is_some_and(|(signing, issued)| self.revocations.set.denies(member, signing, *issued))
    }

    pub(crate) fn load_revocations(&mut self, cert: &Path) -> io::Result<()> {
        let mut path = cert.as_os_str().to_owned();
        path.push(".revocations");
        let path = PathBuf::from(path);
        let restored = match std::fs::File::open(&path) {
            Ok(file) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(io::Error::other)?
                    .as_secs();
                let bytes = Revocations::read_journal(file)?;
                Revocations::restore(&bytes, &self.ca_pubkeys, &self.network_id, now)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Revocations::default(),
            Err(e) => return Err(e),
        };
        let writer = JournalWriter::spawn(Duration::from_secs(5), move |bytes| {
            crate::peer_manager::write_private_journal(&path, bytes)
        })?;
        self.revocations.set = Arc::new(restored);
        self.revocations.writer = Some(writer);
        Ok(())
    }

    pub(crate) fn accept_revocations(
        &mut self,
        notices: impl IntoIterator<Item = Revocation>,
        now: u64,
    ) -> bool {
        let mut changed = false;
        for notice in notices.into_iter().take(MAX_REVOCATIONS) {
            if Arc::make_mut(&mut self.revocations.set).apply(
                notice.clone(),
                &self.ca_pubkeys,
                &self.network_id,
                now,
            ) != Ok(true)
            {
                continue;
            }
            changed = true;
            if self.revocations.recent.len() == MAX_REVOCATIONS {
                self.revocations.recent.pop_front();
            }
            self.revocations.recent.push_back((notice, 3));
        }
        if !changed {
            return false;
        }
        for (member, (signing, issued)) in &self.revocations.admitted {
            if self.revocations.set.denies(member, signing, *issued) {
                self.revocations.evicted.insert(*member);
            }
        }
        let revoked: Vec<_> = self
            .directory
            .iter()
            .filter(|(id, rec)| **id != self.own_node_id && self.revocations.denies(&rec.cert))
            .map(|(id, rec)| (*id, rec.cert.member_pubkey))
            .collect();
        for (node, key) in revoked {
            if !self.revocations.admitted.contains_key(&key) {
                self.revocations.evicted.insert(key);
            }
            self.evict(&node);
        }
        if let Some(writer) = &self.revocations.writer {
            writer.queue(&self.revocations.set);
        }
        true
    }

    pub(crate) fn take_revoked_peers(&mut self) -> BTreeSet<[u8; 32]> {
        std::mem::take(&mut self.revocations.evicted)
    }

    /// A short initial push reaches connected neighbours without waiting
    /// for the normal five-second digest. Advertise a bounded page on each
    /// later digest for neighbours that missed those pushes.
    pub(crate) fn push_revocations(&mut self, now_ms: u64, out: &mut Vec<GossipMsg>) {
        let state = &mut self.revocations;
        if !state.recent.is_empty() && now_ms >= state.next_push_ms {
            state.next_push_ms = now_ms.saturating_add(250);
            for _ in 0..state.recent.len().min(8) {
                let Some((notice, remaining)) = state.recent.pop_front() else {
                    break;
                };
                out.push(GossipMsg::Revocation(Box::new(notice.clone())));
                if remaining > 1 {
                    state.recent.push_back((notice, remaining - 1));
                }
            }
        } else if !out.is_empty() {
            let mut page = state.set.records().skip(state.cursor).peekable();
            for entry in page.by_ref().take(8) {
                out.push(GossipMsg::RevocationDigest {
                    member: entry.member,
                    signing: entry.signing,
                    cutoff: entry.cutoff,
                    valid_until: entry.grant.valid_until,
                });
                state.cursor += 1;
            }
            if page.peek().is_none() {
                state.cursor = 0;
            }
        }
    }
}
