//! Checks that each network map frame came from the controller (#464).
//!
//! `yip-ctrl` signs every frame of a node's sync stream over
//! [`netmap_signing_bytes`]: the mesh, this node, the nonce of the request
//! that opened the stream, the frame's place in it (`seq`) and the revision
//! it was built on (`base_rev`). A node that pinned the controller's key
//! (at enrolment, or with `control_public=`) acts on a frame only once it
//! verifies and follows on from the one before. A frame recorded from any
//! other stream, node or mesh, or out of order, is refused.
//!
//! One check per frame, on the sync thread; nothing per packet.

use ed25519_dalek::{Signature, VerifyingKey};
use yip_proto::ctrl::{netmap_signing_bytes, rotation_signing_bytes, NetmapFrame};

use crate::config::hex_encode;
use crate::ctrl_client::decode_hex;

/// Why a frame is not acted on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No signature, from a node that pinned a key.
    Unsigned,
    /// No key pinned for required verification or controller grants.
    NoPin,
    /// A full replacement of a managed snapshot omitted its grants.
    MissingIngress,
    /// A signature that is malformed or does not verify under the pinned
    /// key (for another key, mesh, node or stream, or over other contents).
    BadSignature,
    /// A key rotation from the pinned key that does not verify.
    BadRotation,
    /// Not the next frame of the stream.
    OutOfOrder { want: u64, got: u64 },
    /// Built on another revision than the node holds.
    WrongBase { want: u64, got: u64 },
    /// A delta that goes back, or a keepalive that moves the revision.
    BadRevision,
    /// A saved map that does not start with a full snapshot.
    NoSnapshot,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsigned => {
                f.write_str("unsigned frame (a controller older than this node must be upgraded)")
            }
            Self::NoPin => f.write_str(
                "controller grants and control_require_signed_map=true require a pinned key. \
                 set control_public=<hex> to the key yip-ctrl serve prints at startup \
                 (`netmap signing key: <hex>`)",
            ),
            Self::MissingIngress => f.write_str("managed snapshot omitted ingress policy"),
            Self::BadSignature => f.write_str("signature does not verify under the pinned key"),
            Self::BadRotation => f.write_str("key rotation does not verify under the pinned key"),
            Self::OutOfOrder { want, got } => write!(f, "frame {got} out of order (want {want})"),
            Self::WrongBase { want, got } => {
                write!(f, "built on revision {got}, but this node is at {want}")
            }
            Self::BadRevision => f.write_str("revision goes back"),
            Self::NoSnapshot => f.write_str("does not start with a full snapshot"),
        }
    }
}

/// What a node checks frames against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetmapTrust {
    pub mesh_id: String,
    pub node_id: String,
    /// The controller's key; `None` accepts every frame unverified (a node
    /// enrolled before #464 that has not pinned one).
    pub pin: Option<VerifyingKey>,
    /// With no `pin`, refuse every frame instead of accepting it unverified
    /// (`control_require_signed_map=true`).
    pub require_signed: bool,
}

impl NetmapTrust {
    /// Checks `frame`'s signature for the stream opened with `nonce`.
    /// `Ok(Some(key))`: valid under `key`, which the pinned key handed over
    /// to (a rotation): pin it.
    pub fn verify(
        &self,
        nonce: &str,
        frame: &NetmapFrame,
    ) -> Result<Option<VerifyingKey>, Refusal> {
        let Some(pin) = self.pin else {
            return if self.require_signed || frame.delta.ingress.is_some() {
                Err(Refusal::NoPin)
            } else {
                Ok(None)
            };
        };
        let sig = frame.sig.as_deref().ok_or(Refusal::Unsigned)?;
        let sig = parse_sig(sig).ok_or(Refusal::BadSignature)?;
        let next = match &frame.rotate {
            // Only on a stream's first frame (`seq` is signed), where the
            // controller puts it.
            Some(r) if frame.seq == 0 && r.from == hex_encode(pin.as_bytes()) => {
                Some(check_rotation(&pin, r)?)
            }
            // A rotation from any other key, or later in a stream, says
            // nothing to this node.
            _ => None,
        };
        let key = next.unwrap_or(pin);
        let msg = netmap_signing_bytes(&self.mesh_id, &self.node_id, nonce, frame);
        key.verify_strict(&msg, &sig)
            .map_err(|_| Refusal::BadSignature)?;
        Ok(next)
    }

    /// [`Self::verify`], then that `frame` is frame `seq` of its stream and
    /// follows on from `rev`, the revision the node holds.
    pub fn check(
        &self,
        nonce: &str,
        seq: u64,
        rev: u64,
        frame: &NetmapFrame,
    ) -> Result<Option<VerifyingKey>, Refusal> {
        let next = self.verify(nonce, frame)?;
        if self.pin.is_none() {
            return Ok(None);
        }
        if frame.seq != seq {
            return Err(Refusal::OutOfOrder {
                want: seq,
                got: frame.seq,
            });
        }
        follows(rev, frame)?;
        Ok(next)
    }
}

/// That `frame` was built on `rev` and moves it only as its kind may: a
/// snapshot to any revision (a restored controller goes back), a delta
/// forward or not at all (presence), a keepalive not at all.
pub fn follows(rev: u64, frame: &NetmapFrame) -> Result<(), Refusal> {
    if frame.base_rev != rev {
        return Err(Refusal::WrongBase {
            want: rev,
            got: frame.base_rev,
        });
    }
    let d = &frame.delta;
    let ok = d.full_snapshot || (d.keepalive && d.rev == rev) || (!d.keepalive && d.rev >= rev);
    if ok {
        Ok(())
    } else {
        Err(Refusal::BadRevision)
    }
}

fn parse_sig(hex: &str) -> Option<Signature> {
    let bytes: [u8; 64] = decode_hex(hex).ok()?.try_into().ok()?;
    Some(Signature::from_bytes(&bytes))
}

/// The key `r` hands over to, if `pin` (its `from`) signed it.
fn check_rotation(
    pin: &VerifyingKey,
    r: &yip_proto::ctrl::CtrlKeyRotation,
) -> Result<VerifyingKey, Refusal> {
    let to: [u8; 32] = decode_hex(&r.to)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(Refusal::BadRotation)?;
    let next = VerifyingKey::from_bytes(&to).map_err(|_| Refusal::BadRotation)?;
    let sig = parse_sig(&r.sig).ok_or(Refusal::BadRotation)?;
    pin.verify_strict(&rotation_signing_bytes(pin.as_bytes(), &to), &sig)
        .map_err(|_| Refusal::BadRotation)?;
    Ok(next)
}

#[cfg(test)]
pub(crate) mod testkit {
    //! A controller's side of the stream, for tests.
    use ed25519_dalek::{Signer, SigningKey};
    use yip_proto::ctrl::{
        netmap_signing_bytes, rotation_signing_bytes, CtrlKeyRotation, NetmapDelta, NetmapFrame,
    };

    use crate::config::hex_encode;

    /// `delta` as an unsigned frame 0 on its own revision.
    pub fn unsigned(delta: NetmapDelta) -> NetmapFrame {
        NetmapFrame {
            base_rev: delta.rev,
            delta,
            seq: 0,
            sig: None,
            rotate: None,
        }
    }

    pub fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    pub fn delta(rev: u64, full: bool) -> NetmapDelta {
        NetmapDelta {
            rev,
            revocations: Vec::new(),
            full_snapshot: full,
            self_ipv4: None,
            self_ipv6: None,
            upsert_peers: vec![],
            remove_peers: vec![],
            keepalive: false,
            relays: None,
            dns: None,
            ingress: None,
        }
    }

    /// `delta` as frame `seq` built on `base_rev`, signed by `k` for
    /// `(mesh, node, nonce)`.
    pub fn signed(
        k: &SigningKey,
        ids: (&str, &str, &str),
        seq: u64,
        base_rev: u64,
        delta: NetmapDelta,
    ) -> NetmapFrame {
        let mut f = NetmapFrame {
            delta,
            seq,
            base_rev,
            sig: None,
            rotate: None,
        };
        sign(k, ids, &mut f);
        f
    }

    /// (Re)signs `f` with `k`.
    pub fn sign(k: &SigningKey, (mesh, node, nonce): (&str, &str, &str), f: &mut NetmapFrame) {
        let msg = netmap_signing_bytes(mesh, node, nonce, f);
        f.sig = Some(hex_encode(&k.sign(&msg).to_bytes()));
    }

    /// `old`'s hand-over to `new`.
    pub fn rotation(old: &SigningKey, new: &SigningKey) -> CtrlKeyRotation {
        let (from, to) = (
            old.verifying_key().to_bytes(),
            new.verifying_key().to_bytes(),
        );
        CtrlKeyRotation {
            from: hex_encode(&from),
            to: hex_encode(&to),
            sig: hex_encode(&old.sign(&rotation_signing_bytes(&from, &to)).to_bytes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;

    const IDS: (&str, &str, &str) = ("mesh", "node", "nonce");

    fn trust(pin: Option<u8>) -> NetmapTrust {
        NetmapTrust {
            mesh_id: "mesh".into(),
            node_id: "node".into(),
            pin: pin.map(|n| key(n).verifying_key()),
            require_signed: false,
        }
    }

    #[test]
    fn a_frame_signed_for_this_stream_is_accepted() {
        let f = signed(&key(1), IDS, 0, 5, delta(6, false));
        assert_eq!(trust(Some(1)).check("nonce", 0, 5, &f), Ok(None));
    }

    #[test]
    fn a_forged_signature_is_refused() {
        let mut f = signed(&key(1), IDS, 0, 5, delta(6, false));
        // Contents changed after signing.
        f.delta.remove_peers.push("aa".repeat(32));
        assert_eq!(
            trust(Some(1)).check("nonce", 0, 5, &f),
            Err(Refusal::BadSignature)
        );
        // A flipped signature byte; and junk where the signature goes.
        let mut g = signed(&key(1), IDS, 0, 5, delta(6, false));
        let mut sig = g.sig.clone().unwrap().into_bytes();
        sig[0] = if sig[0] == b'0' { b'1' } else { b'0' };
        g.sig = Some(String::from_utf8(sig).unwrap());
        assert_eq!(
            trust(Some(1)).verify("nonce", &g),
            Err(Refusal::BadSignature)
        );
        for junk in ["", "zz", &"ab".repeat(63), &"ab".repeat(65)] {
            g.sig = Some(junk.to_string());
            assert_eq!(
                trust(Some(1)).verify("nonce", &g),
                Err(Refusal::BadSignature),
                "{junk:?}"
            );
        }
    }

    #[test]
    fn a_frame_signed_by_another_key_is_refused() {
        let f = signed(&key(2), IDS, 0, 5, delta(6, false));
        assert_eq!(
            trust(Some(1)).check("nonce", 0, 5, &f),
            Err(Refusal::BadSignature)
        );
    }

    #[test]
    fn a_frame_signed_for_another_mesh_node_or_stream_is_refused() {
        for ids in [
            ("mesh2", "node", "nonce"),
            ("mesh", "node2", "nonce"),
            ("mesh", "node", "nonce2"),
        ] {
            let f = signed(&key(1), ids, 0, 5, delta(6, false));
            assert_eq!(
                trust(Some(1)).check("nonce", 0, 5, &f),
                Err(Refusal::BadSignature),
                "{ids:?}"
            );
        }
    }

    #[test]
    fn a_missing_signature_is_refused_once_a_key_is_pinned() {
        let mut f = signed(&key(1), IDS, 0, 5, delta(6, false));
        f.sig = None;
        assert_eq!(
            trust(Some(1)).check("nonce", 0, 5, &f),
            Err(Refusal::Unsigned)
        );
        // Unpinned (enrolled before #464): accepted unverified, unchecked.
        f.seq = 9;
        f.base_rev = 1;
        assert_eq!(trust(None).check("nonce", 0, 5, &f), Ok(None));
    }

    #[test]
    fn a_replayed_or_reordered_frame_is_refused() {
        let t = trust(Some(1));
        let f0 = signed(&key(1), IDS, 0, 5, delta(6, false));
        let f1 = signed(&key(1), IDS, 1, 6, delta(6, false));
        assert_eq!(t.check("nonce", 0, 5, &f0), Ok(None));
        // f0 again, in place of frame 1.
        assert_eq!(
            t.check("nonce", 1, 6, &f0),
            Err(Refusal::OutOfOrder { want: 1, got: 0 })
        );
        // Frame 1 skipped.
        let f2 = signed(&key(1), IDS, 2, 6, delta(7, false));
        assert_eq!(
            t.check("nonce", 1, 6, &f2),
            Err(Refusal::OutOfOrder { want: 1, got: 2 })
        );
        assert_eq!(t.check("nonce", 1, 6, &f1), Ok(None));
        // Frame 0 of an older stream on a new one: another nonce.
        assert_eq!(t.check("nonce-2", 0, 5, &f0), Err(Refusal::BadSignature));
    }

    #[test]
    fn an_older_revision_is_refused_unless_a_snapshot_says_so() {
        let t = trust(Some(1));
        let k = key(1);
        // Built on another revision than the node holds.
        let f = signed(&k, IDS, 0, 4, delta(6, false));
        assert_eq!(
            t.check("nonce", 0, 5, &f),
            Err(Refusal::WrongBase { want: 5, got: 4 })
        );
        // A delta that goes back.
        let f = signed(&k, IDS, 0, 5, delta(4, false));
        assert_eq!(t.check("nonce", 0, 5, &f), Err(Refusal::BadRevision));
        // A keepalive that moves the revision, either way.
        for rev in [4, 6] {
            let mut d = delta(rev, false);
            d.keepalive = true;
            let f = signed(&k, IDS, 0, 5, d);
            assert_eq!(t.check("nonce", 0, 5, &f), Err(Refusal::BadRevision));
        }
        // A keepalive and a presence delta on the same revision.
        let mut d = delta(5, false);
        d.keepalive = true;
        assert_eq!(t.check("nonce", 0, 5, &signed(&k, IDS, 0, 5, d)), Ok(None));
        let f = signed(&k, IDS, 0, 5, delta(5, false));
        assert_eq!(t.check("nonce", 0, 5, &f), Ok(None));
        // A restored controller's snapshot may go back.
        let f = signed(&k, IDS, 0, 5, delta(2, true));
        assert_eq!(t.check("nonce", 0, 5, &f), Ok(None));
    }

    #[test]
    fn a_rotation_signed_by_the_pinned_key_moves_the_pin() {
        let (old, new) = (key(1), key(2));
        let mut f = NetmapFrame {
            rotate: Some(rotation(&old, &new)),
            ..signed(&new, IDS, 0, 0, delta(3, true))
        };
        sign(&new, IDS, &mut f);
        assert_eq!(
            trust(Some(1)).check("nonce", 0, 0, &f),
            Ok(Some(new.verifying_key()))
        );
        // A node already on the new key ignores the statement.
        assert_eq!(trust(Some(2)).check("nonce", 0, 0, &f), Ok(None));
        // A node pinned to a third key refuses the frame.
        assert_eq!(
            trust(Some(3)).check("nonce", 0, 0, &f),
            Err(Refusal::BadSignature)
        );
    }

    #[test]
    fn receiving_grants_require_the_pinned_key_even_on_a_legacy_connection() {
        let mut d = delta(3, true);
        d.ingress = Some(Vec::new());
        let mut f = signed(&key(1), IDS, 0, 0, d);
        assert_eq!(trust(None).check("nonce", 0, 0, &f), Err(Refusal::NoPin));
        assert_eq!(trust(Some(1)).check("nonce", 0, 0, &f), Ok(None));
        f.delta.ingress = None;
        assert_eq!(
            trust(Some(1)).check("nonce", 0, 0, &f),
            Err(Refusal::BadSignature)
        );
    }

    #[test]
    fn with_require_signed_an_unpinned_node_refuses_every_frame() {
        let strict = NetmapTrust {
            require_signed: true,
            ..trust(None)
        };
        let unsigned_frame = unsigned(delta(3, true));
        assert_eq!(
            strict.check("nonce", 0, 0, &unsigned_frame),
            Err(Refusal::NoPin)
        );
        // Signed is no better: there is nothing to verify it with.
        let f = signed(&key(1), IDS, 0, 0, delta(3, true));
        assert_eq!(strict.check("nonce", 0, 0, &f), Err(Refusal::NoPin));
        assert!(Refusal::NoPin.to_string().contains("control_public="));
        // A pinned node is unaffected.
        let pinned = NetmapTrust {
            require_signed: true,
            ..trust(Some(1))
        };
        assert_eq!(pinned.check("nonce", 0, 0, &f), Ok(None));
        // Without the switch, an unpinned node takes it unverified.
        assert_eq!(trust(None).check("nonce", 0, 0, &unsigned_frame), Ok(None));
    }

    #[test]
    fn a_rotation_counts_only_on_the_first_frame_of_a_stream() {
        let (old, new) = (key(1), key(2));
        let mut f = NetmapFrame {
            rotate: Some(rotation(&old, &new)),
            ..signed(&new, IDS, 1, 3, delta(3, false))
        };
        sign(&new, IDS, &mut f);
        // Frame 1 carrying a hand-over: ignored, so it must verify under
        // the pinned key, which it does not.
        assert_eq!(
            trust(Some(1)).check("nonce", 1, 3, &f),
            Err(Refusal::BadSignature)
        );
    }

    #[test]
    fn a_rotation_not_signed_by_the_pinned_key_is_refused() {
        let (old, new, evil) = (key(1), key(2), key(9));
        // Claims to come from the pinned key, signed by another.
        let mut r = rotation(&evil, &new);
        r.from = hex_encode(old.verifying_key().as_bytes());
        let mut f = signed(&new, IDS, 0, 0, delta(3, true));
        f.rotate = Some(r.clone());
        assert_eq!(
            trust(Some(1)).verify("nonce", &f),
            Err(Refusal::BadRotation)
        );
        // Signed by the pinned key, but to another key than claimed.
        let mut r = rotation(&old, &new);
        r.to = hex_encode(evil.verifying_key().as_bytes());
        f.rotate = Some(r);
        assert_eq!(
            trust(Some(1)).verify("nonce", &f),
            Err(Refusal::BadRotation)
        );
        // Malformed parts.
        for bad in [
            |r: &mut yip_proto::ctrl::CtrlKeyRotation| r.to = "zz".into(),
            |r: &mut yip_proto::ctrl::CtrlKeyRotation| r.to = "ab".into(),
            |r: &mut yip_proto::ctrl::CtrlKeyRotation| r.sig = "ab".into(),
        ] {
            let mut r = rotation(&old, &new);
            bad(&mut r);
            f.rotate = Some(r);
            assert_eq!(
                trust(Some(1)).verify("nonce", &f),
                Err(Refusal::BadRotation)
            );
        }
        // A `to` that is not a curve point.
        let mut r = rotation(&old, &new);
        r.to = "ff".repeat(31) + "7f";
        f.rotate = Some(r);
        let got = trust(Some(1)).verify("nonce", &f);
        assert_eq!(got, Err(Refusal::BadRotation));
    }

    #[test]
    fn refusals_say_why() {
        for (r, want) in [
            (Refusal::Unsigned, "unsigned frame"),
            (Refusal::BadSignature, "does not verify"),
            (Refusal::BadRotation, "key rotation"),
            (
                Refusal::OutOfOrder { want: 1, got: 3 },
                "frame 3 out of order (want 1)",
            ),
            (
                Refusal::WrongBase { want: 5, got: 4 },
                "built on revision 4, but this node is at 5",
            ),
            (Refusal::BadRevision, "goes back"),
            (Refusal::NoSnapshot, "full snapshot"),
            (Refusal::MissingIngress, "ingress policy"),
        ] {
            let s = r.to_string();
            assert!(s.contains(want), "{s}");
        }
    }
}
