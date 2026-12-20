//! Self-certifying network ids and root set chains.
//!
//! A self-certifying network id commits to the network's genesis CA key:
//! `0x59 || BLAKE3("yip network id v1" || genesis)[..15]`. Anyone holding
//! the id can then check a chain of root sets, starting at one signed by
//! the genesis key and with each later set signed by a key the set before
//! it listed, without trusting whoever handed them the chain.

use std::fmt;

use crate::cert::RootSet;

/// First byte of a self-certifying network id.
pub const NETWORK_ID_TAG: u8 = 0x59;

/// Domain separator for deriving a network id from a genesis CA key.
const NETWORK_ID_DOMAIN: &[u8] = b"yip network id v1";

/// Most root sets `verify_root_chain` accepts in one chain; longer chains
/// are refused before any signature is checked.
pub const MAX_ROOT_CHAIN: usize = 64;

/// The self-certifying network id of the network whose genesis CA key is
/// `genesis`: `0x59 || BLAKE3("yip network id v1" || genesis)[..15]`.
pub fn network_id_from_ca(genesis: &[u8; 32]) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(NETWORK_ID_DOMAIN);
    h.update(genesis);
    let digest = h.finalize();
    let mut id = [0u8; 16];
    id[0] = NETWORK_ID_TAG;
    id[1..].copy_from_slice(&digest.as_bytes()[..15]);
    id
}

/// Whether `id` carries the self-certifying tag. A tagged id is only
/// trusted with a root chain whose genesis key derives it.
pub fn is_self_certifying(id: &[u8; 16]) -> bool {
    id[0] == NETWORK_ID_TAG
}

/// Why a root set chain was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// The chain has no root sets.
    Empty,
    /// The chain has more than `MAX_ROOT_CHAIN` root sets.
    TooLong,
    /// No key in the first root set derives the (tagged) network id.
    GenesisMismatch,
    /// The first root set lists the genesis key the (tagged) network id
    /// derives from, but is not signed by it.
    GenesisUnsigned,
    /// The root set at `index` is not signed by a key the one before it
    /// lists; for `index` 0 (an untagged id only): by one of its own keys.
    BadLink { index: usize },
    /// The root set at `index` does not have a higher version than the
    /// one before it.
    VersionNotIncreasing { index: usize },
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::Empty => write!(f, "root set chain is empty"),
            ChainError::TooLong => {
                write!(f, "root set chain is longer than {MAX_ROOT_CHAIN} links")
            }
            ChainError::GenesisMismatch => {
                write!(f, "no key in the first root set derives the network id")
            }
            ChainError::GenesisUnsigned => write!(
                f,
                "the first root set is not signed by the key the network id derives from"
            ),
            ChainError::BadLink { index: 0 } => {
                write!(f, "root set 0 is not signed by one of its own keys")
            }
            ChainError::BadLink { index } => write!(
                f,
                "root set {index} is not signed by a key of the previous root set"
            ),
            ChainError::VersionNotIncreasing { index } => write!(
                f,
                "root set {index} does not have a higher version than the previous one"
            ),
        }
    }
}

impl std::error::Error for ChainError {}

fn keys_of(rs: &RootSet) -> Vec<[u8; 32]> {
    rs.roots.iter().map(|(k, _)| *k).collect()
}

/// Verify `chain` for network `id` and return its last (current) root set.
///
/// For a self-certifying `id`, `chain[0]` must list a key `G` with
/// `network_id_from_ca(G) == id` and be signed by `G`. For an untagged id
/// the genesis check is skipped and `chain[0]` must be signed by one of its
/// own listed keys. Every later root set must have a strictly higher
/// version than the one before it and be signed by one of its keys.
pub fn verify_root_chain<'a>(
    id: &[u8; 16],
    chain: &'a [RootSet],
) -> Result<&'a RootSet, ChainError> {
    let first = chain.first().ok_or(ChainError::Empty)?;
    if chain.len() > MAX_ROOT_CHAIN {
        return Err(ChainError::TooLong);
    }
    if is_self_certifying(id) {
        let mut genesis = first
            .roots
            .iter()
            .map(|(k, _)| k)
            .filter(|k| network_id_from_ca(k) == *id)
            .peekable();
        if genesis.peek().is_none() {
            return Err(ChainError::GenesisMismatch);
        }
        if !genesis.any(|g| first.verify_rootset(&[*g])) {
            return Err(ChainError::GenesisUnsigned);
        }
    } else if !first.verify_rootset(&keys_of(first)) {
        return Err(ChainError::BadLink { index: 0 });
    }
    for (i, pair) in chain.windows(2).enumerate() {
        let (prev, next) = (&pair[0], &pair[1]);
        let index = i + 1;
        if next.version <= prev.version {
            return Err(ChainError::VersionNotIncreasing { index });
        }
        if !next.verify_rootset(&keys_of(prev)) {
            return Err(ChainError::BadLink { index });
        }
    }
    Ok(chain.last().unwrap_or(first))
}

/// Whether `next` is signed by one of `pinned_keys` (the keys of the root
/// set a holder already trusts), i.e. continues that holder's chain.
pub fn continues(pinned_keys: &[[u8; 32]], next: &RootSet) -> bool {
    next.verify_rootset(pinned_keys)
}

#[cfg(test)]
mod tests {
    #[test]
    fn chain_errors_read_as_documented() {
        let cases = [
            (ChainError::Empty, "root set chain is empty".to_string()),
            (
                ChainError::TooLong,
                format!("root set chain is longer than {MAX_ROOT_CHAIN} links"),
            ),
            (
                ChainError::GenesisMismatch,
                "no key in the first root set derives the network id".to_string(),
            ),
            (
                ChainError::BadLink { index: 3 },
                "root set 3 is not signed by a key of the previous root set".to_string(),
            ),
            (
                ChainError::VersionNotIncreasing { index: 4 },
                "root set 4 does not have a higher version than the previous one".to_string(),
            ),
        ];
        for (e, want) in cases {
            assert_eq!(e.to_string(), want);
        }
    }

    use super::*;
    use crate::cert::rootset_signing_body;
    use ed25519_dalek::{Signer, SigningKey};
    use getrandom::SysRng;
    use rand_core::UnwrapErr;
    use std::net::SocketAddr;

    fn key() -> SigningKey {
        SigningKey::generate(&mut UnwrapErr(SysRng))
    }

    fn pk(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }

    /// A root set at `version` listing `keys`, signed by `signer`.
    fn signed(signer: &SigningKey, version: u64, keys: &[[u8; 32]]) -> RootSet {
        let addr: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let mut rs = RootSet {
            pq_keys: Default::default(),
            roots: keys.iter().map(|k| (*k, addr)).collect(),
            version,
            ca_sig: [0u8; 64],
        };
        rs.ca_sig = signer.sign(&rootset_signing_body(&rs)).to_bytes();
        rs
    }

    #[test]
    fn derived_id_is_tagged_and_stable() {
        let id = network_id_from_ca(&[7; 32]);
        assert_eq!(id[0], 0x59);
        assert_eq!(id[0], NETWORK_ID_TAG);
        assert!(is_self_certifying(&id));
        assert_eq!(id, network_id_from_ca(&[7; 32]));
        assert_ne!(id, network_id_from_ca(&[8; 32]));
        // Exact derivation: 0x59 || BLAKE3("yip network id v1" || genesis)[..15].
        let mut h = blake3::Hasher::new();
        h.update(b"yip network id v1");
        h.update(&[7; 32]);
        assert_eq!(&id[1..], &h.finalize().as_bytes()[..15]);
    }

    #[test]
    fn chain_of_one_signed_by_genesis_is_valid() {
        let g = key();
        let id = network_id_from_ca(&pk(&g));
        let chain = [signed(&g, 1, &[pk(&g)])];
        assert_eq!(verify_root_chain(&id, &chain), Ok(&chain[0]));
    }

    #[test]
    fn genesis_that_does_not_derive_the_id_is_refused() {
        let g = key();
        let other = key();
        let id = network_id_from_ca(&pk(&other));
        let chain = [signed(&g, 1, &[pk(&g)])];
        assert_eq!(
            verify_root_chain(&id, &chain),
            Err(ChainError::GenesisMismatch)
        );
    }

    #[test]
    fn genesis_listed_but_not_signing_is_refused() {
        // chain[0] lists the genesis key but is signed by someone else.
        let g = key();
        let attacker = key();
        let id = network_id_from_ca(&pk(&g));
        let chain = [signed(&attacker, 1, &[pk(&g), pk(&attacker)])];
        assert_eq!(
            verify_root_chain(&id, &chain),
            Err(ChainError::GenesisUnsigned)
        );
    }

    #[test]
    fn chain_errors_say_which_rule_failed() {
        // #456: index 0 reads differently for tagged and untagged ids.
        assert!(ChainError::GenesisUnsigned
            .to_string()
            .contains("the key the network id derives from"));
        assert!(ChainError::BadLink { index: 0 }
            .to_string()
            .contains("one of its own keys"));
        assert!(ChainError::BadLink { index: 2 }
            .to_string()
            .contains("of the previous root set"));
    }

    #[test]
    fn rotation_signed_by_previous_key_is_accepted() {
        let g = key();
        let g2 = key();
        let id = network_id_from_ca(&pk(&g));
        let chain = [signed(&g, 1, &[pk(&g)]), signed(&g, 2, &[pk(&g2)])];
        let last = verify_root_chain(&id, &chain).unwrap();
        assert_eq!(last.version, 2);
        assert_eq!(last.roots[0].0, pk(&g2));
        // ...and a further link must then be signed by g2, not g.
        let g3 = key();
        let longer = [
            chain[0].clone(),
            chain[1].clone(),
            signed(&g2, 3, &[pk(&g3)]),
        ];
        assert_eq!(verify_root_chain(&id, &longer).unwrap().version, 3);
        let stale = [
            chain[0].clone(),
            chain[1].clone(),
            signed(&g, 3, &[pk(&g3)]),
        ];
        assert_eq!(
            verify_root_chain(&id, &stale),
            Err(ChainError::BadLink { index: 2 })
        );
    }

    #[test]
    fn link_not_signed_by_previous_keys_is_refused() {
        let g = key();
        let attacker = key();
        let id = network_id_from_ca(&pk(&g));
        let chain = [
            signed(&g, 1, &[pk(&g)]),
            signed(&attacker, 2, &[pk(&attacker)]),
        ];
        assert_eq!(
            verify_root_chain(&id, &chain),
            Err(ChainError::BadLink { index: 1 })
        );
    }

    #[test]
    fn lower_or_equal_version_is_refused() {
        let g = key();
        let id = network_id_from_ca(&pk(&g));
        for v in [1, 0] {
            let chain = [signed(&g, 1, &[pk(&g)]), signed(&g, v, &[pk(&g)])];
            assert_eq!(
                verify_root_chain(&id, &chain),
                Err(ChainError::VersionNotIncreasing { index: 1 })
            );
        }
    }

    #[test]
    fn empty_chain_is_refused() {
        assert_eq!(
            verify_root_chain(&network_id_from_ca(&[1; 32]), &[]),
            Err(ChainError::Empty)
        );
        assert_eq!(verify_root_chain(&[0; 16], &[]), Err(ChainError::Empty));
    }

    #[test]
    fn untagged_id_skips_the_genesis_check() {
        let g = key();
        let g2 = key();
        let id = [0x42u8; 16];
        assert!(!is_self_certifying(&id));
        let chain = [signed(&g, 1, &[pk(&g)]), signed(&g, 2, &[pk(&g2)])];
        assert_eq!(verify_root_chain(&id, &chain).unwrap().version, 2);
        // chain[0] must still verify against its own listed keys.
        let other = key();
        let bad_head = [signed(&other, 1, &[pk(&g)])];
        assert_eq!(
            verify_root_chain(&id, &bad_head),
            Err(ChainError::BadLink { index: 0 })
        );
        // Later links are checked as for tagged ids.
        let bad_link = [signed(&g, 1, &[pk(&g)]), signed(&other, 2, &[pk(&other)])];
        assert_eq!(
            verify_root_chain(&id, &bad_link),
            Err(ChainError::BadLink { index: 1 })
        );
    }

    #[test]
    fn chain_longer_than_the_cap_is_refused() {
        let g = key();
        let id = network_id_from_ca(&pk(&g));
        let mut chain: Vec<RootSet> = (1..=MAX_ROOT_CHAIN as u64)
            .map(|v| signed(&g, v, &[pk(&g)]))
            .collect();
        assert_eq!(chain.len(), 64);
        assert_eq!(verify_root_chain(&id, &chain).unwrap().version, 64);
        chain.push(signed(&g, 65, &[pk(&g)]));
        assert_eq!(verify_root_chain(&id, &chain), Err(ChainError::TooLong));
        // Untagged ids are capped too.
        assert_eq!(
            verify_root_chain(&[0; 16], &chain),
            Err(ChainError::TooLong)
        );
    }

    #[test]
    fn genesis_key_not_first_in_the_list_is_found() {
        let g = key();
        let other = key();
        let id = network_id_from_ca(&pk(&g));
        let chain = [signed(&g, 1, &[pk(&other), pk(&g)])];
        assert_eq!(verify_root_chain(&id, &chain), Ok(&chain[0]));
    }

    #[test]
    fn continues_checks_the_pinned_keys() {
        let g = key();
        let g2 = key();
        let next = signed(&g, 2, &[pk(&g2)]);
        assert!(continues(&[pk(&g)], &next));
        assert!(!continues(&[pk(&g2)], &next));
        assert!(!continues(&[], &next));
    }
}
