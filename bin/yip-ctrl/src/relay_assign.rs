//! Sticky weighted rendezvous (HRW) relay assignment (#386).
//!
//! Pure functions: no I/O, no store. The reconciler calls [`next_step`] once per
//! mesh per tick and persists the resulting [`Step`]. At most one step is returned,
//! and a mesh that holds two kept relays is never moved.

use serde::{Deserialize, Serialize};

/// One relay as the assigner sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayInfo {
    pub id: String,
    pub region: String,
    pub asn: u32,
    /// Relative share of meshes. A relay with weight 0 never receives a new slot.
    pub weight: u32,
    /// May receive a new slot (active and healthy).
    pub eligible: bool,
    /// May stay in a slot (status `active`).
    pub keep: bool,
}

/// One change to a mesh's relay slots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Step {
    AddSlot { to: String },
    ReplaceSlot { from: String, to: String },
    RemoveSlot { from: String },
}

/// The outcome of one assignment pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub step: Option<Step>,
    /// No secondary with a different region and ASN than the primary exists.
    pub degraded: bool,
}

/// Map a 64-bit hash to a float strictly inside (0, 1).
pub(crate) fn u_from_hash(h: u64) -> f64 {
    let scale = (1u64 << 53) as f64;
    // Only `h >> 11 == 2^53 - 1` hits this: `2^53 - 0.5` is not representable and
    // rounds to exactly 1.0, so clamp to the largest double below 1.
    (((h >> 11) as f64 + 0.5) / scale).min(1.0 - 1.0 / scale)
}

/// Uniform value in (0, 1) for a (mesh, relay) pair.
pub fn hrw_u(mesh_id: &str, relay_id: &str) -> f64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(mesh_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(relay_id.as_bytes());
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest.as_bytes()[..8]);
    u_from_hash(u64::from_le_bytes(first))
}

/// Weighted rendezvous score: higher wins.
pub fn hrw_score(mesh_id: &str, r: &RelayInfo) -> f64 {
    -f64::from(r.weight) / hrw_u(mesh_id, &r.id).ln()
}

fn find<'a>(relays: &'a [RelayInfo], id: &str) -> Option<&'a RelayInfo> {
    relays.iter().find(|r| r.id == id)
}

/// 2 = differs in region and ASN, 1 = differs in one, 0 = neither.
fn diversity(a: &RelayInfo, b: &RelayInfo) -> u8 {
    u8::from(a.region != b.region) + u8::from(a.asn != b.asn)
}

/// Ordering of pick candidates (tier, score, id): higher tier, then higher score,
/// then the lexicographically smaller id wins (`Greater` means `a` is preferred).
pub(crate) fn cmp_candidates(a: (u8, f64, &str), b: (u8, f64, &str)) -> std::cmp::Ordering {
    a.0.cmp(&b.0)
        .then(a.1.total_cmp(&b.1))
        .then_with(|| b.2.cmp(a.2))
}

/// Best eligible relay outside `current`, preferring diversity from `against`.
fn pick<'a>(
    mesh_id: &str,
    current: &[String],
    against: Option<&RelayInfo>,
    relays: &'a [RelayInfo],
) -> Option<&'a RelayInfo> {
    relays
        .iter()
        .filter(|r| r.eligible && r.weight > 0 && !current.contains(&r.id))
        .max_by(|a, b| {
            let key = |r: &RelayInfo| {
                (
                    against.map_or(0, |x| diversity(x, r)),
                    hrw_score(mesh_id, r),
                )
            };
            let (ka, kb) = (key(a), key(b));
            cmp_candidates((ka.0, ka.1, &a.id), (kb.0, kb.1, &b.id))
        })
}

/// Describes the resulting list: zero relays is not degraded, one relay is degraded,
/// two relays are degraded unless they differ in both region and ASN.
fn degraded_for(result: &[String], relays: &[RelayInfo]) -> bool {
    match result {
        [] => false,
        [_] => true,
        [a, b, ..] => match (find(relays, a), find(relays, b)) {
            (Some(x), Some(y)) => diversity(x, y) != 2,
            _ => true,
        },
    }
}

/// Choose at most one step for a mesh.
pub fn next_step(
    mesh_id: &str,
    current: &[String],
    pin: Option<&[String]>,
    relays: &[RelayInfo],
) -> Choice {
    let step = choose(mesh_id, current, pin, relays);
    let result = match &step {
        Some(s) => apply_step(current, s, pin),
        None => current.to_vec(),
    };
    Choice {
        step,
        degraded: degraded_for(&result, relays),
    }
}

fn choose(
    mesh_id: &str,
    current: &[String],
    pin: Option<&[String]>,
    relays: &[RelayInfo],
) -> Option<Step> {
    if let Some(pin) = pin.filter(|p| !p.is_empty()) {
        if let Some(missing) = pin.iter().find(|p| !current.contains(p)) {
            if current.len() < 2 {
                return Some(Step::AddSlot {
                    to: missing.clone(),
                });
            }
            let from = current.iter().find(|c| !pin.contains(c))?;
            return Some(Step::ReplaceSlot {
                from: from.clone(),
                to: missing.clone(),
            });
        }
        return current
            .iter()
            .find(|c| !pin.contains(c))
            .map(|from| Step::RemoveSlot { from: from.clone() });
    }

    let kept = |id: &String| find(relays, id).is_some_and(|r| r.keep);
    match current {
        [] => pick(mesh_id, current, None, relays).map(|r| Step::AddSlot { to: r.id.clone() }),
        _ => {
            if let Some(bad) = current.iter().find(|c| !kept(c)) {
                if current.len() == 1 {
                    // Expand first so consecutive lists share a relay; the next tick
                    // then removes the drained one while keeping the new one.
                    return pick(mesh_id, current, find(relays, bad), relays)
                        .map(|r| Step::AddSlot { to: r.id.clone() });
                }
                let survivor = current
                    .iter()
                    .find(|c| *c != bad)
                    .and_then(|c| find(relays, c));
                return match pick(mesh_id, current, survivor, relays) {
                    Some(r) => Some(Step::ReplaceSlot {
                        from: bad.clone(),
                        to: r.id.clone(),
                    }),
                    None if current.len() == 2 => Some(Step::RemoveSlot { from: bad.clone() }),
                    None => None,
                };
            }
            if current.len() == 1 {
                let primary = find(relays, &current[0]);
                return pick(mesh_id, current, primary, relays)
                    .map(|r| Step::AddSlot { to: r.id.clone() });
            }
            None
        }
    }
}

/// Apply a step to the slot list. With a pin, the result follows pin order.
pub fn apply_step(current: &[String], step: &Step, pin: Option<&[String]>) -> Vec<String> {
    let mut out: Vec<String> = match step {
        Step::AddSlot { to } => {
            let mut v = current.to_vec();
            v.push(to.clone());
            v
        }
        Step::ReplaceSlot { from, to } => current
            .iter()
            .map(|c| if c == from { to.clone() } else { c.clone() })
            .collect(),
        Step::RemoveSlot { from } => current.iter().filter(|c| *c != from).cloned().collect(),
    };
    if let Some(pin) = pin {
        out.sort_by_key(|c| pin.iter().position(|p| p == c).unwrap_or(usize::MAX));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(id: &str, region: &str, asn: u32, weight: u32) -> RelayInfo {
        RelayInfo {
            id: id.into(),
            region: region.into(),
            asn,
            weight,
            eligible: true,
            keep: true,
        }
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn hrw_u_is_strictly_inside_zero_one() {
        for h in [0u64, 1, u64::MAX, u64::MAX / 2] {
            let u = u_from_hash(h);
            assert!(u > 0.0 && u < 1.0, "h={h} u={u}");
            assert!(u.ln().is_finite() && u.ln() < 0.0);
        }
        let u = hrw_u("mesh", "relay");
        assert!(u > 0.0 && u < 1.0);
    }

    #[test]
    fn higher_weight_wins_more_meshes() {
        let relays = [relay("light", "eu", 1, 1), relay("heavy", "us", 2, 3)];
        let heavy = (0..1000)
            .filter(|i| {
                let c = next_step(&format!("mesh-{i}"), &[], None, &relays);
                c.step == Some(Step::AddSlot { to: "heavy".into() })
            })
            .count();
        assert!(
            (650..=850).contains(&heavy),
            "heavy primary for {heavy}/1000"
        );
    }

    #[test]
    fn adding_a_relay_moves_nothing() {
        let mut relays = vec![relay("a", "eu", 1, 1), relay("b", "us", 2, 1)];
        let cur = ids(&["a", "b"]);
        assert_eq!(next_step("m", &cur, None, &relays).step, None);
        relays.push(relay("c", "ap", 3, 1_000_000));
        assert_eq!(next_step("m", &cur, None, &relays).step, None);
    }

    #[test]
    fn a_drained_slot_is_replaced_and_the_other_kept() {
        let mut relays = vec![
            relay("a", "eu", 1, 1),
            relay("b", "us", 2, 1),
            relay("c", "ap", 3, 1),
        ];
        relays[0].keep = false;
        relays[0].eligible = false;
        let c = next_step("m", &ids(&["a", "b"]), None, &relays);
        assert_eq!(
            c.step,
            Some(Step::ReplaceSlot {
                from: "a".into(),
                to: "c".into()
            })
        );
        assert!(!c.degraded);
    }

    #[test]
    fn secondary_prefers_a_different_region_and_asn() {
        // "same" has the most weight but shares region+ASN with the primary.
        let relays = [
            relay("p", "eu", 1, 1),
            relay("same", "eu", 1, 1_000_000),
            relay("asn_only", "eu", 2, 1_000_000),
            relay("both", "us", 2, 1),
        ];
        let c = next_step("m", &ids(&["p"]), None, &relays);
        assert_eq!(c.step, Some(Step::AddSlot { to: "both".into() }));
        assert!(!c.degraded);
    }

    #[test]
    fn falls_back_to_region_or_asn() {
        let relays = [
            relay("p", "eu", 1, 1),
            relay("same", "eu", 1, 1_000_000),
            relay("asn", "eu", 2, 1),
        ];
        let c = next_step("m", &ids(&["p"]), None, &relays);
        assert_eq!(c.step, Some(Step::AddSlot { to: "asn".into() }));
        assert!(c.degraded);
    }

    #[test]
    fn falls_back_to_region_only_difference() {
        let relays = [
            relay("p", "eu", 1, 1),
            relay("same", "eu", 1, 1_000_000),
            relay("region", "us", 1, 1),
        ];
        let c = next_step("m", &ids(&["p"]), None, &relays);
        assert_eq!(
            c.step,
            Some(Step::AddSlot {
                to: "region".into()
            })
        );
        assert!(c.degraded);
    }

    #[test]
    fn falls_back_to_any_and_reports_degraded() {
        let relays = [relay("p", "eu", 1, 1), relay("same", "eu", 1, 1)];
        let c = next_step("m", &ids(&["p"]), None, &relays);
        assert_eq!(c.step, Some(Step::AddSlot { to: "same".into() }));
        assert!(c.degraded);
        // Single relay and no candidate: degraded.
        let c = next_step("m", &ids(&["p"]), None, &relays[..1]);
        assert_eq!(c.step, None);
        assert!(c.degraded);
    }

    #[test]
    fn pin_from_one_relay_expands_then_shrinks() {
        let relays = [relay("a", "eu", 1, 1), relay("b", "us", 2, 1)];
        let pin = ids(&["b"]);
        let cur = ids(&["a"]);
        let c = next_step("m", &cur, Some(&pin), &relays);
        assert!(!c.degraded, "resulting [b, a] differs in region and ASN");
        let step = c.step.unwrap();
        assert_eq!(step, Step::AddSlot { to: "b".into() });
        let cur = apply_step(&cur, &step, Some(&pin));
        assert_eq!(cur, ids(&["b", "a"]));
        let c = next_step("m", &cur, Some(&pin), &relays);
        assert!(c.degraded);
        let step = c.step.unwrap();
        assert_eq!(step, Step::RemoveSlot { from: "a".into() });
        assert_eq!(apply_step(&cur, &step, Some(&pin)), ids(&["b"]));
        let done = next_step("m", &ids(&["b"]), Some(&pin), &relays);
        assert_eq!(done.step, None);
        assert!(done.degraded);
    }

    #[test]
    fn pinned_full_mesh_replaces_a_non_pin_slot() {
        let relays = [
            relay("a", "eu", 1, 1),
            relay("b", "us", 2, 1),
            relay("c", "ap", 3, 1),
        ];
        let pin = ids(&["c"]);
        let c = next_step("m", &ids(&["a", "b"]), Some(&pin), &relays);
        assert_eq!(
            c.step,
            Some(Step::ReplaceSlot {
                from: "a".into(),
                to: "c".into()
            })
        );
    }

    #[test]
    fn new_mesh_gets_primary_then_secondary() {
        let relays = [
            relay("a", "eu", 1, 1),
            relay("b", "us", 2, 1),
            relay("c", "ap", 3, 1),
        ];
        let mut cur: Vec<String> = Vec::new();
        let first = next_step("m", &cur, None, &relays).step.unwrap();
        cur = apply_step(&cur, &first, None);
        assert_eq!(cur.len(), 1);
        let second = next_step("m", &cur, None, &relays).step.unwrap();
        assert!(matches!(second, Step::AddSlot { .. }));
        cur = apply_step(&cur, &second, None);
        assert_eq!(cur.len(), 2);
        assert_ne!(cur[0], cur[1]);
        let done = next_step("m", &cur, None, &relays);
        assert_eq!(done.step, None);
        assert!(!done.degraded);
    }

    #[test]
    fn ineligible_relays_are_never_picked() {
        let mut relays = vec![relay("a", "eu", 1, 1), relay("b", "us", 2, 1_000_000)];
        relays[1].eligible = false;
        for i in 0..50 {
            let c = next_step(&format!("m{i}"), &[], None, &relays);
            assert_eq!(c.step, Some(Step::AddSlot { to: "a".into() }));
        }
        relays[0].eligible = false;
        let c = next_step("m", &[], None, &relays);
        assert_eq!(c.step, None);
        assert!(!c.degraded);
    }

    #[test]
    fn replace_without_candidate_removes_from_a_pair_only() {
        let mut relays = vec![relay("a", "eu", 1, 1), relay("b", "us", 2, 1)];
        relays[0].keep = false;
        let c = next_step("m", &ids(&["a", "b"]), None, &relays);
        assert_eq!(c.step, Some(Step::RemoveSlot { from: "a".into() }));
        let c = next_step("m", &ids(&["a"]), None, &relays[..1]);
        assert_eq!(c.step, None);
    }

    #[test]
    fn ties_break_by_smaller_id() {
        use std::cmp::Ordering::{Greater, Less};
        assert_eq!(cmp_candidates((2, 1.5, "a"), (2, 1.5, "b")), Greater);
        assert_eq!(cmp_candidates((2, 1.5, "b"), (2, 1.5, "a")), Less);
        // Tier and score still outrank the id.
        assert_eq!(cmp_candidates((1, 9.0, "a"), (2, 1.0, "z")), Less);
        assert_eq!(cmp_candidates((2, 1.0, "z"), (2, 2.0, "a")), Less);
    }

    #[test]
    fn zero_weight_relays_never_receive_a_slot() {
        let relays = [relay("a", "eu", 1, 0), relay("b", "us", 2, 1)];
        for i in 0..20 {
            let c = next_step(&format!("m{i}"), &[], None, &relays);
            assert_eq!(c.step, Some(Step::AddSlot { to: "b".into() }));
        }
    }

    #[test]
    fn zero_weight_relays_keep_the_meshes_they_serve() {
        let relays = [
            relay("a", "eu", 1, 0),
            relay("b", "us", 2, 1),
            relay("c", "ap", 3, 1),
        ];
        // Two kept relays, one at weight 0: nothing moves.
        let cur = ids(&["a", "b"]);
        assert_eq!(next_step("m", &cur, None, &relays).step, None);
        // A lone weight-0 primary stays; only a secondary is added.
        let cur = ids(&["a"]);
        let step = next_step("m", &cur, None, &relays).step.unwrap();
        assert!(matches!(step, Step::AddSlot { ref to } if to != "a"));
        assert_eq!(apply_step(&cur, &step, None)[0], "a");
        // A pin may name a weight-0 relay: pins skip pick.
        let pin = ids(&["a"]);
        assert_eq!(
            next_step("m", &[], Some(&pin), &relays).step,
            Some(Step::AddSlot { to: "a".into() })
        );
    }

    #[test]
    fn a_single_drained_relay_expands_before_it_moves() {
        let mut relays = vec![relay("a", "eu", 1, 1), relay("c", "us", 2, 1)];
        relays[0].keep = false;
        let cur = ids(&["a"]);
        let step = next_step("m", &cur, None, &relays).step.unwrap();
        assert_eq!(step, Step::AddSlot { to: "c".into() });
        let cur = apply_step(&cur, &step, None);
        assert_eq!(cur, ids(&["a", "c"]));
        let next = next_step("m", &cur, None, &relays).step.unwrap();
        assert_eq!(next, Step::RemoveSlot { from: "a".into() });
        assert_eq!(apply_step(&cur, &next, None), ids(&["c"]));
    }
}
