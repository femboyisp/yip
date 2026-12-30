//! Split-tunnel domain rules (#563): DNS answers become host entries.
//!
//! yipd must be in the resolution path: [`DomainSplit::on_answer`] runs on
//! each reply yipd's DNS stub forwards, *before* the reply goes back to the
//! client. A reply for a name a rule matches has its addresses recorded
//! (host entries, `/32` or `/128`) for the answer's TTL, clamped to
//! [`Limits::min_ttl`]..[`Limits::max_ttl`], and its TTLs lowered to that
//! value so the client's cache never outlives the entry. An entry stays for
//! [`Limits::grace`] after it expires, so a live flow does not change path
//! the moment its TTL runs out; a repeated answer refreshes it.
//!
//! Fail closed: a reply whose addresses cannot all be recorded (over the
//! cap, an address yipd will not route, a route that would not go in, a
//! reply it cannot read) is replaced with SERVFAIL, so the client never
//! learns an address it would reach by the wrong path. Nothing is ever
//! dropped from the table to make room.
//!
//! Only the queried name is matched: a CNAME target that happens to match a
//! rule does not count, so a domain someone else controls cannot alias its
//! way into a rule and steer routes.
//!
//! Limit: traffic to an address learned outside yipd's resolver (DoH/DoT in
//! a browser, a hard-coded resolver, `/etc/hosts`, a cache from before the
//! rule) is not matched.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use super::dns_answer;

/// Most domain rules one split config may hold.
pub const MAX_DOMAIN_RULES: usize = 64;

/// The table's bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Host entries across all rules.
    pub max_entries: usize,
    /// Addresses one answer may add.
    pub max_per_answer: usize,
    /// Shortest time an entry is kept (a TTL of 0 still routes the
    /// connection the client is about to open).
    pub min_ttl: Duration,
    /// Longest; longer TTLs are lowered to this in the reply.
    pub max_ttl: Duration,
    /// Kept after expiry for flows still open.
    pub grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            max_per_answer: 32,
            min_ttl: Duration::from_secs(30),
            max_ttl: Duration::from_secs(3600),
            grace: Duration::from_secs(120),
        }
    }
}

/// Checks and normalises one domain rule: lowercase, no trailing dot,
/// 1-63-byte labels of letters, digits, `-` and `_`, at least two labels,
/// at most 253 bytes. Addresses, wildcards and paths are refused.
pub fn parse_domain_rule(s: &str) -> Result<String, String> {
    let d = s.trim().trim_end_matches('.').to_ascii_lowercase();
    let bad = |why: &str| Err(format!("split-tunnel domain `{s}`: {why}"));
    if d.is_empty() || d.len() > 253 {
        return bad("must be 1-253 bytes");
    }
    if d.parse::<IpAddr>().is_ok() {
        return bad("is an address; use --cidrs");
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return bad("needs at least two labels (a top-level domain alone would match too much)");
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return bad("has an empty or over-long label");
        }
        if !l
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return bad("labels hold only letters, digits, `-` and `_` (no wildcards)");
        }
    }
    Ok(d)
}

/// Validated domain rules: each matches its name and every name under it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainRules(Vec<String>);

impl DomainRules {
    pub fn parse(list: &[String]) -> Result<Self, String> {
        if list.len() > MAX_DOMAIN_RULES {
            return Err(format!(
                "at most {MAX_DOMAIN_RULES} split-tunnel domains (got {})",
                list.len()
            ));
        }
        let mut out: Vec<String> = Vec::with_capacity(list.len());
        for s in list {
            let d = parse_domain_rule(s)?;
            if !out.contains(&d) {
                out.push(d);
            }
        }
        Ok(Self(out))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `name` (lowercase, no trailing dot) is a rule's name or
    /// under it, on a label boundary.
    pub fn matches(&self, name: &str) -> bool {
        self.0.iter().any(|d| {
            name.strip_suffix(d.as_str())
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        })
    }
}

/// The learned addresses every shard's matcher reads. One `Arc` shared by
/// all shards: an entry is visible everywhere as soon as it is published.
#[derive(Debug, Default)]
pub struct LearnedSet {
    addrs: RwLock<Arc<HashSet<IpAddr>>>,
}

// Shard updates must refer to the same live matcher. Equal snapshots can
// diverge on the next DNS answer, so compare identity rather than contents.
impl PartialEq for LearnedSet {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for LearnedSet {}

impl LearnedSet {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.addrs.read().map(|s| s.contains(&ip)).unwrap_or(false)
    }

    pub fn is_empty(&self) -> bool {
        self.addrs.read().map(|s| s.is_empty()).unwrap_or(true)
    }

    pub fn len(&self) -> usize {
        self.addrs.read().map(|s| s.len()).unwrap_or(0)
    }

    /// Empties the set (the rules that filled it are gone).
    pub fn clear(&self) {
        self.publish(HashSet::new());
    }

    fn publish(&self, set: HashSet<IpAddr>) {
        if let Ok(mut g) = self.addrs.write() {
            *g = Arc::new(set);
        }
    }
}

/// Where learned entries go once they are in the matcher: the kernel route
/// backend (#562). `add` must either install every address or none.
pub trait DomainRoutes: Send {
    fn add(&mut self, ips: &[IpAddr]) -> Result<(), String>;
    fn remove(&mut self, ips: &[IpAddr]) -> Result<(), String>;
}

/// What to do with a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Send it on (its TTLs may have been lowered).
    Release,
    /// Send SERVFAIL instead: the reason, for logs and status.
    ServFail(String),
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    expires: Instant,
}

/// Why an address is never learned.
fn refused_addr(
    ip: IpAddr,
    deny: &[(IpAddr, u8)],
    underlay: &HashSet<IpAddr>,
) -> Option<&'static str> {
    let ip = ip.to_canonical();
    let builtin = match ip {
        IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_link_local()
                || a.is_broadcast()
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (a.segments()[0] & 0xffc0) == 0xfe80
        }
    };
    if builtin {
        return Some("loopback, unspecified, multicast or link-local");
    }
    if underlay.contains(&ip) {
        return Some("an underlay address yipd uses (peer or controller)");
    }
    if deny
        .iter()
        .any(|&(net, p)| yip_proto::control::ip_matches_cidr(ip, net, p))
    {
        return Some("in the mesh overlay");
    }
    None
}

#[derive(Default)]
struct Refused {
    deny: Vec<(IpAddr, u8)>,
    underlay: HashSet<IpAddr>,
}

struct Table {
    limits: Limits,
    entries: HashMap<IpAddr, Entry>,
    routes: Box<dyn DomainRoutes>,
    servfails: u64,
    last_refusal: Option<String>,
}

impl Table {
    fn until(&self, e: &Entry) -> Instant {
        e.expires + self.limits.grace
    }

    fn snapshot(&self) -> HashSet<IpAddr> {
        self.entries.keys().copied().collect()
    }

    /// Remove expired and newly reserved addresses, route first, then matcher.
    fn sweep(&mut self, now: Instant, set: &LearnedSet, refused: &Refused) {
        let gone: Vec<IpAddr> = self
            .entries
            .iter()
            .filter(|(ip, e)| {
                self.until(e) <= now
                    || refused_addr(**ip, &refused.deny, &refused.underlay).is_some()
            })
            .map(|(ip, _)| *ip)
            .collect();
        if gone.is_empty() {
            return;
        }
        if let Err(error) = self.routes.remove(&gone) {
            // Keep the matching entries until the kernel agrees. A later
            // sweep retries the same removal.
            self.last_refusal = Some(error);
            return;
        }
        for ip in &gone {
            self.entries.remove(ip);
        }
        set.publish(self.snapshot());
    }
}

/// Domain rules, their learned entries and the matcher they publish to.
pub struct DomainSplit {
    rules: DomainRules,
    // The packet loop refreshes these while DNS workers may be waiting for
    // a kernel transaction. Hold this lock only to copy or swap a snapshot.
    refused: RwLock<Arc<Refused>>,
    table: Mutex<Table>,
    learned: Arc<LearnedSet>,
}

impl std::fmt::Debug for DomainSplit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainSplit")
            .field("learned", &self.learned.len())
            .finish()
    }
}

impl DomainSplit {
    pub fn new(
        rules: DomainRules,
        limits: Limits,
        learned: Arc<LearnedSet>,
        routes: Box<dyn DomainRoutes>,
    ) -> Self {
        learned.publish(HashSet::new());
        Self {
            rules,
            refused: RwLock::default(),
            table: Mutex::new(Table {
                limits,
                entries: HashMap::new(),
                routes,
                servfails: 0,
                last_refusal: None,
            }),
            learned,
        }
    }

    /// The set the data path reads.
    pub fn learned(&self) -> &Arc<LearnedSet> {
        &self.learned
    }

    /// Sets the ranges no answer may add (the mesh overlay) and the
    /// underlay addresses yipd itself uses.
    pub fn set_refused(&self, deny: Vec<(IpAddr, u8)>, underlay: HashSet<IpAddr>) {
        let next = Arc::new(Refused {
            deny,
            underlay: underlay.into_iter().map(|i| i.to_canonical()).collect(),
        });
        if let Ok(mut current) = self.refused.write() {
            *current = next;
        }
    }

    /// Takes expired and newly reserved entries out.
    pub fn sweep(&self, now: Instant) {
        if let Ok(mut t) = self.table.lock() {
            let Ok(refused) = self.refused.read().map(|r| Arc::clone(&r)) else {
                return;
            };
            t.sweep(now, &self.learned, &refused);
        }
    }

    /// (entries, SERVFAILs so far, the last refusal).
    pub fn status(&self) -> (usize, u64, Option<String>) {
        self.table
            .lock()
            .map(|t| (t.entries.len(), t.servfails, t.last_refusal.clone()))
            .unwrap_or((0, 0, Some("domain table lock poisoned".into())))
    }

    /// Runs on each forwarded reply, before it goes back to the client.
    /// May lower the reply's TTLs in place.
    pub fn on_answer(&self, reply: &mut [u8], now: Instant) -> Verdict {
        // Unrelated answers do not need the table or its record limits.
        // A malformed question still goes through the normal refusal path.
        if self.rules.is_empty()
            || dns_answer::question(reply).is_ok_and(|(name, _)| !self.rules.matches(&name))
        {
            return Verdict::Release;
        }
        let Ok(mut t) = self.table.lock() else {
            return Verdict::ServFail("domain table lock poisoned".into());
        };
        let Ok(refused) = self.refused.read().map(|r| Arc::clone(&r)) else {
            return Verdict::ServFail("domain refusals lock poisoned".into());
        };
        let v = Self::decide(&mut t, &self.learned, &refused, reply, now);
        if let Verdict::ServFail(why) = &v {
            t.servfails += 1;
            t.last_refusal = Some(why.clone());
        }
        v
    }

    fn decide(
        t: &mut Table,
        set: &LearnedSet,
        refused: &Refused,
        reply: &mut [u8],
        now: Instant,
    ) -> Verdict {
        let ans = match dns_answer::parse(reply) {
            Ok(a) => a,
            // It might carry a rule's addresses: fail closed.
            Err(e) => return Verdict::ServFail(format!("unreadable reply: {e}")),
        };
        if ans.addrs.is_empty() {
            return Verdict::Release;
        }
        let q = &ans.qname;
        if ans.rcode != 0 {
            return Verdict::ServFail(format!("{q}: address in a DNS error reply"));
        }
        if ans.addrs.len() > t.limits.max_per_answer {
            return Verdict::ServFail(format!(
                "{q}: {} addresses, more than the {} one answer may add",
                ans.addrs.len(),
                t.limits.max_per_answer
            ));
        }
        for &ip in &ans.addrs {
            if let Some(why) = refused_addr(ip, &refused.deny, &refused.underlay) {
                return Verdict::ServFail(format!("{q}: {ip} is {why}"));
            }
        }
        t.sweep(now, set, refused);
        let new: Vec<IpAddr> = ans
            .addrs
            .iter()
            .copied()
            .filter(|ip| !t.entries.contains_key(ip))
            .collect();
        if t.entries.len() + new.len() > t.limits.max_entries {
            return Verdict::ServFail(format!(
                "{q}: the split-tunnel domain table is full ({} entries)",
                t.limits.max_entries
            ));
        }
        let secs = u64::from(ans.ttl.unwrap_or(0));
        let ttl = Duration::from_secs(secs).clamp(t.limits.min_ttl, t.limits.max_ttl);
        let expires = now + ttl;
        let cap = u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX);
        if let Err(e) = dns_answer::clamp_ttls(reply, cap) {
            return Verdict::ServFail(format!("{q}: {e}"));
        }
        // Publish the matcher before the route. Only commit the TTLs
        // after a successful transaction, even for refreshed addresses.
        if !new.is_empty() {
            let mut pending = t.snapshot();
            pending.extend(&new);
            set.publish(pending);
            if let Err(e) = t.routes.add(&new) {
                set.publish(t.snapshot());
                return Verdict::ServFail(format!("{q}: route not installed: {e}"));
            }
        }
        for ip in ans.addrs {
            let e = t.entries.entry(ip).or_insert(Entry { expires });
            e.expires = e.expires.max(expires);
        }
        Verdict::Release
    }
}

#[cfg(test)]
mod tests {
    use super::dns_answer::{build_reply, Rdata};
    use super::*;

    /// A fake upstream: name -> records, answered with [`build_reply`].
    #[derive(Default)]
    struct FakeResolver(HashMap<String, Vec<(String, u32, Rdata)>>);

    impl FakeResolver {
        fn with(mut self, name: &str, recs: &[(&str, u32, Rdata)]) -> Self {
            self.0.insert(
                name.into(),
                recs.iter()
                    .map(|(o, t, d)| (o.to_string(), *t, d.clone()))
                    .collect(),
            );
            self
        }
        fn resolve(&self, name: &str) -> Vec<u8> {
            let recs = self.0.get(name).cloned().unwrap_or_default();
            let r: Vec<(&str, u32, Rdata)> = recs
                .iter()
                .map(|(o, t, d)| (o.as_str(), *t, d.clone()))
                .collect();
            build_reply(name, &r)
        }
    }

    /// Route sink that records what it holds and can be told to fail.
    #[derive(Default, Clone)]
    struct FakeRoutes(Arc<Mutex<(HashSet<IpAddr>, bool)>>);

    impl DomainRoutes for FakeRoutes {
        fn add(&mut self, ips: &[IpAddr]) -> Result<(), String> {
            let mut g = self.0.lock().unwrap();
            if g.1 {
                return Err("injected".into());
            }
            g.0.extend(ips.iter().copied());
            Ok(())
        }
        fn remove(&mut self, ips: &[IpAddr]) -> Result<(), String> {
            let mut g = self.0.lock().unwrap();
            for ip in ips {
                g.0.remove(ip);
            }
            Ok(())
        }
    }

    fn a(s: &str) -> Rdata {
        Rdata::A(s.parse().unwrap())
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn split(rules: &[&str], limits: Limits) -> (DomainSplit, FakeRoutes) {
        let routes = FakeRoutes::default();
        let rules =
            DomainRules::parse(&rules.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let s = DomainSplit::new(
            rules,
            limits,
            Arc::new(LearnedSet::default()),
            Box::new(routes.clone()),
        );
        (s, routes)
    }

    #[test]
    fn rules_are_validated_and_match_on_label_boundaries() {
        let r = DomainRules::parse(&["Example.COM.".into(), "_svc.corp.test".into()]).unwrap();
        assert!(r.matches("example.com"));
        assert!(r.matches("a.b.example.com"));
        assert!(!r.matches("badexample.com"));
        assert!(!r.matches("example.com.evil.net"));
        assert!(r.matches("x._svc.corp.test"));
        for bad in [
            "com",
            "*.example.com",
            "192.0.2.1",
            "a/b.test",
            "a..b",
            "",
            "-",
        ] {
            assert!(parse_domain_rule(bad).is_err(), "{bad}");
        }
        let many: Vec<String> = (0..=MAX_DOMAIN_RULES)
            .map(|i| format!("d{i}.test"))
            .collect();
        assert_eq!(
            DomainRules::parse(&many[..MAX_DOMAIN_RULES])
                .unwrap()
                .0
                .len(),
            MAX_DOMAIN_RULES
        );
        assert!(DomainRules::parse(&many).is_err());
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(parse_domain_rule(&long).unwrap(), long);
        assert!(parse_domain_rule(&format!("{long}b")).is_err());
        assert!(parse_domain_rule(&format!("{label}a.test")).is_err());
        assert_eq!(
            DomainRules::parse(&["a.test".into(), "A.TEST.".into()])
                .unwrap()
                .0
                .len(),
            1
        );
    }

    /// The fake-resolver test asked for in #563: an answer becomes entries
    /// for its TTL (clamped) plus the grace, a repeat refreshes them, and
    /// the sweep takes them out of the route sink before the matcher.
    #[test]
    fn answers_become_entries_that_expire_after_ttl_and_grace() {
        let up = FakeResolver::default()
            .with(
                "www.example.com",
                &[
                    ("www.example.com", 300, Rdata::Cname("edge.cdn.net".into())),
                    ("edge.cdn.net", 60, a("198.51.100.4")),
                    (
                        "edge.cdn.net",
                        60,
                        Rdata::Aaaa("2001:db8::4".parse().unwrap()),
                    ),
                ],
            )
            .with("other.net", &[("other.net", 60, a("203.0.113.1"))]);
        let limits = Limits::default();
        let (s, routes) = split(&["example.com"], limits);
        let t0 = Instant::now();

        let mut r = up.resolve("other.net");
        assert_eq!(s.on_answer(&mut r, t0), Verdict::Release);
        assert!(s.learned().is_empty(), "no rule matches");

        let mut r = up.resolve("www.example.com");
        assert_eq!(s.on_answer(&mut r, t0), Verdict::Release);
        assert!(!s.learned().is_empty());
        assert_eq!(format!("{s:?}"), "DomainSplit { learned: 2 }");
        assert!(s.learned().contains(ip("198.51.100.4")));
        assert!(s.learned().contains(ip("2001:db8::4")));
        assert_eq!(routes.0.lock().unwrap().0.len(), 2);
        // The client is told the TTL yipd keeps (60 s, above the minimum).
        assert_eq!(dns_answer::parse(&r).unwrap().ttl, Some(60));

        // Still there inside TTL + grace.
        s.sweep(t0 + Duration::from_secs(60) + limits.grace - Duration::from_secs(1));
        assert!(s.learned().contains(ip("198.51.100.4")));
        // A repeat at 100 s extends it to 160 s + grace.
        let mut r = up.resolve("www.example.com");
        assert_eq!(
            s.on_answer(&mut r, t0 + Duration::from_secs(100)),
            Verdict::Release
        );
        s.sweep(t0 + Duration::from_secs(60) + limits.grace + Duration::from_secs(1));
        assert!(s.learned().contains(ip("198.51.100.4")), "refreshed");
        // Past it: gone from routes and matcher.
        s.sweep(t0 + Duration::from_secs(160) + limits.grace);
        assert!(s.learned().is_empty());
        assert!(routes.0.lock().unwrap().0.is_empty());
    }

    #[test]
    fn failed_update_never_extends_existing_leases() {
        let (s, routes) = split(&["x.test"], Limits::default());
        let start = Instant::now();
        let mut first = build_reply("x.test", &[("x.test", 30, a("192.0.2.1"))]);
        assert_eq!(s.on_answer(&mut first, start), Verdict::Release);
        let mut other = build_reply(
            "x.test",
            &[
                ("x.test", 3600, a("192.0.2.1")),
                ("x.test", 3600, a("192.0.2.2")),
            ],
        );
        routes.0.lock().unwrap().1 = true;
        assert!(matches!(
            s.on_answer(&mut other, start),
            Verdict::ServFail(_)
        ));
        assert_eq!(s.learned().len(), 1);
        routes.0.lock().unwrap().1 = false;
        s.sweep(start + Duration::from_secs(150));
        assert!(s.learned().is_empty());
        other[3] |= 3;
        assert!(matches!(
            s.on_answer(&mut other, start),
            Verdict::ServFail(_)
        ));
        assert!(routes.0.lock().unwrap().0.is_empty());
    }

    #[test]
    fn ttls_are_clamped_both_ways() {
        let limits = Limits::default();
        let (s, _) = split(&["example.com"], limits);
        let t0 = Instant::now();
        let mut r = build_reply("example.com", &[("example.com", 86_400, a("192.0.2.1"))]);
        assert_eq!(s.on_answer(&mut r, t0), Verdict::Release);
        assert_eq!(
            dns_answer::parse(&r).unwrap().ttl,
            Some(3600),
            "lowered for the client"
        );
        let mut r = build_reply(
            "zero.example.com",
            &[("zero.example.com", 0, a("192.0.2.2"))],
        );
        assert_eq!(s.on_answer(&mut r, t0), Verdict::Release);
        s.sweep(t0 + limits.min_ttl + limits.grace - Duration::from_secs(1));
        assert!(s.learned().contains(ip("192.0.2.2")), "kept for min_ttl");
        s.sweep(t0 + limits.min_ttl + limits.grace);
        assert!(!s.learned().contains(ip("192.0.2.2")));
    }

    /// The entry cap: an answer that would go over it gets SERVFAIL and
    /// adds nothing; nothing already there is dropped; a refresh of known
    /// addresses still works; expired entries make room.
    #[test]
    fn over_the_cap_is_servfail_and_nothing_is_dropped() {
        let limits = Limits {
            max_entries: 3,
            max_per_answer: 2,
            ..Limits::default()
        };
        let (s, routes) = split(&["example.com"], limits);
        let t0 = Instant::now();
        let reply = |n: &str, ips: &[&str]| {
            let recs: Vec<(&str, u32, Rdata)> = ips.iter().map(|i| (n, 60, a(i))).collect();
            build_reply(n, &recs)
        };
        assert_eq!(
            s.on_answer(&mut reply("a.example.com", &["192.0.2.1", "192.0.2.2"]), t0),
            Verdict::Release
        );
        let v = s.on_answer(&mut reply("b.example.com", &["192.0.2.3", "192.0.2.4"]), t0);
        assert!(
            matches!(&v, Verdict::ServFail(w) if w.contains("full")),
            "{v:?}"
        );
        assert_eq!(s.learned().len(), 2, "nothing added, nothing dropped");
        assert_eq!(routes.0.lock().unwrap().0.len(), 2);
        assert_eq!(s.status().1, 1);
        // Three addresses in one answer: over the per-answer cap.
        let v = s.on_answer(
            &mut reply("c.example.com", &["192.0.2.5", "192.0.2.6", "192.0.2.7"]),
            t0,
        );
        assert!(
            matches!(&v, Verdict::ServFail(w) if w.contains("one answer")),
            "{v:?}"
        );
        // Known addresses refresh at the cap; one new one still fits.
        assert_eq!(
            s.on_answer(&mut reply("a.example.com", &["192.0.2.1", "192.0.2.3"]), t0),
            Verdict::Release
        );
        assert_eq!(s.learned().len(), 3);
        let v = s.on_answer(&mut reply("d.example.com", &["192.0.2.9"]), t0);
        assert!(matches!(v, Verdict::ServFail(w) if w.contains("full")));
        assert_eq!(s.learned().len(), 3);
        assert!(!routes.0.lock().unwrap().0.contains(&ip("192.0.2.9")));
        // After expiry, there is room again.
        let later = t0 + Duration::from_secs(60) + limits.grace;
        assert_eq!(
            s.on_answer(&mut reply("d.example.com", &["192.0.2.9"]), later),
            Verdict::Release
        );
        assert_eq!(s.learned().len(), 1);
    }

    #[test]
    fn mesh_underlay_and_special_addresses_are_refused() {
        let (s, _) = split(&["example.com"], Limits::default());
        s.set_refused(
            vec![(ip("10.9.0.0"), 16), (ip("fd00::"), 8)],
            [ip("198.51.100.77")].into(),
        );
        let t0 = Instant::now();
        for bad in [
            "10.9.3.4",
            "198.51.100.77",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            let mut r = build_reply("x.example.com", &[("x.example.com", 60, a(bad))]);
            let v = s.on_answer(&mut r, t0);
            assert!(matches!(v, Verdict::ServFail(_)), "{bad}: {v:?}");
        }
        for bad in [
            "fd00::5",
            "fe80::1",
            "::1",
            "::",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            let mut r = build_reply(
                "x.example.com",
                &[("x.example.com", 60, Rdata::Aaaa(bad.parse().unwrap()))],
            );
            assert!(
                matches!(s.on_answer(&mut r, t0), Verdict::ServFail(_)),
                "{bad}"
            );
        }
        assert!(s.learned().is_empty());
        // LAN addresses are fine.
        let mut r = build_reply("x.example.com", &[("x.example.com", 60, a("192.168.1.5"))]);
        assert_eq!(s.on_answer(&mut r, t0), Verdict::Release);
    }

    #[test]
    fn sweep_retires_new_underlay_addresses_before_their_ttl() {
        let (s, routes) = split(&["example.com"], Limits::default());
        let now = Instant::now();
        let mut answer = build_reply(
            "example.com",
            &[
                ("example.com", 300, a("192.0.2.1")),
                ("example.com", 300, a("192.0.2.2")),
            ],
        );
        assert_eq!(s.on_answer(&mut answer, now), Verdict::Release);
        assert_eq!(s.learned().len(), 2);
        s.set_refused(vec![], [ip("192.0.2.1")].into());
        s.sweep(now);
        assert_eq!(routes.0.lock().unwrap().0, [ip("192.0.2.2")].into());
        assert!(!s.learned().contains(ip("192.0.2.1")));
        assert!(s.learned().contains(ip("192.0.2.2")));
        assert!(matches!(
            s.on_answer(&mut answer, now),
            Verdict::ServFail(_)
        ));
    }

    #[test]
    fn large_replies_are_limited_only_for_matching_questions() {
        let (s, _) = split(&["example.com"], Limits::default());
        let large = |name| {
            build_reply(
                name,
                &vec![(name, 7200, a("192.0.2.1")); dns_answer::MAX_ANSWERS + 1],
            )
        };
        let mut other = large("other.net");
        let original = other.clone();
        assert_eq!(s.on_answer(&mut other, Instant::now()), Verdict::Release);
        assert_eq!(other, original);
        assert!(matches!(
            s.on_answer(&mut large("WWW.Example.COM"), Instant::now()),
            Verdict::ServFail(reason) if reason.contains("too many answer records")
        ));
        assert!(s.learned().is_empty());
        assert_eq!(s.status().1, 1);
    }

    #[test]
    fn only_the_queried_name_counts_not_a_cname_target() {
        let (s, _) = split(&["bank.test"], Limits::default());
        let mut r = build_reply(
            "evil.net",
            &[
                ("evil.net", 60, Rdata::Cname("www.bank.test".into())),
                ("www.bank.test", 60, a("203.0.113.66")),
            ],
        );
        assert_eq!(s.on_answer(&mut r, Instant::now()), Verdict::Release);
        assert!(s.learned().is_empty());
    }

    #[test]
    fn a_failed_route_takes_the_entries_back_out_and_servfails() {
        let (s, routes) = split(&["example.com"], Limits::default());
        routes.0.lock().unwrap().1 = true;
        let mut r = build_reply("example.com", &[("example.com", 60, a("192.0.2.1"))]);
        let v = s.on_answer(&mut r, Instant::now());
        assert!(
            matches!(&v, Verdict::ServFail(w) if w.contains("route")),
            "{v:?}"
        );
        assert!(s.learned().is_empty());
    }

    #[test]
    fn an_unreadable_reply_is_servfail_only_with_rules() {
        let (s, _) = split(&["example.com"], Limits::default());
        assert!(matches!(
            s.on_answer(&mut [1, 2, 3], Instant::now()),
            Verdict::ServFail(_)
        ));
        let (none, _) = split(&[], Limits::default());
        assert_eq!(
            none.on_answer(&mut [1, 2, 3], Instant::now()),
            Verdict::Release
        );
    }
}
