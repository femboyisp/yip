//! Kernel routes for controller-managed peers, applied off the packet loop (#370).
//!
//! The packet loop hands the full desired route set to a background thread
//! ([`RouteSync::set`], non-blocking); the thread keeps only the latest set,
//! diffs it against what it installed, and runs `ip route replace` / `ip
//! route del` for the difference alone. Routes it never installed (static
//! config, mesh mode) are never deleted.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::mpsc;

/// One kernel route on the tunnel device, host bits masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Route {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl Route {
    pub fn v4(ip: Ipv4Addr, prefix: u8) -> Self {
        let p = prefix.min(32);
        let bits = if p == 0 {
            0
        } else {
            u32::from(ip) & (u32::MAX << (32 - p))
        };
        Route::V4(Ipv4Addr::from(bits), p)
    }

    pub fn v6(ip: Ipv6Addr, prefix: u8) -> Self {
        let p = prefix.min(128);
        let bits = if p == 0 {
            0
        } else {
            u128::from(ip) & (u128::MAX << (128 - p))
        };
        Route::V6(Ipv6Addr::from(bits), p)
    }

    fn family_and_arg(&self) -> (&'static str, String) {
        match self {
            Route::V4(ip, p) => ("-4", format!("{ip}/{p}")),
            Route::V6(ip, p) => ("-6", format!("{ip}/{p}")),
        }
    }
}

/// The routes to add and to delete to go from `installed` to `desired`.
pub fn diff(installed: &BTreeSet<Route>, desired: &BTreeSet<Route>) -> (Vec<Route>, Vec<Route>) {
    let add = desired.difference(installed).copied().collect();
    let del = installed.difference(desired).copied().collect();
    (add, del)
}

/// Applies routes to the kernel; a seam for tests.
pub trait RouteOps: Send + 'static {
    fn replace(&mut self, r: Route) -> Result<(), String>;
    fn delete(&mut self, r: Route) -> Result<(), String>;
}

/// [`RouteOps`] through `ip route` on one device.
pub struct IpRoute {
    pub device: String,
}

impl IpRoute {
    fn run(&self, verb: &str, r: Route) -> Result<(), String> {
        let (fam, arg) = r.family_and_arg();
        let status = Command::new("ip")
            .args([fam, "route", verb, &arg, "dev", &self.device])
            .status()
            .map_err(|e| format!("run ip: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "`ip {fam} route {verb} {arg} dev {}` exited {status}",
                self.device
            ))
        }
    }
}

impl RouteOps for IpRoute {
    fn replace(&mut self, r: Route) -> Result<(), String> {
        self.run("replace", r)
    }
    fn delete(&mut self, r: Route) -> Result<(), String> {
        self.run("del", r)
    }
}

/// Brings `installed` to `desired` through `ops`: deletes first, then adds.
/// A route whose add fails stays out of `installed`, so the next set retries
/// it; a route whose delete fails is forgotten (it was most likely gone).
pub fn apply(ops: &mut dyn RouteOps, installed: &mut BTreeSet<Route>, desired: &BTreeSet<Route>) {
    let (add, del) = diff(installed, desired);
    for r in del {
        if let Err(e) = ops.delete(r) {
            eprintln!("yipd: ctrl route removal: {e}");
        }
        installed.remove(&r);
    }
    for r in add {
        match ops.replace(r) {
            Ok(()) => {
                installed.insert(r);
            }
            Err(e) => eprintln!("yipd: ctrl route install: {e}"),
        }
    }
}

/// Handle to the background route thread (`yipd-ctrl-routes`).
#[derive(Debug)]
pub struct RouteSync {
    tx: mpsc::Sender<BTreeSet<Route>>,
}

impl RouteSync {
    /// Starts the thread; it exits when the handle is dropped.
    pub fn spawn(mut ops: Box<dyn RouteOps>) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<BTreeSet<Route>>();
        std::thread::Builder::new()
            .name("yipd-ctrl-routes".into())
            .spawn(move || {
                let _ = yip_io::unpin_current_thread();
                let mut installed = BTreeSet::new();
                while let Ok(mut desired) = rx.recv() {
                    // Only the latest set matters.
                    while let Ok(newer) = rx.try_recv() {
                        desired = newer;
                    }
                    apply(ops.as_mut(), &mut installed, &desired);
                }
            })
            .map_err(|e| format!("spawn yipd-ctrl-routes: {e}"))?;
        Ok(Self { tx })
    }

    /// Hands the full desired set to the thread without blocking.
    pub fn set(&self, desired: BTreeSet<Route>) {
        let _ = self.tx.send(desired);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Default, Clone)]
    struct Log(Arc<Mutex<Vec<String>>>);

    struct Fake {
        log: Log,
        fail_add: Option<Route>,
    }

    impl RouteOps for Fake {
        fn replace(&mut self, r: Route) -> Result<(), String> {
            self.log.0.lock().unwrap().push(format!("add {r:?}"));
            if self.fail_add == Some(r) {
                return Err("boom".into());
            }
            Ok(())
        }
        fn delete(&mut self, r: Route) -> Result<(), String> {
            self.log.0.lock().unwrap().push(format!("del {r:?}"));
            Err("gone".into())
        }
    }

    fn set(routes: &[Route]) -> BTreeSet<Route> {
        routes.iter().copied().collect()
    }

    #[test]
    fn routes_are_masked() {
        assert_eq!(
            Route::v4("192.168.1.77".parse().unwrap(), 24),
            Route::V4("192.168.1.0".parse().unwrap(), 24)
        );
        assert_eq!(
            Route::v4("10.1.2.3".parse().unwrap(), 0),
            Route::V4(Ipv4Addr::UNSPECIFIED, 0)
        );
        assert_eq!(
            Route::v4("10.1.2.3".parse().unwrap(), 40),
            Route::V4("10.1.2.3".parse().unwrap(), 32)
        );
        assert_eq!(
            Route::v6("fd00::77".parse().unwrap(), 64),
            Route::V6("fd00::".parse().unwrap(), 64)
        );
        assert_eq!(
            Route::v6("fd00::77".parse().unwrap(), 0),
            Route::V6(Ipv6Addr::UNSPECIFIED, 0)
        );
        assert_eq!(
            Route::v6("fd00::77".parse().unwrap(), 200),
            Route::V6("fd00::77".parse().unwrap(), 128)
        );
    }

    #[test]
    fn only_the_difference_is_applied() {
        let a = Route::v4("10.0.0.2".parse().unwrap(), 32);
        let b = Route::v4("10.0.0.3".parse().unwrap(), 32);
        let c = Route::v6("fd00::3".parse().unwrap(), 128);
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            fail_add: None,
        };
        let mut installed = BTreeSet::new();
        apply(&mut ops, &mut installed, &set(&[a, b]));
        assert_eq!(installed, set(&[a, b]));
        log.0.lock().unwrap().clear();

        // Same set again: nothing runs.
        apply(&mut ops, &mut installed, &set(&[a, b]));
        assert!(log.0.lock().unwrap().is_empty());

        // b goes, c comes: one delete (forgotten even though it failed), one add.
        apply(&mut ops, &mut installed, &set(&[a, c]));
        assert_eq!(installed, set(&[a, c]));
        assert_eq!(
            *log.0.lock().unwrap(),
            vec![format!("del {b:?}"), format!("add {c:?}")]
        );
    }

    #[test]
    fn a_failed_add_is_retried_with_the_next_set() {
        let a = Route::v4("10.0.0.2".parse().unwrap(), 32);
        let log = Log::default();
        let mut ops = Fake {
            log: log.clone(),
            fail_add: Some(a),
        };
        let mut installed = BTreeSet::new();
        apply(&mut ops, &mut installed, &set(&[a]));
        assert!(installed.is_empty());
        ops.fail_add = None;
        apply(&mut ops, &mut installed, &set(&[a]));
        assert_eq!(installed, set(&[a]));
        assert_eq!(log.0.lock().unwrap().len(), 2);
    }

    #[test]
    fn the_thread_applies_the_latest_set() {
        let a = Route::v4("10.0.0.2".parse().unwrap(), 32);
        let log = Log::default();
        let sync = RouteSync::spawn(Box::new(Fake {
            log: log.clone(),
            fail_add: None,
        }))
        .unwrap();
        sync.set(set(&[a]));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while log.0.lock().unwrap().is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(*log.0.lock().unwrap(), vec![format!("add {a:?}")]);
    }
}
