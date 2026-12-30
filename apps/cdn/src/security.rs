//! EdgeNode writes a private, service-specific snapshot. Never wait for a
//! control-plane round trip or read the filesystem inside a client request.
use crate::snapshot::{now_ms, read_private_exact, write_private_atomic};
use anyhow::{Result, ensure};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use ipnet::IpNet;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use serde::Deserialize;
use std::{net::IpAddr, path::PathBuf, sync::Arc, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    machine: String,
    revision: String,
    sources: Vec<Denied>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Denied {
    source: String,
    expires: i64,
}

#[derive(Default)]
struct Active {
    revision: u64,
    sources: Vec<(IpNet, i64)>,
}
pub struct Guard {
    dir: PathBuf,
    machine: String,
    active: ArcSwap<Active>,
}
impl Guard {
    pub fn new(dir: PathBuf, machine: String) -> Arc<Self> {
        let g = Arc::new(Self {
            dir,
            machine,
            active: ArcSwap::from_pointee(Active::default()),
        });
        let _ = g.refresh(true);
        g
    }
    fn refresh(&self, heartbeat: bool) -> Result<()> {
        let bytes = read_private_exact(&self.dir.join("security-filter.json"), 65536)?;
        let f: Filter = serde_json::from_slice(&bytes)?;
        let revision = f.revision.parse::<u64>()?;
        let current = self.active.load().revision;
        ensure!(
            f.machine == self.machine
                && revision > 0
                && revision >= current
                && f.sources.len() <= 256
        );
        let mut sources = Vec::with_capacity(f.sources.len());
        for r in f.sources {
            let net: IpNet = r.source.parse()?;
            ensure!(
                net.network() == net.addr()
                    && net.prefix_len() >= if net.addr().is_ipv4() { 16 } else { 64 }
                    && r.expires > 0
            );
            sources.push((net, r.expires));
        }
        self.active.store(Arc::new(Active { revision, sources }));
        if current != revision || heartbeat {
            write_private_atomic(
                &self.dir,
                "security-filter.ack",
                format!("{}/{revision}", self.machine).as_bytes(),
            )?;
        }
        Ok(())
    }
    pub fn blocked(&self, peer: IpAddr) -> bool {
        let now = now_ms() / 1000;
        self.active
            .load()
            .sources
            .iter()
            .any(|(net, end)| *end > now && net.contains(&peer.to_canonical()))
    }
}

pub struct Watch(pub Arc<Guard>);
#[async_trait]
impl BackgroundService for Watch {
    async fn start(&self, mut stop: ShutdownWatch) {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut n = 0;
        loop {
            tokio::select! {_=stop.changed()=>return,_=tick.tick()=>{}}
            let guard = self.0.clone();
            let _ = tokio::task::spawn_blocking(move || guard.refresh(n == 0)).await;
            n = (n + 1) % 10;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn denies_current_sources_and_rejects_old_snapshots() {
        let d = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let machine = "11".repeat(16);
        let guard = Guard::new(d.path().into(), machine.clone());
        let write = |v: &str, sources: serde_json::Value| {
            write_private_atomic(
                d.path(),
                "security-filter.json",
                serde_json::to_string(
                    &serde_json::json!({"machine":machine,"revision":v,"sources":sources}),
                )
                .unwrap()
                .as_bytes(),
            )
            .unwrap()
        };
        write(
            "3",
            serde_json::json!([{"source":"192.0.2.0/24","expires":4102444800_i64},{"source":"2001:db8::/64","expires":100}]),
        );
        guard.refresh(false).unwrap();
        let ip = "::ffff:192.0.2.5".parse().unwrap();
        assert!(guard.blocked(ip));
        assert!(!guard.blocked("2001:db8::1".parse().unwrap()));
        write("2", serde_json::json!([]));
        assert!(guard.refresh(false).is_err());
        assert!(guard.blocked(ip));
        write("4", serde_json::json!([]));
        guard.refresh(false).unwrap();
        assert!(!guard.blocked(ip));
    }
}
