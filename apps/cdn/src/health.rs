use crate::snapshot::{Route, Runtime, now_ms};
use async_trait::async_trait;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, LazyLock},
    time::Duration,
};

static TLS_CONNECTOR: LazyLock<std::result::Result<SslConnector, ()>> = LazyLock::new(|| {
    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|_| ())?;
    builder.set_verify(SslVerifyMode::PEER);
    Ok(builder.build())
});

const PROBE_INTERVAL: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const PROBE_BATCH_LIMIT: usize = 64;

pub struct OriginProbes {
    pub state: Arc<Runtime>,
}

fn probe_indices(cursor: &mut usize, total: usize) -> impl Iterator<Item = usize> {
    let start = *cursor;
    let count = total.min(PROBE_BATCH_LIMIT);
    *cursor = if total == 0 {
        0
    } else {
        (start + count) % total
    };
    (0..count).map(move |i| (start + i) % total)
}

#[async_trait]
impl BackgroundService for OriginProbes {
    async fn start(&self, mut stop: ShutdownWatch) {
        let mut ticker = tokio::time::interval(PROBE_INTERVAL);
        let mut cursor = 0;
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                _ = ticker.tick() => {}
            }
            let Some(snapshot) = self.state.current.load_full() else {
                continue;
            };
            if !snapshot.live()
                || self
                    .state
                    .draining
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                continue;
            }
            // Several hostnames can point at one route. Stable site order
            // prevents larger pools from starving behind the first batch.
            let now = now_ms();
            let sites: BTreeMap<_, _> = snapshot
                .routes
                .values()
                .filter(|route| route.expires > now)
                .map(|route| (route.binding.site, route))
                .collect();
            let mut targets = Vec::new();
            for route in sites.into_values() {
                for index in 0..route.origins.len() {
                    targets.push((route, index));
                }
            }
            let mut jobs = Vec::with_capacity(targets.len().min(PROBE_BATCH_LIMIT));
            for i in probe_indices(&mut cursor, targets.len()) {
                let (route, index) = targets[i];
                let route = Arc::clone(route);
                let active = Arc::clone(&snapshot);
                if route.origins[index].quic.is_some() {
                    jobs.push(tokio::spawn(async move {
                        if !active.live() || route.expires <= now_ms() {
                            return;
                        }
                        let origin = &route.origins[index];
                        if crate::proxy::upstream_h3::healthy(origin).await {
                            route.mark_origin_success(index)
                        } else {
                            route.mark_origin_failure(index, now_ms().max(0) as u64)
                        }
                    }));
                    continue;
                }
                jobs.push(tokio::task::spawn_blocking(move || {
                    if active.live() && route.expires > now_ms() {
                        probe(route.as_ref(), index);
                    }
                }));
            }
            for job in jobs {
                let _ = job.await;
            }
        }
    }
}

fn probe(route: &Route, index: usize) {
    let Some(origin) = route.origins.get(index) else {
        return;
    };
    let result = connect_and_request(
        origin.address,
        origin.host.as_str(),
        origin.tls_name.as_str(),
    );
    if result {
        route.mark_origin_success(index);
    } else {
        route.mark_origin_failure(index, now_ms().max(0) as u64);
    }
}

fn connect_and_request(address: SocketAddr, host: &str, tls_name: &str) -> bool {
    let Ok(tcp) = TcpStream::connect_timeout(&address, PROBE_TIMEOUT) else {
        return false;
    };
    if tcp.set_read_timeout(Some(PROBE_TIMEOUT)).is_err()
        || tcp.set_write_timeout(Some(PROBE_TIMEOUT)).is_err()
    {
        return false;
    }
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: edge-cdn-health/1\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    );
    if tls_name.is_empty() {
        return exchange(tcp, request.as_bytes());
    }
    let Ok(base) = TLS_CONNECTOR.as_ref() else {
        return false;
    };
    let Ok(connector) = base.configure() else {
        return false;
    };
    let Ok(mut stream) = connector.connect(tls_name, tcp) else {
        return false;
    };
    exchange(&mut stream, request.as_bytes())
}

fn exchange<S: Read + Write>(mut stream: S, request: &[u8]) -> bool {
    if stream.write_all(request).is_err() {
        return false;
    }
    // A status line can arrive in multiple TCP segments. Read only its
    // fixed prefix. A 4xx at / can be normal for an authenticated origin.
    let mut prefix = [0_u8; 13];
    stream.read_exact(&mut prefix).is_ok()
        && matches!(&prefix[..9], b"HTTP/1.0 " | b"HTTP/1.1 ")
        && matches!(prefix[9], b'2'..=b'4')
        && prefix[10..12].iter().all(u8::is_ascii_digit)
        && matches!(prefix[12], b' ' | b'\r')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener, thread};

    #[test]
    fn probe_batches_visit_every_target_and_handle_pool_changes() {
        let mut cursor = 0;
        let size = 2 * PROBE_BATCH_LIMIT + 5;
        let mut indices = Vec::new();
        for _ in 0..3 {
            indices.extend(probe_indices(&mut cursor, size));
        }
        assert!(indices.iter().take(size).copied().eq(0..size));
        assert_eq!(probe_indices(&mut cursor, 1).collect::<Vec<_>>(), [0]);
        assert_eq!(probe_indices(&mut cursor, 0).count(), 0);
    }

    #[test]
    fn probe_reads_fragmented_status_without_accepting_gateway_errors() {
        struct Fragments(&'static [u8]);
        impl Read for Fragments {
            fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
                self.0.read(&mut dst[..1])
            }
        }
        impl Write for Fragments {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(exchange(&mut Fragments(b"HTTP/1.1 204 OK\r\n"), b"x"));
        assert!(exchange(
            &mut Fragments(b"HTTP/1.0 403 Forbidden\r\n"),
            b"x"
        ));
        assert!(!exchange(
            &mut Fragments(b"HTTP/1.1 503 Unavailable\r\n"),
            b"x"
        ));
        assert!(!exchange(
            &mut Fragments(b"HTTP/1.1 2000 invalid\r\n"),
            b"x"
        ));
    }

    #[test]
    fn probe_accepts_bounded_http_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 512];
            let _ = stream.read(&mut request);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        });
        assert!(connect_and_request(address, "origin.test", ""));
        worker.join().unwrap();
    }

    #[test]
    fn probe_rejects_non_http_and_closed_peers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 512];
            let _ = stream.read(&mut request);
            stream.write_all(b"not an HTTP origin").unwrap();
        });
        assert!(!connect_and_request(address, "origin.test", ""));
        worker.join().unwrap();
        assert!(!connect_and_request(address, "origin.test", ""));
    }
}
