use crate::snapshot::{Route, Runtime, now_ms};
use async_trait::async_trait;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

const PROBE_INTERVAL: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const PROBE_BATCH_LIMIT: usize = 64;

pub struct OriginProbes {
    pub state: Arc<Runtime>,
}

#[async_trait]
impl BackgroundService for OriginProbes {
    async fn start(&self, mut stop: ShutdownWatch) {
        let mut ticker = tokio::time::interval(PROBE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                _ = ticker.tick() => {}
            }
            let Some(snapshot) = self.state.current.load_full() else {
                continue;
            };
            let mut targets = Vec::new();
            for route in snapshot.routes.values().take(PROBE_BATCH_LIMIT) {
                for index in 0..route.origins.len() {
                    targets.push((route.clone(), index));
                }
            }
            let mut jobs = Vec::with_capacity(targets.len());
            for (route, index) in targets.into_iter().take(PROBE_BATCH_LIMIT) {
                jobs.push(tokio::task::spawn_blocking(move || {
                    probe(route.as_ref(), index);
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
    let Ok(mut builder) = SslConnector::builder(SslMethod::tls()) else {
        return false;
    };
    builder.set_verify(SslVerifyMode::PEER);
    let Ok(connector) = builder.build().configure() else {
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
    let mut response = [0_u8; 256];
    let Ok(read) = stream.read(&mut response) else {
        return false;
    };
    if read < 12 || !response[..read].starts_with(b"HTTP/1.") {
        return false;
    }
    let Some(status) = response[..read]
        .split(|byte| *byte == b' ')
        .nth(1)
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|value| value.parse::<u16>().ok())
    else {
        return false;
    };
    (100..=599).contains(&status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener, thread};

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
