//! Optional, non-blocking forwarding of alerts to a loopback Membus v2 key-value endpoint.
//!
//! The caller never waits on the network: alerts enter a bounded queue and a single worker thread
//! performs one `PUT /v2/kv/{namespace}/{key}` per alert with short timeouts. A full queue or an
//! unavailable endpoint drops the forwarded copy; the local alert log remains the record.

use super::detect::Alert;
use crate::record::js;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::Duration;

const QUEUE: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RESPONSE: u64 = 64 * 1024;

/// A loopback Membus v2 endpoint and the namespace alerts are written to. Both come from the operator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MembusTarget {
    addr: SocketAddr,
    host: String,
    namespace: String,
}

impl MembusTarget {
    /// Accepts `http://127.0.0.1:PORT`, `http://localhost:PORT` or `http://[::1]:PORT`, with an
    /// optional trailing `/`. Remote, TLS, credentialed or path-bearing URLs are refused: alerts carry
    /// local process details and this sink sends no authorization.
    pub fn parse(url: &str, namespace: &str) -> Result<Self, String> {
        let refuse = || format!("--membus must be a loopback http://HOST:PORT URL: {url}");
        let rest = url.strip_prefix("http://").ok_or_else(refuse)?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = rest.rsplit_once(':').ok_or_else(refuse)?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0).ok_or_else(refuse)?;
        let ip = match host {
            "127.0.0.1" | "localhost" => IpAddr::V4(Ipv4Addr::LOCALHOST),
            "[::1]" => IpAddr::V6(Ipv6Addr::LOCALHOST),
            _ => return Err(refuse()),
        };
        let valid_namespace = !namespace.is_empty()
            && namespace.len() <= 128
            && namespace
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !valid_namespace {
            return Err(format!("invalid Membus namespace: {namespace}"));
        }
        Ok(Self {
            addr: SocketAddr::new(ip, port),
            host: format!("{host}:{port}"),
            namespace: namespace.to_owned(),
        })
    }

    /// The complete HTTP/1.1 request writing `value` under `key`. Keys from [`Alert::key`] contain
    /// only ASCII alphanumerics and `-`, so the path needs no escaping; other keys are refused.
    pub fn request(&self, key: &str, value: &str) -> Option<String> {
        self.request_with_idempotency(key, key, value)
    }

    /// Complete HTTP/1.1 request writing `value` under `key` with an explicit
    /// `X-Membus-Idempotency-Key` (allowing mutable heads such as orphan-scan re-scans to bind
    /// idempotency to the payload digest instead of failing with `409 idempotency_conflict`).
    pub fn request_with_idempotency(
        &self,
        key: &str,
        idempotency_key: &str,
        value: &str,
    ) -> Option<String> {
        let valid_token = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        };
        if !valid_token(key) || !valid_token(idempotency_key) {
            return None;
        }
        let body = format!(
            r#"{{"ack":"Fast","expected":"Any","value_utf8":{}}}"#,
            js(value)
        );
        Some(format!(
            "PUT /v2/kv/{}/{key} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nX-Membus-Idempotency-Key: {idempotency_key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.namespace,
            self.host,
            body.len()
        ))
    }

    fn put(&self, request: &str) -> io::Result<u16> {
        let mut stream = TcpStream::connect_timeout(&self.addr, CONNECT_TIMEOUT)?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.write_all(request.as_bytes())?;
        let mut response = Vec::new();
        stream.take(MAX_RESPONSE).read_to_end(&mut response)?;
        let status = response
            .split(|b| *b == b'\r' || *b == b'\n')
            .next()
            .and_then(|line| std::str::from_utf8(line).ok())
            .and_then(|line| line.split(' ').nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no HTTP status"))?;
        Ok(status)
    }
}

/// Delivery counters, readable while the worker runs.
#[derive(Debug, Default)]
pub struct MembusCounts {
    pub delivered: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
}

/// The non-blocking alert forwarder.
pub struct MembusSink {
    queue: SyncSender<(String, String, String)>,
    counts: Arc<MembusCounts>,
    worker: std::thread::JoinHandle<()>,
}

impl MembusSink {
    /// Starts the forwarding thread (an in-process thread; no child process is created).
    pub fn start(target: MembusTarget) -> Self {
        let (queue, pending) = mpsc::sync_channel(QUEUE);
        let counts = Arc::new(MembusCounts::default());
        let worker_counts = Arc::clone(&counts);
        let worker = std::thread::spawn(move || forward(&target, &pending, &worker_counts));
        Self {
            queue,
            counts,
            worker,
        }
    }

    /// Queues an alert without waiting. Returns false when the copy was dropped.
    pub fn offer(&self, alert: &Alert) -> bool {
        self.offer_record(alert.key(), alert.ndjson())
    }

    /// Queues any keyed record line without waiting. Returns false when the copy was dropped.
    pub fn offer_record(&self, key: String, value: String) -> bool {
        let idempotency_key = key.clone();
        match self.queue.try_send((key, idempotency_key, value)) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.counts.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Blocking enqueue for one-shot commands (such as `orphan-scan`) so reports with more than
    /// `QUEUE` records do not drop excess items; binds `X-Membus-Idempotency-Key` to the payload
    /// digest so re-scans of a stable key with an updated body succeed instead of returning 409.
    pub fn send_record_versioned(&self, key: String, value: String) -> bool {
        let digest = crate::process_starts::sha256_hex(value.as_bytes());
        let idempotency_key = format!("{key}-{}", &digest[..16]);
        match self.queue.send((key, idempotency_key, value)) {
            Ok(()) => true,
            Err(_) => {
                self.counts.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn counts(&self) -> &MembusCounts {
        &self.counts
    }

    /// Stops accepting records and waits up to `wait` for queued ones to be sent, for one-shot
    /// commands. Returns whether the queue drained; records still queued after `wait` are abandoned
    /// with the worker thread, which ends with the process.
    pub fn finish(self, wait: Duration) -> (bool, Arc<MembusCounts>) {
        let Self {
            queue,
            counts,
            worker,
        } = self;
        drop(queue);
        let deadline = std::time::Instant::now() + wait;
        while !worker.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let drained = worker.is_finished();
        if drained {
            let _ = worker.join();
        }
        (drained, counts)
    }
}

fn forward(
    target: &MembusTarget,
    pending: &Receiver<(String, String, String)>,
    counts: &MembusCounts,
) {
    for (key, idempotency_key, value) in pending {
        let ok = target
            .request_with_idempotency(&key, &idempotency_key, &value)
            .is_some_and(|request| target.put(&request).is_ok_and(|s| (200..300).contains(&s)));
        let counter = if ok {
            &counts.delivered
        } else {
            &counts.failed
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}
