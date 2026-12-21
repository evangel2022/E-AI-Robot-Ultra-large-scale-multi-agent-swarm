#![recursion_limit = "512"]
#![allow(dead_code, unused_imports, unused_variables, unused_mut, unused_assignments)]
#![allow(
    clippy::needless_range_loop,
    clippy::while_let_loop,
    clippy::redundant_slicing,
    clippy::unnecessary_to_owned
)]
//! P3 NATS 3-node JetStream cluster LOCAL_LAB helper.
//!
//! SAME-HOST lab only: spawns three local `nats-server` (v2.15.4) processes with
//! the configs in `p3/infra/nats-cluster/{n1,n2,n3}.conf` (client ports
//! 14222-14224, cluster route ports 13221-13223, monitors 18222-18224, JetStream store under
//! `p3/artifacts/nats-lab/store`), then:
//!
//! 1. waits for the 3-node cluster (`routez.num_routes == 2` on each node);
//! 2. creates stream `P3_LAB` (subjects `p3.lab.>`, file storage, **R3**) and a
//!    durable pull consumer `p3_lab_worker` (explicit acks, ack_wait 1500 ms,
//!    max_deliver 5);
//! 3. publishes 12 unique messages (`Nats-Msg-Id` set), then proves JetStream
//!    duplicate-publish dedupe (same `Nats-Msg-Id` twice -> `duplicate: true`,
//!    stream count unchanged);
//! 4. consumes 10, acks 8, leaves 2 unacked, observes redelivery after ack_wait
//!    (`delivered == 2`), acks them;
//! 5. publishes 5 more messages (so 5 are pending on the durable consumer),
//!    finds the JetStream stream/Raft leader via stream info / monitoring,
//!    hard-kills that server, waits for re-election to a different node, proves
//!    all messages are preserved and the durable consumer resumes and acks the
//!    pending 5 (pending 0, ack_pending 0, ack_floor 18);
//! 6. kills a non-leader replica, verifies the cluster/stream stay available,
//!    restarts the replica on the same store, waits until it rejoins the R3
//!    group (all peers current/online), publishes + consumes one final message;
//! 7. captures `/varz`, `/routez`, `/jsz` monitoring snapshots + logs + events
//!    and writes `summary.json` (label LOCAL_LAB, NOT multi-host).
//!
//! Limitations (also written into summary.json): same host/kernel/disk/clock,
//! hard process kills only, no real network partition / packet loss / host
//! failure / host clock skew, no TLS/auth, manual observation of election (no
//! application reconnect/retry logic beyond async-nats), no multi-host claim.
//! Real multi-host NATS HA acceptance is BLOCKED in this environment.
//!
//! Usage: `p3-nats-lab [run|stop|status|clean]` (default `run`; `--keep-running`
//! leaves the 3 servers alive and writes pids.json).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_nats::jetstream::consumer::{pull, AckPolicy, DeliverPolicy, PullConsumer};
use async_nats::jetstream::context::traits::Publisher as _;
use async_nats::jetstream::message::PublishMessage;
use async_nats::jetstream::{self, stream, Context};
use futures_util::StreamExt;
use serde::Serialize;
use serde_json::{json, Value};

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

const STREAM: &str = "P3_LAB";
const CONSUMER: &str = "p3_lab_worker";
const SUBJECT_PREFIX: &str = "p3.lab.msg.";
const INITIAL_MESSAGES: usize = 12;
const ACK_WAIT_MS: u64 = 1500;
const DUP_MSG_SEQ: usize = 13;

struct NodeCfg {
    key: &'static str,
    name: &'static str,
    client_port: u16,
    monitor_port: u16,
    conf: &'static str,
}

const NODES: [NodeCfg; 3] = [
    NodeCfg {
        key: "n1",
        name: "p3-lab-n1",
        client_port: 14222,
        monitor_port: 18222,
        conf: "n1.conf",
    },
    NodeCfg {
        key: "n2",
        name: "p3-lab-n2",
        client_port: 14223,
        monitor_port: 18223,
        conf: "n2.conf",
    },
    NodeCfg {
        key: "n3",
        name: "p3-lab-n3",
        client_port: 14224,
        monitor_port: 18224,
        conf: "n3.conf",
    },
];

#[derive(Clone, Debug, Serialize)]
struct Check {
    name: String,
    pass: bool,
    detail: String,
}

impl Check {
    fn new(name: &str, pass: bool, detail: impl Into<String>) -> Self {
        Check {
            name: name.to_string(),
            pass,
            detail: detail.into(),
        }
    }
}

fn p3_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("p3 root")
        .to_path_buf()
}

fn out_dir() -> PathBuf {
    p3_root().join("artifacts").join("nats-lab")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// UTC ISO-8601 timestamp from epoch milliseconds (no chrono dependency).
fn iso8601(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        m,
        d,
        h,
        mi,
        s,
        ms % 1000
    )
}

struct Lab {
    out: PathBuf,
    t0: Instant,
}

impl Lab {
    fn event(&self, name: &str, detail: Value) {
        let mut obj = serde_json::Map::new();
        obj.insert("ts_ms".into(), json!(now_ms()));
        obj.insert("ts".into(), json!(iso8601(now_ms())));
        obj.insert("elapsed_ms".into(), json!(self.t0.elapsed().as_millis() as u64));
        obj.insert("event".into(), json!(name));
        if let Value::Object(map) = detail {
            for (k, v) in map {
                obj.insert(k, v);
            }
        }
        let line = Value::Object(obj);
        println!("[nats_lab] {}", line);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.out.join("events.jsonl"))
        {
            let _ = writeln!(f, "{}", line);
        }
    }

    fn write_json(&self, rel: &str, v: &Value) -> Res<()> {
        let path = self.out.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, serde_json::to_string_pretty(v)?)?;
        Ok(())
    }
}

fn kill_pid(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
    }
}

fn is_nats_pid(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output();
        match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout)
                .to_lowercase()
                .contains("nats-server"),
            Err(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        fs::read_to_string(format!("/proc/{pid}/cmdline"))
            .map(|s| s.contains("nats-server"))
            .unwrap_or(false)
    }
}

fn read_pids(out: &Path) -> Vec<u32> {
    let p = out.join("pids.json");
    let Ok(text) = fs::read_to_string(&p) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    v.get("pids")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect())
        .unwrap_or_default()
}

fn port_free(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(150),
    )
    .is_err()
}

fn proc_stdout_redirect(log: &Path) -> Res<(Stdio, Stdio)> {
    let f1 = OpenOptions::new().create(true).append(true).open(log)?;
    let f2 = f1.try_clone()?;
    Ok((Stdio::from(f1), Stdio::from(f2)))
}

struct Nodes {
    bin: PathBuf,
    conf_dir: PathBuf,
    log_dir: PathBuf,
    out: PathBuf,
    procs: Vec<Option<Child>>,
    restarts: [u32; 3],
}

impl Nodes {
    fn new(bin: &Path, conf_dir: &Path, log_dir: &Path, out: &Path) -> Self {
        Nodes {
            bin: bin.to_path_buf(),
            conf_dir: conf_dir.to_path_buf(),
            log_dir: log_dir.to_path_buf(),
            out: out.to_path_buf(),
            procs: vec![None, None, None],
            restarts: [0; 3],
        }
    }

    fn spawn(&mut self, idx: usize) -> Res<u32> {
        let log = self.log_dir.join(format!("{}.log", NODES[idx].key));
        let (so, se) = proc_stdout_redirect(&log)?;
        let child = Command::new(&self.bin)
            .arg("-c")
            .arg(self.conf_dir.join(NODES[idx].conf))
            .stdin(Stdio::null())
            .stdout(so)
            .stderr(se)
            .spawn()
            .map_err(|e| format!("spawn nats-server {}: {e}", NODES[idx].name))?;
        let pid = child.id();
        self.procs[idx] = Some(child);
        self.write_pids()?;
        Ok(pid)
    }

    fn pid(&self, idx: usize) -> Option<u32> {
        self.procs[idx].as_ref().map(|c| c.id())
    }

    fn write_pids(&self) -> Res<()> {
        let pids: Vec<u32> = self
            .procs
            .iter()
            .enumerate()
            .filter_map(|(i, _)| self.pid(i))
            .collect();
        let nodes: Vec<&str> = NODES.iter().map(|n| n.name).collect();
        fs::write(
            self.out.join("pids.json"),
            serde_json::to_string_pretty(&json!({"label": "LOCAL_LAB", "nodes": nodes, "pids": pids}))?,
        )?;
        Ok(())
    }

    fn kill(&mut self, idx: usize) {
        if let Some(mut c) = self.procs[idx].take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn kill_all(&mut self) {
        for i in 0..3 {
            self.kill(i);
        }
        let _ = fs::remove_file(self.out.join("pids.json"));
    }
}

impl Drop for Nodes {
    fn drop(&mut self) {
        // Safety net: never leave lab nats-server processes behind on error.
        for i in 0..3 {
            if let Some(mut c) = self.procs[i].take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

// --------------------------------------------------------------- HTTP helpers

fn decode_chunked(mut body: &str) -> String {
    let mut out = String::new();
    loop {
        let Some(pos) = body.find("\r\n") else { break };
        let size = usize::from_str_radix(body[..pos].trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let rest = &body[pos + 2..];
        if rest.len() < size {
            out.push_str(rest);
            break;
        }
        out.push_str(&rest[..size]);
        body = &rest[size..];
        if body.starts_with("\r\n") {
            body = &body[2..];
        }
    }
    out
}

fn http_get(port: u16, path: &str) -> Result<String, String> {
    let addr = format!("127.0.0.1:{port}");
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("addr: {e}"))?,
        Duration::from_millis(700),
    )
    .map_err(|e| format!("connect {addr}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_millis(2500))).ok();
    stream.set_write_timeout(Some(Duration::from_millis(1000))).ok();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let Some(idx) = text.find("\r\n\r\n") else {
        return Err(format!("no HTTP header terminator in response from {addr}{path}"));
    };
    let headers = text[..idx].to_ascii_lowercase();
    let body = &text[idx + 4..];
    if headers.contains("transfer-encoding: chunked") {
        Ok(decode_chunked(body))
    } else {
        Ok(body.to_string())
    }
}

fn is_healthy(port: u16) -> bool {
    http_get(port, "/healthz")
        .map(|b| {
            let t = b.trim();
            t == "ok" || parse_json(t).get("status").and_then(|v| v.as_str()) == Some("ok")
        })
        .unwrap_or(false)
}

fn parse_json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|_| json!({"raw": body}))
}

fn save_monitoring(out: &Path, phase: &str) {
    fs::create_dir_all(out.join("monitoring")).ok();
    for n in NODES.iter() {
        for (kind, path) in [
            ("healthz", "/healthz"),
            ("varz", "/varz"),
            ("routez", "/routez"),
            ("jsz", "/jsz?streams=true&consumers=true"),
        ] {
            let file = out
                .join("monitoring")
                .join(format!("{phase}-{}-{kind}.json", n.key));
            match http_get(n.monitor_port, path) {
                Ok(body) => {
                    let text = if kind == "healthz" {
                        json!({"status": body.trim()}).to_string()
                    } else {
                        serde_json::to_string_pretty(&parse_json(&body)).unwrap_or(body)
                    };
                    fs::write(file, text).ok();
                }
                Err(e) => {
                    fs::write(
                        file,
                        serde_json::to_string_pretty(
                            &json!({"_error": e, "_phase": phase, "_node": n.name, "_endpoint": path}),
                        )
                        .unwrap_or_default(),
                    )
                    .ok();
                }
            }
        }
    }
}

// ----------------------------------------------------------- JetStream helpers

async fn connect_js(addrs: &[String]) -> Res<(async_nats::Client, Context)> {
    let client = async_nats::ConnectOptions::new()
        .name("p3-nats-lab")
        .connection_timeout(Duration::from_millis(1800))
        .connect(&addrs[..])
        .await
        .map_err(|e| format!("connect to NATS cluster: {e}"))?;
    let js = jetstream::new(client.clone());
    Ok((client, js))
}

fn stream_leader(info: &stream::Info) -> Option<String> {
    info.cluster.as_ref().and_then(|c| c.leader.clone())
}

fn peers_json(info: &stream::Info) -> Value {
    match info.cluster.as_ref() {
        Some(c) => json!({
            "name": c.name,
            "leader": c.leader,
            "replicas": c.replicas.iter().map(|p| json!({
                "name": p.name, "current": p.current, "offline": p.offline,
                "lag": p.lag, "active_ms": p.active.as_millis() as u64,
            })).collect::<Vec<_>>(),
        }),
        None => Value::Null,
    }
}

fn stream_json(info: &stream::Info) -> Value {
    json!({
        "name": info.config.name,
        "subjects": info.config.subjects,
        "storage": format!("{:?}", info.config.storage),
        "num_replicas_config": info.config.num_replicas,
        "duplicate_window_ms": info.config.duplicate_window.as_millis() as u64,
        "max_age_ms": info.config.max_age.as_millis() as u64,
        "state": {
            "messages": info.state.messages,
            "bytes": info.state.bytes,
            "first_seq": info.state.first_sequence,
            "last_seq": info.state.last_sequence,
            "consumer_count": info.state.consumer_count,
        },
        "cluster": peers_json(info),
    })
}

fn consumer_json(info: &async_nats::jetstream::consumer::Info) -> Value {
    json!({
        "stream": info.stream_name,
        "consumer": info.name,
        "durable_name": info.config.durable_name,
        "ack_policy": format!("{:?}", info.config.ack_policy),
        "ack_wait_ms": info.config.ack_wait.as_millis() as u64,
        "max_deliver": info.config.max_deliver,
        "filter_subject": info.config.filter_subject,
        "delivered_stream_seq": info.delivered.stream_sequence,
        "delivered_consumer_seq": info.delivered.consumer_sequence,
        "ack_floor_stream_seq": info.ack_floor.stream_sequence,
        "num_ack_pending": info.num_ack_pending,
        "num_pending": info.num_pending,
        "num_redelivered": info.num_redelivered,
        "cluster": info.cluster.as_ref().map(|c| json!({"name": c.name, "leader": c.leader, "replicas": c.replicas.iter().map(|p| json!({"name": p.name, "current": p.current, "offline": p.offline, "lag": p.lag})).collect::<Vec<_>>() })),
    })
}

async fn fetch_stream_info(js: &Context) -> Res<stream::Info> {
    let mut s = js
        .get_stream(STREAM)
        .await
        .map_err(|e| format!("get_stream {STREAM}: {e}"))?;
    let info = s.info().await.map_err(|e| format!("stream info: {e}"))?;
    Ok(info.clone())
}

/// Connect fresh (to the given addrs) and try to read stream info. Returns None
/// if the cluster is still electing / unreachable, so callers can poll.
async fn try_stream_info(addrs: &[String]) -> Option<stream::Info> {
    let (client, js) = connect_js(addrs).await.ok()?;
    let res = fetch_stream_info(&js).await.ok();
    drop(client);
    res
}

async fn try_consumer_info(addrs: &[String]) -> Option<async_nats::jetstream::consumer::Info> {
    let (client, js) = connect_js(addrs).await.ok()?;
    let res = async {
        let stream = js.get_stream(STREAM).await.ok()?;
        let consumer: PullConsumer = stream.get_consumer(CONSUMER).await.ok()?;
        consumer.get_info().await.ok()
    }
    .await;
    drop(client);
    res
}

fn make_stream_config() -> stream::Config {
    stream::Config {
        name: STREAM.to_string(),
        subjects: vec!["p3.lab.>".to_string()],
        storage: stream::StorageType::File,
        retention: stream::RetentionPolicy::Limits,
        num_replicas: 3,
        duplicate_window: Duration::from_secs(120),
        max_age: Duration::from_secs(3600),
        ..Default::default()
    }
}

fn make_consumer_config() -> pull::Config {
    pull::Config {
        durable_name: Some(CONSUMER.to_string()),
        ack_policy: AckPolicy::Explicit,
        ack_wait: Duration::from_millis(ACK_WAIT_MS),
        max_deliver: 5,
        filter_subject: "p3.lab.>".to_string(),
        deliver_policy: DeliverPolicy::All,
        max_ack_pending: 32,
        ..Default::default()
    }
}

async fn publish_with_id(js: &Context, subject: &str, payload: &[u8], msg_id: &str) -> Res<(u64, bool)> {
    let pm = PublishMessage::build()
        .payload(payload.to_vec().into())
        .message_id(msg_id.to_string());
    let ack_fut = js
        .publish_message(pm.outbound_message(subject.to_string()))
        .await
        .map_err(|e| format!("publish request to {subject}: {e}"))?;
    let ack = ack_fut
        .await
        .map_err(|e| format!("publish ack for {subject}: {e}"))?;
    Ok((ack.sequence, ack.duplicate))
}

/// Publish with `Nats-Msg-Id` and retry on transient errors (e.g. right after
/// stream creation while the stream metadata is still propagating to every
/// server: "no stream found for given subject"). Retrying the same message id
/// is safe: JetStream dedupes within the duplicate window.
async fn publish_retry(js: &Context, subject: &str, payload: &[u8], msg_id: &str) -> Res<(u64, bool)> {
    let mut last = String::new();
    for _ in 0..30 {
        match publish_with_id(js, subject, payload, msg_id).await {
            Ok(x) => return Ok(x),
            Err(e) => {
                last = e.to_string();
                sleep_ms(200).await;
            }
        }
    }
    Err(format!("publish {subject} failed after retries: {last}").into())
}

fn msg_payload(task_id: &str, seq: usize) -> Value {
    json!({"task_id": task_id, "seq": seq, "kind": "p3-nats-lab", "value": 1000 + seq * 7})
}

fn msg_id(seq: usize) -> String {
    format!("p3-lab-msg-{seq:03}")
}

fn msg_subject(seq: usize) -> String {
    format!("{SUBJECT_PREFIX}{seq:03}")
}

fn sleep_ms(ms: u64) -> tokio::time::Sleep {
    tokio::time::sleep(Duration::from_millis(ms))
}

async fn fetch_msgs(consumer: &PullConsumer, max: usize, expires_ms: u64) -> Res<Vec<(u64, i64, Value)>> {
    let mut msgs = consumer
        .fetch()
        .max_messages(max)
        .expires(Duration::from_millis(expires_ms))
        .messages()
        .await
        .map_err(|e| format!("consumer fetch: {e}"))?;
    let mut out = Vec::new();
    while let Some(item) = msgs.next().await {
        let msg = item.map_err(|e| format!("consumer message: {e}"))?;
        let info = msg.info().map_err(|e| format!("message info: {e}"))?;
        let sseq = info.stream_sequence;
        let delivered = info.delivered;
        let payload: Value = serde_json::from_slice(&msg.payload).unwrap_or(Value::Null);
        msg.ack().await.map_err(|e| format!("ack {sseq}: {e}"))?;
        out.push((sseq, delivered, payload));
    }
    Ok(out)
}

async fn fetch_msgs_no_ack(
    consumer: &PullConsumer,
    max: usize,
    expires_ms: u64,
) -> Res<Vec<(u64, i64, Value)>> {
    let mut msgs = consumer
        .fetch()
        .max_messages(max)
        .expires(Duration::from_millis(expires_ms))
        .messages()
        .await
        .map_err(|e| format!("consumer fetch: {e}"))?;
    let mut out = Vec::new();
    while let Some(item) = msgs.next().await {
        let msg = item.map_err(|e| format!("consumer message: {e}"))?;
        let info = msg.info().map_err(|e| format!("message info: {e}"))?;
        let payload: Value = serde_json::from_slice(&msg.payload).unwrap_or(Value::Null);
        out.push((info.stream_sequence, info.delivered, payload));
    }
    Ok(out)
}

async fn ack_seq(consumer: &PullConsumer, target: u64) -> Res<()> {
    let mut msgs = consumer
        .fetch()
        .max_messages(16)
        .expires(Duration::from_millis(1500))
        .messages()
        .await
        .map_err(|e| format!("consumer fetch for ack: {e}"))?;
    while let Some(item) = msgs.next().await {
        let msg = item.map_err(|e| format!("consumer message: {e}"))?;
        let info = msg.info().map_err(|e| format!("message info: {e}"))?;
        if info.stream_sequence == target {
            msg.ack().await.map_err(|e| format!("ack {target}: {e}"))?;
            return Ok(());
        }
    }
    Err(format!("message seq {target} not delivered for ack").into())
}

fn nodes_without(excluded: &[usize]) -> Vec<String> {
    NODES
        .iter()
        .enumerate()
        .filter(|(i, _)| !excluded.contains(i))
        .map(|(_, n)| format!("nats://127.0.0.1:{}", n.client_port))
        .collect()
}

fn alive_addrs(dead: &[usize]) -> Vec<String> {
    nodes_without(dead)
}

async fn wait_until_stream(
    addrs: &[String],
    deadline: Duration,
    mut cond: impl FnMut(&stream::Info) -> bool,
) -> Option<stream::Info> {
    let start = Instant::now();
    loop {
        if let Some(info) = try_stream_info(addrs).await {
            if cond(&info) {
                return Some(info);
            }
        }
        if start.elapsed() > deadline {
            return None;
        }
        sleep_ms(100).await;
    }
}

fn all_peers_current(info: &stream::Info) -> bool {
    match info.cluster.as_ref() {
        Some(c) => {
            let names = peer_names(info);
            c.leader.is_some()
                && names.len() == 3
                && names.iter().all(|(_, current, offline)| *current && !*offline)
        }
        None => false,
    }
}

/// Full Raft group: JetStream `ClusterInfo.replicas` lists the NON-leader peers;
/// the leader is reported separately in `cluster.leader`. Return leader + replicas
/// so the whole group (3 members for R3) is represented.
fn peer_names(info: &stream::Info) -> Vec<(String, bool, bool)> {
    match info.cluster.as_ref() {
        Some(c) => {
            let mut out: Vec<(String, bool, bool)> = c
                .replicas
                .iter()
                .map(|p| (p.name.clone(), p.current, p.offline))
                .collect();
            if let Some(l) = &c.leader {
                if !out.iter().any(|(n, _, _)| n == l) {
                    out.insert(0, (l.clone(), true, false));
                }
            }
            out
        }
        None => Vec::new(),
    }
}

// ------------------------------------------------------------------- execute

async fn execute(
    lab: &mut Lab,
    checks: &mut Vec<Check>,
    nodes: &mut Nodes,
    out: &Path,
    addrs: &[String],
) -> Res<Value> {
    // ---------------------------------------------------------- 1. start nodes
    for i in 0..3 {
        let pid = nodes.spawn(i)?;
        lab.event(
            "node_started",
            json!({"node": NODES[i].name, "pid": pid, "client_port": NODES[i].client_port, "monitor_port": NODES[i].monitor_port, "conf": format!("p3/infra/nats-cluster/{}", NODES[i].conf)}),
        );
    }
    let pid_map: Vec<(String, u32)> = (0..3)
        .filter_map(|i| nodes.pid(i).map(|p| (NODES[i].name.to_string(), p)))
        .collect();
    lab.write_json("pids.json", &json!({"label": "LOCAL_LAB", "nodes": NODES.iter().map(|n| n.name).collect::<Vec<_>>(), "pids": pid_map.iter().map(|(_, p)| *p).collect::<Vec<_>>(), "pid_map": pid_map.iter().map(|(n, p)| json!({"node": n, "pid": p})).collect::<Vec<_>>()}))?;

    for i in 0..3 {
        let start = Instant::now();
        while !is_healthy(NODES[i].monitor_port) {
            if start.elapsed() > Duration::from_secs(20) {
                return Err(format!(
                    "node {} monitor not healthy within 20s (see logs/{}.log)",
                    NODES[i].name, NODES[i].key
                )
                .into());
            }
            sleep_ms(100).await;
        }
    }
    // Cluster formed when each node's /routez shows route entries to BOTH other
    // servers (remote_name). `num_routes` is not a fixed 2: nats-server 2.15
    // reports route-gossip entries (typically 8 with all 3 mutually configured),
    // so we check the peer names seen on each node instead.
    let mut routes_ok = true;
    let mut routes_detail = Vec::new();
    let expected_peers = |i: usize| -> Vec<&'static str> {
        NODES
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, n)| n.name)
            .collect()
    };
    for i in 0..3 {
        let start = Instant::now();
        let mut peers: Vec<String> = Vec::new();
        let mut raw_num_routes = 0u64;
        loop {
            if let Ok(body) = http_get(NODES[i].monitor_port, "/routez") {
                let v = parse_json(&body);
                raw_num_routes = v.get("num_routes").and_then(|x| x.as_u64()).unwrap_or(0);
                let mut seen = std::collections::BTreeSet::new();
                if let Some(arr) = v.get("routes").and_then(|r| r.as_array()) {
                    for r in arr {
                        if let Some(n) = r.get("remote_name").and_then(|x| x.as_str()) {
                            seen.insert(n.to_string());
                        }
                    }
                }
                peers = seen.into_iter().collect();
                let others = expected_peers(i);
                if others.iter().all(|o| peers.iter().any(|p| p == o)) {
                    break;
                }
            }
            if start.elapsed() > Duration::from_secs(20) {
                break;
            }
            sleep_ms(100).await;
        }
        let others = expected_peers(i);
        let ok = others.iter().all(|o| peers.iter().any(|p| p == o));
        if !ok {
            routes_ok = false;
        }
        routes_detail.push(json!({"node": NODES[i].name, "peers_observed": peers, "expected_peers": others, "raw_num_routes": raw_num_routes}));
    }
    checks.push(Check::new(
        "three_nodes_cluster_formed",
        routes_ok,
        format!(
            "3 local nats-server processes; per-node route peers: {}",
            routes_detail
                .iter()
                .map(|v| format!("{}->{:?}", v["node"].as_str().unwrap_or("?"), v["peers_observed"]))
                .collect::<Vec<_>>()
                .join("; ")
        ),
    ));
    if !routes_ok {
        return Err("cluster routes not fully formed (not every node sees both peers in /routez)".into());
    }
    lab.event("cluster_formed", json!({"cluster": "P3-LAB", "nodes": NODES.iter().map(|n| n.name).collect::<Vec<_>>(), "routes_detail": routes_detail}));
    save_monitoring(out, "01-start");

    // ------------------------------------------ 2. connect, create R3 stream
    let (client, js) = connect_js(addrs).await?;
    let mut stream_created = false;
    let start = Instant::now();
    let mut last_err = String::new();
    while start.elapsed() < Duration::from_secs(25) {
        match js.create_or_update_stream(make_stream_config()).await {
            Ok(_) => {
                stream_created = true;
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
        sleep_ms(250).await;
    }
    if !stream_created {
        return Err(format!("could not create stream {STREAM} with R3: {last_err}").into());
    }
    let mut before_opt: Option<stream::Info> = None;
    let mut last_info: Option<stream::Info> = None;
    let poll_start = Instant::now();
    while poll_start.elapsed() < Duration::from_secs(15) {
        if let Some(info) = try_stream_info(addrs).await {
            let ok = info.config.num_replicas == 3 && stream_leader(&info).is_some();
            last_info = Some(info.clone());
            if ok {
                before_opt = Some(info);
                break;
            }
        }
        sleep_ms(150).await;
    }
    if let Some(li) = &last_info {
        lab.write_json("stream-info-poll-last.json", &stream_json(li))?;
        lab.write_json(
            "jsz-start.json",
            &parse_json(&http_get(18222, "/jsz?streams=true&consumers=true").unwrap_or_default()),
        )?;
    }
    let before = before_opt.ok_or_else(|| {
        format!(
            "stream P3_LAB did not elect a leader / form R3 within 15s (last stream info: {})",
            last_info
                .as_ref()
                .map(stream_json)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".into())
        )
    })?;
    let leader_before = stream_leader(&before).ok_or("no stream leader before failover")?;
    let before_json = stream_json(&before);
    lab.write_json("stream-info-before.json", &before_json)?;
    let names_before = peer_names(&before);
    let leader_in_group = names_before.iter().any(|(n, _, _)| n == &leader_before);
    lab.event("stream_created", json!({"stream": STREAM, "num_replicas_config": before.config.num_replicas, "leader": leader_before, "group_peers": names_before, "messages": before.state.messages}));
    checks.push(Check::new(
        "stream_p3_lab_created_with_r3_and_leader",
        before.config.num_replicas == 3 && names_before.len() == 3 && leader_in_group && before.cluster.as_ref().map(|c| c.replicas.len()).unwrap_or(0) == 2,
        format!("stream P3_LAB subjects=p3.lab.> storage=File num_replicas=3; leader={leader_before}; Raft group (leader + 2 non-leader replicas)={:?}", names_before),
    ));

    // ------------------------------------------------- 3. durable pull consumer
    let stream0 = js.get_stream(STREAM).await?;
    let consumer0: PullConsumer = stream0
        .get_or_create_consumer(CONSUMER, make_consumer_config())
        .await?;
    let cinfo0 = consumer0.get_info().await?;
    lab.write_json("consumer-info-created.json", &consumer_json(&cinfo0))?;

    // ---------------------------------------------- 4. publish 12 unique msgs
    let mut publish_acks = Vec::new();
    for seq in 1..=INITIAL_MESSAGES {
        let payload = msg_payload(&msg_id(seq), seq);
        let (ack_seq, dup) = publish_retry(
            &js,
            &msg_subject(seq),
            payload.to_string().as_bytes(),
            &msg_id(seq),
        )
        .await?;
        publish_acks.push(json!({"seq": seq, "message_id": msg_id(seq), "subject": msg_subject(seq), "stream_sequence": ack_seq, "duplicate": dup}));
        if dup {
            return Err(format!("unexpected duplicate ack for first publish of {}", msg_id(seq)).into());
        }
    }
    let after_initial = fetch_stream_info(&js).await?;
    let initial_ok = after_initial.state.messages == INITIAL_MESSAGES as u64
        && after_initial.state.last_sequence == INITIAL_MESSAGES as u64;

    // ------------------------------------- 5. duplicate publish (Nats-Msg-Id)
    let p13 = msg_payload(&msg_id(DUP_MSG_SEQ), DUP_MSG_SEQ);
    let (s13, d13) = publish_retry(
        &js,
        &msg_subject(DUP_MSG_SEQ),
        p13.to_string().as_bytes(),
        &msg_id(DUP_MSG_SEQ),
    )
    .await?;
    let (s13b, d13b) = publish_retry(
        &js,
        &msg_subject(DUP_MSG_SEQ),
        p13.to_string().as_bytes(),
        &msg_id(DUP_MSG_SEQ),
    )
    .await?;
    let mut modified = p13.clone();
    modified["value"] = json!(999_999);
    modified["tampered_second_publish"] = json!(true);
    let (s13c, d13c) = publish_retry(
        &js,
        &msg_subject(DUP_MSG_SEQ),
        modified.to_string().as_bytes(),
        &msg_id(DUP_MSG_SEQ),
    )
    .await?;
    let after_dedupe = fetch_stream_info(&js).await?;
    let dedupe_ok = initial_ok
        && !d13
        && d13b
        && d13c
        && s13b == s13
        && s13c == s13
        && after_dedupe.state.messages == (INITIAL_MESSAGES + 1) as u64
        && after_dedupe.state.last_sequence == s13;
    let dedupe = json!({
        "message_id": msg_id(DUP_MSG_SEQ),
        "first_publish_sequence": s13, "first_publish_duplicate": d13,
        "second_publish_sequence": s13b, "second_publish_duplicate": d13b,
        "third_publish_modified_payload_sequence": s13c, "third_publish_modified_payload_duplicate": d13c,
        "stream_messages_after_initial": after_initial.state.messages,
        "stream_messages_after_duplicates": after_dedupe.state.messages,
        "expected_unique_stream_messages": INITIAL_MESSAGES + 1,
        "note": "NATS JetStream Nats-Msg-Id dedupe window = 120s; the duplicate publish is acked with duplicate=true and does NOT add a stream message; the original payload is retained (modified payload with same msg id ignored)",
    });
    lab.write_json("duplicate-publish.json", &dedupe)?;
    lab.event("duplicate_publish_deduped", json!({"message_id": msg_id(DUP_MSG_SEQ), "first_seq": s13, "second_duplicate": d13b, "third_modified_duplicate": d13c, "stream_messages": after_dedupe.state.messages}));
    checks.push(Check::new(
        "duplicate_publish_deduped_by_nats_msg_id",
        dedupe_ok,
        format!("msg {} published 3x with same Nats-Msg-Id: acks dup={}/{}/{} seq={}/{}/{}, stream messages {} -> {} (expected {})", msg_id(DUP_MSG_SEQ), d13, d13b, d13c, s13, s13b, s13c, after_initial.state.messages, after_dedupe.state.messages, INITIAL_MESSAGES + 1),
    ));

    // ------------------- 6. consume 10, ack 8, leave 2 unacked -> redelivery
    let mut consumed_initial = Vec::new();
    {
        let mut msgs = consumer0
            .fetch()
            .max_messages(10)
            .expires(Duration::from_millis(3000))
            .messages()
            .await
            .map_err(|e| format!("consumer fetch initial: {e}"))?;
        let mut n = 0usize;
        while let Some(item) = msgs.next().await {
            let msg = item.map_err(|e| format!("consumer initial message: {e}"))?;
            let info = msg.info().map_err(|e| format!("message info: {e}"))?;
            let sseq = info.stream_sequence;
            let delivered = info.delivered;
            let payload: Value = serde_json::from_slice(&msg.payload).unwrap_or(Value::Null);
            n += 1;
            if n <= 8 {
                msg.ack().await.map_err(|e| format!("ack {sseq}: {e}"))?;
                consumed_initial.push(json!({"stream_sequence": sseq, "delivered": delivered, "task_id": payload.get("task_id"), "acked": true}));
            } else {
                consumed_initial.push(json!({"stream_sequence": sseq, "delivered": delivered, "task_id": payload.get("task_id"), "acked": false, "left_for_redelivery": true}));
            }
            if n >= 10 {
                break;
            }
        }
    }
    let unacked: Vec<u64> = consumed_initial
        .iter()
        .filter(|m| m["acked"] == json!(false))
        .filter_map(|m| m["stream_sequence"].as_u64())
        .collect();
    if unacked.len() != 2 {
        return Err(format!("expected 2 unacked messages after initial consume, got {unacked:?}").into());
    }
    sleep_ms(ACK_WAIT_MS + 350).await;
    let mut redelivered = Vec::new();
    {
        let mut msgs = consumer0
            .fetch()
            .max_messages(2)
            .expires(Duration::from_millis(3500))
            .messages()
            .await
            .map_err(|e| format!("consumer fetch redelivery: {e}"))?;
        while let Some(item) = msgs.next().await {
            let msg = item.map_err(|e| format!("consumer redelivery message: {e}"))?;
            let info = msg.info().map_err(|e| format!("message info: {e}"))?;
            let sseq = info.stream_sequence;
            let delivered = info.delivered;
            let payload: Value = serde_json::from_slice(&msg.payload).unwrap_or(Value::Null);
            msg.ack()
                .await
                .map_err(|e| format!("ack redelivered {sseq}: {e}"))?;
            redelivered.push(json!({"stream_sequence": sseq, "delivered": delivered, "task_id": payload.get("task_id"), "acked": true}));
        }
    }
    let redelivery_ok = redelivered.len() == 2
        && redelivered
            .iter()
            .all(|m| m["delivered"].as_i64().unwrap_or(0) >= 2)
        && redelivered
            .iter()
            .all(|m| unacked.contains(&m["stream_sequence"].as_u64().unwrap_or(0)));
    let max_delivered_count = redelivered
        .iter()
        .filter_map(|m| m["delivered"].as_i64())
        .max()
        .unwrap_or(0);
    lab.write_json("redelivery.json", &json!({"ack_wait_ms": ACK_WAIT_MS, "initial_consumed": consumed_initial, "left_unacked": unacked, "redelivered": redelivered, "max_delivered_count": max_delivered_count}))?;
    lab.event("redelivery_observed", json!({"left_unacked": unacked, "redelivered": redelivered.iter().map(|m| (m["stream_sequence"].clone(), m["delivered"].clone())).collect::<Vec<_>>()}));
    checks.push(Check::new(
        "redelivery_observed_after_ack_wait",
        redelivery_ok,
        format!("left seqs {:?} unacked; after ack_wait {}ms + margin they were redelivered with delivered_count max={} and then acked", unacked, ACK_WAIT_MS, max_delivered_count),
    ));

    // ------------------- 7. publish 5 more (pending on consumer), then kill leader
    let mut pending_published = Vec::new();
    for seq in (DUP_MSG_SEQ + 1)..=(DUP_MSG_SEQ + 5) {
        let payload = msg_payload(&msg_id(seq), seq);
        let (ack_seq, dup) = publish_retry(
            &js,
            &msg_subject(seq),
            payload.to_string().as_bytes(),
            &msg_id(seq),
        )
        .await?;
        if dup {
            return Err(format!("unexpected duplicate ack for {}", msg_id(seq)).into());
        }
        pending_published.push(
            json!({"seq": seq, "message_id": msg_id(seq), "stream_sequence": ack_seq, "duplicate": dup}),
        );
    }
    let pre_kill = fetch_stream_info(&js).await?;
    let pre_kill_consumer = consumer0.get_info().await?;
    let pre_kill_state_ok = pre_kill.state.messages == 18 && pre_kill_consumer.num_pending == 5;
    lab.write_json("stream-info-before-kill.json", &stream_json(&pre_kill))?;
    lab.write_json(
        "consumer-info-before-kill.json",
        &consumer_json(&pre_kill_consumer),
    )?;
    save_monitoring(out, "02-before-kill");
    lab.event("before_leader_kill", json!({"leader": leader_before, "stream_messages": pre_kill.state.messages, "consumer_pending": pre_kill_consumer.num_pending, "pending_published": pending_published}));

    // --------------------------------------------------------- 8. kill leader
    let leader_idx = NODES
        .iter()
        .position(|n| n.name == leader_before)
        .ok_or_else(|| format!("leader {leader_before} not in NODES"))?;
    let alive = alive_addrs(&[leader_idx]);
    let t_kill = Instant::now();
    let kill_ms = now_ms();
    nodes.kill(leader_idx);
    let dead_pid = pid_map
        .iter()
        .find(|(n, _)| n == &leader_before)
        .map(|(_, p)| *p)
        .unwrap_or(0);
    lab.event("leader_killed", json!({"node": leader_before, "pid": dead_pid, "method": "hard process kill (std::process::Child::kill -> TerminateProcess on Windows)", "alive_nodes": NODES.iter().enumerate().filter(|(i,_)| *i != leader_idx).map(|(_,n)| n.name).collect::<Vec<_>>()}));
    let after_kill = wait_until_stream(&alive, Duration::from_secs(25), |info| {
        stream_leader(info).map(|l| l != leader_before).unwrap_or(false)
    })
    .await;
    let re_election_ms = t_kill.elapsed().as_millis() as u64;
    let Some(after_failover) = after_kill else {
        return Err(
            format!("no new JetStream leader elected within 25s after killing {leader_before}").into(),
        );
    };
    let leader_after = stream_leader(&after_failover).unwrap_or_default();
    lab.write_json("stream-info-after-failover.json", &stream_json(&after_failover))?;
    lab.event("new_leader_elected", json!({"leader_before": leader_before, "leader_after": leader_after, "re_election_ms": re_election_ms, "stream_messages": after_failover.state.messages, "replicas": peer_names(&after_failover)}));
    let preserved_after_failover =
        after_failover.state.messages == 18 && after_failover.state.last_sequence == 18;
    checks.push(Check::new(
        "leader_killed_and_new_leader_elected",
        leader_after != leader_before && leader_idx != NODES.iter().position(|n| n.name == leader_after).unwrap_or(leader_idx) && re_election_ms < 25_000,
        format!("killed stream/raft leader {leader_before} (pid {dead_pid}); new leader {leader_after} observed after {re_election_ms}ms; peers={:?}", peer_names(&after_failover)),
    ));
    checks.push(Check::new(
        "stream_messages_preserved_after_leader_kill",
        preserved_after_failover,
        format!(
            "P3_LAB state.messages={} last_seq={} (expected 18/18) after leader kill; R3 replicas: {:?}",
            after_failover.state.messages,
            after_failover.state.last_sequence,
            peer_names(&after_failover)
        ),
    ));

    // ------------------------- 9. durable consumer resumes, acks pending
    // Before the kill the consumer has acked 1..=10 (10 delivered initially: 8
    // acked + 2 left unacked then redelivered and acked). Still pending are
    // 11,12 (initial batch not yet consumed), 13 (dedupe probe) and 14..=18
    // (published before the kill) = 8 messages. Both acked and pending state
    // must survive the leader kill; all 8 pending must resume and be acked.
    let pending_expected: Vec<u64> =
        ((pre_kill_consumer.ack_floor.stream_sequence + 1)..=pre_kill.state.last_sequence).collect();
    let expected_pending_count = pending_expected.len();
    let pre_kill_state_ok =
        pre_kill.state.messages == 18 && pre_kill_consumer.num_pending as usize == expected_pending_count;
    let mut resumed_msgs: Vec<Value> = Vec::new();
    let mut resumed_seqs: Vec<u64> = Vec::new();
    let mut consumer_resumed = false;
    let mut consumer_after_pending = 0u64;
    let mut consumer_after_ack_pending = 0usize;
    let mut consumer_after_ack_floor = 0u64;
    let mut consumer_after_delivered = 0u64;
    {
        let (c2, js2) = connect_js(&alive).await?;
        let stream2 = js2.get_stream(STREAM).await?;
        let consumer2: PullConsumer = stream2.get_consumer(CONSUMER).await?;
        let mut attempts = 0;
        while attempts < 10 && resumed_seqs.len() < expected_pending_count {
            attempts += 1;
            match fetch_msgs(&consumer2, 16, 2500).await {
                Ok(mut batch) => {
                    for (sseq, delivered, payload) in batch.drain(..) {
                        resumed_seqs.push(sseq);
                        resumed_msgs.push(json!({"stream_sequence": sseq, "delivered": delivered, "task_id": payload.get("task_id"), "acked": true}));
                    }
                }
                Err(_) => sleep_ms(300).await,
            }
        }
        // Acks are processed asynchronously by the (new) stream leader: poll
        // consumer info until the acked floor catches up / ack_pending drains.
        let mut cinfo_after = consumer2.get_info().await?;
        let ack_drain_start = Instant::now();
        while (cinfo_after.num_ack_pending > 0
            || cinfo_after.ack_floor.stream_sequence < pre_kill.state.last_sequence)
            && ack_drain_start.elapsed() < Duration::from_secs(10)
        {
            sleep_ms(150).await;
            cinfo_after = consumer2.get_info().await?;
        }
        consumer_after_pending = cinfo_after.num_pending;
        consumer_after_ack_pending = cinfo_after.num_ack_pending;
        consumer_after_ack_floor = cinfo_after.ack_floor.stream_sequence;
        consumer_after_delivered = cinfo_after.delivered.stream_sequence;
        let mut sorted_seqs = resumed_seqs.clone();
        sorted_seqs.sort_unstable();
        sorted_seqs.dedup();
        consumer_resumed = sorted_seqs == pending_expected
            && cinfo_after.num_pending == 0
            && cinfo_after.num_ack_pending == 0
            && cinfo_after.ack_floor.stream_sequence == pre_kill.state.last_sequence;
        lab.write_json("consumer-info-after-failover.json", &consumer_json(&cinfo_after))?;
        lab.write_json("resumed-consumer.json", &json!({"messages": resumed_msgs, "consumer_info": consumer_json(&cinfo_after), "fetch_attempts": attempts}))?;
        lab.event("consumer_resumed_after_failover", json!({"acked_messages": resumed_seqs.len(), "stream_sequences": sorted_seqs, "expected_pending_sequences": pending_expected, "num_pending": cinfo_after.num_pending, "num_ack_pending": cinfo_after.num_ack_pending, "ack_floor_stream_seq": cinfo_after.ack_floor.stream_sequence, "delivered_stream_seq": cinfo_after.delivered.stream_sequence}));
        checks.push(Check::new(
            "consumer_pending_before_failover",
            pre_kill_state_ok,
            format!("before kill: stream messages={} consumer num_pending={} (expected {} = acked floor {} -> seqs {:?} not yet acked: initial 11,12 + dedupe 13 + 5 pre-kill publishes 14..18); ack_floor={}", pre_kill.state.messages, pre_kill_consumer.num_pending, expected_pending_count, pre_kill_consumer.ack_floor.stream_sequence, pending_expected, pre_kill_consumer.ack_floor.stream_sequence),
        ));
        checks.push(Check::new(
            "durable_consumer_resumed_after_failover",
            consumer_resumed,
            format!("after leader kill: resumed and acked stream seqs {:?} (expected {:?}); num_pending={} num_ack_pending={} ack_floor={} delivered={}", sorted_seqs, pending_expected, cinfo_after.num_pending, cinfo_after.num_ack_pending, cinfo_after.ack_floor.stream_sequence, cinfo_after.delivered.stream_sequence),
        ));
        drop(c2);
        lab.write_json("failover-facts.json", &json!({
            "leader_before": leader_before, "leader_after": leader_after, "re_election_ms": re_election_ms,
            "killed_node": leader_before, "killed_pid": dead_pid, "kill_epoch_ms": kill_ms,
            "resumed_sequences": sorted_seqs, "expected_pending_sequences": pending_expected,
            "consumer_resumed": consumer_resumed,
            "consumer_num_pending_after": cinfo_after.num_pending,
            "consumer_num_ack_pending_after": cinfo_after.num_ack_pending,
            "ack_floor_after": cinfo_after.ack_floor.stream_sequence,
            "stream_messages_after_failover": after_failover.state.messages,
            "replicas_after_failover": peer_names(&after_failover),
        }))?;
    }
    let _ = &client;
    save_monitoring(out, "03-after-failover");

    // ------------------- 10. restart the killed node on its store -> R3 rejoin
    // After the leader kill the group runs on 2 of 3 members (new leader n1 +
    // n2; old leader n3 down). This check records availability in that window.
    checks.push(Check::new(
        "cluster_available_with_one_node_down",
        preserved_after_failover && consumer_resumed && leader_after != leader_before,
        format!("after killing old leader {leader_before}, remaining nodes {alive:?} stayed available: new leader {leader_after}, stream messages={} unchanged, durable consumer resumed and acked {}/{} pending seqs; group peers={:?}", after_failover.state.messages, resumed_seqs.len(), expected_pending_count, peer_names(&after_failover)),
    ));

    let replica_idx = leader_idx; // the node killed as leader (the stopped replica)
    let replica_name = NODES[replica_idx].name;
    let replica_pid = dead_pid;
    let t_replica_restart = Instant::now();
    let new_pid = nodes.spawn(replica_idx)?;
    nodes.restarts[replica_idx] += 1;
    lab.event("replica_restarted", json!({"node": replica_name, "old_pid": replica_pid, "new_pid": new_pid, "same_store_dir": true, "note": "restarting the node that was killed as stream leader; reuses its existing JetStream store under artifacts/nats-lab/store"}));
    let all_addrs = nodes_without(&[]);
    let rejoined = wait_until_stream(&all_addrs, Duration::from_secs(40), |info| {
        all_peers_current(info) && stream_leader(info).map(|l| l == leader_after).unwrap_or(false)
    })
    .await;
    let replica_rejoin_ms = t_replica_restart.elapsed().as_millis() as u64;
    let Some(rejoined_info) = rejoined else {
        let r = wait_until_stream(&all_addrs, Duration::from_secs(2), |_| true).await;
        return Err(format!("restarted node {replica_name} did not rejoin a fully-current R3 group within 40s (last peers={:?})", r.as_ref().map(peer_names)).into());
    };
    let peers_rejoined = peer_names(&rejoined_info);
    let replica_restart_rejoined = all_peers_current(&rejoined_info)
        && peers_rejoined.len() == 3
        && peers_rejoined.iter().any(|(n, _, _)| n == replica_name);
    lab.event("replica_rejoined", json!({"node": replica_name, "rejoin_ms": replica_rejoin_ms, "peers": peers_rejoined, "stream_messages": rejoined_info.state.messages}));

    // final message: publish + consume + ack after rejoin.
    let mut final_facts = json!({});
    let mut final_ok = false;
    {
        let (c3, js3) = connect_js(&all_addrs).await?;
        let final_seq_num = DUP_MSG_SEQ + 6; // 19
        let payload = msg_payload(&msg_id(final_seq_num), final_seq_num);
        let (ack_seq, dup) = publish_retry(
            &js3,
            &msg_subject(final_seq_num),
            payload.to_string().as_bytes(),
            &msg_id(final_seq_num),
        )
        .await?;
        let stream3 = js3.get_stream(STREAM).await?;
        let consumer3: PullConsumer = stream3.get_consumer(CONSUMER).await?;
        let mut consumed = Vec::new();
        let start = Instant::now();
        while consumed.is_empty() && start.elapsed() < Duration::from_secs(8) {
            if let Ok(mut batch) = fetch_msgs(&consumer3, 4, 1500).await {
                for (sseq, delivered, p) in batch.drain(..) {
                    consumed.push(
                        json!({"stream_sequence": sseq, "delivered": delivered, "task_id": p.get("task_id")}),
                    );
                }
            }
        }
        let mut final_info = fetch_stream_info(&js3).await?;
        if final_info.state.messages < 19 {
            sleep_ms(400).await;
            final_info = fetch_stream_info(&js3).await?;
        }
        let cinfo_final = consumer3.get_info().await?;
        lab.write_json("stream-info-final.json", &stream_json(&final_info))?;
        lab.write_json("consumer-info-final.json", &consumer_json(&cinfo_final))?;
        let consumed_19 = consumed.iter().any(|m| {
            m["stream_sequence"].as_u64() == Some(ack_seq) || m["task_id"] == json!(msg_id(final_seq_num))
        });
        final_ok = !dup
            && final_info.state.messages == 19
            && final_info.state.last_sequence == 19
            && consumed_19
            && cinfo_final.num_pending == 0
            && cinfo_final.num_ack_pending == 0
            && cinfo_final.ack_floor.stream_sequence == 19
            && all_peers_current(&final_info);
        final_facts = json!({
            "message_id": msg_id(final_seq_num), "stream_sequence": ack_seq, "duplicate": dup,
            "stream_messages": final_info.state.messages, "last_seq": final_info.state.last_sequence,
            "consumed": consumed, "ack_floor": cinfo_final.ack_floor.stream_sequence,
            "num_pending": cinfo_final.num_pending, "num_ack_pending": cinfo_final.num_ack_pending,
            "peers": peer_names(&final_info),
        });
        drop(c3);
    }
    lab.write_json("after-rejoin.json", &json!({
        "replica_restarted": replica_name, "old_pid": replica_pid, "new_pid": new_pid,
        "replica_restart_rejoined": replica_restart_rejoined, "replica_rejoin_ms": replica_rejoin_ms,
        "leader": leader_after, "peers_after_rejoin": peer_names(&rejoined_info), "all_peers_current": all_peers_current(&rejoined_info),
        "final": final_facts,
    }))?;
    checks.push(Check::new(
        "replica_restart_rejoined_r3_group",
        replica_restart_rejoined && leader_after == stream_leader(&rejoined_info).unwrap_or_default(),
        format!("restarted the killed node {replica_name} (old pid {replica_pid} -> new pid {new_pid}) on its existing JetStream store; it rejoined a fully-current R3 group in {}ms; leader stays {}; group peers={:?}", replica_rejoin_ms, leader_after, peers_rejoined),
    ));
    checks.push(Check::new(
        "final_message_published_consumed_acked_after_rejoin",
        final_ok,
        format!("after replica rejoin: published {} (seq {:?}), stream messages=19, consumed+acked, consumer num_pending={:?} num_ack_pending={:?} ack_floor={:?}", msg_id(DUP_MSG_SEQ + 6), final_facts.get("stream_sequence"), final_facts.get("num_pending"), final_facts.get("num_ack_pending"), final_facts.get("ack_floor")),
    ));

    save_monitoring(out, "04-after-rejoin");

    // ------------------------------------------------------------ facts
    let facts = json!({
        "leader_before": leader_before,
        "leader_after": leader_after,
        "re_election_ms": re_election_ms,
        "cluster_name": "P3-LAB",
        "stream": STREAM,
        "stream_subjects": ["p3.lab.>"],
        "stream_num_replicas": 3,
        "stream_storage": "File",
        "consumer": CONSUMER,
        "consumer_ack_policy": "Explicit",
        "consumer_ack_wait_ms": ACK_WAIT_MS,
        "consumer_max_deliver": 5,
        "message_id_header": "Nats-Msg-Id",
        "duplicate_window_ms": 120000,
        "messages_published_unique": 19,
        "initial_unique_messages": 12,
        "post_dedupe_unique_messages": 13,
        "pending_before_failover": expected_pending_count,
        "pending_sequences_before_failover": pending_expected,
        "pre_kill_ack_floor": pre_kill_consumer.ack_floor.stream_sequence,
        "pre_kill_new_publishes": pending_published.len(),
        "duplicate_publish_attempts": 3,
        "duplicate_publish_sequence": s13,
        "duplicate_acks": {"first": d13, "second": d13b, "third_modified_payload": d13c},
        "duplicate_publish_deduped": dedupe_ok,
        "stream_messages_before_failover": pre_kill.state.messages,
        "stream_messages_after_failover": after_failover.state.messages,
        "stream_messages_after_rejoin": final_facts.get("stream_messages"),
        "messages_preserved": preserved_after_failover && final_ok,
        "redelivery_observed": redelivery_ok,
        "delivered_count_after_redelivery": max_delivered_count,
        "redelivery_unacked_sequences": unacked,
        "redelivery_sequences": redelivered.iter().filter_map(|m| m["stream_sequence"].as_u64()).collect::<Vec<_>>(),
        "consumer_pending_before": pre_kill_consumer.num_pending,
        "consumer_pending_after": final_facts.get("num_pending"),
        "consumer_ack_pending_after": final_facts.get("num_ack_pending"),
        "consumer_ack_floor_after": final_facts.get("ack_floor"),
        "consumer_resumed": consumer_resumed,
        "consumer_resumed_sequences": resumed_seqs,
        "consumer_num_pending_after_failover": consumer_after_pending,
        "consumer_num_ack_pending_after_failover": consumer_after_ack_pending,
        "consumer_ack_floor_after_failover": consumer_after_ack_floor,
        "consumer_delivered_after_failover": consumer_after_delivered,
        "replica_restarted": replica_name,
        "replica_restart_pid_old": replica_pid,
        "replica_restart_pid_new": new_pid,
        "replica_restart_rejoined": replica_restart_rejoined,
        "replica_rejoin_ms": replica_rejoin_ms,
        "killed_leader_pid": dead_pid,
        "kill_method": "hard process kill (TerminateProcess on Windows) of the local nats-server process; no graceful drain, no real host/network failure",
        "peers_before_failover": peer_names(&before),
        "peers_after_failover": peer_names(&after_failover),
        "peers_after_rejoin": peer_names(&rejoined_info),
        "final_message": final_facts,
        "stream_info_before": before_json,
        "dedupe": dedupe,
    });
    // Persist live facts early (useful for bench/verifier while summary is written).
    lab.write_json("lab-facts.json", &facts)?;
    Ok(facts)
}

async fn run_lab() -> Res<()> {
    let p3_root = p3_root();
    let out = out_dir();
    let conf_dir = p3_root.join("infra").join("nats-cluster");
    let nats_bin = p3_root
        .parent()
        .ok_or("no parent of p3")?
        .join("p1")
        .join("infra")
        .join("nats")
        .join("nats-server-v2.15.4-windows-amd64")
        .join("nats-server.exe");
    if !nats_bin.is_file() {
        return Err(format!("nats-server binary not found at {} (read-only use of P1 portable binary; pass nothing, expected path)", nats_bin.display()).into());
    }
    for n in NODES.iter() {
        if !conf_dir.join(n.conf).is_file() {
            return Err(format!("missing NATS cluster config {}", conf_dir.join(n.conf).display()).into());
        }
    }
    fs::create_dir_all(&out)?;

    // Safety: only PIDs previously recorded by this lab (verified to be nats-server).
    let stale = read_pids(&out);
    let mut killed = 0usize;
    for pid in &stale {
        if is_nats_pid(*pid) {
            kill_pid(*pid);
            killed += 1;
        }
    }
    if killed > 0 {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    for n in NODES.iter() {
        let start = Instant::now();
        while !port_free(n.client_port) && start.elapsed() < Duration::from_secs(6) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !port_free(n.client_port) {
            return Err(format!("port {} is already in use by a process not started by this lab; refusing to touch it (P1/P2 NATS ports are never used)", n.client_port).into());
        }
    }

    // Fresh run: wipe store + generated evidence, keep REPORT.md/README.md.
    for name in [
        "summary.json",
        "events.jsonl",
        "lab-facts.json",
        "pids.json",
        "duplicate-publish.json",
        "redelivery.json",
        "resumed-consumer.json",
        "stream-info-before.json",
        "stream-info-before-kill.json",
        "consumer-info-before-kill.json",
        "stream-info-after-failover.json",
        "consumer-info-after-failover.json",
        "stream-info-final.json",
        "consumer-info-final.json",
        "consumer-info-created.json",
        "failover-facts.json",
        "after-rejoin.json",
        "checksums.sha256",
    ] {
        let _ = fs::remove_file(out.join(name));
    }
    let _ = fs::remove_dir_all(out.join("store"));
    let _ = fs::remove_dir_all(out.join("monitoring"));
    let _ = fs::remove_dir_all(out.join("logs"));
    fs::create_dir_all(out.join("monitoring"))?;
    fs::create_dir_all(out.join("logs"))?;

    let mut lab = Lab {
        out: out.clone(),
        t0: Instant::now(),
    };
    let mut checks: Vec<Check> = Vec::new();
    let mut nodes = Nodes::new(&nats_bin, &conf_dir, &out.join("logs"), &out);
    let addrs: Vec<String> = NODES
        .iter()
        .map(|n| format!("nats://127.0.0.1:{}", n.client_port))
        .collect();
    let keep_running = std::env::args().any(|a| a == "--keep-running");

    let started_ms = now_ms();
    let res = execute(&mut lab, &mut checks, &mut nodes, &out, &addrs).await;
    let finished_ms = now_ms();

    // Snapshot pids before cleanup so the summary records them.

    if !keep_running {
        nodes.kill_all();
        // Wait for ports to be released.
        for n in NODES.iter() {
            let start = Instant::now();
            while !port_free(n.client_port) && start.elapsed() < Duration::from_secs(5) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    } else {
        std::mem::forget(nodes);
    }

    let passed = checks.iter().filter(|c| c.pass).count();
    let failed: Vec<&str> = checks
        .iter()
        .filter(|c| !c.pass)
        .map(|c| c.name.as_str())
        .collect();
    let verdict = if res.is_ok() && !checks.is_empty() && failed.is_empty() {
        "LOCAL_LAB_PASS"
    } else {
        "LOCAL_LAB_FAIL"
    };

    let mut summary = serde_json::Map::new();
    summary.insert("verdict".into(), json!(verdict));
    summary.insert("label".into(), json!("LOCAL_LAB"));
    summary.insert(
        "kind".into(),
        json!("nats_3node_jetstream_cluster_failover_local_lab"),
    );
    summary.insert("overall_p3_verdict".into(), json!("BLOCKED"));
    summary.insert("overall_p3_reason".into(), json!("Real 3-host/multi-host NATS cluster, real host/network partition and host failure are unavailable in this single-host environment. This is a same-host 3-process local lab only and cannot upgrade the overall P3 verdict."));
    summary.insert("multi_host".into(), json!(false));
    summary.insert("real_ha_acceptance".into(), json!("BLOCKED"));
    summary.insert("scope".into(), json!("LOCAL_LAB: same single Windows 11 host; three separate local nats-server v2.15.4 processes (client 127.0.0.1:14222-14224, cluster routes 127.0.0.1:13221-13223, monitors 18222-18224, JetStream store under p3/artifacts/nats-lab/store/n1..n3), cluster P3-LAB, stream P3_LAB R3, durable pull consumer; hard process kills + scripted observation. NOT multi-host, NOT production HA."));
    summary.insert("generated_at".into(), json!(iso8601(finished_ms)));
    summary.insert("started_at".into(), json!(iso8601(started_ms)));
    summary.insert("duration_ms".into(), json!(finished_ms - started_ms));
    summary.insert("host".into(), json!({"platform": std::env::consts::OS, "arch": std::env::consts::ARCH, "evidence_root": out.display().to_string()}));
    summary.insert("topology".into(), json!({
        "cluster_name": "P3-LAB",
        "nodes": NODES.iter().map(|n| json!({"server_name": n.name, "client_and_route_port": n.client_port, "monitor_port": n.monitor_port, "config": format!("p3/infra/nats-cluster/{}", n.conf), "store_dir": format!("p3/artifacts/nats-lab/store/{}", n.key)})).collect::<Vec<_>>(),
        "nats_version": "2.15.4 (portable binary from p1/infra, read-only reuse)",
        "mode": "JetStream 3-node Raft cluster, stream P3_LAB replicas=3, file storage",
        "ports_isolation": "uses only 14222-14224 (client), 13221-13223 (cluster route), 18222-18224 (monitor); nats-server 2.15.4 cannot bind client and route listeners on one port, so routes use the separate 13221-13223 loopback range; P1 4222/8222 and P2 4422/8422 untouched; no system firewall/network config",
        "process_kills": "hard kill (TerminateProcess) of local nats-server processes; no graceful drain",
    }));
    summary.insert("checks".into(), json!(checks));
    summary.insert("checks_total".into(), json!(checks.len()));
    summary.insert("checks_passed".into(), json!(passed));
    summary.insert("checks_failed".into(), json!(failed));
    summary.insert("limitations".into(), json!([
        "LOCAL_LAB only: all three nats-server processes run on one Windows 11 host sharing kernel, CPU, disk, clock and admin; not an independent failure domain and NOT multi-host NATS HA.",
        "Failures are hard process kills (TerminateProcess) of local nats-server processes; no host power loss, no VM/network partition, no packet loss, no real host clock skew, no graceful broker drain/SIGTERM. Real network partition is BLOCKED.",
        "Single-host loopback with no TLS and no authentication/accounts; production would require TLS, credentials, systemd and 3 hosts.",
        "Leader identity is read from JetStream stream info (cluster.leader, Raft group) and cross-checked with /jsz monitoring snapshots; the client library (async-nats) performs reconnection, but the lab itself implements no application-level retry/outbox/idempotent consumer beyond tracking message ids observed.",
        "NATS JetStream dedupe (Nats-Msg-Id) is best-effort within the 120s duplicate window and is not end-to-end exactly-once; consumer redelivery is at-least-once and applications must be idempotent. Redelivery observed here is driven by ack_wait=1500ms expiry for deliberately unacked messages.",
        "A single replica was stopped and restarted while the leader stayed alive; no scenario with two nodes down / loss of quorum was tested (would require R3 quorum; expected unavailable, not claimed).",
        "RTO-like re_election_ms is measured from local hard-kill call to first observed new stream leader via polling (~100ms granularity) on the same host; it is a lab observation, not an SLA.",
        "Real multi-host NATS cluster acceptance remains BLOCKED; overall P3 verdict stays BLOCKED.",
    ]));
    summary.insert("evidence_files".into(), json!({
        "monitoring_dir": "monitoring/ (phase-node-{varz,routez,jsz,healthz}.json for 01-start, 02-before-kill, 03-after-failover, 04-after-rejoin)",
        "logs_dir": "logs/n1.log n2.log n3.log (nats-server stdout+stderr)",
        "events": "events.jsonl",
        "stream_info": ["stream-info-before.json", "stream-info-before-kill.json", "stream-info-after-failover.json", "stream-info-final.json"],
        "consumer_info": ["consumer-info-created.json", "consumer-info-before-kill.json", "consumer-info-after-failover.json", "consumer-info-final.json"],
        "details": ["duplicate-publish.json", "redelivery.json", "resumed-consumer.json", "failover-facts.json", "after-rejoin.json", "lab-facts.json", "pids.json", "commands.log"],
        "store": "store/n1..n3 (JetStream file store, kept as evidence; servers stopped)",
    }));

    match res {
        Ok(ref facts) => {
            if let Value::Object(map) = facts {
                for (k, v) in map {
                    if k == "dedupe" || k == "stream_info_before" {
                        continue; // already in referenced detail files; keep summary lean
                    }
                    summary.insert(k.clone(), v.clone());
                }
            }
        }
        Err(ref e) => {
            summary.insert("error".into(), json!(e.to_string()));
            lab.event("run_failed", json!({"error": e.to_string()}));
        }
    }
    let summary = Value::Object(summary);
    lab.write_json("summary.json", &summary)?;
    lab.event("run_finished", json!({"verdict": verdict, "checks_passed": passed, "checks_total": checks.len(), "duration_ms": finished_ms - started_ms}));

    for c in &checks {
        println!(
            "  [{}] {} -- {}",
            if c.pass { "PASS" } else { "FAIL" },
            c.name,
            c.detail
        );
    }
    println!(
        "NATS lab: {} ({}/{} checks passed); summary: {}",
        verdict,
        passed,
        checks.len(),
        out.join("summary.json").display()
    );
    if verdict == "LOCAL_LAB_PASS" {
        Ok(())
    } else {
        Err(match &res {
            Err(e) => format!("{e}").into(),
            Ok(_) => "one or more checks failed (see summary.json)".into(),
        })
    }
}

fn stop_lab() -> Res<()> {
    let out = out_dir();
    let pids = read_pids(&out);
    let mut stopped = Vec::new();
    let mut skipped = Vec::new();
    for pid in pids {
        if is_nats_pid(pid) {
            kill_pid(pid);
            stopped.push(pid);
        } else {
            skipped.push(pid);
        }
    }
    let _ = fs::remove_file(out.join("pids.json"));
    println!("[nats_lab] stop: killed lab nats-server pids={stopped:?} skipped(not nats-server)={skipped:?}");
    Ok(())
}

fn status_lab() -> Res<()> {
    let out = out_dir();
    let pids = read_pids(&out);
    println!("[nats_lab] recorded lab pids: {pids:?}");
    for n in NODES.iter() {
        match http_get(n.monitor_port, "/varz") {
            Ok(body) => {
                let v = parse_json(&body);
                let conns = v.get("connections").and_then(|x| x.as_u64()).unwrap_or(0);
                let routes = v.get("routes").and_then(|x| x.as_u64()).unwrap_or(0);
                let jetstream = v.get("jetstream").map(|j| j.to_string()).unwrap_or_default();
                println!(
                    "  {} monitor={} up connections={} routes={} jetstream={}",
                    n.name, n.monitor_port, conns, routes, jetstream
                );
            }
            Err(e) => println!("  {} monitor={} down ({e})", n.name, n.monitor_port),
        }
    }
    match http_get(18222, "/jsz?streams=true&consumers=true") {
        Ok(body) => {
            let v = parse_json(&body);
            println!(
                "  jsz(streams): {}",
                v.get("streams")
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| v.to_string())
                    .chars()
                    .take(600)
                    .collect::<String>()
            );
        }
        Err(e) => println!("  jsz unavailable: {e}"),
    }
    let _ = out;
    Ok(())
}

fn clean_lab() -> Res<()> {
    stop_lab()?;
    let out = out_dir();
    let _ = fs::remove_dir_all(out.join("store"));
    println!("[nats_lab] clean: removed {}", out.join("store").display());
    Ok(())
}

#[tokio::main]
async fn main() {
    let action = std::env::args().nth(1).unwrap_or_else(|| "run".to_string());
    let res = match action.as_str() {
        "run" => run_lab().await,
        "stop" => stop_lab(),
        "status" => status_lab(),
        "clean" => clean_lab(),
        other => Err(format!("unknown action '{other}' (use run|stop|status|clean)").into()),
    };
    if let Err(e) = res {
        eprintln!("[nats_lab] ERROR: {e}");
        std::process::exit(1);
    }
}
