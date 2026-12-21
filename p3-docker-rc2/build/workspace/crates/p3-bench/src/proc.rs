//! Child-process management for real `p3-node` / `p3-scheduler` processes,
//! plus tiny HTTP admin helpers and Windows process suspend/resume (used for
//! the F03 stalled-old-node simulation; not a network partition).

use crate::util::{ensure_dir, iso, now_ms, read_json, R};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::{Child, Command};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Node,
    Scheduler,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Node => "node",
            Role::Scheduler => "scheduler",
        }
    }
}

pub struct NodeOpts {
    pub node_id: String,
    pub agents: u32,
    pub agent_prefix: String,
    pub lease_ttl_ms: u64,
    pub renew_interval_ms: u64,
    pub heartbeat_ms: u64,
    pub executor_version: String,
    pub clock_offset_ms: i64,
    pub extra_args: Vec<String>,
}

impl NodeOpts {
    pub fn new(node_id: &str, agent_prefix: &str, agents: u32) -> Self {
        NodeOpts {
            node_id: node_id.to_string(),
            agents,
            agent_prefix: agent_prefix.to_string(),
            lease_ttl_ms: 3000,
            renew_interval_ms: 700,
            heartbeat_ms: 300,
            executor_version: p3_core::EXECUTOR_VERSION.to_string(),
            clock_offset_ms: 0,
            extra_args: Vec::new(),
        }
    }
    pub fn ttl(mut self, ttl_ms: u64) -> Self {
        self.lease_ttl_ms = ttl_ms;
        self.renew_interval_ms = (ttl_ms / 4).max(150);
        self.heartbeat_ms = (ttl_ms / 10).clamp(100, 300);
        self
    }
    pub fn offset(mut self, ms: i64) -> Self {
        self.clock_offset_ms = ms;
        self
    }
    pub fn version(mut self, v: &str) -> Self {
        self.executor_version = v.to_string();
        self
    }
}

pub struct SchedulerOpts {
    pub scheduler_id: String,
    pub lease_ttl_ms: u64,
    pub tick_ms: u64,
    pub claim_batch: u32,
    pub node_offline_ms: u64,
    pub heartbeat_ms: u64,
}

impl SchedulerOpts {
    pub fn new(scheduler_id: &str) -> Self {
        SchedulerOpts {
            scheduler_id: scheduler_id.to_string(),
            lease_ttl_ms: 3000,
            tick_ms: 60,
            claim_batch: 16,
            node_offline_ms: 2500,
            heartbeat_ms: 300,
        }
    }
    pub fn fast(mut self, ttl_ms: u64) -> Self {
        self.lease_ttl_ms = ttl_ms;
        self.node_offline_ms = ttl_ms;
        self.heartbeat_ms = (ttl_ms / 10).clamp(100, 300);
        self
    }
}

pub struct ProcHandle {
    pub role: Role,
    pub id: String,
    pub boot: u32,
    pub pid: u32,
    pub admin_port: u16,
    pub log_rel: String,
    pub log_abs: PathBuf,
    pub started_ms: i64,
    pub args: Vec<String>,
    child: Child,
    pub exit_code: Option<i32>,
    pub exit_hex: Option<String>,
    pub ended_ms: Option<i64>,
}

impl ProcHandle {
    pub fn admin_url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.admin_port, path)
    }
    pub fn is_running(&mut self) -> bool {
        if self.exit_code.is_some() {
            return false;
        }
        match self.child.try_wait() {
            Ok(Some(st)) => {
                self.record_exit(st);
                false
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }
    fn record_exit(&mut self, st: std::process::ExitStatus) {
        if self.exit_code.is_none() {
            let raw = st.code();
            self.exit_code = Some(raw.unwrap_or(-1));
            self.exit_hex = raw.map(|c| format!("0x{:08X}", c as u32));
            self.ended_ms = Some(now_ms());
        }
    }
    /// Hard kill (TerminateProcess on Windows); returns the exit code/hex.
    pub async fn kill_hard(&mut self) -> (Option<i32>, Option<String>) {
        if self.exit_code.is_none() {
            let _ = self.child.start_kill();
            match tokio::time::timeout(Duration::from_secs(8), self.child.wait()).await {
                Ok(Ok(st)) => self.record_exit(st),
                _ => {
                    self.exit_code = Some(-999);
                    self.exit_hex = Some("kill_timeout".into());
                    self.ended_ms = Some(now_ms());
                }
            }
        }
        (self.exit_code, self.exit_hex.clone())
    }
    /// Wait for natural exit (e.g. crash hook abort or drain), up to timeout_ms.
    pub async fn wait_exit(&mut self, timeout_ms: u64) -> (Option<i32>, Option<String>) {
        if self.exit_code.is_some() {
            return (self.exit_code, self.exit_hex.clone());
        }
        let start = now_ms();
        loop {
            match self.child.try_wait() {
                Ok(Some(st)) => {
                    self.record_exit(st);
                    return (self.exit_code, self.exit_hex.clone());
                }
                Ok(None) => {}
                Err(_) => break,
            }
            if now_ms() - start > timeout_ms as i64 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (None, None)
    }
    pub fn snapshot(&self) -> Value {
        json!({
            "role": self.role.as_str(),
            "id": self.id,
            "boot": self.boot,
            "pid": self.pid,
            "admin_port": self.admin_port,
            "log_file": self.log_rel,
            "started_ms": self.started_ms,
            "started_at": iso(self.started_ms),
            "exit_code": self.exit_code,
            "exit_hex": self.exit_hex,
            "ended_ms": self.ended_ms,
            "ended_at": self.ended_ms.map(iso),
        })
    }
}

pub struct ProcManager {
    pub run_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub dsn: String,
    pub marker_dir: PathBuf,
    pub node_bin: PathBuf,
    pub sched_bin: PathBuf,
    pub handles: Vec<ProcHandle>,
    pub boot_counts: HashMap<String, u32>,
    pub next_node_port: u16,
    pub next_sched_port: u16,
    pub http: reqwest::Client,
    pub spawned: Vec<Value>,
}

impl ProcManager {
    pub fn new(run_dir: &Path, bin_dir: &Path, dsn: &str) -> R<Self> {
        let logs_dir = run_dir.join("logs");
        ensure_dir(&logs_dir)?;
        let marker_dir = run_dir.join("evidence").join("fault_markers");
        ensure_dir(&marker_dir)?;
        let exe = if cfg!(windows) { ".exe" } else { "" };
        let node_bin = std::env::var("P3_NODE_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|_| bin_dir.join(format!("p3-node{exe}")));
        let sched_bin = std::env::var("P3_SCHED_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|_| bin_dir.join(format!("p3-scheduler{exe}")));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(ProcManager {
            run_dir: run_dir.to_path_buf(),
            logs_dir,
            bin_dir: bin_dir.to_path_buf(),
            dsn: dsn.to_string(),
            marker_dir,
            node_bin,
            sched_bin,
            handles: Vec::new(),
            boot_counts: HashMap::new(),
            next_node_port: 19201,
            next_sched_port: 19301,
            http,
            spawned: Vec::new(),
        })
    }

    pub fn check_binaries(&self) -> R<()> {
        for p in [&self.node_bin, &self.sched_bin] {
            if !p.is_file() {
                return Err(format!("required runtime binary not found: {}", p.display()));
            }
        }
        Ok(())
    }

    pub async fn get_json(&self, url: &str) -> R<Value> {
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| format!("GET {url}: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("GET {url}: HTTP {status}: {text}"));
        }
        serde_json::from_str(&text).map_err(|e| format!("GET {url}: bad json: {e}"))
    }

    pub async fn post_json(&self, url: &str, body: &Value) -> R<(u16, Value)> {
        let resp = self
            .http
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|e| format!("POST {url}: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        let val = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
        Ok((status, val))
    }

    async fn wait_admin(&self, port: u16, role: Role, id: &str, timeout_ms: u64) -> R<Value> {
        let url = format!("http://127.0.0.1:{port}/health");
        let start = now_ms();
        let mut last_err = String::new();
        loop {
            match self.get_json(&url).await {
                Ok(v) => return Ok(v),
                Err(e) => last_err = e,
            }
            if now_ms() - start > timeout_ms as i64 {
                return Err(format!(
                    "{role:?} {id} admin not ready on :{port} after {timeout_ms}ms ({last_err})"
                ));
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    fn next_boot(&mut self, key: &str) -> u32 {
        let c = self.boot_counts.entry(key.to_string()).or_insert(0);
        *c += 1;
        *c
    }

    pub async fn start_node(&mut self, opts: &NodeOpts, admin_port: Option<u16>) -> R<usize> {
        let port = admin_port.unwrap_or_else(|| {
            let p = self.next_node_port;
            self.next_node_port += 1;
            p
        });
        let boot = self.next_boot(&format!("node:{}", opts.node_id));
        let log_name = format!("node-{}-boot{}.log", opts.node_id, boot);
        let log_abs = self.logs_dir.join(&log_name);
        let log_rel = format!("logs/{log_name}");
        let f =
            std::fs::File::create(&log_abs).map_err(|e| format!("create log {}: {e}", log_abs.display()))?;
        let f2 = f.try_clone().map_err(|e| e.to_string())?;
        let mut args: Vec<String> = vec![
            "--node-id".into(),
            opts.node_id.clone(),
            "--dsn".into(),
            self.dsn.clone(),
            "--host-label".into(),
            "local-host".into(),
            "--agents".into(),
            opts.agents.to_string(),
            "--agent-prefix".into(),
            opts.agent_prefix.clone(),
            "--lease-ttl-ms".into(),
            opts.lease_ttl_ms.to_string(),
            "--renew-interval-ms".into(),
            opts.renew_interval_ms.to_string(),
            "--heartbeat-ms".into(),
            opts.heartbeat_ms.to_string(),
            "--poll-ms".into(),
            "80".into(),
            "--admin-bind".into(),
            format!("127.0.0.1:{port}"),
            "--executor-version".into(),
            opts.executor_version.clone(),
            "--clock-offset-ms".into(),
            opts.clock_offset_ms.to_string(),
            "--fault-marker-dir".into(),
            self.marker_dir.to_string_lossy().to_string(),
        ];
        args.extend(opts.extra_args.clone());
        let child = Command::new(&self.node_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(f))
            .stderr(Stdio::from(f2))
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.node_bin.display()))?;
        let pid = child.id().unwrap_or(0);
        self.handles.push(ProcHandle {
            role: Role::Node,
            id: opts.node_id.clone(),
            boot,
            pid,
            admin_port: port,
            log_rel: log_rel.clone(),
            log_abs,
            started_ms: now_ms(),
            args,
            child,
            exit_code: None,
            exit_hex: None,
            ended_ms: None,
        });
        self.spawned.push(json!({"role":"node","id":opts.node_id,"boot":boot,"pid":pid,"port":port,"agents":opts.agents,"agent_prefix":opts.agent_prefix,"executor_version":opts.executor_version,"clock_offset_ms":opts.clock_offset_ms,"log_file":log_rel}));
        // wait for admin health (node registered+admin bound)
        let _ = self.wait_admin(port, Role::Node, &opts.node_id, 30_000).await?;
        Ok(self.handles.len() - 1)
    }

    pub async fn start_scheduler(&mut self, opts: &SchedulerOpts, admin_port: Option<u16>) -> R<usize> {
        let port = admin_port.unwrap_or_else(|| {
            let p = self.next_sched_port;
            self.next_sched_port += 1;
            p
        });
        let boot = self.next_boot(&format!("scheduler:{}", opts.scheduler_id));
        let log_name = format!("scheduler-{}-boot{}.log", opts.scheduler_id, boot);
        let log_abs = self.logs_dir.join(&log_name);
        let log_rel = format!("logs/{log_name}");
        let f = std::fs::File::create(&log_abs).map_err(|e| format!("create log: {e}"))?;
        let f2 = f.try_clone().map_err(|e| e.to_string())?;
        let args: Vec<String> = vec![
            "--scheduler-id".into(),
            opts.scheduler_id.clone(),
            "--dsn".into(),
            self.dsn.clone(),
            "--tick-ms".into(),
            opts.tick_ms.to_string(),
            "--lease-ttl-ms".into(),
            opts.lease_ttl_ms.to_string(),
            "--claim-batch".into(),
            opts.claim_batch.to_string(),
            "--admin-bind".into(),
            format!("127.0.0.1:{port}"),
            "--node-offline-ms".into(),
            opts.node_offline_ms.to_string(),
            "--heartbeat-ms".into(),
            opts.heartbeat_ms.to_string(),
        ];
        let child = Command::new(&self.sched_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(f))
            .stderr(Stdio::from(f2))
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.sched_bin.display()))?;
        let pid = child.id().unwrap_or(0);
        self.handles.push(ProcHandle {
            role: Role::Scheduler,
            id: opts.scheduler_id.clone(),
            boot,
            pid,
            admin_port: port,
            log_rel: log_rel.clone(),
            log_abs,
            started_ms: now_ms(),
            args,
            child,
            exit_code: None,
            exit_hex: None,
            ended_ms: None,
        });
        self.spawned.push(json!({"role":"scheduler","id":opts.scheduler_id,"boot":boot,"pid":pid,"port":port,"log_file":log_rel}));
        let _ = self
            .wait_admin(port, Role::Scheduler, &opts.scheduler_id, 30_000)
            .await?;
        Ok(self.handles.len() - 1)
    }

    pub fn find(&self, id: &str) -> Option<&ProcHandle> {
        self.handles.iter().rev().find(|h| h.id == id)
    }
    pub fn find_mut(&mut self, id: &str) -> Option<&mut ProcHandle> {
        self.handles.iter_mut().rev().find(|h| h.id == id)
    }

    pub async fn stats(&self, role: Role, id: &str) -> R<Value> {
        let h = self
            .find(id)
            .ok_or_else(|| format!("no handle for {role:?} {id}"))?;
        if h.exit_code.is_some() {
            return Err(format!("{role:?} {id} already exited"));
        }
        self.get_json(&h.admin_url("/stats")).await
    }

    pub async fn health(&self, role: Role, id: &str) -> R<Value> {
        let h = self
            .find(id)
            .ok_or_else(|| format!("no handle for {role:?} {id}"))?;
        self.get_json(&h.admin_url("/health")).await
    }

    pub async fn drain(&mut self, role: Role, id: &str, wait_ms: u64) -> R<(Option<i32>, Option<String>)> {
        let Some(idx) = self.handles.iter().rposition(|h| h.id == id && h.role == role) else {
            return Ok((None, None));
        };
        {
            let h = &self.handles[idx];
            if h.exit_code.is_some() {
                return Ok((h.exit_code, h.exit_hex.clone()));
            }
            let url = h.admin_url("/admin/drain");
            let _ = self.post_json(&url, &json!({})).await;
        }
        Ok(self.handles[idx].wait_exit(wait_ms).await)
    }

    pub async fn kill(&mut self, role: Role, id: &str) -> R<(Option<i32>, Option<String>)> {
        let Some(idx) = self.handles.iter().rposition(|h| h.id == id && h.role == role) else {
            return Ok((None, None));
        };
        Ok(self.handles[idx].kill_hard().await)
    }

    /// Stop every process that is still running: nodes drained first, then schedulers.
    pub async fn stop_all(&mut self) -> Vec<Value> {
        let mut out = Vec::new();
        let node_ids: Vec<String> = self
            .handles
            .iter()
            .filter(|h| h.role == Role::Node)
            .map(|h| h.id.clone())
            .collect();
        let sched_ids: Vec<String> = self
            .handles
            .iter()
            .filter(|h| h.role == Role::Scheduler)
            .map(|h| h.id.clone())
            .collect();
        for id in node_ids {
            if let Some(h) = self.find(&id) {
                if h.exit_code.is_some() {
                    continue;
                }
            }
            let (code, hex) = self.drain(Role::Node, &id, 20_000).await.unwrap_or((None, None));
            if code.is_none() {
                let (c, hx) = self.kill(Role::Node, &id).await.unwrap_or((None, None));
                out.push(json!({"role":"node","id":id,"action":"drain_timeout_then_kill","exit_code":c,"exit_hex":hx}));
            } else {
                out.push(json!({"role":"node","id":id,"action":"drained","exit_code":code,"exit_hex":hex}));
            }
        }
        for id in sched_ids {
            if let Some(h) = self.find(&id) {
                if h.exit_code.is_some() {
                    continue;
                }
            }
            let (code, hex) = self
                .drain(Role::Scheduler, &id, 8000)
                .await
                .unwrap_or((None, None));
            if code.is_none() {
                let (c, hx) = self.kill(Role::Scheduler, &id).await.unwrap_or((None, None));
                out.push(json!({"role":"scheduler","id":id,"action":"drain_timeout_then_kill","exit_code":c,"exit_hex":hx}));
            } else {
                out.push(
                    json!({"role":"scheduler","id":id,"action":"drained","exit_code":code,"exit_hex":hex}),
                );
            }
        }
        out
    }
}

// ---------------------------------------------------------------- Windows suspend/resume
#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(h: *mut c_void) -> i32;
        fn NtResumeProcess(h: *mut c_void) -> i32;
    }
    const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
    pub fn suspend(pid: u32) -> Result<(), String> {
        unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h.is_null() {
                return Err(format!("OpenProcess({pid}) failed"));
            }
            let st = NtSuspendProcess(h);
            CloseHandle(h);
            if st < 0 {
                Err(format!("NtSuspendProcess({pid}) status {st}"))
            } else {
                Ok(())
            }
        }
    }
    pub fn resume(pid: u32) -> Result<(), String> {
        unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h.is_null() {
                return Err(format!("OpenProcess({pid}) failed"));
            }
            let st = NtResumeProcess(h);
            CloseHandle(h);
            if st < 0 {
                Err(format!("NtResumeProcess({pid}) status {st}"))
            } else {
                Ok(())
            }
        }
    }
}

pub fn suspend_process(pid: u32) -> R<()> {
    #[cfg(windows)]
    {
        win::suspend(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err("process suspend is only implemented on Windows".into())
    }
}

pub fn resume_process(pid: u32) -> R<()> {
    #[cfg(windows)]
    {
        win::resume(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err("process resume is only implemented on Windows".into())
    }
}

/// Read a marker JSON written by p3-node for a task (if present).
pub fn read_marker(marker_dir: &Path, task_id: &str) -> Option<Value> {
    read_json(&marker_dir.join(format!("{task_id}.json"))).ok()
}
