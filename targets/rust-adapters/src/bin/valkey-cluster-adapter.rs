//! Nemesis 3-node cluster adapter for `Valkey 9.2.2` (Primary + 2 Replicas + Sentinel + `WAITAOF`).
//!
//! Subcommands:
//!   - `open --data <dir> [--config <json>]`: starts `valkey-server` (port 6379, AOF `appendfsync always`,
//!     Node 1 initial primary, Nodes 2 & 3 initial replicas) + optional `valkey-server --sentinel` (port 26379)
//!   - `client --data <dir>`: persistent NDJSON client speaking raw RESP2 over TCP, resolving current
//!     primary via Sentinel (`SENTINEL get-master-addr-by-name mymaster` on `target_ip:26379`) and
//!     executing `GET` / `SET` + `WAITAOF 1 1` / `DEL` / atomic native RESP2 `WATCH`/`MULTI`/`EXEC` CAS.
//!   - `verify --data <dir>`: verifies post-crash AOF files with `/mnt/tools/bin/valkey-check-aof`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct ValkeyClusterCfg {
    appendfsync: String,
    sentinel: bool,
    min_replicas_to_write: u32,
    min_replicas_max_lag: u32,
    down_after_ms: u64,
    failover_timeout_ms: u64,
}

impl Default for ValkeyClusterCfg {
    fn default() -> Self {
        Self {
            appendfsync: "always".to_string(),
            sentinel: true,
            min_replicas_to_write: 1,
            min_replicas_max_lag: 2,
            down_after_ms: 1_200,
            failover_timeout_ms: 2_500,
        }
    }
}

fn parse_cfg(raw: &str) -> Result<ValkeyClusterCfg, String> {
    if raw.trim().is_empty() {
        return Ok(ValkeyClusterCfg::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid valkey cluster config JSON: {e}"))
}

fn read_tail(path: &str) -> String {
    let b = fs::read(path).unwrap_or_default();
    let s = if b.len() > 2048 {
        &b[b.len() - 2048..]
    } else {
        &b[..]
    };
    String::from_utf8_lossy(s).trim().to_string()
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn run_open(data_dir: &Path, config_json: &str) -> Result<(), String> {
    let cfg = parse_cfg(config_json)?;
    let node_id: u8 = env::var("NEMESIS_NODE_ID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let node_ip = env::var("NEMESIS_NODE_IP").unwrap_or_else(|_| format!("10.77.0.{node_id}"));
    let vk_dir = data_dir.join("valkey");
    fs::create_dir_all(&vk_dir).map_err(|e| format!("mkdir valkey dir failed: {e}"))?;

    let conf_path = vk_dir.join("valkey.conf");
    if !conf_path.exists() {
        let mut conf = format!(
            "bind 0.0.0.0\n\
             protected-mode no\n\
             port 6379\n\
             dir {}\n\
             appendonly yes\n\
             appendfsync {}\n\
             aof-use-rdb-preamble no\n\
             save \"\"\n\
             repl-diskless-sync no\n\
             replica-announce-ip {node_ip}\n\
             replica-announce-port 6379\n\
             min-replicas-to-write {}\n\
             min-replicas-max-lag {}\n",
            vk_dir.display(),
            cfg.appendfsync,
            cfg.min_replicas_to_write,
            cfg.min_replicas_max_lag
        );
        if node_id != 1 {
            conf.push_str("replicaof 10.77.0.1 6379\nreplica-read-only yes\n");
        }
        fs::write(&conf_path, conf).map_err(|e| format!("write valkey conf failed: {e}"))?;
    }

    let log_path = "/tmp/nemesis-valkey-cluster.log";
    let log_f = File::create(log_path).map_err(|e| format!("create valkey log failed: {e}"))?;
    let log_f2 = log_f.try_clone().map_err(|e| format!("clone log fd failed: {e}"))?;

    let mut vk = ChildGuard(Some(
        Command::new("/mnt/tools/bin/valkey-server")
            .arg(&conf_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_f2))
            .stderr(Stdio::from(log_f))
            .spawn()
            .map_err(|e| format!("spawn valkey-server failed: {e}"))?,
    ));

    let sock: SocketAddr = "127.0.0.1:6379".parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(c) = vk.0.as_mut() {
            if let Ok(Some(st)) = c.try_wait() {
                return Err(format!(
                    "valkey-server exited during startup ({st}): {}",
                    read_tail(log_path)
                ));
            }
        }
        if TcpStream::connect_timeout(&sock, Duration::from_millis(150)).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "valkey-server timed out on 127.0.0.1:6379: {}",
                read_tail(log_path)
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }

    let mut _sentinel_guard = ChildGuard(None);
    if cfg.sentinel {
        let sconf_path = vk_dir.join("sentinel.conf");
        if !sconf_path.exists() {
            let sconf = format!(
                "bind 0.0.0.0\n\
                 protected-mode no\n\
                 port 26379\n\
                 dir {}\n\
                 sentinel announce-ip {node_ip}\n\
                 sentinel announce-port 26379\n\
                 sentinel monitor mymaster 10.77.0.1 6379 2\n\
                 sentinel down-after-milliseconds mymaster {}\n\
                 sentinel failover-timeout mymaster {}\n\
                 sentinel parallel-syncs mymaster 1\n",
                vk_dir.display(),
                cfg.down_after_ms,
                cfg.failover_timeout_ms
            );
            fs::write(&sconf_path, sconf)
                .map_err(|e| format!("write sentinel conf failed: {e}"))?;
        }
        let slog_path = "/tmp/nemesis-valkey-sentinel.log";
        let slog_f = File::create(slog_path).map_err(|e| format!("create sentinel log failed: {e}"))?;
        let slog_f2 = slog_f.try_clone().map_err(|e| format!("clone slog fd failed: {e}"))?;
        let mut sc = ChildGuard(Some(
            Command::new("/mnt/tools/bin/valkey-server")
                .arg(&sconf_path)
                .arg("--sentinel")
                .stdin(Stdio::null())
                .stdout(Stdio::from(slog_f2))
                .stderr(Stdio::from(slog_f))
                .spawn()
                .map_err(|e| format!("spawn valkey sentinel failed: {e}"))?,
        ));
        let ssock: SocketAddr = "127.0.0.1:26379".parse().unwrap();
        let sdeadline = Instant::now() + Duration::from_secs(6);
        loop {
            if let Some(c) = sc.0.as_mut() {
                if let Ok(Some(st)) = c.try_wait() {
                    return Err(format!(
                        "valkey sentinel exited during startup ({st}): {}",
                        read_tail(slog_path)
                    ));
                }
            }
            if TcpStream::connect_timeout(&ssock, Duration::from_millis(150)).is_ok() {
                break;
            }
            if Instant::now() >= sdeadline {
                return Err(format!(
                    "valkey sentinel timed out on 127.0.0.1:26379: {}",
                    read_tail(slog_path)
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
        _sentinel_guard = sc;
    }

    let info = format!(
        "valkey-9.2.2-cluster node=n{node_id} ip={node_ip} sentinel={} appendfsync={}",
        cfg.sentinel, cfg.appendfsync
    );
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{}", serde_json::json!({"ok": true, "info": info}));
    let _ = stdout.flush();
    drop(stdout);

    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        if line.contains("\"close\"") {
            break;
        }
    }
    Ok(())
}

// ============================================================================
// Minimal RESP2 client over TCP
// ============================================================================

#[derive(Debug)]
enum RespVal {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<String>),
    Array(Vec<RespVal>),
    NullArray,
}

enum RespErr {
    PreSend(String),
    PostSend(String),
}

struct RespConn {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl RespConn {
    fn connect(host: &str, port: u16, timeout: Duration) -> Result<Self, RespErr> {
        let sock: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| RespErr::PreSend(format!("bad addr {host}:{port}: {e}")))?;
        let connect_to = timeout.min(Duration::from_millis(600));
        let stream = TcpStream::connect_timeout(&sock, connect_to).map_err(|e| {
            if matches!(
                e.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
            ) {
                RespErr::PreSend(format!("connect {sock} refused: {e}"))
            } else {
                RespErr::PreSend(format!("connect {sock} timed out: {e}"))
            }
        })?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let writer = stream
            .try_clone()
            .map_err(|e| RespErr::PreSend(format!("clone socket: {e}")))?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
        })
    }

    fn cmd(&mut self, args: &[&str]) -> Result<RespVal, RespErr> {
        let mut wire = Vec::with_capacity(128);
        write!(&mut wire, "*{}\r\n", args.len()).unwrap();
        for a in args {
            write!(&mut wire, "${}\r\n{a}\r\n", a.len()).unwrap();
        }
        self.writer
            .write_all(&wire)
            .and_then(|()| self.writer.flush())
            .map_err(|e| RespErr::PostSend(format!("resp write: {e}")))?;
        self.read_val().map_err(RespErr::PostSend)
    }

    fn read_line(&mut self) -> Result<String, String> {
        let mut s = String::new();
        let n = self
            .reader
            .read_line(&mut s)
            .map_err(|e| format!("resp read_line: {e}"))?;
        if n == 0 {
            return Err("resp EOF".to_string());
        }
        while s.ends_with('\n') || s.ends_with('\r') {
            s.pop();
        }
        Ok(s)
    }

    fn read_val(&mut self) -> Result<RespVal, String> {
        let line = self.read_line()?;
        let Some(prefix) = line.bytes().next() else {
            return Err("empty RESP line".to_string());
        };
        let rest = &line[1..];
        match prefix {
            b'+' => Ok(RespVal::Simple(rest.to_string())),
            b'-' => Ok(RespVal::Error(rest.to_string())),
            b':' => Ok(RespVal::Int(
                rest.parse::<i64>()
                    .map_err(|e| format!("bad RESP int {rest:?}: {e}"))?,
            )),
            b'$' => {
                let len: isize = rest
                    .parse()
                    .map_err(|e| format!("bad RESP bulk len {rest:?}: {e}"))?;
                if len < 0 {
                    return Ok(RespVal::Bulk(None));
                }
                let mut buf = vec![0u8; (len as usize) + 2];
                self.reader
                    .read_exact(&mut buf)
                    .map_err(|e| format!("read RESP bulk: {e}"))?;
                buf.truncate(len as usize);
                Ok(RespVal::Bulk(Some(
                    String::from_utf8_lossy(&buf).to_string(),
                )))
            }
            b'*' => {
                let count: isize = rest
                    .parse()
                    .map_err(|e| format!("bad RESP array len {rest:?}: {e}"))?;
                if count < 0 {
                    return Ok(RespVal::NullArray);
                }
                let mut out = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    out.push(self.read_val()?);
                }
                Ok(RespVal::Array(out))
            }
            other => Err(format!("unknown RESP prefix {}", other as char)),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ClientReq {
    op: String,
    key: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    expected: Option<String>,
    #[serde(default)]
    new_value: Option<String>,
    target_ip: String,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    2_500
}

#[derive(Debug, Serialize)]
struct ClientReply {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    swapped: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// Ask Sentinel on `target_ip:26379` for the current primary address.
/// Only falls back to `target_ip:6379` if port 26379 actively refuses connections (`sentinel=false`).
fn resolve_master(target_ip: &str, timeout: Duration) -> Result<(String, u16), String> {
    let st_to = timeout.min(Duration::from_millis(500));
    match RespConn::connect(target_ip, 26379, st_to) {
        Ok(mut sc) => {
            if let Ok(RespVal::Array(arr)) =
                sc.cmd(&["SENTINEL", "get-master-addr-by-name", "mymaster"])
            {
                if arr.len() == 2 {
                    if let (RespVal::Bulk(Some(ip)), RespVal::Bulk(Some(p))) = (&arr[0], &arr[1]) {
                        if let Ok(port) = p.parse::<u16>() {
                            return Ok((ip.clone(), port));
                        }
                    }
                }
            }
            Err(format!("sentinel on {target_ip}:26379 returned no master"))
        }
        Err(RespErr::PreSend(msg)) if msg.contains("refused") => Ok((target_ip.to_string(), 6379)),
        Err(RespErr::PreSend(msg)) | Err(RespErr::PostSend(msg)) => {
            Err(format!("sentinel on {target_ip}:26379 unreachable: {msg}"))
        }
    }
}

fn wait_aof(conn: &mut RespConn, timeout_ms: u64) -> Result<bool, RespErr> {
    let wait_ms = (timeout_ms * 3 / 4).clamp(200, 2_500);
    let ms = wait_ms.to_string();
    match conn.cmd(&["WAITAOF", "1", "1", &ms])? {
        RespVal::Array(arr) if arr.len() == 2 => {
            let local = matches!(arr[0], RespVal::Int(n) if n >= 1);
            let repl = matches!(arr[1], RespVal::Int(n) if n >= 1);
            Ok(local && repl)
        }
        RespVal::Error(e) => Err(RespErr::PostSend(format!("WAITAOF error: {e}"))),
        other => Err(RespErr::PostSend(format!("unexpected WAITAOF reply: {other:?}"))),
    }
}

fn handle_client_req(req: &ClientReq) -> ClientReply {
    let timeout = Duration::from_millis(req.timeout_ms.clamp(200, 15_000));
    let (master_ip, master_port) = match resolve_master(&req.target_ip, timeout) {
        Ok(m) => m,
        Err(r) => {
            return ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(r),
            };
        }
    };
    let mut conn = match RespConn::connect(&master_ip, master_port, timeout) {
        Ok(c) => c,
        Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => {
            return ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(r),
            };
        }
    };

    match req.op.as_str() {
        "read" => match conn.cmd(&["GET", &req.key]) {
            Ok(RespVal::Bulk(v)) => ClientReply {
                status: "ok",
                value: v,
                swapped: None,
                reason: None,
            },
            Ok(RespVal::Error(e)) => ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(format!("GET error: {e}")),
            },
            Ok(other) => ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(format!("unexpected GET reply: {other:?}")),
            },
            Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(r),
            },
        },
        "write" => {
            let val = req.value.as_deref().unwrap_or("");
            match conn.cmd(&["SET", &req.key, val]) {
                Ok(RespVal::Simple(s)) if s == "OK" => match wait_aof(&mut conn, req.timeout_ms) {
                    Ok(true) => ClientReply {
                        status: "ok",
                        value: None,
                        swapped: None,
                        reason: None,
                    },
                    Ok(false) => ClientReply {
                        status: "indeterminate",
                        value: None,
                        swapped: None,
                        reason: Some("WAITAOF 1 1 timed out (not yet replicated)".to_string()),
                    },
                    Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => ClientReply {
                        status: "indeterminate",
                        value: None,
                        swapped: None,
                        reason: Some(r),
                    },
                },
                Ok(RespVal::Error(e)) => {
                    // NOREPLICAS / READONLY rejects BEFORE mutating keyspace!
                    let status = if e.starts_with("NOREPLICAS") || e.starts_with("READONLY") {
                        "err"
                    } else {
                        "indeterminate"
                    };
                    ClientReply {
                        status,
                        value: None,
                        swapped: None,
                        reason: Some(format!("SET error: {e}")),
                    }
                }
                Ok(other) => ClientReply {
                    status: "indeterminate",
                    value: None,
                    swapped: None,
                    reason: Some(format!("unexpected SET reply: {other:?}")),
                },
                Err(RespErr::PreSend(r)) => ClientReply {
                    status: "err",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
                Err(RespErr::PostSend(r)) => ClientReply {
                    status: "indeterminate",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
            }
        }
        "delete" => match conn.cmd(&["DEL", &req.key]) {
            Ok(RespVal::Int(_)) => match wait_aof(&mut conn, req.timeout_ms) {
                Ok(true) => ClientReply {
                    status: "ok",
                    value: None,
                    swapped: None,
                    reason: None,
                },
                Ok(false) => ClientReply {
                    status: "indeterminate",
                    value: None,
                    swapped: None,
                    reason: Some("DEL WAITAOF incomplete".to_string()),
                },
                Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => ClientReply {
                    status: "indeterminate",
                    value: None,
                    swapped: None,
                    reason: Some(format!("DEL WAITAOF failed: {r}")),
                },
            },
            Ok(RespVal::Error(e)) => {
                let status = if e.starts_with("NOREPLICAS") || e.starts_with("READONLY") {
                    "err"
                } else {
                    "indeterminate"
                };
                ClientReply {
                    status,
                    value: None,
                    swapped: None,
                    reason: Some(format!("DEL error: {e}")),
                }
            }
            Ok(other) => ClientReply {
                status: "indeterminate",
                value: None,
                swapped: None,
                reason: Some(format!("unexpected DEL reply: {other:?}")),
            },
            Err(RespErr::PreSend(r)) => ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(r),
            },
            Err(RespErr::PostSend(r)) => ClientReply {
                status: "indeterminate",
                value: None,
                swapped: None,
                reason: Some(r),
            },
        },
        "cas" => {
            // Native atomic optimistic CAS using RESP2 WATCH + GET + MULTI + SET + EXEC.
            // Works cleanly on Alpine Valkey builds compiled without Lua scripting.
            let new_val = req.new_value.as_deref().unwrap_or("");
            match conn.cmd(&["WATCH", &req.key]) {
                Ok(RespVal::Simple(s)) if s == "OK" => {}
                Ok(RespVal::Error(e)) => {
                    return ClientReply {
                        status: "err",
                        value: None,
                        swapped: None,
                        reason: Some(format!("CAS WATCH error: {e}")),
                    };
                }
                Ok(other) => {
                    return ClientReply {
                        status: "err",
                        value: None,
                        swapped: None,
                        reason: Some(format!("unexpected CAS WATCH reply: {other:?}")),
                    };
                }
                Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => {
                    return ClientReply {
                        status: "err",
                        value: None,
                        swapped: None,
                        reason: Some(format!("CAS WATCH failed: {r}")),
                    };
                }
            }
            let cur_val = match conn.cmd(&["GET", &req.key]) {
                Ok(RespVal::Bulk(v)) => v,
                Ok(RespVal::Error(e)) => {
                    return ClientReply {
                        status: "err",
                        value: None,
                        swapped: None,
                        reason: Some(format!("CAS GET error: {e}")),
                    };
                }
                Ok(other) => {
                    return ClientReply {
                        status: "err",
                        value: None,
                        swapped: None,
                        reason: Some(format!("unexpected CAS GET reply: {other:?}")),
                    };
                }
                Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => {
                    return ClientReply {
                        status: "err",
                        value: None,
                        swapped: None,
                        reason: Some(format!("CAS GET failed: {r}")),
                    };
                }
            };
            if cur_val != req.expected {
                let _ = conn.cmd(&["UNWATCH"]);
                return ClientReply {
                    status: "ok",
                    value: None,
                    swapped: Some(false),
                    reason: None,
                };
            }
            if let Err(e) = match conn.cmd(&["MULTI"]) {
                Ok(RespVal::Simple(s)) if s == "OK" => Ok(()),
                Ok(other) => Err(format!("unexpected MULTI reply: {other:?}")),
                Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => Err(r),
            } {
                return ClientReply {
                    status: "err",
                    value: None,
                    swapped: None,
                    reason: Some(format!("CAS MULTI failed: {e}")),
                };
            }
            if let Err(e) = match conn.cmd(&["SET", &req.key, new_val]) {
                Ok(RespVal::Simple(s)) if s == "QUEUED" => Ok(()),
                Ok(other) => Err(format!("unexpected QUEUED reply: {other:?}")),
                Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => Err(r),
            } {
                let _ = conn.cmd(&["DISCARD"]);
                return ClientReply {
                    status: "err",
                    value: None,
                    swapped: None,
                    reason: Some(format!("CAS SET queue failed: {e}")),
                };
            }
            match conn.cmd(&["EXEC"]) {
                Ok(RespVal::NullArray) => ClientReply {
                    status: "ok",
                    value: None,
                    swapped: Some(false),
                    reason: None,
                },
                Ok(RespVal::Array(arr)) if arr.len() == 1 => match &arr[0] {
                    RespVal::Simple(s) if s == "OK" => match wait_aof(&mut conn, req.timeout_ms) {
                        Ok(true) => ClientReply {
                            status: "ok",
                            value: None,
                            swapped: Some(true),
                            reason: None,
                        },
                        Ok(false) => ClientReply {
                            status: "indeterminate",
                            value: None,
                            swapped: None,
                            reason: Some("CAS WAITAOF incomplete".to_string()),
                        },
                        Err(RespErr::PreSend(r)) | Err(RespErr::PostSend(r)) => ClientReply {
                            status: "indeterminate",
                            value: None,
                            swapped: None,
                            reason: Some(format!("CAS WAITAOF failed: {r}")),
                        },
                    },
                    RespVal::Error(e) => {
                        let status = if e.starts_with("NOREPLICAS") || e.starts_with("READONLY") {
                            "err"
                        } else {
                            "indeterminate"
                        };
                        ClientReply {
                            status,
                            value: None,
                            swapped: None,
                            reason: Some(format!("CAS EXEC item error: {e}")),
                        }
                    }
                    other => ClientReply {
                        status: "indeterminate",
                        value: None,
                        swapped: None,
                        reason: Some(format!("unexpected CAS EXEC item: {other:?}")),
                    },
                },
                Ok(RespVal::Error(e)) => {
                    let status = if e.starts_with("NOREPLICAS") || e.starts_with("READONLY") {
                        "err"
                    } else {
                        "indeterminate"
                    };
                    ClientReply {
                        status,
                        value: None,
                        swapped: None,
                        reason: Some(format!("CAS EXEC error: {e}")),
                    }
                }
                Ok(other) => ClientReply {
                    status: "indeterminate",
                    value: None,
                    swapped: None,
                    reason: Some(format!("unexpected CAS EXEC reply: {other:?}")),
                },
                Err(RespErr::PreSend(r)) => ClientReply {
                    status: "err",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
                Err(RespErr::PostSend(r)) => ClientReply {
                    status: "indeterminate",
                    value: None,
                    swapped: None,
                    reason: Some(r),
                },
            }
        }
        other => ClientReply {
            status: "err",
            value: None,
            swapped: None,
            reason: Some(format!("unsupported op {other:?}")),
        },
    }
}

fn run_client() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<ClientReq>(&line) {
            Ok(req) => handle_client_req(&req),
            Err(e) => ClientReply {
                status: "err",
                value: None,
                swapped: None,
                reason: Some(format!("bad client op JSON: {e}")),
            },
        };
        let _ = writeln!(stdout, "{}", serde_json::to_string(&reply).unwrap());
        let _ = stdout.flush();
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct VerifyOutput {
    integrity_ok: bool,
    integrity_output: String,
    entries: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn run_verify(data_dir: &Path) -> VerifyOutput {
    let vk_dir = data_dir.join("valkey");
    if !vk_dir.exists() {
        return VerifyOutput {
            integrity_ok: true,
            integrity_output: "ok (no valkey dir yet)".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }
    let aof_dir = vk_dir.join("appendonlydir");
    if !aof_dir.exists() {
        return VerifyOutput {
            integrity_ok: true,
            integrity_output: "ok (valkey dir present; no appendonlydir yet)".to_string(),
            entries: BTreeMap::new(),
            error: None,
        };
    }
    let rd = match fs::read_dir(&aof_dir) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("read appendonlydir failed: {e}");
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    };
    let mut aof_files = Vec::new();
    let mut manifest_found = false;
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                let msg = format!("iterate appendonlydir entry failed: {e}");
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".manifest") {
            manifest_found = true;
            if let Err(e) = fs::read_to_string(&p) {
                let msg = format!("unreadable AOF manifest {}: {e}", p.display());
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        } else if name.ends_with(".aof") {
            aof_files.push(p);
        }
    }
    aof_files.sort();
    for aof in &aof_files {
        let out = match Command::new("/mnt/tools/bin/valkey-check-aof")
            .arg(aof)
            .stdin(Stdio::null())
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                let msg = format!("exec valkey-check-aof on {} failed: {e}", aof.display());
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: msg.clone(),
                    entries: BTreeMap::new(),
                    error: Some(msg),
                };
            }
        };
        if !out.status.success() {
            let msg = format!(
                "valkey-check-aof failed on {} ({}): {} {}",
                aof.display(),
                out.status,
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            return VerifyOutput {
                integrity_ok: false,
                integrity_output: msg.clone(),
                entries: BTreeMap::new(),
                error: Some(msg),
            };
        }
    }
    VerifyOutput {
        integrity_ok: true,
        integrity_output: format!(
            "ok (valkey-check-aof passed on {} file(s), manifest={manifest_found})",
            aof_files.len()
        ),
        entries: BTreeMap::new(),
        error: None,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: {} <open|client|verify> --data <dir> [--config <json>]", args[0]);
        std::process::exit(2);
    }
    let mode = args[1].as_str();
    let mut data_dir = PathBuf::from("/mnt/data");
    let mut config_json = String::new();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--data" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--config" if i + 1 < args.len() => {
                config_json = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    match mode {
        "open" => {
            if let Err(err) = run_open(&data_dir, &config_json) {
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, "{}", serde_json::json!({"ok": false, "error": err}));
                let _ = stdout.flush();
                std::process::exit(1);
            }
        }
        "client" => {
            if let Err(err) = run_client() {
                eprintln!("valkey client error: {err}");
                std::process::exit(1);
            }
        }
        "verify" => {
            let out = run_verify(&data_dir);
            let ok = out.integrity_ok;
            let mut stdout = io::stdout().lock();
            let _ = writeln!(stdout, "{}", serde_json::to_string(&out).unwrap());
            let _ = stdout.flush();
            if !ok {
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
