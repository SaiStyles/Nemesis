use nemesis_hunt_adapters::{run_adapter, NemesisAdapter, VerifyOutput};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct ValkeyConfig {
    aof_use_rdb_preamble: bool,
    aof_load_truncated: bool,
    rewrite_every: u64,
    wait_rewrite: bool,
    bootstrap_durable: bool,
    aof_fsync_mode: String,
}

impl Default for ValkeyConfig {
    fn default() -> Self {
        Self {
            aof_use_rdb_preamble: true,
            aof_load_truncated: true,
            rewrite_every: 4,
            wait_rewrite: true,
            bootstrap_durable: false,
            aof_fsync_mode: "always".to_string(),
        }
    }
}

fn parse_cfg(raw: &str) -> Result<ValkeyConfig, String> {
    if raw.trim().is_empty() {
        return Ok(ValkeyConfig::default());
    }
    serde_json::from_str(raw).map_err(|e| format!("invalid valkey config JSON: {e}"))
}

#[derive(Debug)]
#[allow(dead_code)]
enum RespVal {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<RespVal>>),
}

struct RespConn {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl RespConn {
    fn connect(sock: &Path) -> Result<Self, String> {
        let stream = UnixStream::connect(sock).map_err(|e| format!("connect sock: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));
        let writer = stream
            .try_clone()
            .map_err(|e| format!("clone sock: {e}"))?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
        })
    }

    fn cmd(&mut self, args: &[&[u8]]) -> Result<RespVal, String> {
        let mut buf = Vec::with_capacity(64);
        write!(&mut buf, "*{}\r\n", args.len()).unwrap();
        for a in args {
            write!(&mut buf, "${}\r\n", a.len()).unwrap();
            buf.extend_from_slice(a);
            buf.extend_from_slice(b"\r\n");
        }
        self.writer
            .write_all(&buf)
            .and_then(|()| self.writer.flush())
            .map_err(|e| format!("resp write: {e}"))?;
        self.read_val()
    }

    fn read_line(&mut self) -> Result<String, String> {
        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .map_err(|e| format!("resp read_line: {e}"))?;
        if n == 0 {
            return Err("resp EOF".to_string());
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }

    fn read_val(&mut self) -> Result<RespVal, String> {
        let line = self.read_line()?;
        let (prefix, rest) = line
            .split_at_checked(1)
            .ok_or_else(|| "empty resp line".to_string())?;
        match prefix {
            "+" => Ok(RespVal::Simple(rest.to_string())),
            "-" => Ok(RespVal::Error(rest.to_string())),
            ":" => rest
                .parse::<i64>()
                .map(RespVal::Int)
                .map_err(|e| format!("bad int {rest:?}: {e}")),
            "$" => {
                let len: isize = rest
                    .parse()
                    .map_err(|e| format!("bad bulk len {rest:?}: {e}"))?;
                if len < 0 {
                    return Ok(RespVal::Bulk(None));
                }
                let mut data = vec![0u8; len as usize];
                self.reader
                    .read_exact(&mut data)
                    .map_err(|e| format!("resp read bulk: {e}"))?;
                let mut crlf = [0u8; 2];
                self.reader
                    .read_exact(&mut crlf)
                    .map_err(|e| format!("resp read crlf: {e}"))?;
                Ok(RespVal::Bulk(Some(data)))
            }
            "*" => {
                let len: isize = rest
                    .parse()
                    .map_err(|e| format!("bad array len {rest:?}: {e}"))?;
                if len < 0 {
                    return Ok(RespVal::Array(None));
                }
                let mut arr = Vec::with_capacity(len as usize);
                for _ in 0..len {
                    arr.push(self.read_val()?);
                }
                Ok(RespVal::Array(Some(arr)))
            }
            other => Err(format!("unexpected resp prefix {other:?} in {line:?}")),
        }
    }
}

fn spawn_valkey(dir: &Path, sock: &Path, log_path: &Path, cfg: &ValkeyConfig) -> Result<Child, String> {
    fs::create_dir_all(dir).map_err(|e| format!("mkdir valkey dir failed: {e}"))?;
    let _ = fs::remove_file(sock);
    let log_file = File::create(log_path).map_err(|e| format!("create valkey log: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("clone valkey log: {e}"))?;

    let preamble = if cfg.aof_use_rdb_preamble { "yes" } else { "no" };
    let truncated = if cfg.aof_load_truncated { "yes" } else { "no" };

    Command::new("/mnt/tools/bin/valkey-server")
        .args([
            "--port",
            "0",
            "--unixsocket",
            sock.to_str().unwrap_or("/tmp/valkey.sock"),
            "--unixsocketperm",
            "700",
            "--dir",
            dir.to_str().unwrap_or("/mnt/data/valkey"),
            "--save",
            "",
            "--appendonly",
            "yes",
            "--appendfsync",
            &cfg.aof_fsync_mode,
            "--no-appendfsync-on-rewrite",
            "no",
            "--aof-use-rdb-preamble",
            preamble,
            "--aof-load-truncated",
            truncated,
            "--auto-aof-rewrite-percentage",
            "0",
            "--loglevel",
            "notice",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("spawn valkey-server failed: {e}"))
}

fn wait_ready(child: &mut Child, sock: &Path, log_path: &Path) -> Result<RespConn, String> {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!("valkey-server exited early ({st}): {}", log.trim()));
        }
        if sock.exists() {
            if let Ok(mut conn) = RespConn::connect(sock) {
                match conn.cmd(&[b"PING"]) {
                    Ok(RespVal::Simple(s)) if s == "PONG" => return Ok(conn),
                    Ok(RespVal::Error(e)) if e.starts_with("LOADING") => {}
                    Ok(other) => {
                        return Err(format!("unexpected PING reply: {other:?}"));
                    }
                    Err(_) => {}
                }
            }
        }
        if Instant::now() >= deadline {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!(
                "valkey-server did not become ready in 6s: {}",
                log.trim()
            ));
        }
        thread::sleep(Duration::from_millis(15));
    }
}

fn wait_aof_rewrite_done(conn: &mut RespConn) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match conn.cmd(&[b"INFO", b"persistence"])? {
            RespVal::Bulk(Some(b)) => {
                let s = String::from_utf8_lossy(&b);
                if s.lines().any(|l| l.trim() == "aof_rewrite_in_progress:0") {
                    if let Some(status_line) = s
                        .lines()
                        .find(|l| l.starts_with("aof_last_bgrewrite_status:"))
                    {
                        if status_line.trim() != "aof_last_bgrewrite_status:ok" {
                            return Err(format!("BGREWRITEAOF failed: {status_line}"));
                        }
                    }
                    return Ok(());
                }
            }
            other => return Err(format!("unexpected INFO reply: {other:?}")),
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for BGREWRITEAOF to complete".to_string());
        }
        thread::sleep(Duration::from_millis(15));
    }
}

struct ValkeyAdapter {
    child: Child,
    conn: RespConn,
    cfg: ValkeyConfig,
    sock: PathBuf,
}

impl NemesisAdapter for ValkeyAdapter {
    fn open(data_dir: &Path, config_json: &str) -> Result<(Self, String), String> {
        let cfg = parse_cfg(config_json)?;
        let vk_dir = data_dir.join("valkey");
        let sock = PathBuf::from("/tmp/nemesis-valkey-open.sock");
        let log_path = PathBuf::from("/tmp/nemesis-valkey-open.log");

        let mut child = spawn_valkey(&vk_dir, &sock, &log_path, &cfg)?;
        let conn = match wait_ready(&mut child, &sock, &log_path) {
            Ok(c) => c,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };

        if cfg.bootstrap_durable {
            for p in [
                vk_dir.join("appendonlydir"),
                vk_dir.clone(),
                data_dir.to_path_buf(),
            ] {
                if let Ok(d) = File::open(&p) {
                    let _ = d.sync_all();
                }
            }
        }

        let info = format!(
            "valkey-9.2.2 appendfsync={} preamble={} rewrite_every={} wait_rewrite={}",
            cfg.aof_fsync_mode, cfg.aof_use_rdb_preamble, cfg.rewrite_every, cfg.wait_rewrite
        );
        Ok((
            Self {
                child,
                conn,
                cfg,
                sock,
            },
            info,
        ))
    }

    fn put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<&str>,
    ) -> Result<(), String> {
        if let Some(dk) = delete_key {
            match self.conn.cmd(&[b"MULTI"])? {
                RespVal::Simple(s) if s == "OK" => {}
                other => return Err(format!("MULTI seq={seq} failed: {other:?}")),
            }
            match self.conn.cmd(&[b"SET", key.as_bytes(), value.as_bytes()])? {
                RespVal::Simple(s) if s == "QUEUED" => {}
                other => return Err(format!("SET(MULTI) seq={seq} failed: {other:?}")),
            }
            match self.conn.cmd(&[b"DEL", dk.as_bytes()])? {
                RespVal::Simple(s) if s == "QUEUED" => {}
                other => return Err(format!("DEL(MULTI) seq={seq} failed: {other:?}")),
            }
            match self.conn.cmd(&[b"EXEC"])? {
                RespVal::Array(Some(arr)) if arr.len() == 2 => {}
                other => return Err(format!("EXEC seq={seq} failed: {other:?}")),
            }
        } else {
            match self.conn.cmd(&[b"SET", key.as_bytes(), value.as_bytes()])? {
                RespVal::Simple(s) if s == "OK" => {}
                other => return Err(format!("SET seq={seq} failed: {other:?}")),
            }
        }

        if self.cfg.rewrite_every > 0 && seq % self.cfg.rewrite_every == 0 {
            match self.conn.cmd(&[b"BGREWRITEAOF"])? {
                RespVal::Simple(_) => {}
                RespVal::Error(e) if e.contains("already in progress") => {}
                other => return Err(format!("BGREWRITEAOF seq={seq} failed: {other:?}")),
            }
            if self.cfg.wait_rewrite {
                wait_aof_rewrite_done(&mut self.conn)?;
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        let _ = self.conn.cmd(&[b"SHUTDOWN", b"NOSAVE"]);
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.sock);
    }

    fn verify(data_dir: &Path, config_json: &str) -> VerifyOutput {
        let cfg = match parse_cfg(config_json) {
            Ok(c) => c,
            Err(e) => {
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: e.clone(),
                    entries: BTreeMap::new(),
                    error: Some(e),
                };
            }
        };
        let vk_dir = data_dir.join("valkey");
        if !vk_dir.exists() {
            return VerifyOutput {
                integrity_ok: true,
                integrity_output: "ok (no valkey dir yet)".to_string(),
                entries: BTreeMap::new(),
                error: None,
            };
        }

        let sock = PathBuf::from("/tmp/nemesis-valkey-verify.sock");
        let log_path = PathBuf::from("/tmp/nemesis-valkey-verify.log");
        let mut child = match spawn_valkey(&vk_dir, &sock, &log_path, &cfg) {
            Ok(c) => c,
            Err(e) => {
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: e.clone(),
                    entries: BTreeMap::new(),
                    error: Some(e),
                };
            }
        };

        let mut conn = match wait_ready(&mut child, &sock, &log_path) {
            Ok(c) => c,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&sock);
                return VerifyOutput {
                    integrity_ok: false,
                    integrity_output: e.clone(),
                    entries: BTreeMap::new(),
                    error: Some(e),
                };
            }
        };

        let keys_res = conn.cmd(&[b"KEYS", b"*"]);
        let mut entries = BTreeMap::new();
        let mut err_msg: Option<String> = None;

        match keys_res {
            Ok(RespVal::Array(Some(arr))) => {
                for item in arr {
                    let k_bytes = match item {
                        RespVal::Bulk(Some(b)) => b,
                        other => {
                            err_msg = Some(format!("unexpected key type: {other:?}"));
                            break;
                        }
                    };
                    let k = match String::from_utf8(k_bytes.clone()) {
                        Ok(s) => s,
                        Err(e) => {
                            err_msg = Some(format!("non-UTF8 key: {e}"));
                            break;
                        }
                    };
                    match conn.cmd(&[b"GET", &k_bytes]) {
                        Ok(RespVal::Bulk(Some(v_bytes))) => match String::from_utf8(v_bytes) {
                            Ok(v) => {
                                entries.insert(k, v);
                            }
                            Err(e) => {
                                err_msg = Some(format!("non-UTF8 value for {k:?}: {e}"));
                                break;
                            }
                        },
                        Ok(other) => {
                            err_msg = Some(format!("GET {k:?} unexpected: {other:?}"));
                            break;
                        }
                        Err(e) => {
                            err_msg = Some(format!("GET {k:?} failed: {e}"));
                            break;
                        }
                    }
                }
            }
            Ok(other) => err_msg = Some(format!("KEYS * unexpected: {other:?}")),
            Err(e) => err_msg = Some(format!("KEYS * failed: {e}")),
        }

        let _ = conn.cmd(&[b"SHUTDOWN", b"NOSAVE"]);
        let _ = child.wait();
        let _ = fs::remove_file(&sock);

        if let Some(e) = err_msg {
            VerifyOutput {
                integrity_ok: false,
                integrity_output: e.clone(),
                entries: BTreeMap::new(),
                error: Some(e),
            }
        } else {
            VerifyOutput {
                integrity_ok: true,
                integrity_output: format!("ok (valkey recovered {} keys)", entries.len()),
                entries,
                error: None,
            }
        }
    }
}

fn main() {
    run_adapter::<ValkeyAdapter>();
}
