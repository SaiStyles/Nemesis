//! Minimal async Unix-socket QEMU Machine Protocol (QMP) client for Nemesis v0.5.
//!
//! Powers both live hypervisor vCPU pauses (`stop` / `cont`, freezing `kvmclock` cleanly)
//! and instant Depth-1 VM RAM snapshot save/restore (`migrate` + `x-ignore-shared` / `mapped-ram`).
//! Consumes zero `virtio-mmio` slots and requires zero host `sudo`.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use tokio::time::{sleep, timeout_at, Instant};

const MAX_QMP_LINE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmpEvent {
    pub event: String,
    pub data: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmpVersion {
    pub major: u64,
    pub minor: u64,
    pub micro: u64,
}

/// Persistent async QMP control connection over a Unix domain socket.
pub struct QmpClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    version: QmpVersion,
    events: Vec<QmpEvent>,
    poisoned: bool,
}

impl QmpClient {
    /// Connect to a QEMU `-qmp unix:<path>,server=on,wait=off` socket, retrying until `deadline`,
    /// read the QMP greeting banner, and negotiate `qmp_capabilities`.
    pub async fn connect(sock_path: &Path, deadline: Instant) -> Result<Self> {
        let stream = loop {
            match UnixStream::connect(sock_path).await {
                Ok(s) => break s,
                Err(e) => {
                    if Instant::now() >= deadline {
                        bail!(
                            "timed out connecting to QMP socket {}: {e}",
                            sock_path.display()
                        );
                    }
                    sleep(Duration::from_millis(5)).await;
                }
            }
        };

        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        // 1. Read greeting: {"QMP": {"version": {"qemu": {"major":..., "minor":..., "micro":...}}, ...}}
        let greeting = read_json_line(&mut reader, deadline)
            .await
            .context("failed reading QMP greeting")?;
        let qmp_obj = greeting
            .get("QMP")
            .ok_or_else(|| anyhow::anyhow!("unexpected QMP greeting JSON: {greeting}"))?;
        let qemu_ver = &qmp_obj["version"]["qemu"];
        let version = QmpVersion {
            major: qemu_ver["major"].as_u64().unwrap_or(0),
            minor: qemu_ver["minor"].as_u64().unwrap_or(0),
            micro: qemu_ver["micro"].as_u64().unwrap_or(0),
        };

        let mut client = Self {
            reader,
            writer: write_half,
            version,
            events: Vec::new(),
            poisoned: false,
        };

        // 2. Exit capabilities negotiation mode.
        client
            .execute_with_deadline("qmp_capabilities", None, deadline)
            .await
            .context("QMP qmp_capabilities handshake failed")?;

        Ok(client)
    }

    pub fn qemu_version(&self) -> &QmpVersion {
        &self.version
    }

    /// Drain any asynchronous QMP events received while awaiting responses (`STOP`, `RESUME`, etc.).
    pub fn take_events(&mut self) -> Vec<QmpEvent> {
        std::mem::take(&mut self.events)
    }

    pub async fn execute(
        &mut self,
        command: &str,
        arguments: Option<Value>,
        timeout: Duration,
    ) -> Result<Value> {
        let deadline = Instant::now() + timeout;
        self.execute_with_deadline(command, arguments, deadline)
            .await
    }

    pub async fn execute_with_deadline(
        &mut self,
        command: &str,
        arguments: Option<Value>,
        deadline: Instant,
    ) -> Result<Value> {
        if self.poisoned {
            bail!("QMP stream is poisoned by a prior timeout or cancelled command; refusing `{command}`");
        }
        let req = match arguments {
            Some(args) => json!({ "execute": command, "arguments": args }),
            None => json!({ "execute": command }),
        };
        let mut wire = serde_json::to_string(&req)?;
        wire.push('\n');

        // Mark stream poisoned on drop unless the command completes cleanly with a matched reply,
        // preventing shifted QMP responses if a caller times out or cancels the future mid-RPC.
        struct QmpPoisonGuard<'a> {
            poisoned: &'a mut bool,
            armed: bool,
        }
        impl Drop for QmpPoisonGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    *self.poisoned = true;
                }
            }
        }
        let mut guard = QmpPoisonGuard {
            poisoned: &mut self.poisoned,
            armed: true,
        };

        timeout_at(deadline, async {
            self.writer.write_all(wire.as_bytes()).await?;
            self.writer.flush().await
        })
        .await
        .with_context(|| format!("timed out writing QMP command `{command}`"))?
        .with_context(|| format!("failed writing QMP command `{command}`"))?;

        loop {
            let msg = read_json_line(&mut self.reader, deadline)
                .await
                .with_context(|| format!("failed reading QMP reply for `{command}`"))?;
            if let Some(ev_name) = msg.get("event").and_then(|v| v.as_str()) {
                if self.events.len() < 1024 {
                    self.events.push(QmpEvent {
                        event: ev_name.to_string(),
                        data: msg.get("data").cloned().unwrap_or(Value::Null),
                    });
                }
                continue;
            }
            if let Some(err) = msg.get("error") {
                guard.armed = false;
                let class = err
                    .get("class")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GenericError");
                let desc = err
                    .get("desc")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown QMP error");
                bail!("QMP `{command}` error ({class}): {desc}");
            }
            if let Some(ret) = msg.get("return") {
                guard.armed = false;
                return Ok(ret.clone());
            }
            bail!("unexpected QMP message while awaiting `{command}`: {msg}");
        }
    }

    /// Pause all vCPUs (`stop`). Callers MUST guarantee no active NBD `Hang` is armed,
    /// because QEMU's `stop` runs `bdrv_drain_all()`.
    pub async fn stop(&mut self, timeout: Duration) -> Result<()> {
        self.execute("stop", None, timeout).await?;
        Ok(())
    }

    /// Resume all paused vCPUs (`cont`).
    pub async fn cont(&mut self, timeout: Duration) -> Result<()> {
        self.execute("cont", None, timeout).await?;
        Ok(())
    }

    /// Query QEMU runstate (`{"running": bool, "status": "..."}`).
    pub async fn query_status(&mut self, timeout: Duration) -> Result<(bool, String)> {
        let val = self.execute("query-status", None, timeout).await?;
        let running = val["running"].as_bool().unwrap_or(false);
        let status = val["status"].as_str().unwrap_or("unknown").to_string();
        Ok((running, status))
    }

    /// Query supported migration capabilities (`x-ignore-shared`, `mapped-ram`, etc.).
    pub async fn query_migrate_capabilities(&mut self, timeout: Duration) -> Result<Vec<(String, bool)>> {
        let val = self
            .execute("query-migrate-capabilities", None, timeout)
            .await?;
        let arr = val
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("unexpected query-migrate-capabilities reply: {val}"))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(cap) = item.get("capability").and_then(|v| v.as_str()) {
                let state = item.get("state").and_then(|v| v.as_bool()).unwrap_or(false);
                out.push((cap.to_string(), state));
            }
        }
        Ok(out)
    }

    /// Enable or disable migration capabilities by name.
    pub async fn migrate_set_capabilities(
        &mut self,
        caps: &[(&str, bool)],
        timeout: Duration,
    ) -> Result<()> {
        let list: Vec<Value> = caps
            .iter()
            .map(|(cap, state)| json!({ "capability": cap, "state": state }))
            .collect();
        self.execute(
            "migrate-set-capabilities",
            Some(json!({ "capabilities": list })),
            timeout,
        )
        .await?;
        Ok(())
    }

    /// Start an outgoing migration stream to `file:<path>`.
    pub async fn migrate_to_file(&mut self, vmstate_path: &Path, timeout: Duration) -> Result<()> {
        let path_str = vmstate_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 vmstate path"))?;
        let uri = format!("file:{path_str}");
        self.execute("migrate", Some(json!({ "uri": uri })), timeout)
            .await?;
        Ok(())
    }

    /// Start an incoming migration restore from `file:<path>` (when QEMU launched with `-incoming defer`).
    pub async fn migrate_incoming_file(
        &mut self,
        vmstate_path: &Path,
        timeout: Duration,
    ) -> Result<()> {
        let path_str = vmstate_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 vmstate path"))?;
        let uri = format!("file:{path_str}");
        self.execute("migrate-incoming", Some(json!({ "uri": uri })), timeout)
            .await?;
        Ok(())
    }

    /// Poll `query-migrate` until status reaches `completed` (returns bytes transferred) or fails.
    pub async fn query_migrate_until_done(&mut self, timeout: Duration) -> Result<u64> {
        let deadline = Instant::now() + timeout;
        loop {
            let val = self
                .execute_with_deadline("query-migrate", None, deadline)
                .await?;
            let status = val["status"].as_str().unwrap_or("unknown");
            match status {
                "completed" => {
                    let transferred = val["ram"]["transferred"].as_u64().unwrap_or(0);
                    return Ok(transferred);
                }
                "failed" | "cancelled" => {
                    let err = val["error-desc"]
                        .as_str()
                        .unwrap_or("migration failed without error-desc");
                    bail!("QMP migration {status}: {err}");
                }
                _ => {
                    if Instant::now() >= deadline {
                        bail!("timed out waiting for QMP migration completion (last status={status})");
                    }
                    sleep(Duration::from_millis(2)).await;
                }
            }
        }
    }
}

async fn read_json_line(
    reader: &mut BufReader<OwnedReadHalf>,
    deadline: Instant,
) -> Result<Value> {
    let mut raw = Vec::new();
    timeout_at(deadline, async {
        loop {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                bail!("QMP socket closed unexpectedly (EOF)");
            }
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if raw.len().saturating_add(take) > MAX_QMP_LINE_BYTES {
                    bail!("QMP line exceeded {MAX_QMP_LINE_BYTES}B cap");
                }
                raw.extend_from_slice(&buf[..take]);
                reader.consume(take);
                break;
            } else {
                let take = buf.len();
                if raw.len().saturating_add(take) > MAX_QMP_LINE_BYTES {
                    bail!("QMP line exceeded {MAX_QMP_LINE_BYTES}B cap without newline");
                }
                raw.extend_from_slice(buf);
                reader.consume(take);
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("timed out reading QMP JSON line")??;

    let s = std::str::from_utf8(&raw).context("non-UTF-8 QMP response")?;
    let val: Value = serde_json::from_str(s.trim())
        .with_context(|| format!("invalid QMP JSON line: {s:?}"))?;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn qmp_client_handshake_events_and_migration_flow() {
        let dir = std::env::temp_dir().join(format!("nemesis-qmp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("qmp.sock");

        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut br = BufReader::new(r);
            w.write_all(
                br#"{"QMP":{"version":{"qemu":{"major":10,"minor":2,"micro":1}},"capabilities":[]}}
"#,
            )
            .await
            .unwrap();
            let mut line = String::new();
            // qmp_capabilities
            line.clear();
            br.read_line(&mut line).await.unwrap();
            assert!(line.contains("qmp_capabilities"));
            w.write_all(b"{\"return\":{}}\n").await.unwrap();

            // stop -> emit async STOP event before return
            line.clear();
            br.read_line(&mut line).await.unwrap();
            assert!(line.contains("\"stop\""));
            w.write_all(b"{\"event\":\"STOP\",\"data\":{}}\n{\"return\":{}}\n")
                .await
                .unwrap();

            // query-migrate-capabilities
            line.clear();
            br.read_line(&mut line).await.unwrap();
            w.write_all(
                b"{\"return\":[{\"capability\":\"x-ignore-shared\",\"state\":false},{\"capability\":\"mapped-ram\",\"state\":false}]}\n",
            )
            .await
            .unwrap();

            // query-migrate -> active then completed
            line.clear();
            br.read_line(&mut line).await.unwrap();
            w.write_all(b"{\"return\":{\"status\":\"active\"}}\n")
                .await
                .unwrap();
            line.clear();
            br.read_line(&mut line).await.unwrap();
            w.write_all(b"{\"return\":{\"status\":\"completed\",\"ram\":{\"transferred\":65536}}}\n")
                .await
                .unwrap();
        });

        let mut client = QmpClient::connect(&sock, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            client.qemu_version(),
            &QmpVersion {
                major: 10,
                minor: 2,
                micro: 1
            }
        );
        client.stop(Duration::from_secs(2)).await.unwrap();
        let evs = client.take_events();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].event, "STOP");

        let caps = client
            .query_migrate_capabilities(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(caps.iter().any(|(c, _)| c == "x-ignore-shared"));

        let bytes = client
            .query_migrate_until_done(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(bytes, 65536);

        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
