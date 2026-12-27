//! Pure-Rust, zero-dependency declarative guest loopback HTTP/1.1 + SSE chaos mock server.
//!
//! Runs inside `nemesis-guest-agent` outside container namespaces on `127.0.0.1:<port>` (directly
//! reachable by both `ManagedService` and `ManagedContainer` over shared netns).
//!
//! ZERO vendor-specific code paths (Stripe/OpenAI/Anthropic are pure declarative rules).
//! ZERO admin/reset HTTP routes — state is drained strictly over `nemesis.ctl`.

use nemesis_protocol::{MockEffectRecord, MockFaultSpec, MockRuleSpec, MockServerSpec};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_ACTIVE_CONNS: usize = 16;
const MAX_REQ_BYTES: usize = 256 * 1024;
const MAX_MOCK_LOG_RECORDS: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

struct SharedMockState {
    records: Vec<MockEffectRecord>,
    dropped: u64,
    /// `(mock_name, effect_id)` pairs already committed (seeded from Boot-1 or committed live).
    committed_ids: BTreeSet<(String, String)>,
    /// Per `(mock_name, rule_id)` 1-based match counters for `MockCallMatcher`.
    rule_match_counts: BTreeMap<(String, String), u64>,
    next_seq: u64,
}

impl SharedMockState {
    fn new(specs: &[MockServerSpec], seed_effects: &[MockEffectRecord]) -> Self {
        let mut committed_ids = BTreeSet::new();
        let mut rule_match_counts: BTreeMap<(String, String), u64> = BTreeMap::new();
        let mut max_seq = 0u64;
        for rec in seed_effects {
            max_seq = max_seq.max(rec.seq);
            if rec.committed {
                if let Some(eid) = &rec.effect_id {
                    committed_ids.insert((rec.mock.clone(), eid.clone()));
                }
            }
            // The mock server is an independent failure domain: advance per-rule match
            // counts from Boot-1 `seed_effects` so `on_call` reflects the uncrashed server.
            // Mirror live structural evaluation by incrementing earlier method+path-matching
            // rules (with no header/json filter) up to and including the rule that fired.
            if rec.rule_id != "_default" {
                let mut matched_firing = false;
                if let Some(spec) = specs.iter().find(|s| s.name == rec.mock) {
                    for rule in &spec.rules {
                        if rule.id == rec.rule_id {
                            *rule_match_counts
                                .entry((rec.mock.clone(), rule.id.clone()))
                                .or_insert(0) += 1;
                            matched_firing = true;
                            break;
                        }
                        let m_ok = rule.method == "*"
                            || rule.method.eq_ignore_ascii_case(&rec.method);
                        let p_ok = if rule.path == "*" {
                            true
                        } else if let Some(pfx) = rule.path.strip_suffix('*') {
                            rec.path.starts_with(pfx)
                        } else {
                            rec.path == rule.path
                        };
                        if rule.headers.is_empty() && rule.json_match.is_empty() && m_ok && p_ok {
                            *rule_match_counts
                                .entry((rec.mock.clone(), rule.id.clone()))
                                .or_insert(0) += 1;
                        }
                    }
                }
                if !matched_firing {
                    *rule_match_counts
                        .entry((rec.mock.clone(), rec.rule_id.clone()))
                        .or_insert(0) += 1;
                }
            }
        }
        Self {
            records: Vec::new(),
            dropped: 0,
            committed_ids,
            rule_match_counts,
            next_seq: max_seq + 1,
        }
    }
}

pub struct PendingMockSync {
    pub mock: String,
    pub effect_seq: u64,
    pub done: Arc<(Mutex<Option<bool>>, Condvar)>,
}

pub struct MockEffectHook {
    notify_w: libc::c_int,
    closed: AtomicBool,
    pub queue: Mutex<VecDeque<PendingMockSync>>,
}

impl Drop for MockEffectHook {
    fn drop(&mut self) {
        // Close `notify_w` ONLY once every Arc<MockEffectHook> (guard + worker threads) is gone,
        // eliminating any close-while-write FD race!
        if self.notify_w >= 0 {
            unsafe {
                libc::close(self.notify_w);
            }
            self.notify_w = -1;
        }
    }
}

impl MockEffectHook {
    /// Notify `handle_run_command` and wait until host NBD `trace_seq` is stamped or the hook/server closes.
    /// Returns `true` ONLY when positively acknowledged by the host; `false` marks `hb_unsynced = true`.
    fn notify_and_wait(&self, mock: &str, effect_seq: u64, shutdown: &AtomicBool) -> bool {
        if self.closed.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
            return false;
        }
        let done = Arc::new((Mutex::new(None), Condvar::new()));
        {
            let mut q = self.queue.lock().unwrap_or_else(|p| p.into_inner());
            if self.closed.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
                return false;
            }
            q.push_back(PendingMockSync {
                mock: mock.to_string(),
                effect_seq,
                done: Arc::clone(&done),
            });
        }
        let b: [u8; 1] = [1];
        unsafe {
            let _ = libc::write(self.notify_w, b.as_ptr() as *const libc::c_void, 1);
        }
        let (lock, cvar) = &*done;
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(acked) = *guard {
                return acked;
            }
            if self.closed.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire) {
                return false;
            }
            let (g, _) = cvar
                .wait_timeout(guard, Duration::from_millis(200))
                .unwrap_or_else(|p| p.into_inner());
            guard = g;
        }
    }
}

pub struct MockEffectHookGuard {
    slot: Arc<Mutex<Option<Arc<MockEffectHook>>>>,
    hook: Arc<MockEffectHook>,
    read_fd: libc::c_int,
}

impl MockEffectHookGuard {
    pub fn read_fd(&self) -> libc::c_int {
        self.read_fd
    }

    pub fn pop_pending(&self) -> Vec<PendingMockSync> {
        let mut q = self.hook.queue.lock().unwrap_or_else(|p| p.into_inner());
        q.drain(..).collect()
    }
}

impl Drop for MockEffectHookGuard {
    fn drop(&mut self) {
        self.hook.closed.store(true, Ordering::Release);
        *self.slot.lock().unwrap_or_else(|p| p.into_inner()) = None;
        let leftover: Vec<PendingMockSync> = {
            let mut q = self.hook.queue.lock().unwrap_or_else(|p| p.into_inner());
            q.drain(..).collect()
        };
        for item in leftover {
            let (lock, cvar) = &*item.done;
            let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
            if g.is_none() {
                *g = Some(false);
            }
            cvar.notify_all();
        }
        if self.read_fd >= 0 {
            unsafe {
                libc::close(self.read_fd);
            }
            self.read_fd = -1;
        }
    }
}

struct RunningMockServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

pub struct MockManager {
    servers: Vec<RunningMockServer>,
    state: Arc<Mutex<SharedMockState>>,
    active_conns: Arc<AtomicUsize>,
    current_marker: Arc<Mutex<Option<String>>>,
    effect_hook: Arc<Mutex<Option<Arc<MockEffectHook>>>>,
}

impl MockManager {
    pub fn new(current_marker: Arc<Mutex<Option<String>>>) -> Self {
        Self {
            servers: Vec::new(),
            state: Arc::new(Mutex::new(SharedMockState::new(&[], &[]))),
            active_conns: Arc::new(AtomicUsize::new(0)),
            current_marker,
            effect_hook: Arc::new(Mutex::new(None)),
        }
    }

    pub fn install_effect_hook(&self) -> Result<MockEffectHookGuard, String> {
        let mut fds = [-1 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(format!("pipe2 failed: {}", io::Error::last_os_error()));
        }
        let hook = Arc::new(MockEffectHook {
            notify_w: fds[1],
            closed: AtomicBool::new(false),
            queue: Mutex::new(VecDeque::new()),
        });
        *self.effect_hook.lock().unwrap_or_else(|p| p.into_inner()) = Some(Arc::clone(&hook));
        Ok(MockEffectHookGuard {
            slot: Arc::clone(&self.effect_hook),
            hook,
            read_fd: fds[0],
        })
    }

    pub fn start(
        &mut self,
        specs: Vec<MockServerSpec>,
        seed_effects: Vec<MockEffectRecord>,
    ) -> Result<BTreeMap<String, String>, String> {
        let _ = self.stop();
        let shared = Arc::new(Mutex::new(SharedMockState::new(&specs, &seed_effects)));
        self.state = Arc::clone(&shared);

        let mut endpoints = BTreeMap::new();
        let mut used_ports: BTreeSet<u16> = BTreeSet::new();
        for spec in specs {
            if spec.name.trim().is_empty()
                || !spec
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                let _ = self.stop();
                return Err(format!("invalid mock server name {:?}", spec.name));
            }
            let (listener, bound_port) = bind_mock_listener(spec.port, &used_ports)?;
            used_ports.insert(bound_port);
            listener
                .set_nonblocking(false)
                .map_err(|e| format!("mock listener config failed: {e}"))?;

            let shutdown = Arc::new(AtomicBool::new(false));
            let shut_t = Arc::clone(&shutdown);
            let state_t = Arc::clone(&shared);
            let conns_t = Arc::clone(&self.active_conns);
            let marker_t = Arc::clone(&self.current_marker);
            let hook_t = Arc::clone(&self.effect_hook);
            let spec_arc = Arc::new(spec.clone());

            let handle = thread::spawn(move || {
                while !shut_t.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if shut_t.load(Ordering::Acquire) {
                                drop(stream);
                                break;
                            }
                            let cur = conns_t.fetch_add(1, Ordering::AcqRel);
                            if cur >= MAX_ACTIVE_CONNS {
                                conns_t.fetch_sub(1, Ordering::AcqRel);
                                let _ = write_http_response(
                                    &stream,
                                    503,
                                    &BTreeMap::new(),
                                    "mock server overloaded",
                                );
                                continue;
                            }
                            let st = Arc::clone(&state_t);
                            let sp = Arc::clone(&spec_arc);
                            let cn = Arc::clone(&conns_t);
                            let mk = Arc::clone(&marker_t);
                            let hk = Arc::clone(&hook_t);
                            let sh = Arc::clone(&shut_t);
                            thread::spawn(move || {
                                handle_mock_connection(stream, &sp, &st, &mk, &hk, &sh);
                                cn.fetch_sub(1, Ordering::AcqRel);
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if shut_t.load(Ordering::Acquire) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
            });

            endpoints.insert(spec.name.clone(), format!("http://127.0.0.1:{bound_port}"));
            self.servers.push(RunningMockServer {
                port: bound_port,
                shutdown,
                handle: Some(handle),
            });
        }

        Ok(endpoints)
    }

    pub fn drain(&self, reset: bool) -> (Vec<MockEffectRecord>, u64) {
        let mut g = self.state.lock().unwrap();
        let records = if reset {
            std::mem::take(&mut g.records)
        } else {
            g.records.clone()
        };
        let dropped = g.dropped;
        if reset {
            g.dropped = 0;
        }
        (records, dropped)
    }

    pub fn stop(&mut self) -> usize {
        let count = self.servers.len();
        for mut srv in self.servers.drain(..) {
            srv.shutdown.store(true, Ordering::Release);
            // Wake blocking `accept()` via loopback connect.
            let addr: SocketAddr = ([127, 0, 0, 1], srv.port).into();
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(100));
            if let Some(h) = srv.handle.take() {
                let _ = h.join();
            }
        }
        count
    }
}

impl Drop for MockManager {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn bind_mock_listener(requested: u16, used: &BTreeSet<u16>) -> Result<(TcpListener, u16), String> {
    if requested != 0 {
        let l = TcpListener::bind(("127.0.0.1", requested))
            .map_err(|e| format!("failed binding mock port 127.0.0.1:{requested}: {e}"))?;
        return Ok((l, requested));
    }
    for p in 18000u16..=18999 {
        if used.contains(&p) {
            continue;
        }
        if let Ok(l) = TcpListener::bind(("127.0.0.1", p)) {
            return Ok((l, p));
        }
    }
    Err("no free loopback port in 18000..=18999 for mock server".to_string())
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>, // lowercased keys
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_REQ_BYTES {
            return None;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_ascii_uppercase();
    let raw_target = parts.next()?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let mut tail = buf[header_end..].to_vec();
    let body = if is_chunked {
        decode_chunked_body(stream, &mut tail)?
    } else if content_len > 0 {
        if content_len > MAX_REQ_BYTES {
            return None;
        }
        while tail.len() < content_len {
            let need = (content_len - tail.len()).min(tmp.len());
            match stream.read(&mut tmp[..need]) {
                Ok(0) => break,
                Ok(n) => tail.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        tail.truncate(content_len);
        tail
    } else {
        Vec::new()
    };

    Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn decode_chunked_body(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let crlf = loop {
            if let Some(p) = find_subslice(buf, b"\r\n") {
                break p;
            }
            if buf.len() >= MAX_REQ_BYTES {
                return None;
            }
            match stream.read(&mut tmp) {
                Ok(0) => return Some(out),
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        };
        let size_line = String::from_utf8_lossy(&buf[..crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        buf.drain(..crlf + 2);
        if chunk_len == 0 {
            return Some(out);
        }
        if out.len().saturating_add(chunk_len) > MAX_REQ_BYTES {
            return None;
        }
        while buf.len() < chunk_len + 2 {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        let take = chunk_len.min(buf.len());
        out.extend_from_slice(&buf[..take]);
        let drain_n = (chunk_len + 2).min(buf.len());
        buf.drain(..drain_n);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn json_dot_get<'a>(val: &'a serde_json::Value, dot_path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = val;
    for seg in dot_path.split('.').filter(|s| !s.is_empty()) {
        cur = match cur {
            serde_json::Value::Object(map) => map.get(seg)?,
            serde_json::Value::Array(arr) => arr.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn json_val_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn rule_matches_request(
    rule: &MockRuleSpec,
    req: &ParsedHttpRequest,
    json_body: Option<&serde_json::Value>,
) -> bool {
    if rule.method != "*" && !rule.method.eq_ignore_ascii_case(&req.method) {
        return false;
    }
    if rule.path != "*" {
        if let Some(prefix) = rule.path.strip_suffix('*') {
            if !req.path.starts_with(prefix) {
                return false;
            }
        } else if req.path != rule.path {
            return false;
        }
    }
    for (hk, hv) in &rule.headers {
        let Some(actual) = req.headers.get(&hk.to_ascii_lowercase()) else {
            return false;
        };
        if hv != "*" && actual != hv {
            return false;
        }
    }
    if !rule.json_match.is_empty() {
        let Some(jb) = json_body else {
            return false;
        };
        for (dot, expected) in &rule.json_match {
            let Some(found) = json_dot_get(jb, dot).and_then(json_val_to_string) else {
                return false;
            };
            if expected != "*" && found != *expected {
                return false;
            }
        }
    }
    true
}

fn force_tcp_rst(stream: &TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

fn render_mock_template(tpl: &str, seq: u64, effect_id: &str) -> String {
    tpl.replace("{{seq}}", &seq.to_string())
        .replace("{{effect_id}}", effect_id)
}

fn write_http_response(
    mut stream: &TcpStream,
    status: u16,
    extra_headers: &BTreeMap<String, String>,
    body: &str,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    let mut has_ct = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        if !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("connection") {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !has_ct {
        head.push_str("Content-Type: application/json\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn handle_mock_connection(
    mut stream: TcpStream,
    spec: &MockServerSpec,
    state: &Arc<Mutex<SharedMockState>>,
    current_marker: &Arc<Mutex<Option<String>>>,
    effect_hook: &Arc<Mutex<Option<Arc<MockEffectHook>>>>,
    shutdown: &Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let Some(req) = read_http_request(&mut stream) else {
        return;
    };

    let json_body: Option<serde_json::Value> = if !req.body.is_empty() {
        serde_json::from_slice(&req.body).ok()
    } else {
        None
    };

    let mut effect_id = spec
        .effect_id_header
        .as_deref()
        .and_then(|h| req.headers.get(&h.to_ascii_lowercase()).cloned())
        .filter(|v| !v.is_empty());
    if effect_id.is_none() {
        if let (Some(dot), Some(jb)) = (spec.effect_id_json.as_deref(), json_body.as_ref()) {
            effect_id = json_dot_get(jb, dot)
                .and_then(json_val_to_string)
                .filter(|v| !v.is_empty());
        }
    }

    let marker_id = current_marker.lock().unwrap().clone();

    // Evaluate rules in priority order; first structural match whose `on_call` matches fires.
    let (matched_rule, seq, dedup_hit, fault_fired, committed, status_out) = {
        let mut g = state.lock().unwrap();
        let seq = g.next_seq;
        g.next_seq += 1;

        let mut chosen: Option<&MockRuleSpec> = None;
        for rule in &spec.rules {
            if !rule_matches_request(rule, &req, json_body.as_ref()) {
                continue;
            }
            let cnt = g
                .rule_match_counts
                .entry((spec.name.clone(), rule.id.clone()))
                .or_insert(0);
            *cnt += 1;
            if rule.on_call.matches(*cnt) {
                chosen = Some(rule);
                break;
            }
        }

        let Some(rule) = chosen else {
            if g.records.len() < MAX_MOCK_LOG_RECORDS {
                g.records.push(MockEffectRecord {
                    seq,
                    mock: spec.name.clone(),
                    rule_id: "_default".to_string(),
                    method: req.method.clone(),
                    path: req.path.clone(),
                    effect_id: effect_id.clone(),
                    dedup_hit: false,
                    committed: false,
                    status: spec.default_status,
                    fault_fired: false,
                    marker_id,
                    hb_unsynced: false,
                });
            } else {
                g.dropped += 1;
            }
            drop(g);
            let _ = write_http_response(
                &stream,
                spec.default_status,
                &BTreeMap::new(),
                r#"{"error":"no_matching_mock_rule"}"#,
            );
            return;
        };

        let fault_fired = !matches!(rule.fault, MockFaultSpec::None);
        let status_out = match rule.fault {
            MockFaultSpec::Status { code } => code,
            _ => rule.status,
        };
        let is_success_status = (200..300).contains(&status_out);
        let would_commit = spec.side_effect
            && match rule.fault {
                MockFaultSpec::None
                | MockFaultSpec::DelayMs { .. }
                | MockFaultSpec::DripBytes { .. } => is_success_status,
                MockFaultSpec::Status { code } => {
                    (200..300).contains(&code) || rule.commit_before_fault
                }
                MockFaultSpec::TimeoutHang
                | MockFaultSpec::ResetBeforeHeaders
                | MockFaultSpec::DropAfterBytes { .. }
                | MockFaultSpec::HalfCloseAfterBytes { .. }
                | MockFaultSpec::SseDropAfterChunk { .. } => rule.commit_before_fault,
            };

        let mut dedup_hit = false;
        let committed = if would_commit {
            if spec.dedup_by_effect_id {
                if let Some(eid) = &effect_id {
                    if !g.committed_ids.insert((spec.name.clone(), eid.clone())) {
                        dedup_hit = true;
                        false
                    } else {
                        true
                    }
                } else {
                    true
                }
            } else {
                true
            }
        } else {
            false
        };

        if g.records.len() < MAX_MOCK_LOG_RECORDS {
            g.records.push(MockEffectRecord {
                seq,
                mock: spec.name.clone(),
                rule_id: rule.id.clone(),
                method: req.method.clone(),
                path: req.path.clone(),
                effect_id: effect_id.clone(),
                dedup_hit,
                committed,
                status: status_out,
                fault_fired,
                marker_id,
                hb_unsynced: false,
            });
        } else {
            g.dropped += 1;
        }
        (rule.clone(), seq, dedup_hit, fault_fired, committed, status_out)
    };
    let _ = (dedup_hit, fault_fired, committed);

    // Stamp exact host NBD `trace_seq` happens-before BEFORE replying or injecting fault
    // so barriers before this external call never see this effect and barriers after always do.
    let hb_synced = if let Some(hook) = effect_hook.lock().unwrap_or_else(|p| p.into_inner()).clone() {
        hook.notify_and_wait(&spec.name, seq, shutdown)
    } else {
        false
    };
    if !hb_synced {
        let mut g = state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(rec) = g.records.iter_mut().rev().find(|r| r.seq == seq) {
            rec.hb_unsynced = true;
        }
    }

    let eff_str = effect_id
        .clone()
        .unwrap_or_else(|| format!("anon#{seq}"));

    match matched_rule.fault {
        MockFaultSpec::ResetBeforeHeaders => {
            force_tcp_rst(&stream);
            return;
        }
        MockFaultSpec::TimeoutHang => {
            // Hang until client timeout or server shutdown (capped at 15s so threads never leak).
            for _ in 0..150 {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            return;
        }
        MockFaultSpec::DelayMs { ms } => {
            let capped = ms.min(10_000);
            thread::sleep(Duration::from_millis(capped));
        }
        _ => {}
    }

    // SSE streaming response (optional mid-stream TCP RST via `SseDropAfterChunk`).
    if !matched_rule.sse_chunks.is_empty() {
        let mut head = format!(
            "HTTP/1.1 {status_out} OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n"
        );
        for (k, v) in &matched_rule.response_headers {
            if !k.eq_ignore_ascii_case("content-type")
                && !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("connection")
            {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        head.push_str("\r\n");
        if stream.write_all(head.as_bytes()).is_err() {
            return;
        }
        let _ = stream.flush();
        let drop_after = match matched_rule.fault {
            MockFaultSpec::SseDropAfterChunk { chunk } => Some(chunk),
            _ => None,
        };
        for (idx, chunk) in matched_rule.sse_chunks.iter().enumerate() {
            let rendered = render_mock_template(chunk, seq, &eff_str);
            if stream.write_all(rendered.as_bytes()).is_err() {
                return;
            }
            let _ = stream.flush();
            if drop_after == Some(idx + 1) {
                force_tcp_rst(&stream);
                return;
            }
        }
        return;
    }

    let rendered_body = render_mock_template(&matched_rule.body, seq, &eff_str);
    if let MockFaultSpec::DropAfterBytes { bytes } = matched_rule.fault {
        let head = format!(
            "HTTP/1.1 {status_out} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            rendered_body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let cut = bytes.min(rendered_body.len());
        let _ = stream.write_all(&rendered_body.as_bytes()[..cut]);
        let _ = stream.flush();
        force_tcp_rst(&stream);
        return;
    }

    if let MockFaultSpec::HalfCloseAfterBytes { bytes } = matched_rule.fault {
        let has_ct = matched_rule
            .response_headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-type"));
        let mut head = format!(
            "HTTP/1.1 {status_out} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
            rendered_body.len()
        );
        if !has_ct {
            head.push_str("Content-Type: application/json\r\n");
        }
        for (k, v) in &matched_rule.response_headers {
            if !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("connection")
            {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes());
        let cut = bytes.min(rendered_body.len());
        let _ = stream.write_all(&rendered_body.as_bytes()[..cut]);
        let _ = stream.flush();
        // Clean FIN half-close without triggering kernel RST from unread client bytes.
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        let mut drain = [0u8; 1024];
        let mut drained = 0usize;
        while drained < 64 * 1024 {
            match stream.read(&mut drain) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
        return;
    }

    if let MockFaultSpec::DripBytes {
        chunk_bytes,
        delay_ms,
    } = matched_rule.fault
    {
        let _ = stream.set_nodelay(true);
        let mut raw = format!(
            "HTTP/1.1 {status_out} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            rendered_body.len()
        );
        for (k, v) in &matched_rule.response_headers {
            if !k.eq_ignore_ascii_case("content-type")
                && !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("connection")
            {
                raw.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        raw.push_str("\r\n");
        raw.push_str(&rendered_body);
        let step = chunk_bytes.clamp(1, 256);
        let pause = Duration::from_millis(delay_ms.min(500));
        for chunk in raw.as_bytes().chunks(step) {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            if stream.write_all(chunk).is_err() {
                break;
            }
            let _ = stream.flush();
            if !pause.is_zero() {
                thread::sleep(pause);
            }
        }
        return;
    }

    let _ = write_http_response(&stream, status_out, &matched_rule.response_headers, &rendered_body);
}

#[cfg(test)]
mod tests {
    use super::*;
    use nemesis_protocol::MockCallMatcher;

    #[test]
    fn mock_server_dedups_seeded_effects_and_drops_mid_sse_after_commit() {
        let marker = Arc::new(Mutex::new(Some("op:1".to_string())));
        let mut mgr = MockManager::new(Arc::clone(&marker));
        let spec = MockServerSpec {
            name: "ext".to_string(),
            port: 0,
            hosts: vec![],
            side_effect: true,
            dedup_by_effect_id: true,
            effect_id_header: Some("Idempotency-Key".to_string()),
            effect_id_json: None,
            default_status: 404,
            max_effects_per_op: None,
            rules: vec![
                MockRuleSpec {
                    id: "sse-drop".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/stream*".to_string(),
                    headers: BTreeMap::new(),
                    json_match: BTreeMap::new(),
                    on_call: MockCallMatcher::First,
                    status: 200,
                    response_headers: BTreeMap::new(),
                    body: String::new(),
                    sse_chunks: vec![
                        "data: {\"seq\":{{seq}}}\n\n".to_string(),
                        "data: [DONE]\n\n".to_string(),
                    ],
                    commit_before_fault: true,
                    fault: MockFaultSpec::SseDropAfterChunk { chunk: 1 },
                },
                MockRuleSpec {
                    id: "ok".to_string(),
                    method: "POST".to_string(),
                    path: "/v1/*".to_string(),
                    headers: BTreeMap::new(),
                    json_match: BTreeMap::new(),
                    on_call: MockCallMatcher::All,
                    status: 200,
                    response_headers: BTreeMap::new(),
                    body: r#"{"id":"eff_{{seq}}","key":"{{effect_id}}"}"#.to_string(),
                    sse_chunks: vec![],
                    commit_before_fault: false,
                    fault: MockFaultSpec::None,
                },
            ],
        };
        let seed = vec![MockEffectRecord {
            seq: 1,
            mock: "ext".to_string(),
            rule_id: "ok".to_string(),
            method: "POST".to_string(),
            path: "/v1/charge".to_string(),
            effect_id: Some("k-seeded".to_string()),
            dedup_hit: false,
            committed: true,
            status: 200,
            fault_fired: false,
            marker_id: Some("op:0".to_string()),
            hb_unsynced: false,
        }];
        let endpoints = mgr.start(vec![spec], seed).unwrap();
        let url = endpoints.get("ext").unwrap();
        let port: u16 = url.rsplit(':').next().unwrap().parse().unwrap();

        // 1. Retry with seeded key -> dedup_hit=true, committed=false
        let mut s1 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s1.write_all(
            b"POST /v1/charge HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: k-seeded\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        let mut resp1 = String::new();
        let _ = s1.read_to_string(&mut resp1);
        assert!(resp1.contains("200 OK"));
        assert!(resp1.contains("k-seeded"));

        // 2. SSE stream call -> commits before fault and drops after chunk 1
        let mut s2 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s2.write_all(
            b"POST /v1/stream/chat HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: k-sse\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        let mut resp2 = String::new();
        let _ = s2.read_to_string(&mut resp2);
        assert!(resp2.contains("text/event-stream"));
        assert!(!resp2.contains("[DONE]"));

        let (recs, dropped) = mgr.drain(false);
        assert_eq!(dropped, 0);
        assert_eq!(recs.len(), 2);
        assert!(recs[0].dedup_hit && !recs[0].committed);
        assert!(recs[1].committed && recs[1].fault_fired);
        assert_eq!(recs[1].marker_id.as_deref(), Some("op:1"));
        assert_eq!(mgr.stop(), 1);

        // 3. P0-5: `DelayMs` fault returns 200 OK AND commits + deduplicates cleanly!
        let delay_spec = MockServerSpec {
            name: "slow".to_string(),
            port: 0,
            hosts: vec![],
            side_effect: true,
            dedup_by_effect_id: true,
            effect_id_header: Some("Idempotency-Key".to_string()),
            effect_id_json: None,
            default_status: 404,
            max_effects_per_op: None,
            rules: vec![MockRuleSpec {
                id: "slow_ok".to_string(),
                method: "POST".to_string(),
                path: "/v1/*".to_string(),
                headers: BTreeMap::new(),
                json_match: BTreeMap::new(),
                on_call: MockCallMatcher::All,
                status: 200,
                response_headers: BTreeMap::new(),
                body: r#"{"ok":true}"#.to_string(),
                sse_chunks: vec![],
                commit_before_fault: false, // default!
                fault: MockFaultSpec::DelayMs { ms: 10 },
            }],
        };
        let eps2 = mgr.start(vec![delay_spec], vec![]).unwrap();
        let port2: u16 = eps2["slow"].rsplit(':').next().unwrap().parse().unwrap();
        for _ in 0..2 {
            let mut s = TcpStream::connect(("127.0.0.1", port2)).unwrap();
            s.write_all(
                b"POST /v1/charge HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: k-delay\r\nContent-Length: 2\r\n\r\n{}",
            )
            .unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.contains("200 OK"));
        }
        let (drecs, _) = mgr.drain(false);
        assert_eq!(drecs.len(), 2);
        assert!(drecs[0].committed && drecs[0].fault_fired && !drecs[0].dedup_hit);
        assert!(!drecs[1].committed && drecs[1].dedup_hit);
        assert_eq!(mgr.stop(), 1);
    }
}
