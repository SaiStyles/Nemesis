//! Rootless, zero-Docker, zero-TLS-crate OCI Distribution v2 image puller powered by `curl`.
//!
//! Pulls public `linux/amd64` OCI/Docker images directly into Nemesis's deterministic EROFS cache
//! (`.nemesis-cache/oci/`) without adding any HTTP/TLS crates (`reqwest`/`rustls`) to the static
//! musl binary.
//!
//! Security & soundness invariants:
//! - HTTPS-only (`--proto =https --proto-redir =https`), `-q` (`--disable`, ignores `~/.curlrc`),
//!   `--globoff` (disables URL range/brace globbing), and public DNS hostnames only (blocks
//!   `localhost`, `.local`, `.internal`, `.svc`, `.arpa`, IP literals, and userinfo `@`).
//! - Resolves DNS in Rust, rejects all non-global/private/loopback/link-local/ULA/IPv4-mapped IPs,
//!   and pins resolved IP(s) via `curl --resolve` (when no HTTPS proxy env var is set) to defeat
//!   DNS-rebinding SSRF.
//! - Manual bounded redirect loop (`--max-redirs 0`, max 5 hops) using `--include` stdout streaming:
//!   enforces a hard 64 KiB cumulative header cap, kills `curl` immediately on `3xx`/`401`/non-200
//!   without downloading redirect bodies, validates every redirect hop per RFC 3986, and strips
//!   `Authorization` whenever the origin `(host, port)` changes.
//! - URLs (including pre-signed CDN query params) and Bearer tokens are passed strictly via
//!   `curl --config -` stdin (never in `argv` / `/proc/<pid>/cmdline`), and query strings + tokens
//!   are never printed in error messages.
//! - Hard streaming byte caps enforced in Rust (16 MiB manifests/config, 1 GiB per layer, 2 GiB
//!   cumulative compressed download) plus strict SHA-256 verification of manifests, config, every
//!   layer blob, and cached `.erofs` images.

use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::process::Child;

const MANIFEST_ACCEPT: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

const MAX_REDIRECTS: usize = 5;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_META_BODY_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
const MAX_TOKEN_BODY_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_LAYER_COMPRESSED_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_TOTAL_COMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
const MAX_OCI_LAYERS: usize = 256;
const META_TIMEOUT_SECS: u64 = 60;
const BLOB_TIMEOUT_SECS: u64 = 300;

/// Parsed, validated OCI image reference (e.g. `docker://alpine:3.20` or `ghcr.io/org/app@sha256:...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciImageRef {
    pub registry: String,
    pub repo: String,
    /// Either a tag (`"3.20"`, `"latest"`) or a pinned digest (`"sha256:<64-lowercase-hex>"`).
    pub reference: String,
    /// Populated when the user pinned an explicit `@sha256:...` digest.
    pub pinned_digest: Option<String>,
}

impl OciImageRef {
    pub fn canonical_display(&self) -> String {
        if let Some(d) = &self.pinned_digest {
            format!("{}/{}@{d}", self.registry, self.repo)
        } else {
            format!("{}/{}:{}", self.registry, self.repo, self.reference)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpsUrl {
    raw: String,
    origin: String, // lowercase "host:port"
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedHttpsUrl {
    fn safe_path_for_log(&self) -> &str {
        self.path_and_query
            .split('?')
            .next()
            .unwrap_or("/")
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child still active")
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn wait_finish(&mut self) -> io::Result<std::process::ExitStatus> {
        let mut c = self.child.take().expect("child still active");
        c.wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn has_control_or_whitespace(s: &str) -> bool {
    s.bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'\'' || b == b'"')
}

fn scrub_stderr_text(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(raw.len().min(512));
    for ch in raw.chars() {
        if out.len() >= 512 {
            out.push_str("...");
            break;
        }
        if ch == '\n' || ch == '\t' {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn is_public_global_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    if a == 0 // 0.0.0.0/8 "this network"
        || a == 10 // 10.0.0.0/8 RFC 1918
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local / cloud metadata
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 RFC 1918
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 168) // 192.168.0.0/16 RFC 1918
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
    {
        return false;
    }
    true
}

fn is_public_global_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_public_global_ipv4(mapped);
    }
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    let segs = v6.segments();
    let s0 = segs[0];
    // fc00::/7 Unique Local, fe80::/10 Link-Local, fec0::/10 deprecated site-local
    if (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xffc0) == 0xfec0 {
        return false;
    }
    // 2001:db8::/32 documentation
    if s0 == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64 (may wrap private IPv4 in low 32 bits)
    if s0 == 0x0064 && segs[1] == 0xff9b {
        return false;
    }
    // 2002::/16 6to4 (embeds IPv4 in segs[1..=2])
    if s0 == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xff) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xff) as u8,
        );
        return is_public_global_ipv4(embedded);
    }
    true
}

fn is_public_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_global_ipv4(v4),
        IpAddr::V6(v6) => is_public_global_ipv6(v6),
    }
}

fn has_https_proxy_env() -> bool {
    ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()))
}

/// Resolve `host:port` in Rust, verify EVERY returned IP is globally routable (blocking
/// private/loopback/metadata/ULA/IPv4-mapped SSRF), and format a `curl --resolve` pin so
/// DNS rebinding between validation and connect is impossible.
fn resolve_and_pin_public_ips(host: &str, port: u16) -> Result<Option<String>> {
    if has_https_proxy_env() {
        return Ok(None);
    }
    let addrs: Vec<IpAddr> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("DNS lookup failed for {host}:{port}"))?
        .map(|sa| sa.ip())
        .collect();
    if addrs.is_empty() {
        bail!("DNS lookup for {host}:{port} returned no addresses");
    }
    let mut formatted = Vec::new();
    let mut seen = BTreeSet::new();
    for ip in addrs {
        if !is_public_global_ip(ip) {
            bail!(
                "SSRF protection: host {host:?} resolved to non-public IP address {ip} (refusing connection)"
            );
        }
        let s = match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        if seen.insert(s.clone()) {
            formatted.push(s);
        }
    }
    Ok(Some(format!("{host}:{port}:{}", formatted.join(","))))
}

/// Validate a registry/realm `host[:port]` strictly as a public DNS hostname (blocking SSRF to
/// localhost, `.local`, `.internal`, `.svc`, `.arpa`, IPv4/IPv6/decimal/hex IP literals, and `@`).
fn validate_public_dns_host_port(authority: &str) -> Result<(String, u16)> {
    if authority.is_empty()
        || authority.len() > 255
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
        || has_control_or_whitespace(authority)
    {
        bail!("unsafe or invalid HTTPS host authority {authority:?}");
    }
    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid port in host authority {authority:?}");
            }
            let p: u16 = p_str
                .parse()
                .with_context(|| format!("invalid port in host authority {authority:?}"))?;
            if p == 0 {
                bail!("port 0 is not allowed in host authority {authority:?}");
            }
            (h, p)
        }
        None => (authority, 443u16),
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host.contains('.')
    {
        bail!(
            "refusing non-FQDN or malformed host {host_raw:?} (only public HTTPS DNS registries are permitted)"
        );
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        bail!("invalid characters in host {host_raw:?}");
    }
    if host.parse::<IpAddr>().is_ok() {
        bail!("refusing raw IP address host {host_raw:?} (DNS hostname required)");
    }
    let labels: Vec<&str> = host.split('.').collect();
    for lbl in &labels {
        if lbl.is_empty() || lbl.len() > 63 || lbl.starts_with('-') || lbl.ends_with('-') {
            bail!("invalid DNS label {lbl:?} in host {host_raw:?}");
        }
    }
    let tld = *labels.last().unwrap_or(&"");
    let tld_looks_numeric = tld.bytes().all(|b| b.is_ascii_digit())
        || (tld.starts_with("0x")
            && tld.len() > 2
            && tld[2..].bytes().all(|b| b.is_ascii_hexdigit()));
    if tld_looks_numeric {
        bail!("refusing numeric/IP-like host {host_raw:?}");
    }
    if matches!(
        tld,
        "localhost"
            | "local"
            | "internal"
            | "localdomain"
            | "svc"
            | "arpa"
            | "lan"
            | "home"
            | "corp"
            | "intranet"
    ) {
        bail!("refusing local/private/internal host {host_raw:?}");
    }
    Ok((host, port))
}

fn validate_https_url(raw: &str) -> Result<ParsedHttpsUrl> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        bail!("empty or oversized HTTPS URL");
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        bail!("HTTPS URL contains forbidden whitespace, backslash, or control character");
    }
    // Check ASCII prefix strictly on bytes so multi-byte UTF-8 never panics on char boundaries!
    if !trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
        bail!("refusing non-HTTPS URL (only https:// is permitted)");
    }
    let rest = &trimmed[8..];
    if rest.contains('#') {
        bail!("HTTPS URL must not contain fragment `#`");
    }
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let path_and_query = if auth_end < rest.len() {
        let tail = &rest[auth_end..];
        if tail.starts_with('/') {
            tail.to_string()
        } else {
            format!("/{tail}")
        }
    } else {
        "/".to_string()
    };
    let (host, port) = validate_public_dns_host_port(authority)?;
    let canon_auth = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let origin = format!("{host}:{port}");
    Ok(ParsedHttpsUrl {
        raw: format!("https://{canon_auth}{path_and_query}"),
        origin,
        host,
        port,
        path_and_query,
    })
}

/// Resolve an HTTP `Location` header strictly per RFC 3986 while enforcing HTTPS-only + public DNS.
fn resolve_redirect_url(current: &ParsedHttpsUrl, location: &str) -> Result<ParsedHttpsUrl> {
    let loc = location.trim();
    if loc.is_empty() || loc.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        bail!("invalid redirect Location header");
    }
    if let Some(rest) = loc.strip_prefix("//") {
        return validate_https_url(&format!("https://{rest}"));
    }
    // RFC 3986: a `:` before any `/`, `?`, or `#` denotes a URI scheme (must be `https://`).
    let first_delim = loc.find(['/', '?', '#']).unwrap_or(loc.len());
    if loc[..first_delim].contains(':') {
        return validate_https_url(loc);
    }
    let auth = if current.port == 443 {
        current.host.clone()
    } else {
        format!("{}:{}", current.host, current.port)
    };
    if loc.starts_with('/') {
        return validate_https_url(&format!("https://{auth}{loc}"));
    }
    let base_path = current.path_and_query.split('?').next().unwrap_or("/");
    if loc.starts_with('?') {
        return validate_https_url(&format!("https://{auth}{base_path}{loc}"));
    }
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    validate_https_url(&format!("https://{auth}{dir}{loc}"))
}

/// Parse and strictly validate an OCI image reference (with or without `docker://` prefix).
pub fn parse_oci_image_ref(raw: &str) -> Result<OciImageRef> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("docker://").unwrap_or(trimmed);
    if stripped.is_empty()
        || stripped.len() > 512
        || stripped.starts_with('-')
        || stripped.starts_with('/')
        || has_control_or_whitespace(stripped)
        || stripped.contains('?')
        || stripped.contains('#')
        || stripped.contains('%')
        || stripped.contains("..")
    {
        bail!("invalid OCI image reference {raw:?}");
    }

    // Extract optional `@sha256:<64-hex>` digest first.
    let (name_and_tag, pinned_digest) = match stripped.split_once('@') {
        Some((left, digest)) => {
            if left.is_empty() || digest.contains('@') {
                bail!("invalid `@` digest syntax in OCI image reference {raw:?}");
            }
            let (_, hex) = oci_blob_path_and_hex(digest)
                .with_context(|| format!("invalid digest in OCI image reference {raw:?}"))?;
            (left, Some(format!("sha256:{hex}")))
        }
        None => (stripped, None),
    };

    // Split optional `:tag` ONLY after the last `/` (so `registry:5000/repo` keeps `:5000` in host!).
    let last_slash = name_and_tag.rfind('/');
    let (name_part, tag_opt) = match name_and_tag.rfind(':') {
        Some(colon_idx) if last_slash.is_none_or(|s| colon_idx > s) => {
            let tag = &name_and_tag[colon_idx + 1..];
            if tag.is_empty()
                || tag.len() > 128
                || tag.starts_with('.')
                || tag.starts_with('-')
                || tag.contains("..")
                || !tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
            {
                bail!("invalid OCI tag {tag:?} in image reference {raw:?}");
            }
            (&name_and_tag[..colon_idx], Some(tag.to_string()))
        }
        _ => (name_and_tag, None),
    };

    if name_part.is_empty() || name_part.starts_with('/') || name_part.ends_with('/') {
        bail!("invalid OCI repository name in {raw:?}");
    }

    let (raw_registry, raw_repo) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost") =>
        {
            if rest.is_empty() {
                bail!("missing repository path after registry {first:?} in {raw:?}");
            }
            (first.to_ascii_lowercase(), rest.to_string())
        }
        Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
        None => (
            "registry-1.docker.io".to_string(),
            format!("library/{name_part}"),
        ),
    };

    // Validate registry as public HTTPS DNS host[:port] FIRST so `docker.io:443` normalizes cleanly!
    let (mut reg_host, reg_port) = validate_public_dns_host_port(&raw_registry)
        .with_context(|| format!("invalid registry in OCI image reference {raw:?}"))?;
    if reg_host == "docker.io" || reg_host == "index.docker.io" {
        reg_host = "registry-1.docker.io".to_string();
    }
    let repo = if reg_host == "registry-1.docker.io" && !raw_repo.contains('/') {
        format!("library/{raw_repo}")
    } else {
        raw_repo
    };
    let registry = if reg_port == 443 {
        reg_host
    } else {
        format!("{reg_host}:{reg_port}")
    };

    // Validate OCI repository path strictly per OCI Distribution Spec.
    if repo.is_empty() || repo.len() > 256 || repo.contains("//") {
        bail!("invalid OCI repository {repo:?} in {raw:?}");
    }
    for seg in repo.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.starts_with('.')
            || seg.starts_with('-')
            || seg.ends_with('.')
            || seg.ends_with('-')
            || !seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        {
            bail!("invalid OCI repository segment {seg:?} in {raw:?}");
        }
    }

    let reference = if let Some(d) = &pinned_digest {
        d.clone()
    } else {
        tag_opt.unwrap_or_else(|| "latest".to_string())
    };

    Ok(OciImageRef {
        registry,
        repo,
        reference,
        pinned_digest,
    })
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn curl_quote_config_value(val: &str) -> Result<String> {
    if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("refusing control character in curl config value");
    }
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

#[derive(Debug, Clone)]
struct HttpResponseMeta {
    status: u16,
    location: Option<String>,
    www_authenticate: Vec<String>,
}

/// Find the end of the next HTTP header block (`\r\n\r\n` or `\n\n`), returning
/// `(header_block_end_excl, body_start_idx)`.
fn find_header_block_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if i + 3 < buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
        if &buf[i..i + 2] == b"\n\n" {
            return Some((i, i + 2));
        }
        i += 1;
    }
    None
}

fn parse_single_header_block(block: &[u8]) -> Result<(HttpResponseMeta, bool)> {
    let raw = String::from_utf8_lossy(block);
    let normalized = raw.replace("\r\n", "\n");
    let mut lines = normalized.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP header block"))?
        .trim();
    if !status_line.starts_with("HTTP/") {
        bail!("invalid HTTP status line in curl output");
    }
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next();
    let code_str = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP status code in {status_line:?}"))?;
    let status: u16 = code_str
        .parse()
        .with_context(|| format!("invalid HTTP status code {code_str:?}"))?;
    let reason_rest: String = parts.collect::<Vec<_>>().join(" ");
    let is_proxy_connect = status == 200
        && reason_rest
            .to_ascii_lowercase()
            .contains("connection established");
    let is_interim = (100..200).contains(&status) || is_proxy_connect;

    let mut location = None;
    let mut www_authenticate = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "location" {
                location = Some(val);
            } else if kl == "www-authenticate" {
                www_authenticate.push(val);
            }
        }
    }
    Ok((
        HttpResponseMeta {
            status,
            location,
            www_authenticate,
        },
        is_interim,
    ))
}

/// Read HTTP response header blocks from a `curl --include` stream up to strict `MAX_HEADER_BYTES`,
/// skipping proxy `200 Connection established` and `1xx` interim blocks, and returning
/// `(final_meta, leftover_body_bytes)`.
fn read_final_headers_from_stream<R: Read>(
    reader: &mut R,
    max_header_bytes: usize,
) -> Result<(HttpResponseMeta, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut total_header_bytes: usize = 0;
    let mut chunk = [0u8; 4096];

    loop {
        while let Some((hdr_end, body_start)) = find_header_block_end(&buf) {
            total_header_bytes = total_header_bytes.saturating_add(body_start);
            if total_header_bytes > max_header_bytes {
                bail!("HTTP response headers exceeded maximum cap ({max_header_bytes} bytes)");
            }
            let (meta, is_interim) = parse_single_header_block(&buf[..hdr_end])?;
            let rest = buf[body_start..].to_vec();
            if is_interim {
                buf = rest;
                continue;
            }
            return Ok((meta, rest));
        }
        if total_header_bytes.saturating_add(buf.len()) > max_header_bytes {
            bail!("HTTP response headers exceeded maximum cap ({max_header_bytes} bytes)");
        }
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            if buf.is_empty() {
                bail!("empty response stream from curl (missing HTTP headers)");
            }
            bail!("truncated HTTP response headers from curl");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

/// UTF-8 safe parser for `WWW-Authenticate: Bearer realm="...",service="...",scope="..."`.
fn parse_bearer_challenge(header_val: &str) -> Option<BearerChallenge> {
    let trimmed = header_val.trim();
    if !trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
    {
        return None;
    }
    let rest = &trimmed[7..];
    let mut chars = rest.chars().peekable();
    let mut params: BTreeMap<String, String> = BTreeMap::new();

    while chars.peek().is_some() {
        while matches!(chars.peek(), Some(' ' | ',' | '\t')) {
            chars.next();
        }
        let mut key = String::new();
        while let Some(&ch) = chars.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                key.push(ch.to_ascii_lowercase());
                chars.next();
            } else {
                break;
            }
        }
        while matches!(chars.peek(), Some(' ')) {
            chars.next();
        }
        if chars.peek() != Some(&'=') {
            for ch in chars.by_ref() {
                if ch == ',' {
                    break;
                }
            }
            continue;
        }
        chars.next(); // '='
        while matches!(chars.peek(), Some(' ')) {
            chars.next();
        }
        let val = if chars.peek() == Some(&'"') {
            chars.next();
            let mut v = String::new();
            while let Some(ch) = chars.next() {
                if ch == '"' {
                    break;
                }
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        v.push(esc);
                    }
                } else {
                    v.push(ch);
                }
            }
            v
        } else {
            let mut v = String::new();
            while let Some(&ch) = chars.peek() {
                if ch == ',' || ch == ' ' {
                    break;
                }
                v.push(ch);
                chars.next();
            }
            v
        };
        if !key.is_empty() {
            params.insert(key, val);
        }
    }

    let realm = params.remove("realm")?;
    if realm.is_empty() {
        return None;
    }
    Some(BearerChallenge {
        realm,
        service: params.remove("service").filter(|s| !s.is_empty()),
        scope: params.remove("scope").filter(|s| !s.is_empty()),
    })
}

/// Execute ONE non-redirecting HTTPS GET via `curl -q --globoff --include --config -`,
/// pinning resolved global IPs via `--resolve` (defeating DNS rebinding), passing URL + headers
/// strictly via stdin (zero `/proc/<pid>/cmdline` leaks), parsing headers with a 64 KiB cap,
/// short-circuiting immediately on non-200 (`3xx`/`401`/error) without downloading bodies, and
/// streaming `200 OK` bodies into `sink` + `Sha256` with a hard `max_bytes` cap.
fn curl_single_hop_to_writer<W: Write>(
    url: &ParsedHttpsUrl,
    accept: Option<&str>,
    bearer_token: Option<&str>,
    timeout_secs: u64,
    max_bytes: u64,
    sink: &mut W,
) -> Result<(HttpResponseMeta, u64, String)> {
    let resolve_pin = resolve_and_pin_public_ips(&url.host, url.port)?;

    let mut cfg_stdin = String::from("user-agent = \"nemesis-oci-pull/1.0\"\n");
    cfg_stdin.push_str(&format!("url = {}\n", curl_quote_config_value(&url.raw)?));
    if let Some(pin) = resolve_pin {
        cfg_stdin.push_str(&format!("resolve = {}\n", curl_quote_config_value(&pin)?));
    }
    if let Some(acc) = accept {
        let q = curl_quote_config_value(&format!("Accept: {acc}"))?;
        cfg_stdin.push_str(&format!("header = {q}\n"));
    }
    if let Some(tok) = bearer_token {
        let q = curl_quote_config_value(&format!("Authorization: Bearer {tok}"))?;
        cfg_stdin.push_str(&format!("header = {q}\n"));
    }

    // `-q` (`--disable`) MUST be argv[1] so `~/.curlrc` / `$CURL_HOME/.curlrc` is never loaded!
    let raw_child = Command::new("curl")
        .arg("-q")
        .arg("--globoff")
        .arg("--silent")
        .arg("--show-error")
        .arg("--include")
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--max-redirs")
        .arg("0")
        .arg("--connect-timeout")
        .arg("20")
        .arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("--max-filesize")
        .arg(max_bytes.to_string())
        .arg("--output")
        .arg("-")
        .arg("--config")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning `curl` for rootless OCI pull (ensure `curl` is installed on PATH)")?;
    let mut child = ChildGuard::new(raw_child);

    // Spawn stderr drainer BEFORE writing stdin so an immediate curl error never deadlocks.
    let mut child_stderr = child.as_mut().stderr.take().expect("curl stderr piped");
    let err_thr = std::thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = (&mut child_stderr).take(64 * 1024).read_to_end(&mut buf);
        let _ = io::copy(&mut child_stderr, &mut io::sink());
        buf
    });

    if let Some(mut stdin) = child.as_mut().stdin.take() {
        if let Err(e) = stdin.write_all(cfg_stdin.as_bytes()) {
            // Ignore BrokenPipe so we still surface curl's real stderr below!
            if e.kind() != io::ErrorKind::BrokenPipe {
                child.kill_and_wait();
                let _ = err_thr.join();
                return Err(e).context("failed writing curl config to stdin");
            }
        }
    }

    let mut child_stdout = child.as_mut().stdout.take().expect("curl stdout piped");
    let header_res = read_final_headers_from_stream(&mut child_stdout, MAX_HEADER_BYTES);
    let (meta, leftover) = match header_res {
        Ok(v) => v,
        Err(hdr_err) => {
            child.kill_and_wait();
            let stderr_bytes = err_thr.join().unwrap_or_default();
            let err_msg = scrub_stderr_text(&stderr_bytes);
            if err_msg.is_empty() {
                return Err(hdr_err);
            }
            bail!("curl failed fetching from {}: {err_msg} ({hdr_err})", url.host);
        }
    };

    // Short-circuit immediately on non-200 (3xx redirects, 401 auth challenges, 4xx/5xx) so a
    // hostile registry cannot force downloading 1 GiB of discarded redirect/error body!
    if meta.status != 200 {
        drop(child_stdout);
        child.kill_and_wait();
        let _ = err_thr.join();
        return Ok((meta, 0, String::new()));
    }

    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut overflowed = false;

    if !leftover.is_empty() {
        total = total.saturating_add(leftover.len() as u64);
        if total > max_bytes {
            overflowed = true;
        } else {
            hasher.update(&leftover);
            if let Err(e) = sink.write_all(&leftover) {
                drop(child_stdout);
                child.kill_and_wait();
                let _ = err_thr.join();
                return Err(e.into());
            }
        }
    }

    if !overflowed {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match child_stdout.read(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    drop(child_stdout);
                    child.kill_and_wait();
                    let _ = err_thr.join();
                    return Err(e.into());
                }
            };
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                overflowed = true;
                child.kill_and_wait();
                break;
            }
            hasher.update(&buf[..n]);
            if let Err(e) = sink.write_all(&buf[..n]) {
                drop(child_stdout);
                child.kill_and_wait();
                let _ = err_thr.join();
                return Err(e.into());
            }
        }
    }
    drop(child_stdout);

    if overflowed {
        child.kill_and_wait();
        let _ = err_thr.join();
        bail!(
            "OCI response from {} exceeded maximum allowed size ({max_bytes} bytes)",
            url.host
        );
    }

    let status = child.wait_finish().context("failed waiting on `curl`")?;
    let stderr_bytes = err_thr.join().unwrap_or_default();
    if !status.success() {
        let err_msg = scrub_stderr_text(&stderr_bytes);
        bail!("curl failed fetching from {} ({status}): {err_msg}", url.host);
    }

    let sha = hex_encode(&hasher.finalize());
    Ok((meta, total, sha))
}

struct CurlRegistryClient {
    bearer_token: Option<String>,
}

impl CurlRegistryClient {
    fn new() -> Self {
        Self { bearer_token: None }
    }

    fn find_bearer_challenge(meta: &HttpResponseMeta) -> Option<BearerChallenge> {
        meta.www_authenticate
            .iter()
            .find_map(|h| parse_bearer_challenge(h))
    }

    fn fetch_bearer_token(&mut self, chal: &BearerChallenge) -> Result<String> {
        let base_url = validate_https_url(&chal.realm)
            .with_context(|| format!("refusing unsafe WWW-Authenticate realm {:?}", chal.realm))?;
        let mut full = base_url.raw.clone();
        let mut sep = if full.contains('?') { '&' } else { '?' };
        if let Some(svc) = &chal.service {
            full.push(sep);
            full.push_str("service=");
            full.push_str(&percent_encode_query(svc));
            sep = '&';
        }
        if let Some(scope) = &chal.scope {
            full.push(sep);
            full.push_str("scope=");
            full.push_str(&percent_encode_query(scope));
        }
        let token_url = validate_https_url(&full)?;
        let (body, status) = self.fetch_bytes_following_redirects(
            &token_url,
            Some("application/json"),
            None,
            META_TIMEOUT_SECS,
            MAX_TOKEN_BODY_BYTES,
        )?;
        if status != 200 {
            bail!(
                "OCI token endpoint {} returned HTTP {status} (private registries require `docker save <image> | nemesis oci-import`)",
                token_url.host
            );
        }
        let doc: serde_json::Value =
            serde_json::from_slice(&body).context("invalid JSON from OCI Bearer token endpoint")?;
        let tok = doc
            .get("token")
            .or_else(|| doc.get("access_token"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("OCI token endpoint {} returned no token", token_url.host))?;
        if tok.is_empty()
            || tok.len() > 16 * 1024
            || !tok.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            bail!("OCI token endpoint returned malformed token");
        }
        Ok(tok.to_string())
    }

    fn fetch_bytes_following_redirects(
        &self,
        start_url: &ParsedHttpsUrl,
        accept: Option<&str>,
        initial_token: Option<&str>,
        timeout_secs: u64,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, u16)> {
        let mut cur = start_url.clone();
        let mut send_token = initial_token;
        for hop in 0..=MAX_REDIRECTS {
            let mut body = Vec::new();
            let (meta, _, _) = curl_single_hop_to_writer(
                &cur,
                accept,
                send_token,
                timeout_secs,
                max_bytes,
                &mut body,
            )?;
            if matches!(meta.status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECTS {
                    bail!("OCI pull exceeded {MAX_REDIRECTS} redirects from {}", cur.host);
                }
                let loc = meta.location.as_deref().ok_or_else(|| {
                    anyhow!(
                        "HTTP {} redirect from {} missing Location header",
                        meta.status,
                        cur.host
                    )
                })?;
                let next = resolve_redirect_url(&cur, loc)?;
                if next.origin != cur.origin {
                    send_token = None;
                }
                cur = next;
                continue;
            }
            return Ok((body, meta.status));
        }
        unreachable!("redirect loop bounded by MAX_REDIRECTS")
    }

    fn get_bytes_authed(
        &mut self,
        url: &ParsedHttpsUrl,
        accept: Option<&str>,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        for attempt in 0..2 {
            let mut cur = url.clone();
            let mut send_token = self.bearer_token.as_deref();
            let mut retried_auth = false;
            for hop in 0..=MAX_REDIRECTS {
                let mut body = Vec::new();
                let (meta, _, _) = curl_single_hop_to_writer(
                    &cur,
                    accept,
                    send_token,
                    META_TIMEOUT_SECS,
                    max_bytes,
                    &mut body,
                )?;
                if matches!(meta.status, 301 | 302 | 303 | 307 | 308) {
                    if hop == MAX_REDIRECTS {
                        bail!("OCI pull exceeded {MAX_REDIRECTS} redirects from {}", cur.host);
                    }
                    let loc = meta.location.as_deref().ok_or_else(|| {
                        anyhow!(
                            "HTTP {} redirect from {} missing Location header",
                            meta.status,
                            cur.host
                        )
                    })?;
                    let next = resolve_redirect_url(&cur, loc)?;
                    if next.origin != cur.origin {
                        send_token = None;
                    }
                    cur = next;
                    continue;
                }
                if meta.status == 401 && attempt == 0 {
                    if let Some(chal) = Self::find_bearer_challenge(&meta) {
                        let tok = self.fetch_bearer_token(&chal)?;
                        self.bearer_token = Some(tok);
                        retried_auth = true;
                        break;
                    }
                    bail!(
                        "OCI registry {} returned HTTP 401 Unauthorized (for private images, run `docker save <image> | nemesis oci-import --name <tag>`)",
                        cur.host
                    );
                }
                if meta.status != 200 {
                    bail!(
                        "OCI registry {} returned HTTP {} for {}",
                        cur.host,
                        meta.status,
                        cur.safe_path_for_log()
                    );
                }
                return Ok(body);
            }
            if !retried_auth {
                break;
            }
        }
        bail!("OCI registry {} authentication failed after token exchange", url.host)
    }

    fn download_verified_blob(
        &mut self,
        url: &ParsedHttpsUrl,
        expected_hex: &str,
        dst_path: &Path,
        max_bytes: u64,
    ) -> Result<u64> {
        for attempt in 0..2 {
            let mut cur = url.clone();
            let mut send_token = self.bearer_token.as_deref();
            let mut retried_auth = false;
            for hop in 0..=MAX_REDIRECTS {
                let mut f = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(dst_path)
                    .with_context(|| format!("failed creating blob temp file {}", dst_path.display()))?;
                let (meta, nbytes, actual_hex) = curl_single_hop_to_writer(
                    &cur,
                    None,
                    send_token,
                    BLOB_TIMEOUT_SECS,
                    max_bytes,
                    &mut f,
                )?;
                f.flush()?;
                drop(f);

                if matches!(meta.status, 301 | 302 | 303 | 307 | 308) {
                    let _ = fs::remove_file(dst_path);
                    if hop == MAX_REDIRECTS {
                        bail!("OCI blob download exceeded {MAX_REDIRECTS} redirects from {}", cur.host);
                    }
                    let loc = meta.location.as_deref().ok_or_else(|| {
                        anyhow!(
                            "HTTP {} redirect from {} missing Location header",
                            meta.status,
                            cur.host
                        )
                    })?;
                    let next = resolve_redirect_url(&cur, loc)?;
                    if next.origin != cur.origin {
                        send_token = None;
                    }
                    cur = next;
                    continue;
                }
                if meta.status == 401 && attempt == 0 {
                    let _ = fs::remove_file(dst_path);
                    if let Some(chal) = Self::find_bearer_challenge(&meta) {
                        let tok = self.fetch_bearer_token(&chal)?;
                        self.bearer_token = Some(tok);
                        retried_auth = true;
                        break;
                    }
                    bail!(
                        "OCI registry {} returned HTTP 401 downloading blob sha256:{expected_hex}",
                        cur.host
                    );
                }
                if meta.status != 200 {
                    let _ = fs::remove_file(dst_path);
                    bail!(
                        "OCI registry {} returned HTTP {} downloading blob sha256:{expected_hex}",
                        cur.host,
                        meta.status
                    );
                }
                if actual_hex != expected_hex {
                    let _ = fs::remove_file(dst_path);
                    bail!(
                        "OCI blob SHA-256 mismatch downloading sha256:{expected_hex}: got sha256:{actual_hex}"
                    );
                }
                return Ok(nbytes);
            }
            if !retried_auth {
                break;
            }
        }
        bail!("OCI blob download failed after token exchange for sha256:{expected_hex}")
    }
}

#[derive(Deserialize)]
struct RegistryIndexDescriptor {
    digest: String,
    #[serde(rename = "artifactType", default)]
    artifact_type: Option<String>,
    #[serde(default)]
    platform: Option<RegistryPlatform>,
    #[serde(default)]
    annotations: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct RegistryPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    variant: String,
}

#[derive(Deserialize)]
struct RegistryIndexDoc {
    #[serde(default)]
    manifests: Vec<RegistryIndexDescriptor>,
}

fn is_attestation_or_artifact_descriptor(d: &RegistryIndexDescriptor) -> bool {
    if d.artifact_type.is_some() {
        return true;
    }
    if let Some(ann) = &d.annotations {
        if ann.get("vnd.docker.reference.type").map(String::as_str) == Some("attestation-manifest") {
            return true;
        }
    }
    if let Some(p) = &d.platform {
        if p.os == "unknown" || p.architecture == "unknown" {
            return true;
        }
    }
    false
}

fn select_linux_amd64_manifest_digest(index_bytes: &[u8]) -> Result<Option<String>> {
    let idx: RegistryIndexDoc = match serde_json::from_slice::<RegistryIndexDoc>(index_bytes) {
        Ok(doc) if !doc.manifests.is_empty() => doc,
        _ => return Ok(None),
    };
    let non_att: Vec<&RegistryIndexDescriptor> = idx
        .manifests
        .iter()
        .filter(|d| !is_attestation_or_artifact_descriptor(d))
        .collect();
    let chosen = non_att
        .iter()
        .copied()
        .filter(|d| {
            d.platform
                .as_ref()
                .is_some_and(|p| p.os == "linux" && p.architecture == "amd64")
        })
        .min_by_key(|d| {
            d.platform
                .as_ref()
                .map(|p| usize::from(!p.variant.is_empty()))
                .unwrap_or(0)
        })
        .or_else(|| {
            if non_att.len() == 1 && non_att[0].platform.is_none() {
                Some(non_att[0])
            } else {
                None
            }
        })
        .ok_or_else(|| {
            anyhow!(
                "OCI image index has no linux/amd64 manifest (available: {})",
                non_att
                    .iter()
                    .filter_map(|d| d.platform.as_ref())
                    .map(|p| format!("{}/{}", p.os, p.architecture))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    let (_, hex) = oci_blob_path_and_hex(&chosen.digest)?;
    Ok(Some(format!("sha256:{hex}")))
}

fn ref_pointer_path(cache_dir: &Path, canonical_ref: &str) -> PathBuf {
    let key = hex_encode(&Sha256::digest(canonical_ref.as_bytes()));
    cache_dir.join("oci").join("refs").join(format!("{key}.json"))
}

fn try_load_pinned_ref_cache(cache_dir: &Path, parsed: &OciImageRef) -> Result<Option<ImportedOciImage>> {
    if parsed.pinned_digest.is_none() {
        return Ok(None);
    }
    let canon = parsed.canonical_display();
    let ptr = ref_pointer_path(cache_dir, &canon);
    let Ok(raw) = fs::read_to_string(&ptr) else {
        return Ok(None);
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
        let _ = fs::remove_file(&ptr);
        return Ok(None);
    };
    if v.get("ref").and_then(|r| r.as_str()) != Some(canon.as_str()) {
        return Ok(None);
    }
    let Some(manifest_digest_raw) = v.get("digest").and_then(|d| d.as_str()) else {
        return Ok(None);
    };
    if manifest_digest_raw.len() != 64
        || !manifest_digest_raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Ok(None);
    }
    let manifest_digest = manifest_digest_raw.to_ascii_lowercase();
    let Some(loaded) = try_load_cached_lenient(cache_dir, &manifest_digest)? else {
        return Ok(None);
    };
    if let Some(expected_erofs_sha) = v.get("erofs_sha256").and_then(|s| s.as_str()) {
        if !expected_erofs_sha.is_empty() && loaded.erofs_sha256 != expected_erofs_sha {
            let _ = fs::remove_file(&ptr);
            return Ok(None);
        }
    }
    Ok(Some(loaded))
}

fn save_pinned_ref_cache(cache_dir: &Path, parsed: &OciImageRef, img: &ImportedOciImage) {
    if parsed.pinned_digest.is_none() {
        return;
    }
    let refs_dir = cache_dir.join("oci").join("refs");
    if fs::create_dir_all(&refs_dir).is_err() {
        return;
    }
    let ptr = ref_pointer_path(cache_dir, &parsed.canonical_display());
    let tmp = unique_tmp_path(&refs_dir, "ref", "json.tmp");
    let mut guard = TempFileGuard::new(tmp.clone());
    let doc = serde_json::json!({
        "ref": parsed.canonical_display(),
        "digest": img.digest,
        "erofs_sha256": img.erofs_sha256,
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&doc) {
        if write_file_synced(&tmp, &bytes).is_ok() && fs::rename(&tmp, &ptr).is_ok() {
            guard.disarm();
        }
    }
}

/// Rootlessly pull a public `linux/amd64` OCI/Docker image via `curl` and convert it into a
/// deterministic, content-addressed read-only EROFS image under `<cache_dir>/oci/`.
pub fn pull_oci_image(cache_dir: &Path, image_ref: &str) -> Result<ImportedOciImage> {
    let parsed = parse_oci_image_ref(image_ref)?;
    if let Some(cached) = try_load_pinned_ref_cache(cache_dir, &parsed)? {
        return Ok(cached);
    }

    let oci_dir = cache_dir.join("oci");
    fs::create_dir_all(&oci_dir)?;
    let mut client = CurlRegistryClient::new();

    let manifest_url = validate_https_url(&format!(
        "https://{}/v2/{}/manifests/{}",
        parsed.registry, parsed.repo, parsed.reference
    ))?;
    let mut manifest_bytes =
        client.get_bytes_authed(&manifest_url, Some(MANIFEST_ACCEPT), MAX_META_BODY_BYTES)?;
    let top_hex = hex_encode(&Sha256::digest(&manifest_bytes));
    if let Some(pinned) = &parsed.pinned_digest {
        let (_, expected_hex) = oci_blob_path_and_hex(pinned)?;
        if top_hex != expected_hex {
            bail!(
                "OCI manifest SHA-256 mismatch for {}: expected sha256:{expected_hex}, got sha256:{top_hex}",
                parsed.canonical_display()
            );
        }
    }

    // If the registry returned an OCI Image Index / Docker Manifest List, resolve linux/amd64.
    if let Some(child_digest) = select_linux_amd64_manifest_digest(&manifest_bytes)? {
        let (_, child_expected_hex) = oci_blob_path_and_hex(&child_digest)?;
        let child_url = validate_https_url(&format!(
            "https://{}/v2/{}/manifests/{}",
            parsed.registry, parsed.repo, child_digest
        ))?;
        manifest_bytes =
            client.get_bytes_authed(&child_url, Some(MANIFEST_ACCEPT), MAX_META_BODY_BYTES)?;
        let child_actual_hex = hex_encode(&Sha256::digest(&manifest_bytes));
        if child_actual_hex != child_expected_hex {
            bail!(
                "OCI linux/amd64 manifest SHA-256 mismatch for {}: expected sha256:{child_expected_hex}, got sha256:{child_actual_hex}",
                parsed.canonical_display()
            );
        }
    }

    let manifest_hex = hex_encode(&Sha256::digest(&manifest_bytes));
    if let Some(cached) = try_load_cached_lenient(cache_dir, &manifest_hex)? {
        save_pinned_ref_cache(cache_dir, &parsed, &cached);
        return Ok(cached);
    }

    let manifest: OciManifest = serde_json::from_slice(&manifest_bytes).with_context(|| {
        format!(
            "failed parsing OCI image manifest for {}",
            parsed.canonical_display()
        )
    })?;
    if manifest.layers.len() > MAX_OCI_LAYERS {
        bail!(
            "OCI image {} has {} layers (exceeds cap of {MAX_OCI_LAYERS})",
            parsed.canonical_display(),
            manifest.layers.len()
        );
    }

    // Download and SHA-256-verify image config JSON.
    let (_, cfg_expected_hex) = oci_blob_path_and_hex(&manifest.config.digest)?;
    let cfg_url = validate_https_url(&format!(
        "https://{}/v2/{}/blobs/sha256:{cfg_expected_hex}",
        parsed.registry, parsed.repo
    ))?;
    let cfg_bytes = client.get_bytes_authed(&cfg_url, None, MAX_META_BODY_BYTES)?;
    let cfg_actual_hex = hex_encode(&Sha256::digest(&cfg_bytes));
    if cfg_actual_hex != cfg_expected_hex {
        bail!(
            "OCI config blob SHA-256 mismatch for {}: expected sha256:{cfg_expected_hex}, got sha256:{cfg_actual_hex}",
            parsed.canonical_display()
        );
    }

    let mut meta = parse_image_config_json(&cfg_bytes, &manifest_hex)?;
    if !meta.os.is_empty() && meta.os != "linux" {
        bail!(
            "unsupported container OS {:?} for {} (expected \"linux\")",
            meta.os,
            parsed.canonical_display()
        );
    }
    if !meta.architecture.is_empty() && meta.architecture != "amd64" {
        bail!(
            "unsupported container architecture {:?} for {} (expected \"amd64\")",
            meta.architecture,
            parsed.canonical_display()
        );
    }
    meta.digest = manifest_hex.clone();
    meta.converter_version = OCI_CONVERTER_VERSION;

    // Stream-download, verify SHA-256, and merge each layer directly into our pure-Rust VFS.
    let backing_path = unique_tmp_path(&oci_dir, "pull-backing", "bin.tmp");
    let _backing_guard = TempFileGuard::new(backing_path.clone());
    let backing = BackingStore::new(&backing_path)?;
    let mut merger = VfsMerger::new(backing);

    let mut total_compressed: u64 = 0;
    for (idx, layer) in manifest.layers.iter().enumerate() {
        let (_, layer_hex) = oci_blob_path_and_hex(&layer.digest)?;
        let remaining_budget = MAX_TOTAL_COMPRESSED_BYTES.saturating_sub(total_compressed);
        if remaining_budget == 0 {
            bail!(
                "OCI image {} exceeded cumulative compressed download cap ({MAX_TOTAL_COMPRESSED_BYTES} bytes)",
                parsed.canonical_display()
            );
        }
        let layer_cap = MAX_LAYER_COMPRESSED_BYTES.min(remaining_budget);
        let layer_url = validate_https_url(&format!(
            "https://{}/v2/{}/blobs/sha256:{layer_hex}",
            parsed.registry, parsed.repo
        ))?;
        let blob_tmp = unique_tmp_path(&oci_dir, &format!("pull-layer-{idx}"), "blob.tmp");
        let _blob_guard = TempFileGuard::new(blob_tmp.clone());
        let nbytes =
            client.download_verified_blob(&layer_url, &layer_hex, &blob_tmp, layer_cap)?;
        total_compressed = total_compressed.saturating_add(nbytes);

        let f = File::open(&blob_tmp)?;
        merger
            .apply_layer(f)
            .with_context(|| format!("failed applying pulled OCI layer #{idx} (sha256:{layer_hex})"))?;
    }

    let erofs_path = oci_dir.join(format!("{manifest_hex}.erofs"));
    let erofs_tmp = unique_tmp_path(&oci_dir, &manifest_hex, "erofs.tmp");
    let mut erofs_guard = TempFileGuard::new(erofs_tmp.clone());
    let meta_path = oci_dir.join(format!("{manifest_hex}.meta.json"));
    let meta_tmp = unique_tmp_path(&oci_dir, &manifest_hex, "meta.json.tmp");
    let mut meta_guard = TempFileGuard::new(meta_tmp.clone());

    pipe_vfs_to_mkfs_erofs(cache_dir, &mut merger, &erofs_tmp)?;
    drop(merger);

    let erofs_sha256 = sha256_file(&erofs_tmp)?;
    meta.erofs_sha256 = erofs_sha256.clone();
    if let Ok(f) = File::open(&erofs_tmp) {
        let _ = f.sync_all();
    }
    fs::rename(&erofs_tmp, &erofs_path)?;
    erofs_guard.disarm();
    write_file_synced(&meta_tmp, serde_json::to_string_pretty(&meta)?.as_bytes())?;
    fs::rename(&meta_tmp, &meta_path)?;
    meta_guard.disarm();

    let imported = ImportedOciImage {
        digest: manifest_hex,
        erofs_path,
        erofs_sha256,
        meta_path,
        meta,
        cache_hit: false,
    };
    save_pinned_ref_cache(cache_dir, &parsed, &imported);
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_pinned_oci_image_refs() {
        let a = parse_oci_image_ref("alpine:3.20").unwrap();
        assert_eq!(a.registry, "registry-1.docker.io");
        assert_eq!(a.repo, "library/alpine");
        assert_eq!(a.reference, "3.20");
        assert_eq!(a.pinned_digest, None);

        let b = parse_oci_image_ref("docker://redis").unwrap();
        assert_eq!(b.registry, "registry-1.docker.io");
        assert_eq!(b.repo, "library/redis");
        assert_eq!(b.reference, "latest");

        let c = parse_oci_image_ref("docker.io:443/postgres:16-alpine").unwrap();
        assert_eq!(c.registry, "registry-1.docker.io");
        assert_eq!(c.repo, "library/postgres");
        assert_eq!(c.reference, "16-alpine");

        let d = parse_oci_image_ref("ghcr.io/my-org/my-app:v1.2.3").unwrap();
        assert_eq!(d.registry, "ghcr.io");
        assert_eq!(d.repo, "my-org/my-app");
        assert_eq!(d.reference, "v1.2.3");

        let dig = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let e = parse_oci_image_ref(&format!("registry.example.com:5443/team/svc:v1@{dig}")).unwrap();
        assert_eq!(e.registry, "registry.example.com:5443");
        assert_eq!(e.repo, "team/svc");
        assert_eq!(e.reference, dig);
        assert_eq!(e.pinned_digest.as_deref(), Some(dig));
    }

    #[test]
    fn rejects_ssrf_injection_and_malformed_image_refs_and_non_global_ips() {
        let bad = [
            "",
            "-o/tmp/pwn",
            "localhost/alpine:3.20",
            "localhost:5000/app:latest",
            "127.0.0.1/app:latest",
            "127.0.0.1:5000/app:latest",
            "169.254.169.254/latest/meta-data",
            "0x7f.0.0.1/app:latest",
            "kubernetes.default.svc/app:latest",
            "foo.internal/app:latest",
            "foo.local/app:latest",
            "foo.localhost/app:latest",
            "router.lan/app:latest",
            "user:pass@ghcr.io/org/app:v1",
            "http://ghcr.io/org/app:v1",
            "ghcr.io/org/app:v1?foo=bar",
            "ghcr.io/org/app:v1#frag",
            "ghcr.io/org/../etc/passwd:v1",
            "alpine:3.20\nheader = evil",
            "alpine@sha256:nothex",
            "alpine@md5:0123456789abcdef0123456789abcdef",
        ];
        for r in bad {
            assert!(
                parse_oci_image_ref(r).is_err(),
                "expected parse_oci_image_ref({r:?}) to fail"
            );
        }

        // Verify non-global IP rejection (IPv4 private/loopback/metadata/CGNAT + IPv6 ULA/mapped)
        for bad_ip in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "2002:7f00:0001::1",
        ] {
            let ip: IpAddr = bad_ip.parse().unwrap();
            assert!(!is_public_global_ip(ip), "must reject non-global IP {bad_ip}");
        }
        for ok_ip in ["1.1.1.1", "8.8.8.8", "104.16.100.207", "2606:4700::1111"] {
            let ip: IpAddr = ok_ip.parse().unwrap();
            assert!(is_public_global_ip(ip), "must allow public IP {ok_ip}");
        }
    }

    #[test]
    fn utf8_safe_parsing_and_rfc3986_redirects_and_multi_www_authenticate() {
        // Multi-byte UTF-8 headers must NEVER panic on byte-index char boundaries!
        assert!(validate_https_url("aéééé://example.com/x").is_err());
        assert!(parse_bearer_challenge("éééé").is_none());

        let chal = parse_bearer_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#,
        )
        .unwrap();
        assert_eq!(chal.realm, "https://auth.docker.io/token");
        assert_eq!(chal.service.as_deref(), Some("registry.docker.io"));
        assert_eq!(chal.scope.as_deref(), Some("repository:library/alpine:pull"));

        // Redirects: reject HTTP downgrade, IP literal, metadata, userinfo, non-https scheme.
        let cur = validate_https_url("https://registry-1.docker.io/v2/library/alpine/blobs/sha256:aaa").unwrap();
        assert!(resolve_redirect_url(&cur, "http://cdn.example.com/blob").is_err());
        assert!(resolve_redirect_url(&cur, "http:evil.example.com").is_err());
        assert!(resolve_redirect_url(&cur, "https://127.0.0.1/blob").is_err());
        assert!(resolve_redirect_url(&cur, "https://169.254.169.254/latest").is_err());
        assert!(resolve_redirect_url(&cur, "https://registry-1.docker.io@evil.example.com/x").is_err());
        assert!(resolve_redirect_url(&cur, "https://metadata.google.internal/computeMetadata").is_err());

        // Relative redirect with `://` inside query string stays same-origin HTTPS!
        let rel_q = resolve_redirect_url(&cur, "/v2/blob?next=https://cdn.example.com/ok").unwrap();
        assert_eq!(rel_q.origin, cur.origin);
        assert_eq!(rel_q.raw, "https://registry-1.docker.io/v2/blob?next=https://cdn.example.com/ok");

        // Query-only relative redirect preserves full `base_path` (RFC 3986 §5.2.2)!
        let q_only = resolve_redirect_url(&cur, "?sig=abc").unwrap();
        assert_eq!(
            q_only.raw,
            "https://registry-1.docker.io/v2/library/alpine/blobs/sha256:aaa?sig=abc"
        );

        // Cross-origin HTTPS CDN redirect changes `origin` so Bearer is stripped!
        let cdn = resolve_redirect_url(
            &cur,
            "https://production.cloudflare.docker.com/registry-v2/blobs/sha256/aa?sig=1",
        )
        .unwrap();
        assert_ne!(cdn.origin, cur.origin);

        // Stream header parser skips proxy CONNECT + 100 Continue, preserves multiple WWW-Authenticate
        // headers, and returns exact leftover body bytes!
        let stream_bytes = concat!(
            "HTTP/1.1 200 Connection established\r\n\r\n",
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/2 401 \r\n",
            "Www-Authenticate: Bearer realm=\"https://ghcr.io/token\",service=\"ghcr.io\"\r\n",
            "Www-Authenticate: Basic realm=\"fallback\"\r\n\r\n",
            "{\"errors\":[]}"
        )
        .as_bytes();
        let (meta, body) = read_final_headers_from_stream(&mut io::Cursor::new(stream_bytes), MAX_HEADER_BYTES).unwrap();
        assert_eq!(meta.status, 401);
        assert_eq!(meta.www_authenticate.len(), 2);
        assert_eq!(
            CurlRegistryClient::find_bearer_challenge(&meta).unwrap().realm,
            "https://ghcr.io/token"
        );
        assert_eq!(body, b"{\"errors\":[]}");

        // Oversized headers are rejected cleanly!
        let huge = format!("HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n", "a".repeat(MAX_HEADER_BYTES + 16));
        assert!(read_final_headers_from_stream(&mut io::Cursor::new(huge.as_bytes()), MAX_HEADER_BYTES).is_err());
    }

    #[test]
    fn selects_linux_amd64_skipping_attestations_and_oci11_artifact_types() {
        let d_arm = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let d_att = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let d_sbom = "sha256:4444444444444444444444444444444444444444444444444444444444444444";
        let d_x64 = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
        let idx = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"digest": d_arm, "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": d_att, "platform": {"os": "linux", "architecture": "amd64"}, "annotations": {"vnd.docker.reference.type": "attestation-manifest"}},
                {"digest": d_sbom, "artifactType": "application/vnd.example.sbom+json", "platform": {"os": "linux", "architecture": "amd64"}},
                {"digest": d_x64, "platform": {"os": "linux", "architecture": "amd64"}}
            ]
        });
        let chosen = select_linux_amd64_manifest_digest(idx.to_string().as_bytes()).unwrap();
        assert_eq!(chosen.as_deref(), Some(d_x64));
    }
}
