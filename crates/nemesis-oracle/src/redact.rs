//! Single-boundary env-taint & pattern secret scrubber (`RC-C`).
//!
//! All external sinks (`bug.seed`, `verdict.json`, `trace.jsonl`, `summary.md`, `check.md`,
//! CLI stdout, and `--json`) pass through `Redactor` so secrets never leak even when echoed
//! inside HTTP responses, container stderr, URIs, CLI flags, or JSON bodies.

use std::collections::{BTreeMap, BTreeSet};

const REDACTED: &str = "<REDACTED>";

/// Minimum byte length for exact-value taint tracking (avoids redacting short strings like `"1"`, `"ok"`, `"dev"`).
const MIN_TAINT_LEN: usize = 8;

#[derive(Debug, Clone, Default)]
pub struct Redactor {
    /// Longest-first deduplicated tainted secret literals (raw, URL-encoded, and Base64 forms).
    tainted: Vec<String>,
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge all tainted secret literals from `other` into `self`.
    pub fn merge_from(&mut self, other: &Redactor) {
        for lit in &other.tainted {
            if !self.tainted.contains(lit) {
                self.tainted.push(lit.clone());
            }
        }
        self.tainted.sort_by_key(|a| std::cmp::Reverse(a.len()));
    }

    /// Build a `Redactor` pre-populated with any sensitive values found in the given env/header/arg collections.
    pub fn from_maps<'a, I>(maps: I) -> Self
    where
        I: IntoIterator<Item = &'a BTreeMap<String, String>>,
    {
        let mut r = Self::new();
        for m in maps {
            r.ingest_kv_map(m);
        }
        r
    }

    /// Ingest raw CLI `--env` arguments (`KEY=VAL` or malformed `$SECRET`) BEFORE validation
    /// so early parse errors or non-obvious key names (`DB_PW`, `UPSTREAM_URL_SUFFIX`) never leak.
    /// Any value of length >= 8 (outside known safe dev fixtures) is tainted regardless of key name;
    /// shorter values use the sensitive-key heuristic so benign flags like `1` or `full` stay readable.
    pub fn ingest_raw_cli_env(&mut self, raw_items: &[String]) {
        for item in raw_items {
            if let Some((k, v)) = item.split_once('=') {
                if !is_safe_dev_fixture_value(v) && (v.len() >= 8 || is_sensitive_key_name(k)) {
                    self.taint_value(v);
                }
                if looks_like_secret_value(v) {
                    self.taint_value(v);
                }
                for extracted in extract_uri_secrets(v) {
                    self.taint_value(&extracted);
                }
                for extracted in extract_inline_auth_tokens(v) {
                    self.taint_value(&extracted);
                }
            } else if item.len() >= 8 && !is_safe_dev_fixture_value(item) {
                self.taint_value(item);
            }
        }
    }

    /// Ingest all potentially sensitive values from an env or HTTP header map into the taint set.
    pub fn ingest_kv_map(&mut self, map: &BTreeMap<String, String>) {
        for (k, v) in map {
            if is_sensitive_key_name(k) && !is_safe_dev_fixture_value(v) {
                self.taint_value(v);
            }
            if looks_like_secret_value(v) {
                self.taint_value(v);
            }
            for extracted in extract_uri_secrets(v) {
                self.taint_value(&extracted);
            }
            for extracted in extract_inline_auth_tokens(v) {
                self.taint_value(&extracted);
            }
        }
    }

    /// Ingest sensitive values from CLI argument vectors (`-p secret`, `--token=xyz`, URIs, etc.)
    /// without clobbering numeric TCP ports (`-p 5432`), plain usernames (`-u postgres`), or host:port addresses (`-a 0.0.0.0:8080`).
    pub fn ingest_args(&mut self, args: &[String]) {
        let mut pending_flag: Option<&str> = None;
        for arg in args {
            if let Some(flag) = pending_flag.take() {
                if let Some(secret) = extract_flag_arg_secret(flag, arg) {
                    if !is_safe_dev_fixture_value(secret) {
                        self.taint_value(secret);
                    }
                    continue;
                }
            }
            for s in extract_uri_secrets(arg) {
                self.taint_value(&s);
            }
            for s in extract_inline_auth_tokens(arg) {
                self.taint_value(&s);
            }
            if let Some((flag, val)) = arg.split_once('=') {
                if let Some(secret) = extract_flag_arg_secret(flag, val) {
                    if !is_safe_dev_fixture_value(secret) {
                        self.taint_value(secret);
                    }
                } else if looks_like_secret_value(val) {
                    self.taint_value(val);
                }
            } else if is_sensitive_short_flag(arg)
                || (arg.starts_with('-') && is_sensitive_key_name(arg))
            {
                pending_flag = Some(arg.as_str());
            } else if looks_like_secret_value(arg) {
                self.taint_value(arg);
            }
        }
    }

    /// Register a concrete secret value (plus URL-encoded and Base64 variants) in the taint set.
    pub fn taint_value(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.len() < MIN_TAINT_LEN
            || trimmed.contains("{{")
            || trimmed == REDACTED
            || is_safe_dev_fixture_value(trimmed)
        {
            return;
        }
        let mut candidates = vec![trimmed.to_string()];
        let pct = percent_encode_secret(trimmed);
        if pct != trimmed && pct.len() >= MIN_TAINT_LEN {
            candidates.push(pct);
        }
        let b64 = base64_encode_std(trimmed.as_bytes());
        if b64.len() >= MIN_TAINT_LEN {
            candidates.push(b64);
        }
        for c in candidates {
            if !self.tainted.iter().any(|existing| existing == &c) {
                self.tainted.push(c);
            }
        }
        // Always match longest tainted secrets first to prevent partial-prefix leaks.
        self.tainted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    }

    pub fn taint_count(&self) -> usize {
        self.tainted.len()
    }

    /// Replace every tainted literal in `input` with `<REDACTED>`.
    pub fn apply_taint(&self, input: &str) -> String {
        if self.tainted.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let mut out = input.to_string();
        for secret in &self.tainted {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED);
            }
        }
        out
    }

    /// Scrub arbitrary free text using both exact taint replacement and pattern scrubbing.
    pub fn scrub_text(&self, raw: &str) -> String {
        let tainted_clean = self.apply_taint(raw);
        redact_raw_text_secrets(&tainted_clean)
    }

    /// Scrub a JSON payload string (preserving `{{template}}` placeholders) using taint + structural scrubbing.
    pub fn scrub_json_string(&self, raw: &str) -> String {
        let tainted_clean = self.apply_taint(raw);
        redact_json_string_secrets(&tainted_clean)
    }

    /// Scrub a mutable `serde_json::Value` in-place (both taint literals and key/value rules).
    pub fn scrub_json_value(&self, val: &mut serde_json::Value) {
        match val {
            serde_json::Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    if is_sensitive_key_name(k) {
                        if let Some(s) = v.as_str() {
                            if !s.contains("{{")
                                && !s.starts_with("__NEMESIS_TPL_")
                                && !is_safe_dev_fixture_value(s)
                            {
                                *v = serde_json::Value::String(REDACTED.to_string());
                                continue;
                            }
                        }
                    }
                    self.scrub_json_value(v);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    self.scrub_json_value(item);
                }
            }
            serde_json::Value::String(s) => {
                let scrubbed = self.scrub_text(s);
                if scrubbed != *s {
                    *s = scrubbed;
                }
            }
            _ => {}
        }
    }

    /// Scrub an untrusted guest output snippet (strip ASCII control chars except `\n`/`\t`, then redact).
    pub fn scrub_untrusted_output(&self, raw: &str) -> String {
        let clean = strip_control_chars(raw);
        self.scrub_text(&clean)
    }

    /// Truncate & scrub a short outcome reason (`<= 120 B`, UTF-8 safe).
    pub fn cap_outcome_reason(&self, raw: &str) -> String {
        let scrubbed = self.scrub_untrusted_output(raw.trim());
        cap_utf8_bytes(&scrubbed, 120)
    }
}

/// Strip dangerous terminal/ANSI/control characters from untrusted guest output while keeping `\n` and `\t`.
pub fn strip_control_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Skip ANSI CSI escape sequence (`ESC [ ... final_byte`).
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

pub fn cap_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= 3 {
        return ".".repeat(max_bytes);
    }
    let mut end = max_bytes - 3;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

pub fn is_safe_dev_fixture_value(val: &str) -> bool {
    matches!(
        val.trim(),
        "" | "dev"
            | "trust"
            | "postgres"
            | "test"
            | "local"
            | "localhost"
            | "password"
            | "root"
            | "admin"
            | "<REDACTED>"
    )
}

pub fn looks_like_secret_value(val: &str) -> bool {
    let v = val.trim();
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "rk_live_",
        "whsec_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "glpat-",
        "ya29.",
        "AIza",
        "hf_",
        "SG.",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "eyJ",
        "-----BEGIN",
    ];
    if PREFIXES.iter().any(|p| v.starts_with(p)) {
        return true;
    }
    let vl = v.to_ascii_lowercase();
    vl.starts_with("bearer ") || vl.starts_with("basic ") || vl.starts_with("token ")
}

fn is_sensitive_short_flag(arg: &str) -> bool {
    matches!(arg, "-a" | "-u" | "-p" | "-P")
}

/// Value-aware secret extraction for CLI flag/value pairs so overloaded POSIX short flags
/// (`pg_isready -p 5432`, `mysql -P 3306`, `psql -u postgres`, `app -a 0.0.0.0:8080`) preserve
/// legitimate ports, usernames, and listen addresses while scrubbing real credentials.
fn extract_flag_arg_secret<'a>(flag: &str, val: &'a str) -> Option<&'a str> {
    if val.is_empty() || val.starts_with('-') {
        return None;
    }
    match flag {
        "-p" | "-P" => {
            if val.parse::<u16>().is_ok() {
                None
            } else {
                Some(val)
            }
        }
        "-u" => {
            if let Some((_user, pass)) = val.split_once(':') {
                if !pass.is_empty() {
                    Some(pass)
                } else {
                    None
                }
            } else if looks_like_secret_value(val) {
                Some(val)
            } else {
                None
            }
        }
        "-a" => {
            // Preserve socket bind addresses (`0.0.0.0:8080`, `127.0.0.1:8080`, `[::]:8080`).
            if val.parse::<std::net::SocketAddr>().is_ok() || val.parse::<std::net::IpAddr>().is_ok() {
                None
            } else {
                Some(val)
            }
        }
        _ if is_sensitive_key_name(flag) => Some(val),
        _ => None,
    }
}

pub fn is_sensitive_key_name(key: &str) -> bool {
    let ku = key.to_ascii_uppercase();
    if matches!(
        ku.as_str(),
        "POSTGRES_HOST_AUTH_METHOD"
            | "DELETE_KEY"
            | "IDEMPOTENCY_KEY"
            | "KEY_SPACE"
            | "MATCH_KEY"
            | "OFFENDING_KEY"
            | "POST_CRASH_REPLAY_KEY"
            | "PUBLIC_KEY"
            | "PRIMARY_KEY"
    ) {
        return false;
    }
    let tokens: Vec<&str> = ku
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let sensitive_token = tokens.iter().any(|t| {
        matches!(
            *t,
            "SECRET"
                | "TOKEN"
                | "PASSWORD"
                | "PASSWD"
                | "PASS"
                | "PWD"
                | "PGPASSWORD"
                | "REQUIREPASS"
                | "MASTERPASS"
                | "AUTHTOKEN"
                | "APISECRET"
                | "ACCESSKEY"
                | "SECRETKEY"
                | "CONNSTR"
                | "APIKEY"
                | "KEY"
                | "PRIVATE"
                | "CREDENTIAL"
                | "CREDENTIALS"
                | "CRED"
                | "AUTH"
                | "AUTHORIZATION"
                | "BEARER"
                | "SIGNING"
                | "CERT"
                | "DSN"
        ) || t.ends_with("PASS")
            || t.ends_with("SECRET")
            || t.ends_with("TOKEN")
    });
    sensitive_token
        || ku.contains("API_KEY")
        || ku.contains("API-KEY")
        || ku.contains("SECRET")
        || ku.contains("TOKEN")
        || ku.contains("PASSWORD")
        || ku.contains("PASSWD")
        || ku.contains("PRIVATE_KEY")
        || ku.contains("BEARER")
        || ku.starts_with("AWS_")
        || ku.starts_with("OPENAI_")
        || ku.starts_with("ANTHROPIC_")
        || ku.starts_with("STRIPE_")
        || ku.starts_with("GITHUB_")
        || ku.starts_with("JWT_")
}

fn extract_uri_secrets(val: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = val[cursor..].find("://") {
        let after_scheme = cursor + rel + 3;
        let rest = &val[after_scheme..];
        let auth_end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ',' | ';')
            })
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                let pass = &userinfo[colon_pos + 1..];
                if !pass.is_empty() {
                    out.push(pass.to_string());
                }
            } else if looks_like_uri_token(userinfo) {
                out.push(userinfo.to_string());
            }
        }
        cursor = after_scheme + auth_end;
    }
    out
}

fn extract_inline_auth_tokens(val: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = val.to_ascii_lowercase();
    for prefix in ["bearer ", "basic ", "token ", "apikey "] {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(prefix) {
            let start = pos + rel + prefix.len();
            let end = val[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .map(|i| start + i)
                .unwrap_or(val.len());
            let tok = &val[start..end];
            if !tok.is_empty() {
                out.push(tok.to_string());
            }
            pos = end;
        }
    }
    out
}

/// Detect single-token URI userinfo (`https://TOKEN@host`) without redacting benign usernames (`postgres@localhost`).
fn looks_like_uri_token(userinfo: &str) -> bool {
    if userinfo.contains("{{") || is_safe_dev_fixture_value(userinfo) {
        return false;
    }
    if looks_like_secret_value(userinfo) {
        return true;
    }
    // Single-component userinfo >= 16 chars or mixing digits/uppercase/symbols is almost certainly a PAT/token.
    let has_upper = userinfo.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = userinfo.bytes().any(|b| b.is_ascii_digit());
    userinfo.len() >= 16 || (userinfo.len() >= 10 && has_upper && has_digit)
}

/// Scrub ALL embedded URI credentials (`scheme://user:password@host` AND `scheme://TOKEN@host`),
/// case-insensitive inline auth headers (`Bearer`/`BEARER`/`Basic`/`Token`/`X-Api-Key:`),
/// and `password=secret` / `password = secret` pairs (`RC-C`).
pub fn redact_uri_userinfo(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 16);
    let mut cursor = 0usize;
    while let Some(rel) = val[cursor..].find("://") {
        let scheme_pos = cursor + rel;
        let after_scheme = scheme_pos + 3;
        let rest = &val[after_scheme..];
        let auth_end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ',' | ';')
            })
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                let pass = &userinfo[colon_pos + 1..];
                if !pass.contains("{{") && !is_safe_dev_fixture_value(pass) {
                    out.push_str(&val[cursor..after_scheme + colon_pos + 1]);
                    out.push_str(REDACTED);
                    cursor = after_scheme + at_pos;
                    continue;
                }
            } else if looks_like_uri_token(userinfo) {
                out.push_str(&val[cursor..after_scheme]);
                out.push_str(REDACTED);
                cursor = after_scheme + at_pos;
                continue;
            }
        }
        out.push_str(&val[cursor..after_scheme + auth_end]);
        cursor = after_scheme + auth_end;
    }
    out.push_str(&val[cursor..]);
    redact_inline_auth_and_kv(&out)
}

fn redact_case_insensitive_header_prefix(s: &str, prefix_lower: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(prefix_lower) {
        let match_start = pos + rel;
        // Require word/separator boundary before prefix so `"subtoken "` doesn't false-match.
        if match_start > 0 {
            let prev = s.as_bytes()[match_start - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                out.push_str(&s[pos..match_start + prefix_lower.len()]);
                pos = match_start + prefix_lower.len();
                continue;
            }
        }
        let mut val_start = match_start + prefix_lower.len();
        while val_start < s.len() && s.as_bytes()[val_start] == b' ' {
            val_start += 1;
        }
        let val_end = s[val_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
            .map(|i| val_start + i)
            .unwrap_or(s.len());
        out.push_str(&s[pos..val_start]);
        let tok = &s[val_start..val_end];
        if tok.is_empty() || tok.contains("{{") || is_safe_dev_fixture_value(tok) {
            out.push_str(tok);
        } else {
            out.push_str(REDACTED);
        }
        pos = val_end;
    }
    out.push_str(&s[pos..]);
    out
}

fn redact_inline_auth_and_kv(val: &str) -> String {
    let mut s = val.to_string();
    // Case-insensitive auth scheme & API key headers (`Bearer`, `BEARER`, `Basic`, `Token`, `X-Api-Key:`).
    for prefix in ["bearer ", "basic ", "token ", "apikey ", "x-api-key:"] {
        s = redact_case_insensitive_header_prefix(&s, prefix);
    }
    // Scrub spaced `key = val` patterns (e.g. `password = supersecret` or `api_key = "xyz"`).
    s = redact_spaced_equals(&s);
    // Scrub tight `key=val` (libpq / query / env segments) and `key:val` (non-URI) tokens.
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while pos < s.len() {
        let next_delim = s[pos..]
            .find(|c: char| c.is_whitespace() || matches!(c, ';' | '&'))
            .map(|i| pos + i)
            .unwrap_or(s.len());
        let seg = &s[pos..next_delim];
        if let Some((k, v)) = seg.split_once('=') {
            let clean_k = k
                .rsplit('?')
                .next()
                .unwrap_or(k)
                .trim_start_matches(['"', '\'']);
            let clean_v = v.trim_matches(['"', '\'', ',', ';']);
            if !clean_v.contains("{{")
                && ((is_sensitive_key_name(clean_k) && !is_safe_dev_fixture_value(clean_v))
                    || looks_like_secret_value(clean_v))
            {
                out.push_str(k);
                out.push('=');
                out.push_str(REDACTED);
            } else {
                out.push_str(seg);
            }
        } else if !seg.contains("://") {
            if let Some((k, v)) = seg.split_once(':') {
                let clean_k = k.trim_start_matches(['"', '\'']);
                let clean_v = v.trim_matches(['"', '\'', ',', ';']);
                if !clean_v.is_empty()
                    && !clean_v.contains("{{")
                    && (looks_like_secret_value(clean_v)
                        || (is_sensitive_key_name(clean_k)
                            && !is_safe_dev_fixture_value(clean_v)
                            && clean_v.len() >= 6))
                {
                    out.push_str(k);
                    out.push(':');
                    out.push_str(REDACTED);
                } else {
                    out.push_str(seg);
                }
            } else {
                out.push_str(seg);
            }
        } else {
            out.push_str(seg);
        }
        if next_delim < s.len() {
            let ch = s[next_delim..].chars().next().unwrap();
            out.push(ch);
            pos = next_delim + ch.len_utf8();
        } else {
            pos = s.len();
        }
    }
    out
}

/// Scrub `password = secret`, `api_key = "secret"`, etc. where spaces surround `=`.
fn redact_spaced_equals(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            // Walk back over whitespace to find the preceding key token.
            let mut k_end = i;
            while k_end > cursor && bytes[k_end - 1].is_ascii_whitespace() {
                k_end -= 1;
            }
            let mut k_start = k_end;
            while k_start > cursor
                && !bytes[k_start - 1].is_ascii_whitespace()
                && !matches!(bytes[k_start - 1], b';' | b',' | b'(' | b'{')
            {
                k_start -= 1;
            }
            let key = s[k_start..k_end].trim_matches(['"', '\'']);
            // Walk forward past whitespace after `=` to find the value token.
            let mut v_start = i + 1;
            while v_start < bytes.len() && bytes[v_start].is_ascii_whitespace() {
                v_start += 1;
            }
            if v_start < bytes.len() {
                let (v_end, quote_ch) = if matches!(bytes[v_start], b'"' | b'\'') {
                    let q = bytes[v_start];
                    let end = s[v_start + 1..]
                        .find(q as char)
                        .map(|rel| v_start + 1 + rel + 1)
                        .unwrap_or(s.len());
                    (end, Some(q as char))
                } else {
                    let end = s[v_start..]
                        .find(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | ')' | '}'))
                        .map(|rel| v_start + rel)
                        .unwrap_or(s.len());
                    (end, None)
                };
                let raw_val = &s[v_start..v_end];
                let clean_val = raw_val.trim_matches(['"', '\'']);
                if !clean_val.contains("{{")
                    && ((is_sensitive_key_name(key) && !is_safe_dev_fixture_value(clean_val))
                        || looks_like_secret_value(clean_val))
                {
                    out.push_str(&s[cursor..v_start]);
                    if let Some(q) = quote_ch {
                        out.push(q);
                        out.push_str(REDACTED);
                        out.push(q);
                    } else {
                        out.push_str(REDACTED);
                    }
                    cursor = v_end;
                    i = v_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&s[cursor..]);
    out
}

pub fn redact_env_map_with_keys(
    env: &BTreeMap<String, String>,
    redacted_keys: &mut BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in env {
        let uri_scrubbed = redact_uri_userinfo(v);
        if uri_scrubbed != *v {
            redacted_keys.insert(k.clone());
            out.insert(k.clone(), uri_scrubbed);
            continue;
        }
        if looks_like_secret_value(v) {
            redacted_keys.insert(k.clone());
            out.insert(k.clone(), REDACTED.to_string());
            continue;
        }
        if is_sensitive_key_name(k) && !is_safe_dev_fixture_value(v) {
            redacted_keys.insert(k.clone());
            out.insert(k.clone(), REDACTED.to_string());
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

pub fn redact_args_vec(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut pending_flag: Option<&str> = None;
    for arg in args {
        if let Some(flag) = pending_flag.take() {
            if let Some(secret) = extract_flag_arg_secret(flag, arg) {
                if is_safe_dev_fixture_value(secret) {
                    out.push(arg.clone());
                } else if flag == "-u" {
                    if let Some((u, _p)) = arg.split_once(':') {
                        out.push(format!("{u}:{REDACTED}"));
                    } else {
                        out.push(REDACTED.to_string());
                    }
                } else if let Some((u, _p)) = arg.split_once(':') {
                    out.push(format!("{u}:{REDACTED}"));
                } else {
                    out.push(REDACTED.to_string());
                }
                continue;
            }
            // Non-secret value (e.g. `-p 5432`, `-u postgres`, `-a 0.0.0.0:8080`, or next flag):
            // fall through to normal processing so subsequent flags are not skipped.
        }
        let uri_scrubbed = redact_uri_userinfo(arg);
        if uri_scrubbed != *arg {
            out.push(uri_scrubbed);
            continue;
        }
        if let Some((flag, val)) = arg.split_once('=') {
            let secret_opt = extract_flag_arg_secret(flag, val);
            if secret_opt.is_some() || looks_like_secret_value(val) {
                let check_val = secret_opt.unwrap_or(val);
                if is_safe_dev_fixture_value(check_val) {
                    out.push(arg.clone());
                } else {
                    out.push(format!("{flag}={REDACTED}"));
                }
                continue;
            }
        }
        if is_sensitive_short_flag(arg) || (arg.starts_with('-') && is_sensitive_key_name(arg)) {
            out.push(arg.clone());
            pending_flag = Some(arg.as_str());
            continue;
        }
        if looks_like_secret_value(arg) {
            out.push(REDACTED.to_string());
            continue;
        }
        out.push(arg.clone());
    }
    out
}

pub fn redact_query_string_secrets(path_or_url: &str) -> String {
    let uri_scrubbed = redact_uri_userinfo(path_or_url);
    let Some((prefix, query)) = uri_scrubbed.split_once('?') else {
        return uri_scrubbed;
    };
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !v.contains("{{")
                && ((is_sensitive_key_name(k) && !is_safe_dev_fixture_value(v))
                    || looks_like_secret_value(v))
            {
                parts.push(format!("{k}={REDACTED}"));
                continue;
            }
        }
        parts.push(pair.to_string());
    }
    format!("{prefix}?{}", parts.join("&"))
}

pub fn redact_raw_text_secrets(raw: &str) -> String {
    let pre = redact_uri_userinfo(raw);
    let mut out = String::with_capacity(pre.len());
    let mut token = String::new();
    let flush_token = |tok: &mut String, dst: &mut String| {
        if tok.is_empty() {
            return;
        }
        if !tok.contains("{{") && looks_like_secret_value(tok) {
            dst.push_str(REDACTED);
        } else {
            dst.push_str(tok);
        }
        tok.clear();
    };
    for ch in pre.chars() {
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | '&') {
            flush_token(&mut token, &mut out);
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    flush_token(&mut token, &mut out);
    out
}

fn replace_unquoted_json_templates(src: &str) -> (String, Vec<(String, String)>) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 32);
    let mut replacements = Vec::new();
    let mut i = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = src[i + 2..].find("}}") {
                let end = i + 2 + rel_end + 2;
                let orig = src[i..end].to_string();
                let idx = replacements.len();
                let quoted_token = format!("\"__NEMESIS_TPL_{idx}__\"");
                out.push_str(&quoted_token);
                replacements.push((quoted_token, orig));
                i = end;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, replacements)
}

fn redact_json_secrets(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key_name(k) {
                    if let Some(s) = v.as_str() {
                        if !s.contains("{{")
                            && !s.starts_with("__NEMESIS_TPL_")
                            && !is_safe_dev_fixture_value(s)
                        {
                            *v = serde_json::Value::String(REDACTED.to_string());
                            continue;
                        }
                    }
                }
                redact_json_secrets(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                redact_json_secrets(item);
            }
        }
        serde_json::Value::String(s) => {
            if s.contains("{{") || s.starts_with("__NEMESIS_TPL_") {
                return;
            }
            let scrubbed = redact_raw_text_secrets(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        _ => {}
    }
}

/// Shared JSON/text secret scrubber used across HTTP seeds, Cluster seeds, GenericPack `config_json`,
/// CLI stdout/JSON, and ICM `check.md` (`RC-C`).
pub fn redact_json_string_secrets(raw: &str) -> String {
    let (prepped, replacements) = replace_unquoted_json_templates(raw);
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(&prepped) {
        redact_json_secrets(&mut parsed);
        if let Ok(mut s) = serde_json::to_string(&parsed) {
            for (tok, orig) in replacements {
                s = s.replace(&tok, &orig);
            }
            return s;
        }
    }
    redact_raw_text_secrets(raw)
}

fn percent_encode_secret(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn base64_encode_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closes_all_rc_c_pattern_gaps_and_preserves_safe_values() {
        // Uppercase BEARER, Token, X-Api-Key
        assert_eq!(
            redact_raw_text_secrets("Authorization: BEARER topsecret123"),
            "Authorization: BEARER <REDACTED>"
        );
        assert_eq!(
            redact_raw_text_secrets("X-Api-Key: my_prod_key_99"),
            "X-Api-Key: <REDACTED>"
        );
        // Single-token URI authority vs benign username
        assert_eq!(
            redact_raw_text_secrets("https://ghp_1234567890abcdef@github.com/org/repo"),
            "https://<REDACTED>@github.com/org/repo"
        );
        assert_eq!(
            redact_raw_text_secrets("postgres://postgres@localhost:5432/db"),
            "postgres://postgres@localhost:5432/db"
        );
        // Spaced `password = x`
        assert_eq!(
            redact_raw_text_secrets("host=db password = supersecret_pw"),
            "host=db password = <REDACTED>"
        );
        // Unsplit `token:sk_live_...` and expanded prefixes (`whsec_`, `glpat-`, `AIza`, `hf_`, `SG.`)
        assert_eq!(
            redact_raw_text_secrets("token:sk_live_abc123456789"),
            "token:<REDACTED>"
        );
        for tok in [
            "whsec_abcdef123456",
            "glpat-xyz987654321",
            "AIzaSyDummyKey12345",
            "hf_abcdefgh123456",
            "SG.sendgridsecret999",
            "ya29.oauth_secret_token",
        ] {
            assert_eq!(redact_raw_text_secrets(tok), "<REDACTED>", "failed for {tok}");
        }
        // Short flags (`-a`, `-u`, `-p`) redact secrets while preserving ports, plain usernames, and bind addrs
        let args = vec![
            "redis-cli".into(),
            "-a".into(),
            "myredispass".into(),
            "-u".into(),
            "alice:s3cr3t".into(),
            "-p".into(),
            "MyDbPass99".into(),
        ];
        assert_eq!(
            redact_args_vec(&args),
            vec![
                "redis-cli",
                "-a",
                "<REDACTED>",
                "-u",
                "alice:<REDACTED>",
                "-p",
                "<REDACTED>",
            ]
        );
        let pg_ready = vec![
            "pg_isready".into(),
            "-U".into(),
            "postgres".into(),
            "-h".into(),
            "127.0.0.1".into(),
            "-p".into(),
            "5432".into(),
        ];
        assert_eq!(redact_args_vec(&pg_ready), pg_ready);
        let safe_cli = vec![
            "curl".into(),
            "-k".into(),
            "http://127.0.0.1:8080/healthz".into(),
            "-u".into(),
            "postgres".into(),
            "-a".into(),
            "0.0.0.0:8080".into(),
        ];
        assert_eq!(redact_args_vec(&safe_cli), safe_cli);
    }

    #[test]
    fn taint_tracking_catches_unprefixed_raw_urlencoded_and_base64_echoes() {
        let mut env = BTreeMap::new();
        env.insert("STRIPE_SIGNING_SECRET".into(), "plain+weird/secret99".into());
        let r = Redactor::from_maps([&env]);
        assert!(r.taint_count() >= 3);

        let raw_echo = "upstream echoed plain+weird/secret99 in body";
        assert!(!r.scrub_text(raw_echo).contains("plain+weird"));

        let pct = percent_encode_secret("plain+weird/secret99");
        assert!(!r.scrub_text(&format!("url?x={pct}")).contains(&pct));

        let b64 = base64_encode_std(b"plain+weird/secret99");
        assert!(!r.scrub_text(&format!("hdr={b64}")).contains(&b64));
    }

    #[test]
    fn strips_ansi_and_control_chars_from_untrusted_output() {
        let dirty = "\x1b[31mERROR\x1b[0m\x07 line1\n\tline2";
        assert_eq!(strip_control_chars(dirty), "ERROR line1\n\tline2");
    }
}
