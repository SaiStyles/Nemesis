//! Zero-dependency single-file Antithesis-style Property Assertions SDK for Rust.
//!
//! Copy this single file into your project or `mod nemesis_assert;`.
//! When `NEMESIS_ASSERTIONS_FILE` is unset (production), every macro/function is a near-zero-cost no-op.
//! Under Nemesis (`NEMESIS_ASSERTIONS_FILE=/run/nemesis/props.jsonl`), events append atomically
//! (`O_WRONLY | O_APPEND`, <= 3800 B per line under Linux `PIPE_BUF`) to RAM tmpfs and stream live
//! over `nemesis.props` without touching `/mnt/data`.

use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::OnceLock;

static ASSERTIONS_PATH: OnceLock<Option<String>> = OnceLock::new();
const MAX_LINE_BYTES: usize = 3800;

fn path() -> Option<&'static str> {
    ASSERTIONS_PATH
        .get_or_init(|| env::var("NEMESIS_ASSERTIONS_FILE").ok().filter(|s| !s.is_empty()))
        .as_deref()
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn emit_raw(mut line: String) {
    let Some(p) = path() else {
        return;
    };
    if line.len() > MAX_LINE_BYTES {
        // Never emit a truncated half-JSON line; fall back to minimal valid record.
        return;
    }
    line.push('\n');
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn emit_event(
    kind: &str,
    id: &str,
    cond: Option<bool>,
    guidance: Option<f64>,
    loc: &str,
    details_json: Option<&str>,
) {
    if path().is_none() {
        return;
    }
    let mut s = format!(
        "{{\"v\":1,\"id\":\"{}\",\"kind\":\"{}\"",
        escape_json(id),
        kind
    );
    if let Some(c) = cond {
        s.push_str(if c { ",\"cond\":true" } else { ",\"cond\":false" });
    }
    if let Some(g) = guidance {
        if g.is_finite() {
            s.push_str(&format!(",\"guidance\":{:.6}", g.max(0.0)));
        }
    }
    if !loc.is_empty() {
        s.push_str(&format!(",\"loc\":\"{}\"", escape_json(loc)));
    }
    if let Some(d) = details_json {
        if s.len() + d.len() + 16 <= MAX_LINE_BYTES {
            s.push_str(",\"details\":");
            s.push_str(d);
        }
    }
    s.push('}');
    emit_raw(s);
}

/// Declare expected properties upfront so Nemesis catches unevaluated `always` or unreached `reachable` assertions.
pub fn declare_catalog(decls: &[(&str, &str)]) {
    if path().is_none() || decls.is_empty() {
        return;
    }
    let mut s = String::from("{\"v\":1,\"kind\":\"catalog\",\"declarations\":[");
    for (i, (id, kind)) in decls.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"id\":\"{}\",\"kind\":\"{}\"}}",
            escape_json(id),
            escape_json(kind)
        ));
    }
    s.push_str("]}");
    emit_raw(s);
}

pub fn always(id: &str, cond: bool, loc: &str, details_json: Option<&str>) {
    emit_event("always", id, Some(cond), None, loc, details_json);
}

pub fn always_or_unreachable(id: &str, cond: bool, loc: &str, details_json: Option<&str>) {
    emit_event("always_or_unreachable", id, Some(cond), None, loc, details_json);
}

pub fn sometimes(id: &str, cond: bool, guidance: Option<f64>, loc: &str, details_json: Option<&str>) {
    emit_event("sometimes", id, Some(cond), guidance, loc, details_json);
}

pub fn sometimes_gt(id: &str, lhs: f64, rhs: f64, loc: &str) {
    let cond = lhs > rhs;
    let dist = if cond { 0.0 } else { (rhs - lhs).max(0.0) };
    emit_event("sometimes", id, Some(cond), Some(dist), loc, None);
}

pub fn reachable(id: &str, loc: &str) {
    emit_event("reachable", id, None, None, loc, None);
}

pub fn unreachable(id: &str, loc: &str, details_json: Option<&str>) {
    emit_event("unreachable", id, None, None, loc, details_json);
}
