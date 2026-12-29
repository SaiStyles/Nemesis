//! Offline, Zero-CDN, XSS-Hardened Interactive HTML Multiverse & Causal Swimlane Report (`report_html.rs`).
//!
//! Pure read-only view over redacted Nemesis artifacts (`verdict.json`, `multiverse.json`,
//! `properties.json`, `trace.jsonl`, `check.md`). Zero impact on `TrialVerdict`, `<5 KB` seeds,
//! or `<= 6144 B` `check.md`.
//!
//! Security guarantees:
//! - Strict CSP (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'`) — ZERO external CDNs.
//! - All untrusted guest strings scrubbed through [`Redactor`] and JSON-escaped (`\u003c`, `\u003e`,
//!   `\u0026`, `\u2028`, `\u2029`) so guest output can NEVER break out of `<script>`.
//! - 100% `textContent` / SVG DOM creation — ZERO `innerHTML` usage on any dynamic field.

use crate::diff::DiskDiffReport;
use crate::engine::{read_file_capped, resolve_confined_rel_path, write_bytes_atomic};
use crate::multiverse::MultiverseTreeSummary;
use crate::properties::PropertyLedger;
use crate::redact::Redactor;
use crate::verdict::TrialVerdict;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::io::BufRead as _;
use std::path::Path;

const MAX_REPORT_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REPORT_TRACE_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct TimelineEvent {
    pub seq: u64,
    pub lane: String, // "client" | "net" | "nbd" | "mock" | "prop"
    pub label: String,
    pub severity: String, // "ok" | "fault" | "fail"
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HtmlReportInput {
    pub title: String,
    pub verdict: Option<TrialVerdict>,
    pub multiverse: Option<MultiverseTreeSummary>,
    pub properties: Option<PropertyLedger>,
    pub timeline: Vec<TimelineEvent>,
    pub check_md: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_diff: Option<DiskDiffReport>,
}

/// Safely encode any `Serialize` value for inline `<script type="application/json">` embedding,
/// escaping `<`, `>`, `&`, U+2028, and U+2029 so untrusted strings can NEVER close `</script>`.
fn safe_inline_json<T: Serialize>(value: &T, redactor: &Redactor) -> Result<String> {
    let mut val = serde_json::to_value(value)?;
    redactor.scrub_json_value(&mut val);
    let raw = serde_json::to_string(&val)?;
    let mut out = String::with_capacity(raw.len() + 32);
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Render a complete single-file offline interactive HTML report (`hunt.html` / `timeline.html`).
pub fn render_interactive_html_report(input: &HtmlReportInput, redactor: &Redactor) -> Result<String> {
    let payload_json = safe_inline_json(input, redactor)?;
    let mut html = String::with_capacity(payload_json.len() + 14_000);
    html.push_str(HTML_TEMPLATE_HEAD);
    html.push_str(&payload_json);
    html.push_str(HTML_TEMPLATE_TAIL);
    Ok(html)
}

fn read_confined_if_present(out_dir: &Path, filename: &str) -> Result<Option<String>> {
    let raw = out_dir.join(filename);
    if !raw.exists() && std::fs::symlink_metadata(&raw).is_err() {
        return Ok(None);
    }
    let confined = resolve_confined_rel_path(out_dir, filename)?;
    if !confined.is_file() {
        return Ok(None);
    }
    let txt = read_file_capped(&confined, MAX_REPORT_ARTIFACT_BYTES)?;
    Ok(Some(txt))
}

/// Load existing artifacts from a Nemesis output directory (`verdict.json`, `multiverse.json`,
/// `properties.json`, `diff.json`, `trace.jsonl`, `check.md`) and build an [`HtmlReportInput`].
/// Strictly confines every read to `out_dir` (blocking symlink escapes) and caps file sizes.
pub fn load_report_input_from_dir(out_dir: &Path, redactor: &Redactor) -> Result<HtmlReportInput> {
    if !out_dir.is_dir() {
        bail!("report directory does not exist or is not a directory: {}", out_dir.display());
    }
    let verdict: Option<TrialVerdict> = match read_confined_if_present(out_dir, "verdict.json")? {
        Some(txt) => Some(
            serde_json::from_str(&txt)
                .with_context(|| format!("invalid JSON in {}/verdict.json", out_dir.display()))?,
        ),
        None => None,
    };
    let multiverse: Option<MultiverseTreeSummary> =
        match read_confined_if_present(out_dir, "multiverse.json")? {
            Some(txt) => Some(
                serde_json::from_str(&txt).with_context(|| {
                    format!("invalid JSON in {}/multiverse.json", out_dir.display())
                })?,
            ),
            None => None,
        };
    let properties: Option<PropertyLedger> =
        match read_confined_if_present(out_dir, "properties.json")? {
            Some(txt) => Some(
                serde_json::from_str(&txt).with_context(|| {
                    format!("invalid JSON in {}/properties.json", out_dir.display())
                })?,
            ),
            None => multiverse.as_ref().map(|m| m.aggregate_properties.clone()),
        };
    let check_md = match read_confined_if_present(out_dir, "check.md")? {
        Some(txt) => Some(redactor.scrub_untrusted_output(&txt)),
        None => verdict.as_ref().map(|v| v.render_check_md(redactor)),
    };
    let disk_diff: Option<DiskDiffReport> = match read_confined_if_present(out_dir, "diff.json")? {
        Some(txt) => Some(
            serde_json::from_str(&txt)
                .with_context(|| format!("invalid JSON in {}/diff.json", out_dir.display()))?,
        ),
        None => None,
    };

    let mut timeline = Vec::new();
    let trace_raw = out_dir.join("trace.jsonl");
    if trace_raw.exists() || std::fs::symlink_metadata(&trace_raw).is_ok() {
        let trace_p = resolve_confined_rel_path(out_dir, "trace.jsonl")?;
        if trace_p.is_file() {
            let f = std::fs::File::open(&trace_p)
                .with_context(|| format!("failed opening {}", trace_p.display()))?;
            let mut reader = std::io::BufReader::new(f);
            let mut buf = Vec::new();
            for idx in 0..500usize {
                buf.clear();
                let n = reader.read_until(b'\n', &mut buf)?;
                if n == 0 {
                    break;
                }
                if buf.len() > MAX_REPORT_TRACE_LINE_BYTES {
                    continue;
                }
                let Ok(line) = std::str::from_utf8(&buf) else {
                    continue;
                };
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                    let rec_name = val.get("record").and_then(|v| v.as_str());
                    let kind = val
                        .get("event")
                        .and_then(|ev| {
                            ev.as_str()
                                .or_else(|| ev.get("event").and_then(|k| k.as_str()))
                                .or_else(|| ev.get("kind").and_then(|k| k.as_str()))
                        })
                        .or(rec_name)
                        .or_else(|| val.get("kind").and_then(|v| v.as_str()))
                        .unwrap_or("event");
                    let seq = val
                        .get("event")
                        .and_then(|ev| ev.get("seq"))
                        .and_then(|s| s.as_u64())
                        .or_else(|| val.get("seq").and_then(|v| v.as_u64()))
                        .unwrap_or((idx + 1) as u64);
                    let k_low = kind.to_ascii_lowercase();
                    let (lane, sev) = if k_low == "power_cut"
                        || k_low == "nested_power_cut"
                        || k_low == "violation"
                        || k_low == "violations"
                    {
                        ("nbd", "fail")
                    } else if k_low == "oracle_result" {
                        let passed = val.get("passed").and_then(|b| b.as_bool()).unwrap_or(true);
                        ("prop", if passed { "ok" } else { "fail" })
                    } else if k_low.contains("fault")
                        || k_low.contains("delay")
                        || k_low.contains("hang")
                    {
                        ("nbd", "fault")
                    } else if k_low.contains("mock") {
                        ("mock", "fault")
                    } else if k_low.contains("net")
                        || k_low.contains("partition")
                        || k_low.contains("rst")
                    {
                        ("net", "fault")
                    } else if k_low.contains("op")
                        || k_low.contains("marker")
                        || k_low.contains("attempt")
                        || k_low.contains("workload_ack")
                        || k_low.contains("receipt")
                    {
                        ("client", "ok")
                    } else {
                        ("nbd", "ok")
                    };
                    timeline.push(TimelineEvent {
                        seq,
                        lane: lane.to_string(),
                        label: redactor.scrub_untrusted_output(kind),
                        severity: sev.to_string(),
                    });
                }
            }
        }
    }

    if timeline.is_empty() {
        if let Some(mv) = multiverse.as_ref() {
            for (idx, b) in mv.branches.iter().enumerate() {
                let lbl_low = b.label.to_ascii_lowercase();
                let lane = if lbl_low.contains("power")
                    || lbl_low.contains("torn")
                    || lbl_low.contains("eio")
                    || lbl_low.contains("enospc")
                    || lbl_low.contains("slow")
                    || lbl_low.contains("recovery")
                    || lbl_low.contains("compound")
                {
                    "nbd"
                } else if lbl_low.contains("partition")
                    || lbl_low.contains("split")
                    || lbl_low.contains("gray")
                    || lbl_low.contains("rst")
                {
                    "net"
                } else {
                    "client"
                };
                let sev = if b.status == "fail" { "fail" } else { "fault" };
                timeline.push(TimelineEvent {
                    seq: (idx + 1) as u64,
                    lane: lane.to_string(),
                    label: redactor.scrub_untrusted_output(&format!("b{}: {}", b.branch_id, b.label)),
                    severity: sev.to_string(),
                });
            }
        }
    }

    if verdict.is_none()
        && multiverse.is_none()
        && properties.is_none()
        && disk_diff.is_none()
        && check_md.is_none()
        && timeline.is_empty()
    {
        bail!(
            "no Nemesis report artifacts (verdict.json, multiverse.json, diff.json, trace.jsonl, check.md) found in {}",
            out_dir.display()
        );
    }

    let title = if let Some(m) = multiverse.as_ref() {
        format!(
            "Nemesis Multiverse Hunt — {}",
            redactor.scrub_untrusted_output(&m.target)
        )
    } else if let Some(v) = verdict.as_ref() {
        format!(
            "Nemesis Report — {}",
            redactor.scrub_untrusted_output(&v.target)
        )
    } else if let Some(d) = disk_diff.as_ref() {
        format!(
            "Nemesis Forensic Disk Diff — {}",
            redactor.scrub_untrusted_output(&d.target)
        )
    } else {
        "Nemesis Interactive Report".to_string()
    };

    Ok(HtmlReportInput {
        title,
        verdict,
        multiverse,
        properties,
        timeline,
        check_md,
        disk_diff,
    })
}

pub fn write_html_report_atomic(
    path: &Path,
    input: &HtmlReportInput,
    redactor: &Redactor,
) -> Result<()> {
    let html = render_interactive_html_report(input, redactor)?;
    write_bytes_atomic(path, html.as_bytes())
}

const HTML_TEMPLATE_HEAD: &str = r###"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
<title>Nemesis Interactive Report</title>
<style>
:root{--bg:#0b0f17;--card:#121926;--border:#233047;--fg:#e5eefc;--muted:#8aa0c2;--pass:#22c55e;--fail:#ef4444;--warn:#f59e0b;--cyan:#06b6d4;--accent:#38bdf8;--mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border);padding-bottom:16px;margin-bottom:20px}
h1{margin:0;font-size:20px;letter-spacing:.2px}
.badge{display:inline-flex;align-items:center;padding:4px 10px;border-radius:999px;font:600 12px var(--mono);text-transform:uppercase}
.badge.pass{background:#052e16;color:var(--pass);border:1px solid #166534}
.badge.fail{background:#450a0a;color:var(--fail);border:1px solid #991b1b}
.badge.inconclusive{background:#451a03;color:var(--warn);border:1px solid #92400e}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:20px}
.stat{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.stat .k{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
.stat .v{font:700 20px var(--mono);margin-top:4px}
.panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px;margin-bottom:20px;overflow-x:auto}
.panel h2{margin:0 0 12px;font-size:14px;text-transform:uppercase;letter-spacing:.8px;color:var(--accent)}
table{width:100%;border-collapse:collapse;font:12.5px var(--mono)}
th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600}
pre{background:#080c13;border:1px solid var(--border);border-radius:8px;padding:12px;overflow-x:auto;font:12px/1.45 var(--mono);margin:8px 0 0;white-space:pre-wrap}
.cmd-row{display:flex;gap:8px;align-items:center;margin:8px 0}
.cmd-row code{flex:1;background:#080c13;border:1px solid var(--border);padding:8px 10px;border-radius:6px;font:12px var(--mono);overflow-x:auto}
button.copy{background:#1d2b44;color:var(--fg);border:1px solid #334a73;border-radius:6px;padding:7px 11px;cursor:pointer;font:600 12px var(--mono)}
button.copy:hover{background:#273b5e}
.detail-box{margin-top:12px;padding:10px 12px;background:#080c13;border:1px solid var(--border);border-radius:8px;font:12px var(--mono);color:var(--muted)}
</style>
</head>
<body>
<header>
  <div><h1 id="title">Nemesis Report</h1><div id="subtitle" style="color:var(--muted);font:12px var(--mono);margin-top:4px"></div></div>
  <span id="status-badge" class="badge"></span>
</header>
<section id="stats" class="grid"></section>
<section id="mv-panel" class="panel" style="display:none">
  <h2>Multiverse Exploration DAG (Depth-1 CoW Forks)</h2>
  <svg id="mv-svg" width="100%" height="260" role="img" aria-label="Multiverse Exploration Tree"></svg>
  <div id="mv-detail" class="detail-box">Click any branch node to inspect restore latency, fault mode, coverage gain, and violations.</div>
</section>
<section id="tl-panel" class="panel" style="display:none">
  <h2>Synchronized Causal Swimlane Timeline</h2>
  <svg id="tl-svg" width="100%" height="210" role="img" aria-label="Causal Swimlane Timeline"></svg>
</section>
<section id="prop-panel" class="panel" style="display:none">
  <h2>Antithesis-Style Property Assertions</h2>
  <table><thead><tr><th>Property ID</th><th>Kind</th><th>Pass</th><th>Fail</th><th>Hits</th><th>Min Guidance</th><th>Witness / Location</th></tr></thead><tbody id="prop-body"></tbody></table>
</section>
<section id="diff-panel" class="panel" style="display:none">
  <h2>Forensic Clean-vs-Crashed Disk &amp; Extent Diff</h2>
  <div id="diff-summary" class="detail-box" style="margin-top:0;margin-bottom:12px"></div>
  <table><thead><tr><th>Category</th><th>File Path</th><th id="diff-col-clean">Clean (Size / SHA)</th><th id="diff-col-crashed">Crashed (Size / SHA)</th><th>Dirty Sec / 4K Pages</th><th>Diagnosis</th></tr></thead><tbody id="diff-body"></tbody></table>
  <div id="diff-nodes" style="margin-top:12px"></div>
  <ul id="diff-notes" style="margin:12px 0 0;padding-left:18px;color:var(--muted);font:12px var(--mono);display:none"></ul>
</section>
<section id="cmd-panel" class="panel" style="display:none">
  <h2>Reproduce &amp; Verify-Fix Commands</h2>
  <div id="cmd-list"></div>
</section>
<section id="check-panel" class="panel" style="display:none">
  <h2>Verification Summary (check.md)</h2>
  <pre id="check-pre"></pre>
</section>
<script id="nemesis-data" type="application/json">"###;

const HTML_TEMPLATE_TAIL: &str = r###"</script>
<script>
(function(){
  const raw = document.getElementById("nemesis-data").textContent;
  const data = JSON.parse(raw);
  const SVG_NS = "http://www.w3.org/2000/svg";
  const el = (tag, cls, txt) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  };
  const svgEl = (tag, attrs) => {
    const n = document.createElementNS(SVG_NS, tag);
    for (const [k,v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
    return n;
  };

  document.title = data.title || "Nemesis Report";
  document.getElementById("title").textContent = data.title || "Nemesis Report";
  const v = data.verdict;
  const badge = document.getElementById("status-badge");
  const countDiffAnomalies = (dd) => {
    if (!dd) return 0;
    const extra = dd.baseline_kind === "base_disk_only" ? 0 : (dd.extra_uncleaned_files || []).length;
    return (dd.missing_files || []).length
      + (dd.all_zero_files || []).length
      + (dd.truncated_or_shrunk_files || []).length
      + (dd.modified_or_corrupted_files || []).length
      + extra;
  };
  let status = "pass";
  if (v && v.status) {
    status = v.status;
  } else if (data.multiverse) {
    status = data.multiverse.failed_branches > 0 ? "fail" : "pass";
  } else if (data.disk_diff) {
    const dd = data.disk_diff;
    const anom = countDiffAnomalies(dd);
    if (!dd.crashed_mount_ok || dd.crashed_fs_degraded || anom > 0) {
      status = "fail";
    } else if (dd.baseline_kind === "base_disk_only") {
      status = "inconclusive";
    } else {
      status = "pass";
    }
  }
  badge.textContent = status;
  badge.className = "badge " + (status === "pass" ? "pass" : status === "fail" ? "fail" : "inconclusive");

  const statsEl = document.getElementById("stats");
  const addStat = (k, val) => {
    const c = el("div", "stat");
    c.appendChild(el("div", "k", k));
    c.appendChild(el("div", "v", val));
    statsEl.appendChild(c);
  };
  if (v) {
    document.getElementById("subtitle").textContent =
      "schema v" + v.schema_version + " | accel=" + v.accel + " | fs=" + v.fs_type + " | wall=" + v.wall_ms + "ms";
    addStat("Committed Ops", (v.coverage.ops_committed || 0) + "/" + (v.coverage.ops_attempted || 0));
    addStat("NBD Writes", v.coverage.nbd_writes_workload || 0);
    addStat("Crash States", v.coverage.crash_states_evaluated || 0);
    addStat("Violations", (v.violations || []).length);
    if (v.coverage.clock_steps_applied) addStat("Clock Steps", v.coverage.clock_steps_applied);
    if (v.coverage.cpu_freezes_verified) addStat("CPU Freezes", v.coverage.cpu_freezes_verified);
    if (v.coverage.memory_oom_kills) addStat("OOM Kills", v.coverage.memory_oom_kills);
    if (v.coverage.nbd_delays_injected) addStat("Slow Disk Ops", v.coverage.nbd_delays_injected);
  } else if (!data.multiverse && data.disk_diff) {
    const dd = data.disk_diff;
    document.getElementById("subtitle").textContent =
      "seed=" + dd.seed_kind + " | baseline=" + dd.baseline_kind + " | fs=" + dd.fs_type + " | wall=" + dd.wall_ms + "ms";
    addStat("Mount OK", dd.crashed_mount_ok ? "yes" : "FAILED");
    addStat("Dirty Sectors", dd.dirty_sectors_total || 0);
    addStat("Anomalies", countDiffAnomalies(dd));
    addStat("Identical Files", dd.identical_file_count || 0);
  }
  if (data.multiverse) {
    const m = data.multiverse;
    addStat("Snap Save", m.snapshot_save_ms + "ms");
    addStat("Branches", m.total_branches);
    addStat("Unique Edges", m.total_unique_edges);
    addStat("Failed Branches", m.failed_branches);

    const panel = document.getElementById("mv-panel");
    panel.style.display = "block";
    const svg = document.getElementById("mv-svg");
    const branches = m.branches || [];
    const colW = 164;
    const width = Math.max(760, branches.length * colW + 80);
    svg.setAttribute("viewBox", "0 0 " + width + " 260");
    const rootX = width / 2, rootY = 44;
    const startX = (width - Math.max(0, branches.length - 1) * colW) / 2;

    branches.forEach((b, idx) => {
      const bx = startX + idx * colW;
      const by = 175;
      const color = b.status === "fail" ? "#ef4444" : b.status === "interesting" ? "#06b6d4" : b.status === "inconclusive" ? "#f59e0b" : "#22c55e";
      svg.appendChild(svgEl("path", {
        d: "M " + rootX + " " + (rootY + 20) + " C " + rootX + " 110, " + bx + " 110, " + bx + " " + (by - 20),
        fill: "none", stroke: color, "stroke-width": 2, opacity: 0.75
      }));
      const g = svgEl("g", { style: "cursor:pointer" });
      const title = svgEl("title");
      title.textContent = "Branch #" + b.branch_id + " (" + b.label + "): " + b.fault_summary;
      g.appendChild(title);
      g.appendChild(svgEl("rect", { x: bx - 74, y: by - 22, width: 148, height: 54, rx: 8, fill: "#0d1522", stroke: color, "stroke-width": 2 }));
      const t1 = svgEl("text", { x: bx, y: by - 4, "text-anchor": "middle", fill: "#e5eefc", "font-size": 10.5, "font-family": "monospace" });
      t1.textContent = b.label.length > 21 ? b.label.slice(0, 20) + "\u2026" : b.label;
      const t2 = svgEl("text", { x: bx, y: by + 13, "text-anchor": "middle", fill: color, "font-size": 10, "font-family": "monospace" });
      t2.textContent = b.restore_wall_ms + "ms | +" + b.new_edges + "e";
      g.appendChild(t1); g.appendChild(t2);
      g.addEventListener("click", () => {
        const d = document.getElementById("mv-detail");
        const vtxt = (b.violations || []).map(x => x.kind + ": " + x.message).join(" ; ");
        d.textContent = "Branch #" + b.branch_id + " [" + b.label + "] status=" + b.status +
          " | fault=" + b.fault_summary + " | restore=" + b.restore_wall_ms + "ms | run=" + b.run_wall_ms + "ms | +edges=" + b.new_edges +
          (vtxt ? " | VIOLATIONS: " + vtxt : (b.inconclusive_reason ? " | inconclusive: " + b.inconclusive_reason : ""));
      });
      svg.appendChild(g);
    });

    svg.appendChild(svgEl("rect", { x: rootX - 110, y: rootY - 22, width: 220, height: 44, rx: 10, fill: "#172554", stroke: "#38bdf8", "stroke-width": 2 }));
    const rt = svgEl("text", { x: rootX, y: rootY + 4, "text-anchor": "middle", fill: "#e5eefc", "font-size": 12, "font-family": "monospace" });
    rt.textContent = "Golden Snap (" + m.snapshot_save_ms + "ms, " + Math.round(m.vmstate_bytes/1024) + "KiB)";
    svg.appendChild(rt);
  }

  if (data.timeline && data.timeline.length > 0) {
    document.getElementById("tl-panel").style.display = "block";
    const svg = document.getElementById("tl-svg");
    const lanes = ["client", "net", "nbd", "mock", "prop"];
    const w = 960;
    svg.setAttribute("viewBox", "0 0 " + w + " 210");
    lanes.forEach((ln, idx) => {
      const y = 26 + idx * 38;
      svg.appendChild(svgEl("line", { x1: 80, y1: y, x2: w - 20, y2: y, stroke: "#233047", "stroke-width": 1 }));
      const lbl = svgEl("text", { x: 10, y: y + 4, fill: "#8aa0c2", "font-size": 11, "font-family": "monospace" });
      lbl.textContent = ln.toUpperCase();
      svg.appendChild(lbl);
    });
    const evs = data.timeline.slice(0, 120);
    const span = Math.max(1, evs.length - 1);
    evs.forEach((ev, idx) => {
      const li = Math.max(0, lanes.indexOf(ev.lane));
      const x = evs.length === 1 ? w / 2 : 100 + (idx / span) * (w - 160);
      const y = 26 + li * 38;
      const c = ev.severity === "fail" ? "#ef4444" : ev.severity === "fault" ? "#f59e0b" : "#38bdf8";
      const dot = svgEl("circle", { cx: x, cy: y, r: ev.severity === "ok" ? 3.5 : 5.5, fill: c });
      const title = svgEl("title");
      title.textContent = "#" + ev.seq + " [" + ev.lane + "] " + ev.label;
      dot.appendChild(title);
      svg.appendChild(dot);
      if (evs.length <= 16) {
        const lbl = svgEl("text", {
          x: x,
          y: idx % 2 === 0 ? y - 10 : y + 16,
          "text-anchor": "middle",
          fill: "#9fb3d3",
          "font-size": 9.5,
          "font-family": "monospace"
        });
        lbl.textContent = ev.label.length > 20 ? ev.label.slice(0, 19) + "\u2026" : ev.label;
        svg.appendChild(lbl);
      }
    });
  }

  if (data.properties && data.properties.records) {
    const entries = Object.values(data.properties.records);
    if (entries.length > 0) {
      document.getElementById("prop-panel").style.display = "block";
      const tbody = document.getElementById("prop-body");
      for (const r of entries) {
        const tr = el("tr");
        tr.appendChild(el("td", "", r.id));
        tr.appendChild(el("td", "", r.kind || "unknown"));
        tr.appendChild(el("td", "", r.pass_count));
        tr.appendChild(el("td", "", r.fail_count));
        tr.appendChild(el("td", "", r.hit_count));
        tr.appendChild(el("td", "", r.min_guidance !== null && r.min_guidance !== undefined ? Number(r.min_guidance).toFixed(3) : "-"));
        tr.appendChild(el("td", "", r.first_failure_witness || r.last_loc || "-"));
        tbody.appendChild(tr);
      }
    }
  }

  if (data.disk_diff) {
    const dd = data.disk_diff;
    document.getElementById("diff-panel").style.display = "block";
    if (dd.baseline_kind === "cluster_nodes") {
      document.getElementById("diff-col-clean").textContent = "Reference Node (Size / SHA)";
      document.getElementById("diff-col-crashed").textContent = "Peer Node (Size / SHA)";
    } else if (dd.baseline_kind === "base_disk_only") {
      document.getElementById("diff-col-clean").textContent = "Base Disk (Size / SHA)";
      document.getElementById("diff-col-crashed").textContent = "Crashed Disk (Size / SHA)";
    }
    const sumEl = document.getElementById("diff-summary");
    sumEl.textContent = "baseline=" + dd.baseline_kind + " | fs=" + dd.fs_type +
      " | mount_ok=" + dd.crashed_mount_ok +
      (dd.crashed_mount_err ? " (mount_err: " + dd.crashed_mount_err + ")" : "") +
      " | dirty_sectors=" + dd.dirty_sectors_total +
      " (file_extents=" + dd.dirty_sectors_attributed_to_files +
      ", metadata/journal=" + dd.dirty_sectors_unattributed_metadata + ")" +
      " | files: clean=" + dd.clean_file_count + ", crashed=" + dd.crashed_file_count +
      ", identical=" + dd.identical_file_count +
      (dd.crashed_fs_degraded ? " | FS_DEGRADED: " + dd.crashed_fs_degraded : "");
    const tbody = document.getElementById("diff-body");
    const fmtSide = (sz, sha) => (sz === null || sz === undefined) ? "absent" : (sz + "B / " + (sha || "-"));
    const addRows = (cat, rows) => {
      for (const r of (rows || [])) {
        const tr = el("tr");
        tr.appendChild(el("td", "", cat));
        tr.appendChild(el("td", "", r.rel_path));
        tr.appendChild(el("td", "", fmtSide(r.clean_size, r.clean_sha256_prefix)));
        tr.appendChild(el("td", "", fmtSide(r.crashed_size, r.crashed_sha256_prefix)));
        const pages = (r.differing_4k_pages && r.differing_4k_pages.length > 0)
          ? " | p[" + r.differing_4k_pages.slice(0, 8).join(",") + (r.differing_4k_pages.length > 8 ? ",..." : "") + "]"
          : "";
        const unwr = r.unwritten_extents_crashed ? " | u=" + r.unwritten_extents_crashed : "";
        tr.appendChild(el("td", "", (r.dirty_sectors_in_extents || 0) + "s" + unwr + pages));
        tr.appendChild(el("td", "", r.diagnosis || ""));
        tbody.appendChild(tr);
      }
    };
    addRows("MISSING", dd.missing_files);
    addRows("ALL-ZERO", dd.all_zero_files);
    addRows("TRUNCATED", dd.truncated_or_shrunk_files);
    addRows("MODIFIED", dd.modified_or_corrupted_files);
    addRows(dd.baseline_kind === "base_disk_only" ? "INVENTORY" : "EXTRA", dd.extra_uncleaned_files);
    if (tbody.children.length === 0) {
      const tr = el("tr");
      const msg = !dd.crashed_mount_ok
        ? "Crashed filesystem failed to mount" + (dd.crashed_mount_err ? ": " + dd.crashed_mount_err : ".")
        : "No file-level divergences detected under /mnt/data.";
      const td = el("td", "", msg);
      td.setAttribute("colspan", "6");
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
    if (dd.node_diffs && dd.node_diffs.length > 0) {
      const ndBox = document.getElementById("diff-nodes");
      const tbl = el("table");
      const thead = el("thead");
      const hr = el("tr");
      for (const h of ["Node", "Mount OK", "Files", "All-Zero", "Dirty Sectors", "FS Health"]) {
        hr.appendChild(el("th", "", h));
      }
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const nb = el("tbody");
      for (const nd of dd.node_diffs) {
        const tr = el("tr");
        tr.appendChild(el("td", "", "node-" + nd.node_id));
        tr.appendChild(el("td", "", String(nd.mount_ok)));
        tr.appendChild(el("td", "", nd.file_count));
        tr.appendChild(el("td", "", nd.all_zero_file_count));
        tr.appendChild(el("td", "", nd.dirty_sectors_total + " (" + nd.dirty_sectors_attributed + " file)"));
        tr.appendChild(el("td", "", nd.fs_degraded || nd.mount_err || "ok"));
        nb.appendChild(tr);
      }
      tbl.appendChild(nb);
      ndBox.appendChild(tbl);
    }
    if (dd.notes && dd.notes.length > 0) {
      const notesEl = document.getElementById("diff-notes");
      notesEl.style.display = "block";
      for (const note of dd.notes) {
        notesEl.appendChild(el("li", "", note));
      }
    }
  }

  if (v && v.artifacts && (v.artifacts.repro_cmd || v.artifacts.verify_fix_cmd)) {
    document.getElementById("cmd-panel").style.display = "block";
    const list = document.getElementById("cmd-list");
    const addCmd = (label, cmd) => {
      if (!cmd) return;
      const row = el("div", "cmd-row");
      row.appendChild(el("span", "", label + ":"));
      row.appendChild(el("code", "", cmd));
      const btn = el("button", "copy", "Copy");
      btn.addEventListener("click", () => {
        const setLabel = (txt) => {
          btn.textContent = txt;
          setTimeout(() => { btn.textContent = "Copy"; }, 1200);
        };
        const fallbackCopy = () => {
          try {
            const ta = document.createElement("textarea");
            ta.value = cmd;
            ta.style.position = "fixed";
            ta.style.opacity = "0";
            document.body.appendChild(ta);
            ta.select();
            const ok = document.execCommand("copy");
            document.body.removeChild(ta);
            setLabel(ok ? "Copied" : "Copy failed");
          } catch (_) {
            setLabel("Copy failed");
          }
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(cmd).then(() => setLabel("Copied")).catch(fallbackCopy);
        } else {
          fallbackCopy();
        }
      });
      row.appendChild(btn);
      list.appendChild(row);
    };
    addCmd("Replay", v.artifacts.repro_cmd);
    addCmd("Verify-Fix", v.artifacts.verify_fix_cmd);
  }

  if (data.check_md) {
    document.getElementById("check-panel").style.display = "block";
    document.getElementById("check-pre").textContent = data.check_md;
  }
})();
</script>
</body>
</html>
"###;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multiverse::MultiverseBranchRecord;

    #[test]
    fn html_report_is_offline_csp_hardened_xss_safe_and_secret_scrubbed() {
        let mut redactor = Redactor::new();
        redactor.taint_value("sk_live_topsecret_999");

        let input = HtmlReportInput {
            title: "XSS Test </script><img src=x onerror=alert(1)> sk_live_topsecret_999".into(),
            verdict: None,
            multiverse: Some(MultiverseTreeSummary {
                target: "ledger".into(),
                golden_boot_ms: 350,
                snapshot_save_ms: 10,
                vmstate_bytes: 61440,
                used_ignore_shared: true,
                total_branches: 1,
                failed_branches: 0,
                interesting_branches: 1,
                total_unique_edges: 42,
                scheduler_arm_pulls: std::collections::BTreeMap::new(),
                branches: vec![MultiverseBranchRecord {
                    branch_id: 1,
                    parent_id: None,
                    label: "clock-30s".into(),
                    fault_summary: "ClockStep(-30000ms)".into(),
                    restore_wall_ms: 42,
                    run_wall_ms: 180,
                    status: "interesting".into(),
                    new_edges: 12,
                    new_buckets: 3,
                    properties_met: 1,
                    violations: vec![],
                    inconclusive_reason: None,
                    seed_path: None,
                }],
                aggregate_properties: PropertyLedger::default(),
            }),
            properties: None,
            timeline: vec![TimelineEvent {
                seq: 1,
                lane: "nbd".into(),
                label: "delay_flush".into(),
                severity: "fault".into(),
            }],
            check_md: Some("pass\n".into()),
            disk_diff: Some(DiskDiffReport {
                schema_version: 3,
                seed_kind: "bug_seed".into(),
                target: "kv-naive".into(),
                fs_type: crate::schema::FsType::Ext4,
                baseline_kind: "clean_workload".into(),
                crashed_mount_ok: true,
                crashed_mount_err: None,
                crashed_fs_degraded: None,
                dirty_sectors_total: 8,
                dirty_sectors_attributed_to_files: 4,
                dirty_sectors_unattributed_metadata: 4,
                clean_file_count: 1,
                crashed_file_count: 0,
                identical_file_count: 0,
                missing_files: vec![crate::diff::FileDiffEntry {
                    rel_path: "kv/</script><img src=x onerror=alert(1)>sk_live_topsecret_999".into(),
                    clean_size: Some(64),
                    crashed_size: None,
                    clean_sha256_prefix: Some("abcd1234".into()),
                    crashed_sha256_prefix: None,
                    all_zero_crashed: false,
                    unwritten_extents_crashed: 0,
                    dirty_sectors_in_extents: 0,
                    differing_4k_pages: vec![],
                    diagnosis: "missing parent-dir fsync".into(),
                }],
                all_zero_files: vec![],
                truncated_or_shrunk_files: vec![],
                modified_or_corrupted_files: vec![],
                extra_uncleaned_files: vec![],
                node_diffs: vec![],
                notes: vec![],
                wall_ms: 42,
            }),
        };

        let html = render_interactive_html_report(&input, &redactor).unwrap();
        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("<script src="));
        assert!(!html.contains("<link "));
        // Only http:// literal allowed is the static W3C SVG DOM namespace string.
        assert_eq!(html.matches("http://").count(), 1);
        assert!(html.contains("http://www.w3.org/2000/svg"));
        assert!(!html.contains("sk_live_topsecret_999"));
        assert!(!html.contains("</script><img"));
        assert!(html.contains("\\u003c/script\\u003e"));
    }

    #[test]
    fn load_report_input_parses_nested_nbd_events_and_fault_severities() {
        let dir = std::env::temp_dir().join(format!(
            "nemesis-report-trace-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let trace = [
            r#"{"record":"nbd_event","event":{"seq":11,"event":"write","op_seq":1}}"#,
            r#"{"record":"nbd_event","event":{"seq":12,"event":"flush","committed_ops":1}}"#,
            r#"{"record":"nbd_event","event":{"seq":13,"event":"fault_injected","cmd":"write"}}"#,
            r#"{"record":"nbd_event","event":{"seq":14,"event":"op_marker","marker_id":"op:1"}}"#,
            r#"{"record":"workload_ack","op_idx":1}"#,
            r#"{"record":"power_cut","policy":"drop_all_unflushed"}"#,
            r#"{"record":"oracle_result","passed":false}"#,
        ]
        .join("\n");
        std::fs::write(dir.join("trace.jsonl"), trace).unwrap();

        let loaded = load_report_input_from_dir(&dir, &Redactor::new()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(loaded.timeline.len(), 7);
        assert_eq!((loaded.timeline[0].seq, loaded.timeline[0].label.as_str(), loaded.timeline[0].lane.as_str()), (11, "write", "nbd"));
        assert_eq!((loaded.timeline[1].seq, loaded.timeline[1].label.as_str()), (12, "flush"));
        assert_eq!((loaded.timeline[2].seq, loaded.timeline[2].label.as_str(), loaded.timeline[2].severity.as_str()), (13, "fault_injected", "fault"));
        assert_eq!((loaded.timeline[3].seq, loaded.timeline[3].label.as_str(), loaded.timeline[3].lane.as_str()), (14, "op_marker", "client"));
        assert_eq!((loaded.timeline[4].label.as_str(), loaded.timeline[4].lane.as_str()), ("workload_ack", "client"));
        assert_eq!((loaded.timeline[5].label.as_str(), loaded.timeline[5].severity.as_str()), ("power_cut", "fail"));
        assert_eq!((loaded.timeline[6].label.as_str(), loaded.timeline[6].lane.as_str(), loaded.timeline[6].severity.as_str()), ("oracle_result", "prop", "fail"));
    }

    #[test]
    fn load_report_input_blocks_symlink_escape_and_empty_dirs() {
        let tmp = crate::engine::TempDirGuard::new("rep-sec").unwrap();
        let art_dir = tmp.path().join("art");
        let outside = tmp.path().join("secret.txt");
        std::fs::create_dir_all(&art_dir).unwrap();
        std::fs::write(&outside, "SUPER_SECRET_CONTENT").unwrap();

        // Empty directory must error cleanly rather than emitting a blank PASS report.
        assert!(load_report_input_from_dir(&art_dir, &Redactor::new()).is_err());
        assert!(load_report_input_from_dir(&tmp.path().join("missing"), &Redactor::new()).is_err());

        // Symlinked check.md pointing outside art_dir MUST be rejected.
        std::os::unix::fs::symlink(&outside, art_dir.join("check.md")).unwrap();
        assert!(load_report_input_from_dir(&art_dir, &Redactor::new()).is_err());
    }
}
