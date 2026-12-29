#!/usr/bin/env python3
"""
DurabilityBench — zero-adapter, CI-verifiable crash-consistency & chaos scoreboard.

Runs real Nemesis commands declared in `bench/cases.json` inside isolated scratch
directories, validates actual JSON verdicts / coverage / `diff.json` / `<5 KB` seeds
(zero hardcoded verdicts!), and emits a strict-CSP, zero-CDN static HTML scoreboard
(`index.html`, `results.json`, `reports/*.html`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
CASE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
MAX_JSON_READ_BYTES = 16 * 1024 * 1024
MAX_SEED_BYTES = 5120

_ACTIVE_PROC: subprocess.Popen[bytes] | None = None


def _handle_termination_signal(signum: int, _frame: Any) -> None:
    proc = _ACTIVE_PROC
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
    raise SystemExit(128 + signum)


def detect_default_bin() -> Path:
    rel = REPO_ROOT / "target" / "release" / "nemesis"
    if rel.is_file() and os.access(rel, os.X_OK):
        return rel
    which = shutil.which("nemesis")
    if which:
        return Path(which)
    return rel


def scrub_text(text: str, scratch_roots: list[str]) -> str:
    out = text
    home = os.path.expanduser("~")
    for needle in [*scratch_roots, str(REPO_ROOT), home]:
        if needle and needle != "/":
            out = out.replace(needle, "<redacted-path>")
    return out


def read_json_capped(path: Path, max_bytes: int = MAX_JSON_READ_BYTES) -> dict[str, Any]:
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"{path.name} exceeds {max_bytes} B cap ({size} B)")
    with path.open("rb") as f:
        raw = f.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"{path.name} exceeds {max_bytes} B cap")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} root is not a JSON object")
    return data


def parse_json_stdout(stdout: str) -> dict[str, Any] | None:
    s = stdout.strip()
    if not s:
        return None
    try:
        val = json.loads(s)
        return val if isinstance(val, dict) else None
    except json.JSONDecodeError:
        # Handle optional leading log line before JSON object.
        idx = s.find("{")
        if idx >= 0:
            try:
                val = json.loads(s[idx:])
                return val if isinstance(val, dict) else None
            except json.JSONDecodeError:
                return None
        return None


def write_text_atomic(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def copy_public_html(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", dir=str(dest.parent))
    os.close(fd)
    try:
        shutil.copyfile(src, tmp_name)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, dest)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def run_nemesis(
    nemesis_bin: Path,
    cache_dir: Path,
    args: list[str],
    cwd: Path,
    timeout_s: int,
) -> tuple[int, str, str, int]:
    global _ACTIVE_PROC
    cmd = [str(nemesis_bin), "--cache-dir", str(cache_dir), *args]
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    _ACTIVE_PROC = proc
    try:
        try:
            out_b, err_b = proc.communicate(timeout=timeout_s)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
            try:
                out_b, err_b = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                out_b, err_b = proc.communicate()
            rc = -124
            err_b = err_b + f"\n[bench timeout after {timeout_s}s]".encode("utf-8")
    finally:
        _ACTIVE_PROC = None
    wall_ms = int((time.monotonic() - t0) * 1000)
    # Cap buffered decoding so a runaway log cannot blow RAM.
    out_s = out_b[: 4 * 1024 * 1024].decode("utf-8", errors="replace")
    err_s = err_b[: 1 * 1024 * 1024].decode("utf-8", errors="replace")
    return rc, out_s, err_s, wall_ms


def count_diff_anomalies(diff: dict[str, Any]) -> int:
    baseline = diff.get("baseline_kind", "")
    extra = 0 if baseline == "base_disk_only" else len(diff.get("extra_uncleaned_files", []))
    degraded = 1 if diff.get("crashed_fs_degraded") else 0
    return (
        len(diff.get("missing_files", []))
        + len(diff.get("all_zero_files", []))
        + len(diff.get("truncated_or_shrunk_files", []))
        + len(diff.get("modified_or_corrupted_files", []))
        + extra
        + degraded
    )


def summarize_diff(diff: dict[str, Any]) -> str:
    baseline = diff.get("baseline_kind", "")
    dirty = int(diff.get("dirty_sectors_total", 0))
    if not diff.get("crashed_mount_ok", True):
        return f"mount failed ({dirty} dirty sec)"
    parts: list[str] = []
    n_miss = len(diff.get("missing_files", []))
    n_zero = len(diff.get("all_zero_files", []))
    n_trunc = len(diff.get("truncated_or_shrunk_files", []))
    n_mod = len(diff.get("modified_or_corrupted_files", []))
    n_extra = len(diff.get("extra_uncleaned_files", []))
    if n_miss:
        parts.append(f"{n_miss} missing")
    if n_zero:
        parts.append(f"{n_zero} all-zero")
    if n_trunc:
        parts.append(f"{n_trunc} truncated")
    if n_mod:
        parts.append(f"{n_mod} corrupt")
    if baseline != "base_disk_only" and n_extra:
        parts.append(f"{n_extra} extra")
    if diff.get("crashed_fs_degraded"):
        parts.append("fs-degraded")
    if baseline == "base_disk_only":
        if parts:
            return f"{', '.join(parts)} ({dirty} dirty sec)"
        return f"inventory only ({n_extra} files, {dirty} dirty sec)"
    if not parts:
        return f"0 anomalies ({dirty} dirty sec)"
    return f"{', '.join(parts)} ({dirty} dirty sec)"


def run_case(
    case: dict[str, Any],
    nemesis_bin: Path,
    cache_dir: Path,
    work_base: Path,
    reports_dir: Path,
    timeout_s: int,
    scratch_roots: list[str],
) -> dict[str, Any]:
    cid = str(case["id"])
    if not CASE_ID_RE.match(cid):
        raise ValueError(f"invalid case id {cid!r} (must match {CASE_ID_RE.pattern})")
    work = (work_base / cid).resolve()
    if not work.is_relative_to(work_base.resolve()):
        raise ValueError(f"case work dir escapes scratch base: {cid!r}")
    work.mkdir(parents=True, exist_ok=True)
    report_dest = (reports_dir / f"{cid}.html").resolve()
    if not report_dest.is_relative_to(reports_dir.resolve()):
        raise ValueError(f"report path escapes reports_dir: {cid!r}")
    # Never inherit stale reports from an earlier run.
    report_dest.unlink(missing_ok=True)

    kind = str(case["kind"])
    total_wall = 0
    result: dict[str, Any] = {
        "id": cid,
        "target": str(case["target"]),
        "category": str(case["category"]),
        "fault": str(case["fault"]),
        "fs": str(case.get("fs", "ext4")),
        "kind": kind,
        "repro_hint": str(case.get("repro_hint", "")),
        "ok": False,
        "buggy_status": "n/a",
        "fixed_status": "n/a",
        "diff_summary": "-",
        "diff_anomalies": None,
        "seed_bytes": None,
        "wall_ms": 0,
        "report_rel": None,
        "detail": "",
    }
    errors: list[str] = []

    def resolve_repo_seed(rel_seed: str) -> Path:
        p = (REPO_ROOT / rel_seed).resolve()
        if not p.is_relative_to(REPO_ROOT.resolve()) or not p.is_file():
            raise ValueError(f"seed path escapes repo or missing: {rel_seed!r}")
        return p

    def run_diff_and_capture(seed_arg: str, crashed_only: bool) -> bool:
        nonlocal total_wall
        diff_dir = work / "diff-out"
        diff_dir.mkdir(parents=True, exist_ok=True)
        diff_html_tmp = diff_dir / "report.html"
        d_args = [
            "diff",
            "--accel",
            "auto",
            "--out-dir",
            "diff-out",
            "--report-out",
            "diff-out/report.html",
        ]
        if crashed_only:
            d_args.append("--crashed-only")
        d_args.extend(["--", seed_arg])
        rc_d, out_d, err_d, w_d = run_nemesis(nemesis_bin, cache_dir, d_args, work, timeout_s)
        total_wall += w_d
        diff_file = diff_dir / "diff.json"
        if rc_d != 0 or not diff_file.is_file() or not diff_html_tmp.is_file():
            errors.append(
                f"diff failed (rc={rc_d}): {scrub_text((err_d or out_d).strip()[:300], scratch_roots)}"
            )
            return False
        try:
            diff_doc = read_json_capped(diff_file)
        except Exception as exc:
            errors.append(f"diff.json parse failed: {exc}")
            return False
        result["diff_summary"] = summarize_diff(diff_doc)
        result["diff_anomalies"] = count_diff_anomalies(diff_doc)
        copy_public_html(diff_html_tmp, report_dest)
        result["report_rel"] = f"reports/{cid}.html"
        return True

    if kind == "trial_pair":
        buggy_args = [str(a) for a in case["buggy_cmd"]]
        rc_b, out_b, err_b, w_b = run_nemesis(nemesis_bin, cache_dir, buggy_args, work, timeout_s)
        total_wall += w_b
        bug_json = parse_json_stdout(out_b)
        seed_path = work / "bug.seed"
        seed_ok = seed_path.is_file() and seed_path.stat().st_size <= MAX_SEED_BYTES
        if seed_path.is_file():
            result["seed_bytes"] = seed_path.stat().st_size
        bug_viols = (
            bug_json.get("verdict", {}).get("violations", [])
            if isinstance(bug_json, dict)
            else []
        )
        bug_ops = int(bug_json.get("acked_op_count", 0)) if isinstance(bug_json, dict) else 0
        bug_tv = bug_json.get("trial_verdict") if isinstance(bug_json, dict) else None
        tv_fail_ok = (
            isinstance(bug_tv, dict)
            and bug_tv.get("status") == "fail"
            and int(bug_tv.get("exit_code", -1)) == 2
        )
        buggy_ok = (
            rc_b == 2
            and seed_ok
            and isinstance(bug_json, dict)
            and bug_json.get("passed") is False
            and tv_fail_ok
            and isinstance(bug_viols, list)
            and len(bug_viols) > 0
            and bug_ops > 0
        )
        result["buggy_status"] = f"CAUGHT (exit {rc_b})" if buggy_ok else f"UNEXPECTED (exit {rc_b})"
        if not buggy_ok:
            errors.append(
                f"buggy rc={rc_b} seed_ok={seed_ok} viols={len(bug_viols) if isinstance(bug_viols, list) else -1} ops={bug_ops} "
                f"{scrub_text(err_b.strip()[:250], scratch_roots)}"
            )

        diff_ok = True
        if case.get("run_diff") and seed_path.is_file():
            diff_ok = run_diff_and_capture("./bug.seed", bool(case.get("crashed_only_diff", False)))
        elif case.get("run_diff"):
            diff_ok = False
            errors.append("bug.seed missing for diff")

        fixed_args = [str(a) for a in case["fixed_cmd"]]
        rc_f, out_f, err_f, w_f = run_nemesis(nemesis_bin, cache_dir, fixed_args, work, timeout_s)
        total_wall += w_f
        v_path = work / "fixed" / "verdict.json"
        fixed_ok = False
        if rc_f == 0 and v_path.is_file():
            try:
                vdoc = read_json_capped(v_path)
                cov = vdoc.get("coverage") or {}
                fixed_ok = (
                    vdoc.get("status") == "pass"
                    and int(vdoc.get("exit_code", -1)) == 0
                    and len(vdoc.get("violations") or []) == 0
                    and int(cov.get("ops_committed", 0)) > 0
                    and int(cov.get("crash_states_evaluated", 0)) > 0
                )
            except Exception as exc:
                errors.append(f"fixed verdict.json parse failed: {exc}")
        result["fixed_status"] = f"VERIFIED PASS (exit {rc_f})" if fixed_ok else f"FAILED (exit {rc_f})"
        if not fixed_ok:
            errors.append(
                f"fixed rc={rc_f} {scrub_text((err_f or out_f).strip()[:250], scratch_roots)}"
            )
        result["ok"] = buggy_ok and fixed_ok and diff_ok

    elif kind == "control_pass":
        cmd_args = [str(a) for a in case["cmd"]]
        rc, out_s, err_s, w_ms = run_nemesis(nemesis_bin, cache_dir, cmd_args, work, timeout_s)
        total_wall += w_ms
        rep = parse_json_stdout(out_s)
        tv = rep.get("trial_verdict") if isinstance(rep, dict) else None
        oracle_ok = bool(
            isinstance(rep, dict)
            and rep.get("passed") is True
            and len(rep.get("verdict", {}).get("violations") or []) == 0
            and isinstance(tv, dict)
            and tv.get("status") == "pass"
            and int(tv.get("exit_code", -1)) == 0
        )
        ops_ok = bool(isinstance(rep, dict) and int(rep.get("acked_op_count", 0)) > 0)
        ctrl_ok = rc == 0 and oracle_ok and ops_ok
        result["buggy_status"] = "control"
        result["fixed_status"] = f"0-FP PASS (exit {rc})" if ctrl_ok else f"FALSE FAIL (exit {rc})"
        result["ok"] = ctrl_ok
        if not ctrl_ok:
            errors.append(
                f"control rc={rc} oracle_ok={oracle_ok} ops_ok={ops_ok} "
                f"{scrub_text((err_s or out_s).strip()[:300], scratch_roots)}"
            )

    elif kind == "seed_replay":
        seed_path = resolve_repo_seed(str(case["seed"]))
        result["seed_bytes"] = seed_path.stat().st_size
        seed_ok = result["seed_bytes"] <= MAX_SEED_BYTES
        replay_args = ["replay", str(seed_path), *[str(a) for a in case.get("replay_args", [])]]
        rc, out_s, err_s, w_ms = run_nemesis(nemesis_bin, cache_dir, replay_args, work, timeout_s)
        total_wall += w_ms
        rep = parse_json_stdout(out_s)
        repro_ok = bool(
            rc == 0
            and seed_ok
            and isinstance(rep, dict)
            and rep.get("reproduced_failure") is True
            and rep.get("exact_violation_kinds_match") is True
            and rep.get("exact_digest_match") is True
            and rep.get("inconclusive") is False
            and len(rep.get("observed_kinds") or []) > 0
        )
        result["buggy_status"] = f"REPRODUCED (exit {rc})" if repro_ok else f"MISSED (exit {rc})"
        result["fixed_status"] = "fixed upstream"
        if not repro_ok:
            errors.append(
                f"replay rc={rc} seed_ok={seed_ok} rep_ok={bool(rep)} "
                f"{scrub_text((err_s or out_s).strip()[:300], scratch_roots)}"
            )

        diff_ok = True
        if case.get("run_diff"):
            diff_ok = run_diff_and_capture(str(seed_path), bool(case.get("crashed_only_diff", False)))
            if diff_ok and not case.get("crashed_only_diff", False):
                if (result["diff_anomalies"] or 0) <= 0:
                    diff_ok = False
                    errors.append("expected non-zero diff anomalies on corrupted DuckDB seed")
        result["ok"] = repro_ok and diff_ok

    elif kind == "history_check":
        seed_path = resolve_repo_seed(str(case["seed"]))
        result["seed_bytes"] = seed_path.stat().st_size
        seed_ok = result["seed_bytes"] <= MAX_SEED_BYTES
        rc, out_s, err_s, w_ms = run_nemesis(
            nemesis_bin,
            cache_dir,
            ["replay", "--check-history", str(seed_path)],
            work,
            timeout_s,
        )
        total_wall += w_ms
        combined = f"{out_s}\n{err_s}"
        caught_nonlin = ("NonLinearizable" in combined) or ("non_linearizable" in combined) or ("VIOLATION" in combined)
        hist_ok = rc == 2 and seed_ok and caught_nonlin
        result["buggy_status"] = f"VIOLATION CAUGHT (exit {rc})" if hist_ok else f"MISSED (exit {rc})"
        result["fixed_status"] = "offline Porcupine oracle"
        result["ok"] = hist_ok
        if not hist_ok:
            errors.append(
                f"history rc={rc} seed_ok={seed_ok} nonlin={caught_nonlin} "
                f"{scrub_text(combined.strip()[:300], scratch_roots)}"
            )

    elif kind == "hunt_pair":
        buggy_args = [str(a) for a in case["buggy_cmd"]]
        rc_b, out_b, err_b, w_b = run_nemesis(nemesis_bin, cache_dir, buggy_args, work, timeout_s)
        total_wall += w_b
        bug_dir = work / "hunt-buggy"
        seed_path = bug_dir / "bug.seed"
        v_bug_path = bug_dir / "verdict.json"
        diff_file = bug_dir / "diff.json"
        hunt_html = bug_dir / "hunt.html"

        seed_ok = seed_path.is_file() and seed_path.stat().st_size <= MAX_SEED_BYTES
        if seed_path.is_file():
            result["seed_bytes"] = seed_path.stat().st_size

        buggy_ok = False
        if rc_b == 2 and seed_ok and v_bug_path.is_file() and diff_file.is_file() and hunt_html.is_file():
            try:
                vdoc = read_json_capped(v_bug_path)
                diff_doc = read_json_capped(diff_file)
                buggy_ok = (
                    vdoc.get("status") == "fail"
                    and int(vdoc.get("exit_code", -1)) == 2
                    and len(vdoc.get("violations") or []) > 0
                    and count_diff_anomalies(diff_doc) > 0
                )
                result["diff_summary"] = summarize_diff(diff_doc)
                result["diff_anomalies"] = count_diff_anomalies(diff_doc)
                copy_public_html(hunt_html, report_dest)
                result["report_rel"] = f"reports/{cid}.html"
            except Exception as exc:
                errors.append(f"hunt buggy artifact parse failed: {exc}")
        result["buggy_status"] = f"CAUGHT (exit {rc_b})" if buggy_ok else f"UNEXPECTED (exit {rc_b})"
        if not buggy_ok:
            errors.append(
                f"hunt buggy rc={rc_b} seed_ok={seed_ok} diff_ok={diff_file.is_file()} "
                f"{scrub_text((err_b or out_b).strip()[:250], scratch_roots)}"
            )

        fixed_args = [str(a) for a in case["fixed_cmd"]]
        rc_f, out_f, err_f, w_f = run_nemesis(nemesis_bin, cache_dir, fixed_args, work, timeout_s)
        total_wall += w_f
        v_fix_path = work / "hunt-fixed" / "verdict.json"
        fixed_ok = False
        if rc_f == 0 and v_fix_path.is_file():
            try:
                vdoc = read_json_capped(v_fix_path)
                cov = vdoc.get("coverage") or {}
                fixed_ok = (
                    vdoc.get("status") == "pass"
                    and int(vdoc.get("exit_code", -1)) == 0
                    and len(vdoc.get("violations") or []) == 0
                    and int(cov.get("ops_committed", 0)) > 0
                    and int(cov.get("crash_states_evaluated", 0)) > 0
                )
            except Exception as exc:
                errors.append(f"hunt fixed verdict.json parse failed: {exc}")
        result["fixed_status"] = f"0-FP PASS (exit {rc_f})" if fixed_ok else f"FALSE FAIL (exit {rc_f})"
        if not fixed_ok:
            errors.append(
                f"hunt fixed rc={rc_f} {scrub_text((err_f or out_f).strip()[:250], scratch_roots)}"
            )
        result["ok"] = buggy_ok and fixed_ok
    else:
        errors.append(f"unknown bench case kind: {kind}")

    result["wall_ms"] = total_wall
    result["detail"] = " | ".join(errors)
    return result


def render_scoreboard_html(payload: dict[str, Any]) -> str:
    rows_html: list[str] = []
    for r in payload["results"]:
        ok = bool(r["ok"])
        badge_cls = "pass" if ok else "fail"
        badge_txt = "VERIFIED" if ok else "FAILED"
        seed_bytes = r.get("seed_bytes")
        seed_cell = f"{int(seed_bytes):,} B" if seed_bytes is not None else "-"
        wall_ms = int(r.get("wall_ms", 0))
        if r.get("report_rel"):
            rel = html.escape(str(r["report_rel"]), quote=True)
            rep_cell = f'<a class="btn" href="{rel}">Open HTML Report</a>'
        else:
            rep_cell = '<span class="muted">CLI replay</span>'
        rows_html.append(
            "<tr>"
            f'<td><span class="badge {badge_cls}">{badge_txt}</span></td>'
            f'<td><strong>{html.escape(str(r["target"]))}</strong><div class="sub">{html.escape(str(r["category"]))} &middot; <code>{html.escape(str(r["fs"]))}</code></div></td>'
            f'<td>{html.escape(str(r["fault"]))}</td>'
            f'<td><code>{html.escape(str(r["buggy_status"]))}</code></td>'
            f'<td><code>{html.escape(str(r["fixed_status"]))}</code></td>'
            f'<td>{html.escape(str(r["diff_summary"]))}</td>'
            f'<td class="num">{html.escape(seed_cell)}</td>'
            f'<td class="num">{wall_ms:,} ms</td>'
            f"<td>{rep_cell}</td>"
            "</tr>"
        )

    passed = sum(1 for r in payload["results"] if r["ok"])
    total = len(payload["results"])
    total_wall_s = sum(int(r.get("wall_ms", 0)) for r in payload["results"]) / 1000.0
    gen_at = html.escape(str(payload["generated_at"]))
    git_sha = html.escape(str(payload["git_sha"]))
    nem_ver = html.escape(str(payload["nemesis_version"]))
    accel = html.escape(str(payload["host_accel"]))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline';">
<title>DurabilityBench — Nemesis Crash-Consistency &amp; Chaos Scoreboard</title>
<style>
:root {{ --bg:#0b101b; --card:#121927; --border:#233047; --text:#e6edf7; --muted:#8fa2bf; --pass:#22c55e; --fail:#ef4444; --accent:#38bdf8; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:32px 20px; background:var(--bg); color:var(--text); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
.wrap {{ max-width:1280px; margin:0 auto; }}
header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-end; gap:16px; margin-bottom:24px; border-bottom:1px solid var(--border); padding-bottom:18px; }}
h1 {{ margin:0 0 6px; font-size:26px; letter-spacing:-0.02em; }}
.lead {{ margin:0; color:var(--muted); max-width:760px; }}
.stats {{ display:flex; gap:12px; flex-wrap:wrap; }}
.stat {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:10px 14px; min-width:120px; }}
.stat .k {{ font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }}
.stat .v {{ font-size:18px; font-weight:700; margin-top:2px; }}
.meta {{ color:var(--muted); font-size:12px; margin-bottom:16px; }}
.card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; overflow:auto; }}
table {{ width:100%; border-collapse:collapse; min-width:960px; }}
th, td {{ text-align:left; padding:12px 14px; border-bottom:1px solid var(--border); vertical-align:top; }}
th {{ font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); background:#0f1624; }}
tr:last-child td {{ border-bottom:none; }}
.sub {{ color:var(--muted); font-size:12px; margin-top:2px; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }}
code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; background:#0d1421; border:1px solid var(--border); border-radius:5px; padding:2px 6px; }}
.badge {{ display:inline-block; padding:3px 8px; border-radius:999px; font-size:11px; font-weight:700; letter-spacing:0.04em; }}
.badge.pass {{ background:rgba(34,197,94,0.16); color:#4ade80; border:1px solid rgba(34,197,94,0.4); }}
.badge.fail {{ background:rgba(239,68,68,0.16); color:#f87171; border:1px solid rgba(239,68,68,0.4); }}
.btn {{ display:inline-block; color:var(--accent); text-decoration:none; border:1px solid rgba(56,189,248,0.35); background:rgba(56,189,248,0.08); padding:4px 9px; border-radius:6px; font-size:12px; font-weight:600; white-space:nowrap; }}
.btn:hover {{ background:rgba(56,189,248,0.18); }}
.muted {{ color:var(--muted); font-size:12px; }}
footer {{ margin-top:18px; color:var(--muted); font-size:12px; display:flex; justify-content:space-between; flex-wrap:wrap; gap:10px; }}
footer a {{ color:var(--accent); text-decoration:none; }}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div>
    <h1>DurabilityBench &mdash; Nemesis Live Scoreboard</h1>
    <p class="lead">Zero-hardcoded, CI-verifiable crash-consistency &amp; distributed chaos benchmark suite. Every verdict, forensic <code>diff.json</code> anomaly count, and interactive HTML report is generated directly from live Nemesis microVM executions and offline Porcupine history checks.</p>
  </div>
  <div class="stats">
    <div class="stat"><div class="k">Verified</div><div class="v">{passed} / {total}</div></div>
    <div class="stat"><div class="k">Total Wall</div><div class="v">{total_wall_s:.1f} s</div></div>
    <div class="stat"><div class="k">Accel</div><div class="v">{accel}</div></div>
  </div>
</header>
<div class="meta">Generated {gen_at} &middot; Nemesis <code>{nem_ver}</code> &middot; Commit <code>{git_sha}</code> &middot; Re-run locally: <code>python3 bench/run.py --out-dir docs/bench</code></div>
<div class="card">
<table>
  <thead>
    <tr>
      <th>Status</th>
      <th>Target &amp; Category</th>
      <th>Fault Class</th>
      <th>Buggy Run</th>
      <th>Fixed / Control</th>
      <th>Forensic Disk Diff</th>
      <th class="num">Seed</th>
      <th class="num">Wall</th>
      <th>Report</th>
    </tr>
  </thead>
  <tbody>
    {"".join(rows_html)}
  </tbody>
</table>
</div>
<footer>
  <span>Zero hardcoded verdicts &mdash; every row is attested by real Nemesis JSON verdicts, <code>diff.json</code>, and <code>&lt;5 KB</code> seeds.</span>
  <span><a href="results.json">Download results.json</a> &middot; <a href="../demo-report.html">Standalone Hunt Report</a></span>
</footer>
</div>
</body>
</html>
"""


def assert_no_host_path_leaks(out_dir: Path, scratch_roots: list[str]) -> None:
    home = os.path.expanduser("~")
    forbidden = [
        *[s for s in scratch_roots if s and s != "/"],
        str(REPO_ROOT),
        home,
        "/var/tmp/nemesis-bench-",
    ]
    forbidden = [s for s in dict.fromkeys(forbidden) if len(s) > 3]
    for path in sorted(out_dir.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix not in (".html", ".json", ".md"):
            continue
        txt = path.read_text(encoding="utf-8", errors="replace")
        for needle in forbidden:
            if needle in txt:
                raise RuntimeError(
                    f"host path leak detected in {path.relative_to(out_dir)}: matched {needle!r}"
                )


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_termination_signal)
    signal.signal(signal.SIGINT, _handle_termination_signal)

    kvm_rw = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    default_timeout = 180 if kvm_rw else 360

    ap = argparse.ArgumentParser(description="Run DurabilityBench via real Nemesis executions.")
    ap.add_argument("--cases", type=Path, default=REPO_ROOT / "bench" / "cases.json")
    ap.add_argument("--bin", dest="nemesis_bin", type=Path, default=detect_default_bin())
    ap.add_argument("--cache-dir", type=Path, default=REPO_ROOT / ".nemesis-cache")
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "docs" / "bench")
    ap.add_argument("--case", action="append", default=[], help="Run only specific case ID(s)")
    ap.add_argument("--timeout-s", type=int, default=default_timeout)
    args = ap.parse_args()

    nemesis_bin = args.nemesis_bin.resolve()
    if not nemesis_bin.is_file():
        print(f"[ERROR] nemesis binary not found at {nemesis_bin}; build with `cargo build --release --bin nemesis`", file=sys.stderr)
        return 1
    cache_dir = args.cache_dir.resolve()
    out_dir = args.out_dir.resolve()
    reports_dir = out_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    spec = read_json_capped(args.cases.resolve())
    cases = list(spec.get("cases", []))
    seen_ids: set[str] = set()
    for c in cases:
        cid = str(c.get("id", ""))
        if not CASE_ID_RE.match(cid):
            print(f"[ERROR] invalid case id in {args.cases}: {cid!r}", file=sys.stderr)
            return 1
        if cid in seen_ids:
            print(f"[ERROR] duplicate case id in {args.cases}: {cid!r}", file=sys.stderr)
            return 1
        seen_ids.add(cid)

    is_filtered = bool(args.case)
    if is_filtered:
        want = set(args.case)
        cases = [c for c in cases if c["id"] in want]
        if not cases:
            print(f"[ERROR] no matching cases for {args.case}", file=sys.stderr)
            return 1
        if (out_dir / "results.json").is_file():
            print(
                f"[WARN] --case filter is overwriting existing scoreboard in {out_dir}; pass a separate --out-dir to preserve full docs/bench",
                file=sys.stderr,
            )

    ver_out = subprocess.run([str(nemesis_bin), "--version"], capture_output=True, text=True, check=False)
    nem_ver = (ver_out.stdout.strip() or "unknown").removeprefix("nemesis ")
    sha_out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    git_sha = sha_out.stdout.strip() or "unknown"
    dirty_out = subprocess.run(["git", "status", "--porcelain"], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    if dirty_out.returncode == 0 and dirty_out.stdout.strip():
        git_sha = f"{git_sha}-dirty"
    host_accel = "KVM" if kvm_rw else "TCG"

    scratch_parent = Path("/var/tmp") if Path("/var/tmp").is_dir() else None
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="nemesis-bench-", dir=scratch_parent) as tmp_dir:
        tmp_path = Path(tmp_dir).resolve()
        scratch_roots = [str(tmp_path), tmp_dir]
        for c in cases:
            print(f"[BENCH] Running {c['id']} ({c['target']})...", flush=True)
            res = run_case(c, nemesis_bin, cache_dir, tmp_path, reports_dir, args.timeout_s, scratch_roots)
            results.append(res)
            tag = "OK" if res["ok"] else "FAIL"
            print(
                f"  -> [{tag}] buggy={res['buggy_status']} | diff={res['diff_summary']} | fixed={res['fixed_status']} ({res['wall_ms']}ms)",
                flush=True,
            )
            if res["detail"]:
                print(f"     detail: {res['detail']}", flush=True)

        # On full runs, prune stale reports/*.html from any deleted cases.
        if not is_filtered:
            keep = {f"{r['id']}.html" for r in results if r.get("report_rel")}
            for old_html in reports_dir.glob("*.html"):
                if old_html.name not in keep:
                    old_html.unlink(missing_ok=True)

        payload = {
            "schema_version": 1,
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "nemesis_version": nem_ver,
            "git_sha": git_sha,
            "host_accel": host_accel,
            "all_verified": all(r["ok"] for r in results),
            "results": results,
        }
        write_text_atomic(out_dir / "results.json", json.dumps(payload, indent=2) + "\n", 0o644)
        write_text_atomic(out_dir / "index.html", render_scoreboard_html(payload), 0o644)
        assert_no_host_path_leaks(out_dir, scratch_roots)

    passed = sum(1 for r in results if r["ok"])
    print(f"[BENCH DONE] {passed}/{len(results)} verified -> {out_dir / 'index.html'}")
    return 0 if passed == len(results) else 2


if __name__ == "__main__":
    raise SystemExit(main())
