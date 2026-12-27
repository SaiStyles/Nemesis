"""Zero-dependency single-file Antithesis-style Property Assertions SDK for Python.

Drop into any Python project. Automatically a no-op when NEMESIS_ASSERTIONS_FILE is unset.
"""

from __future__ import annotations

import json
import math
import os
from typing import Any, Optional

_MAX_LINE_BYTES = 3800
_PATH = os.environ.get("NEMESIS_ASSERTIONS_FILE") or ""


def _emit(payload: dict[str, Any]) -> None:
    if not _PATH:
        return
    raw = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
    if len(raw) > _MAX_LINE_BYTES:
        payload.pop("details", None)
        raw = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
        if len(raw) > _MAX_LINE_BYTES:
            return
    fd = os.open(_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o666)
    try:
        os.write(fd, raw + b"\n")
    finally:
        os.close(fd)


def declare_catalog(decls: list[tuple[str, str]]) -> None:
    if not _PATH or not decls:
        return
    _emit({
        "v": 1,
        "kind": "catalog",
        "declarations": [{"id": i, "kind": k} for i, k in decls],
    })


def always(prop_id: str, cond: bool, loc: str = "", details: Optional[dict[str, Any]] = None) -> None:
    ev: dict[str, Any] = {"v": 1, "id": prop_id, "kind": "always", "cond": bool(cond)}
    if loc:
        ev["loc"] = loc
    if details is not None:
        ev["details"] = details
    _emit(ev)


def always_or_unreachable(
    prop_id: str, cond: bool, loc: str = "", details: Optional[dict[str, Any]] = None
) -> None:
    ev: dict[str, Any] = {"v": 1, "id": prop_id, "kind": "always_or_unreachable", "cond": bool(cond)}
    if loc:
        ev["loc"] = loc
    if details is not None:
        ev["details"] = details
    _emit(ev)


def sometimes(
    prop_id: str,
    cond: bool,
    guidance: Optional[float] = None,
    loc: str = "",
    details: Optional[dict[str, Any]] = None,
) -> None:
    ev: dict[str, Any] = {"v": 1, "id": prop_id, "kind": "sometimes", "cond": bool(cond)}
    if guidance is not None and math.isfinite(guidance):
        ev["guidance"] = max(0.0, float(guidance))
    if loc:
        ev["loc"] = loc
    if details is not None:
        ev["details"] = details
    _emit(ev)


def sometimes_gt(prop_id: str, lhs: float, rhs: float, loc: str = "") -> None:
    cond = lhs > rhs
    dist = 0.0 if cond else max(0.0, rhs - lhs)
    sometimes(prop_id, cond, guidance=dist, loc=loc)


def reachable(prop_id: str, loc: str = "") -> None:
    ev: dict[str, Any] = {"v": 1, "id": prop_id, "kind": "reachable"}
    if loc:
        ev["loc"] = loc
    _emit(ev)


def unreachable(prop_id: str, loc: str = "", details: Optional[dict[str, Any]] = None) -> None:
    ev: dict[str, Any] = {"v": 1, "id": prop_id, "kind": "unreachable"}
    if loc:
        ev["loc"] = loc
    if details is not None:
        ev["details"] = details
    _emit(ev)
