// Zero-dependency single-file Antithesis-style Property Assertions SDK for TypeScript / Node.js.
// No-op in production when NEMESIS_ASSERTIONS_FILE is unset.
import * as fs from "node:fs";

const MAX_LINE_BYTES = 3800;
const ASSERTIONS_PATH = process.env.NEMESIS_ASSERTIONS_FILE || "";

function emit(payload: Record<string, unknown>): void {
  if (!ASSERTIONS_PATH) return;
  let line = JSON.stringify(payload);
  if (Buffer.byteLength(line, "utf8") > MAX_LINE_BYTES) {
    delete payload.details;
    line = JSON.stringify(payload);
    if (Buffer.byteLength(line, "utf8") > MAX_LINE_BYTES) return;
  }
  try {
    fs.appendFileSync(ASSERTIONS_PATH, `${line}\n`, { encoding: "utf8", mode: 0o666 });
  } catch {
    // Never crash application code on telemetry write failure.
  }
}

export function declareCatalog(decls: Array<{ id: string; kind: string }>): void {
  if (!ASSERTIONS_PATH || decls.length === 0) return;
  emit({ v: 1, kind: "catalog", declarations: decls });
}

export function always(id: string, cond: boolean, loc = "", details?: Record<string, unknown>): void {
  emit({ v: 1, id, kind: "always", cond: Boolean(cond), ...(loc ? { loc } : {}), ...(details ? { details } : {}) });
}

export function alwaysOrUnreachable(id: string, cond: boolean, loc = "", details?: Record<string, unknown>): void {
  emit({
    v: 1,
    id,
    kind: "always_or_unreachable",
    cond: Boolean(cond),
    ...(loc ? { loc } : {}),
    ...(details ? { details } : {}),
  });
}

export function sometimes(
  id: string,
  cond: boolean,
  guidance?: number,
  loc = "",
  details?: Record<string, unknown>,
): void {
  emit({
    v: 1,
    id,
    kind: "sometimes",
    cond: Boolean(cond),
    ...(typeof guidance === "number" && Number.isFinite(guidance) ? { guidance: Math.max(0, guidance) } : {}),
    ...(loc ? { loc } : {}),
    ...(details ? { details } : {}),
  });
}

export function sometimesGt(id: string, lhs: number, rhs: number, loc = ""): void {
  const cond = lhs > rhs;
  sometimes(id, cond, cond ? 0 : Math.max(0, rhs - lhs), loc);
}

export function reachable(id: string, loc = ""): void {
  emit({ v: 1, id, kind: "reachable", ...(loc ? { loc } : {}) });
}

export function unreachable(id: string, loc = "", details?: Record<string, unknown>): void {
  emit({ v: 1, id, kind: "unreachable", ...(loc ? { loc } : {}), ...(details ? { details } : {}) });
}
