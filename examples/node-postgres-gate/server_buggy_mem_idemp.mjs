// BUGGY AI-PR Variant: In-memory `Set()` idempotency cache on Node.js + Postgres 18!
// Passes 100% of sunny-day unit tests and in-process retry deduplication tests,
// but lacks a UNIQUE/PRIMARY KEY constraint on `event_id` in Postgres.
// After NBD power-cut + Postgres 18 WAL recovery, post-crash webhook redelivery
// inserts a DUPLICATE row (caught by Nemesis as IdempotencyViolation)!

import http from "node:http";
import net from "node:net";

const PORT = Number(process.env.PORT || "8080");
const PGHOST = process.env.PGHOST || "postgres";
const PGPORT = Number(process.env.PGPORT || "5432");
const PGUSER = process.env.PGUSER || "postgres";
const PGDATABASE = process.env.PGDATABASE || "postgres";

// BUG: ephemeral JS memory Set — wiped on container crash/restart!
const seenKeys = new Set();

class MinimalPgClient {
  constructor() {
    this.sock = null;
    this.buf = Buffer.alloc(0);
    this.queue = Promise.resolve();
    this.pending = null;
  }

  _reset(err, sourceSock = null) {
    if (sourceSock && this.sock !== sourceSock) return;
    if (this.sock) {
      try {
        this.sock.destroy();
      } catch {}
      this.sock = null;
    }
    this.buf = Buffer.alloc(0);
    if (this.pending) {
      const p = this.pending;
      this.pending = null;
      const finalErr = p.errMsg ? new Error(p.errMsg) : (err || new Error("postgres connection closed"));
      p.reject(finalErr);
    }
  }

  async _connect() {
    if (this.sock && !this.sock.destroyed) return;
    await new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: PGHOST, port: PGPORT, family: 4 });
      this.sock = sock;
      this.buf = Buffer.alloc(0);
      this.pending = { resolve, reject, rows: [], errMsg: null };

      sock.on("connect", () => {
        if (this.sock !== sock) return;
        const kv = Buffer.from(`user\0${PGUSER}\0database\0${PGDATABASE}\0\0`, "utf8");
        const msg = Buffer.alloc(8 + kv.length);
        msg.writeInt32BE(8 + kv.length, 0);
        msg.writeInt32BE(196608, 4);
        kv.copy(msg, 8);
        sock.write(msg);
      });

      sock.on("data", (chunk) => {
        if (this.sock !== sock) return;
        this._onData(chunk, sock);
      });
      sock.on("error", (err) => this._reset(err, sock));
      sock.on("close", () => this._reset(new Error("postgres socket closed"), sock));
    });
  }

  _onData(chunk, sock) {
    if (this.sock !== sock) return;
    this.buf = Buffer.concat([this.buf, chunk]);
    while (this.buf.length >= 5) {
      const msgType = String.fromCharCode(this.buf[0]);
      const msgLen = this.buf.readInt32BE(1);
      if (msgLen < 4) {
        this._reset(new Error(`invalid postgres frame length: ${msgLen}`), sock);
        return;
      }
      if (this.buf.length < 1 + msgLen) break;
      const body = this.buf.subarray(5, 1 + msgLen);
      this.buf = this.buf.subarray(1 + msgLen);

      if (msgType === "R") {
        if (body.length < 4) {
          this._reset(new Error("truncated postgres auth frame"), sock);
          return;
        }
        const authCode = body.readInt32BE(0);
        if (authCode !== 0) {
          this._reset(new Error(`unsupported postgres auth method ${authCode} (expected trust)`), sock);
          return;
        }
      } else if (msgType === "D" && this.pending) {
        if (body.length < 2) {
          this._reset(new Error("truncated postgres DataRow header"), sock);
          return;
        }
        const ncols = body.readInt16BE(0);
        const row = [];
        let off = 2;
        for (let i = 0; i < ncols; i++) {
          if (off + 4 > body.length) {
            this._reset(new Error("truncated postgres DataRow column length"), sock);
            return;
          }
          const flen = body.readInt32BE(off);
          off += 4;
          if (flen === -1) {
            row.push(null);
          } else {
            if (flen < 0 || off + flen > body.length) {
              this._reset(new Error("truncated postgres DataRow column payload"), sock);
              return;
            }
            row.push(body.subarray(off, off + flen).toString("utf8"));
            off += flen;
          }
        }
        this.pending.rows.push(row);
      } else if (msgType === "E" && this.pending) {
        let off = 0;
        let msg = "postgres error";
        while (off < body.length && body[off] !== 0) {
          const code = String.fromCharCode(body[off]);
          const nul = body.indexOf(0, off + 1);
          const val = body.subarray(off + 1, nul === -1 ? body.length : nul).toString("utf8");
          if (code === "M") msg = val;
          off = nul === -1 ? body.length : nul + 1;
        }
        this.pending.errMsg = msg;
      } else if (msgType === "Z" && this.pending) {
        const p = this.pending;
        this.pending = null;
        if (p.errMsg) {
          p.reject(new Error(p.errMsg));
        } else {
          p.resolve(p.rows);
        }
      }
    }
  }

  query(sql) {
    const run = async () => {
      await this._connect();
      return await new Promise((resolve, reject) => {
        this.pending = { resolve, reject, rows: [], errMsg: null };
        const sqlBuf = Buffer.from(sql + "\0", "utf8");
        const frame = Buffer.alloc(5 + sqlBuf.length);
        frame[0] = "Q".charCodeAt(0);
        frame.writeInt32BE(4 + sqlBuf.length, 1);
        sqlBuf.copy(frame, 5);
        this.sock.write(frame);
      });
    };
    const next = this.queue.then(run, run);
    this.queue = next.catch(() => {});
    return next;
  }
}

const pg = new MinimalPgClient();

function sqlStr(val) {
  const s = String(val);
  if (s.includes("\0")) {
    throw new Error("NUL byte not allowed in SQL string literal");
  }
  return "'" + s.replace(/'/g, "''") + "'";
}

async function initSchema() {
  for (let attempt = 1; attempt <= 40; attempt++) {
    try {
      // BUG: auto-increment `id` without UNIQUE constraint on `event_id`!
      await pg.query(
        "CREATE TABLE IF NOT EXISTS events (id SERIAL PRIMARY KEY, event_id TEXT NOT NULL, seq BIGINT NOT NULL)"
      );
      return;
    } catch (err) {
      if (attempt === 40) throw err;
      await new Promise((r) => setTimeout(r, 150));
    }
  }
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": String(body.length),
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

await initSchema();

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/healthz") {
      await pg.query("SELECT 1");
      sendJson(res, 200, { ok: true });
      return;
    }
    if (req.method === "GET" && req.url === "/v1/events") {
      const rows = await pg.query("SELECT event_id, seq FROM events ORDER BY id ASC");
      sendJson(
        res,
        200,
        rows.map(([event_id, seq]) => ({ event_id, seq: Number(seq) }))
      );
      return;
    }
    if (req.method === "POST" && req.url === "/v1/webhooks") {
      const raw = await readBody(req);
      let data;
      try {
        data = JSON.parse(raw || "{}");
      } catch (e) {
        sendJson(res, 400, { error: "invalid json" });
        return;
      }
      const eventId = req.headers["idempotency-key"] || data.event_id;
      if (typeof eventId !== "string" || !eventId || eventId.includes("\0")) {
        sendJson(res, 400, { error: "missing or invalid event_id" });
        return;
      }
      const seq = Number.isFinite(Number(data.seq)) ? Math.trunc(Number(data.seq)) : 0;
      if (seenKeys.has(eventId)) {
        sendJson(res, 200, { ok: true, event_id: eventId, seq, cached: true });
        return;
      }
      await pg.query(
        `INSERT INTO events (event_id, seq) VALUES (${sqlStr(eventId)}, ${seq})`
      );
      seenKeys.add(eventId);
      sendJson(res, 200, { ok: true, event_id: eventId, seq });
      return;
    }
    sendJson(res, 404, { error: "not found" });
  } catch (err) {
    sendJson(res, 503, { error: String(err?.message || err) });
  }
});

server.listen(PORT, "0.0.0.0", () => {
  process.stderr.write(`[node-pg-webhook] buggy mem-idemp server listening on 0.0.0.0:${PORT} pg=${PGHOST}:${PGPORT}\n`);
});
