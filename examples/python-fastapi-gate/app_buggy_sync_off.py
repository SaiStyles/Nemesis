#!/usr/bin/env python3
"""BUGGY AI-PR Variant #1: `PRAGMA synchronous=OFF` ("speed up SQLite webhook ingestion").

Passes 100% of sunny-day unit tests and HTTP retry tests, but silently drops
acknowledged webhooks on power-cut (caught by Nemesis as LostAcknowledgedWrite).
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sqlite3
import sys
import threading

DB_PATH = os.environ.get("DB_PATH", "/app/data/events.db")
PORT = int(os.environ.get("PORT", "8080"))

DB_LOCK = threading.Lock()


def open_db() -> sqlite3.Connection:
    parent = os.path.dirname(DB_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10.0, isolation_level=None, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    # BUG: disables fsync on WAL commits — passes unit tests, loses committed writes on power-cut!
    conn.execute("PRAGMA synchronous=OFF;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            seq INTEGER NOT NULL,
            payload TEXT NOT NULL
        );
        """
    )
    return conn


CONN = open_db()


class WebhookHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send_json(self, status: int, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self._send_json(200, {"ok": True})
            return
        if self.path == "/v1/events":
            try:
                with DB_LOCK:
                    rows = CONN.execute(
                        "SELECT event_id, seq FROM events ORDER BY rowid ASC"
                    ).fetchall()
                items = [{"event_id": r[0], "seq": r[1]} for r in rows]
                self._send_json(200, items)
            except sqlite3.Error as e:
                self._send_json(503, {"error": str(e)})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/v1/webhooks":
            self._send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
        except Exception as e:
            self._send_json(400, {"error": f"bad json: {e}"})
            return

        event_id = self.headers.get("Idempotency-Key") or data.get("event_id")
        if not isinstance(event_id, str) or not event_id:
            self._send_json(400, {"error": "missing event_id"})
            return
        seq = int(data.get("seq", 0))

        with DB_LOCK:
            try:
                CONN.execute("BEGIN IMMEDIATE")
                CONN.execute(
                    "INSERT OR IGNORE INTO events (event_id, seq, payload) VALUES (?, ?, ?)",
                    (event_id, seq, raw.decode("utf-8")),
                )
                CONN.execute("COMMIT")
            except sqlite3.Error as e:
                try:
                    CONN.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                self._send_json(503, {"error": f"storage error: {e}"})
                return

        self._send_json(200, {"ok": True, "event_id": event_id, "seq": seq})


class ReusableServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main():
    srv = ReusableServer(("0.0.0.0", PORT), WebhookHandler)
    sys.stderr.write(f"[python-webhook] sync-off server listening on 0.0.0.0:{PORT} db={DB_PATH}\n")
    sys.stderr.flush()
    srv.serve_forever()


if __name__ == "__main__":
    main()
