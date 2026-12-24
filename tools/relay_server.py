#!/usr/bin/env python3
"""Reference CCSP v2 relay. The database never receives plaintext payloads."""
import argparse
import hmac
import json
import os
import re
import sqlite3
import ssl
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 1024 * 1024 + 1024
MAX_MESSAGES = 50
MAX_INBOX_BYTES = 64 * 1024 * 1024
MAX_STORAGE_BYTES = 512 * 1024 * 1024
TTL = 86_400_000
PREFIX = "/ccsp/v2/relay"
ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
TOKEN = re.compile(r"[A-Za-z0-9._~-]{16,256}", re.ASCII)
SCHEMA = """
CREATE TABLE IF NOT EXISTS envelopes (
    group_id TEXT NOT NULL, recipient TEXT NOT NULL, sender TEXT NOT NULL,
    event TEXT NOT NULL, expires INTEGER NOT NULL, ciphertext BLOB NOT NULL,
    PRIMARY KEY (group_id, recipient, sender, event)
);
CREATE INDEX IF NOT EXISTS envelopes_expiry ON envelopes(expires);
"""


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def log_message(self, _format, *_args):
        pass

    def respond(self, status, data=b"", content_type="application/octet-stream"):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        if status == 429:
            self.send_header("Retry-After", "30")
        self.end_headers()
        if data:
            self.wfile.write(data)

    def handle_request(self, method):
        expected = self.server.bearer
        supplied = self.headers.get("Authorization", "").encode("utf-8")
        if not hmac.compare_digest(supplied, expected):
            self.respond(401)
            return
        try:
            url = urlsplit(self.path)
        except ValueError:
            self.respond(400)
            return
        if method == "GET" and url.path == PREFIX + "/health":
            self.respond(200, b"CCSP-Relay/2")
            return
        if not url.path.startswith(PREFIX + "/"):
            self.respond(404)
            return
        parts = url.path[len(PREFIX) + 1:].split("/")
        if len(parts) not in (4, 6) or parts[0] != "groups" or parts[2] != "inbox":
            self.respond(404)
            return
        ids = [parts[1], *parts[3:]]
        if not all(ID.fullmatch(value) for value in ids):
            self.respond(400)
            return
        if len(ids) == 2 and method != "GET":
            self.respond(405)
            return
        now = time.time_ns() // 1_000_000
        body, expires = b"", 0
        if method == "PUT":
            try:
                expires = int(parse_qs(url.query, strict_parsing=True)["expires"][0])
                length = int(self.headers.get("Content-Length", ""))
            except (KeyError, ValueError):
                self.respond(400)
                return
            if self.headers.get("Transfer-Encoding") or not 28 <= length <= MAX_BODY:
                self.respond(413)
                return
            if not now < expires <= now + TTL + 300_000:
                self.respond(400)
                return
            body = self.rfile.read(length)
            if len(body) != length:
                self.respond(400)
                return

        cursor_key = (0, "", "")
        if len(ids) == 2 and url.query:
            try:
                values = parse_qs(url.query, strict_parsing=True)
                (cursor,) = values["cursor"]
                end, sender, event = cursor.split(".")
                if len(values) != 1 or not end.isascii() or not end.isdigit() or len(end) > 16:
                    raise ValueError
                if not re.fullmatch(r"[0-9a-f]{32}", sender) or not re.fullmatch(r"[0-9a-f]{32}", event):
                    raise ValueError
                cursor_key = (int(end), sender, event)
            except (KeyError, ValueError):
                self.respond(400)
                return

        with closing(sqlite3.connect(self.server.database, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM envelopes WHERE expires <= ?", (now,))
            if len(ids) == 2:
                rows = db.execute(
                    "SELECT sender,event,expires FROM envelopes WHERE group_id=? AND recipient=? "
                    "AND (expires,sender,event) > (?, ?, ?) ORDER BY expires,sender,event LIMIT 17",
                    (*ids, *cursor_key),
                ).fetchall()
                cursor = None
                if len(rows) == 17:
                    sender, event, end = rows[15]
                    cursor = f"{end}.{sender}.{event}"
                    rows.pop()
                result = [{"sender": sender, "event": event, "expires": end} for sender, event, end in rows]
                db.commit()
                self.respond(200, json.dumps({"items": result, "next": cursor}, separators=(",", ":")).encode(), "application/json")
                return
            key = "group_id=? AND recipient=? AND sender=? AND event=?"
            if method == "GET":
                record = db.execute("SELECT ciphertext FROM envelopes WHERE " + key, ids).fetchone()
                db.commit()
                self.respond(200, record[0]) if record else self.respond(404)
            elif method == "DELETE":
                db.execute("DELETE FROM envelopes WHERE " + key, ids)
                db.commit()
                self.respond(204)
            elif method == "PUT":
                if db.execute("SELECT 1 FROM envelopes WHERE " + key, ids).fetchone():
                    db.commit()
                    self.respond(204)
                    return
                count, used = db.execute(
                    "SELECT COUNT(*),COALESCE(SUM(length(ciphertext)),0) FROM envelopes WHERE group_id=? AND recipient=?",
                    ids[:2],
                ).fetchone()
                total, = db.execute("SELECT COALESCE(SUM(length(ciphertext)),0) FROM envelopes").fetchone()
                if count >= MAX_MESSAGES or used + len(body) > MAX_INBOX_BYTES or total + len(body) > MAX_STORAGE_BYTES:
                    self.respond(429)
                    return
                db.execute("INSERT INTO envelopes VALUES (?,?,?,?,?,?)", (*ids, expires, body))
                db.commit()
                self.respond(201)

    def do_GET(self):
        self.handle_request("GET")

    def do_PUT(self):
        self.handle_request("PUT")

    def do_DELETE(self):
        self.handle_request("DELETE")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8784)
    parser.add_argument("--database", default="ccsp-relay.sqlite3")
    parser.add_argument("--certificate")
    parser.add_argument("--private-key")
    parser.add_argument("--behind-proxy", action="store_true",
                        help="Allow non-localhost bind without TLS when terminated by a reverse proxy")
    args = parser.parse_args()
    token = os.environ.get("CCSP_RELAY_TOKEN", "")
    if not TOKEN.fullmatch(token):
        parser.error("set CCSP_RELAY_TOKEN to 16-256 URL-safe characters")
    if bool(args.certificate) != bool(args.private_key):
        parser.error("provide both TLS files")
    if args.bind != "127.0.0.1" and not args.certificate and not args.behind_proxy:
        parser.error("HTTPS is required outside localhost (or pass --behind-proxy behind TLS reverse proxy)")
    with closing(sqlite3.connect(args.database)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
    with ThreadingHTTPServer((args.bind, args.port), Handler) as server:
        server.database = args.database
        server.bearer = ("Bearer " + token).encode()
        if args.certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(args.certificate, args.private_key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
