#!/usr/bin/env python3
"""Reference CCSP v2 relay (hardened). The database never receives plaintext payloads."""
import argparse
import hmac
import ipaddress
import json
import os
import re
import signal
import sqlite3
import ssl
import threading
import time
from collections import deque
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 1024 * 1024 + 1024
MAX_PATH = 512
MAX_HEADERS = 32
MAX_MESSAGES = 50
MAX_INBOX_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_STORAGE_MB = 512
MAX_CONCURRENT_REQUESTS = 16
DEFAULT_RATE_LIMIT_PER_MIN = 120
AUTH_FAIL_WINDOW_SEC = 300
AUTH_FAIL_MAX = 10
AUTH_BAN_SEC = 900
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


class DefenseGuard:
    """In-memory per-IP rate limiting, auth brute-force ban, and optional CIDR allowlist."""

    def __init__(self, allow_cidrs=None, rate_limit_per_min=DEFAULT_RATE_LIMIT_PER_MIN):
        self._lock = threading.Lock()
        self._networks = [ipaddress.ip_network(c, strict=False) for c in (allow_cidrs or [])]
        self._rate_limit = max(10, rate_limit_per_min)
        self._hits: dict[str, deque[float]] = {}
        self._auth_fails: dict[str, deque[float]] = {}
        self._banned_until: dict[str, float] = {}

    def ip_allowed(self, ip_str: str) -> bool:
        if not self._networks:
            return True
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in self._networks)

    def check_request(self, ip_str: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 4096:
                self._prune(now)
            until = self._banned_until.get(ip_str, 0.0)
            if until > now:
                return False, 403
            q = self._hits.setdefault(ip_str, deque())
            cutoff = now - 60.0
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self._rate_limit:
                return False, 429
            q.append(now)
            return True, 200

    def note_auth_failure(self, ip_str: str):
        now = time.monotonic()
        with self._lock:
            q = self._auth_fails.setdefault(ip_str, deque())
            cutoff = now - AUTH_FAIL_WINDOW_SEC
            while q and q[0] < cutoff:
                q.popleft()
            q.append(now)
            if len(q) >= AUTH_FAIL_MAX:
                self._banned_until[ip_str] = now + AUTH_BAN_SEC
                q.clear()

    def note_auth_success(self, ip_str: str):
        with self._lock:
            self._auth_fails.pop(ip_str, None)

    def _prune(self, now: float):
        for store, win in ((self._hits, 60.0), (self._auth_fails, AUTH_FAIL_WINDOW_SEC)):
            stale = [k for k, q in store.items() if not q or q[-1] < now - win]
            for k in stale:
                store.pop(k, None)
        expired_bans = [k for k, t in self._banned_until.items() if t <= now]
        for k in expired_bans:
            self._banned_until.pop(k, None)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32

    def __init__(self, server_address, RequestHandlerClass, max_concurrent=MAX_CONCURRENT_REQUESTS):
        self._sem = threading.BoundedSemaphore(max_concurrent)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address):
        if not self._sem.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nRetry-After: 5\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "CCSP-Relay/2"
    sys_version = ""

    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def log_message(self, _format, *_args):
        pass

    def client_ip(self) -> str:
        peer = self.client_address[0] if self.client_address else ""
        if self.server.trust_proxy_ip and peer in ("127.0.0.1", "::1"):
            xff = self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For", "").split(",")[0]
            xff = xff.strip()
            if xff:
                return xff
        return peer

    def respond(self, status, data=b"", content_type="application/octet-stream"):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if status == 429:
            self.send_header("Retry-After", "30")
        self.end_headers()
        if data:
            self.wfile.write(data)

    def handle_request(self, method):
        if len(self.path) > MAX_PATH:
            self.respond(414)
            return
        if len(self.headers) > MAX_HEADERS:
            self.respond(431)
            return
        ip = self.client_ip()
        if not self.server.guard.ip_allowed(ip):
            self.respond(403)
            return
        ok, code = self.server.guard.check_request(ip)
        if not ok:
            self.respond(code)
            return

        expected = self.server.bearer
        supplied = self.headers.get("Authorization", "").encode("utf-8")
        if not hmac.compare_digest(supplied, expected):
            self.server.guard.note_auth_failure(ip)
            self.respond(401)
            return
        self.server.guard.note_auth_success(ip)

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
        parts = url.path[len(PREFIX) + 1 :].split("/")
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
                record = db.execute("SELECT ciphertext FROM envelopes WHERE " + key + " AND expires > ?", (*ids, now)).fetchone()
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
                if (
                    count >= MAX_MESSAGES
                    or used + len(body) > MAX_INBOX_BYTES
                    or total + len(body) > self.server.max_storage_bytes
                ):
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


def restrict_db_permissions(path):
    if os.name != "posix":
        return
    for candidate in (path, path + "-wal", path + "-shm"):
        try:
            if os.path.exists(candidate):
                os.chmod(candidate, 0o600)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8784)
    parser.add_argument("--database", default="ccsp-relay.sqlite3")
    parser.add_argument("--certificate")
    parser.add_argument("--private-key")
    parser.add_argument("--client-ca", help="Optional CA cert PEM to enforce mutual TLS (mTLS) client verification")
    parser.add_argument("--allow-cidr", action="append", default=[],
                        help="Optional source IP/CIDR allowlist (repeatable, e.g. --allow-cidr 100.64.0.0/10)")
    parser.add_argument("--rate-limit", type=int, default=DEFAULT_RATE_LIMIT_PER_MIN,
                        help="Max requests per minute per client IP (default: 120)")
    parser.add_argument("--trust-proxy-ip", action="store_true",
                        help="Trust X-Real-IP / X-Forwarded-For when peer is localhost reverse proxy")
    parser.add_argument("--max-storage-mb", type=int, default=DEFAULT_MAX_STORAGE_MB,
                        help="Maximum active ciphertext storage in MiB (default: 512, min: 16)")
    parser.add_argument("--max-concurrent", type=int, default=MAX_CONCURRENT_REQUESTS,
                        help="Maximum concurrent request threads (default: 16)")
    parser.add_argument("--behind-proxy", action="store_true",
                        help="Allow non-localhost bind without TLS when terminated by a reverse proxy")
    args = parser.parse_args()
    token = os.environ.get("CCSP_RELAY_TOKEN", "")
    if not TOKEN.fullmatch(token):
        parser.error("set CCSP_RELAY_TOKEN to 16-256 URL-safe characters")
    if bool(args.certificate) != bool(args.private_key):
        parser.error("provide both TLS files")
    if args.client_ca and not args.certificate:
        parser.error("--client-ca requires --certificate and --private-key")
    if args.bind != "127.0.0.1" and not args.certificate and not args.behind_proxy:
        parser.error("HTTPS is required outside localhost (or pass --behind-proxy behind TLS reverse proxy)")
    max_storage_bytes = max(16, args.max_storage_mb) * 1024 * 1024
    max_concurrent = max(2, min(64, args.max_concurrent))
    if os.name == "posix":
        os.umask(0o077)
    with closing(sqlite3.connect(args.database)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
    restrict_db_permissions(args.database)
    guard = DefenseGuard(allow_cidrs=args.allow_cidr, rate_limit_per_min=args.rate_limit)
    with BoundedThreadingHTTPServer((args.bind, args.port), Handler, max_concurrent=max_concurrent) as server:
        server.database = args.database
        server.bearer = ("Bearer " + token).encode()
        server.max_storage_bytes = max_storage_bytes
        server.guard = guard
        # RE-01: 仅当显式启用 --trust-proxy-ip 时才信任来自本机反代的来源 IP 头，避免未配置反代时被伪造
        server.trust_proxy_ip = bool(args.trust_proxy_ip)
        if args.certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(args.certificate, args.private_key)
            if args.client_ca:
                context.load_verify_locations(cafile=args.client_ca)
                context.verify_mode = ssl.CERT_REQUIRED
            server.socket = context.wrap_socket(server.socket, server_side=True)

        def _shutdown(_signum, _frame):
            threading.Thread(target=server.shutdown, daemon=True).start()

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _shutdown)
            except (ValueError, OSError):
                pass
        server.serve_forever()


if __name__ == "__main__":
    main()
