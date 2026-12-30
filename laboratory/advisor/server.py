"""Loopback on Windows or one socket on the isolated Linux container. No request logging."""

import argparse
import json
import os
import re
import socketserver
import stat
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from cards import CARDS
from engine import Unavailable, verified_cpu
from pins import BASE, PIN, require
from policy import answer

HOST = "127.0.0.1:8846"
ORIGIN = "http://" + HOST
SOCKET = Path("/run/advisor/advisor.sock")
FILES = {
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/": ("index.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/reader.js": ("reader.js", "text/javascript"),
    "/casebook.js": ("casebook.js", "text/javascript"),
    "/case-demo.csv": ("examples/card.csv", "text/csv"),
    "/events-demo.csv": ("examples/events.csv", "text/csv"),
    "/example.json": ("examples/site.json", "application/json"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
)


def unique(pairs):
    data = {}
    for k, v in pairs:
        require(k not in data, "Duplicate field")
        data[k] = v
    return data


def parse(raw):
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique,
        parse_constant=lambda x: require(False, "Non-finite value"),
    )


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    timeout = 6

    def log_message(self, *args):
        pass

    def send_error(self, code, *args, **kwargs):
        self.respond(code, b"Request rejected", "text/plain")

    def respond(self, code, body, content):
        self.close_connection = True
        self.send_response_only(code)
        self.send_header("Content-Type", content + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def valid(self):
        return (
            self.request_version in ("HTTP/1.0", "HTTP/1.1")
            and self.headers.get_all("Host") == [HOST]
            and not any(
                k in self.headers for k in ("Transfer-Encoding", "Expect", "Content-Encoding", "Authorization")
            )
            and self.headers.get_all("Origin") in (None, [ORIGIN])
            and self.headers.get_all("Sec-Fetch-Site") in (None, ["same-origin"], ["none"])
        )

    def do_GET(self):
        if not self.valid() or "Content-Length" in self.headers:
            return self.send_error(403)
        if self.path == "/catalog":
            return self.respond(
                200,
                encode(
                    dict(
                        version=PIN["version"],
                        release=PIN["release"],
                        rules={k: dict(title=v.title, match=v.match) for k, v in CARDS.items()},
                    )
                ),
                "application/json",
            )
        if self.path not in FILES:
            return self.send_error(404)
        file, mime = FILES[self.path]
        self.respond(200, (BASE / file).read_bytes(), mime)

    def do_POST(self):
        if not self.valid() or self.headers.get_all("Origin") != [ORIGIN]:
            return self.send_error(403)
        if self.path != "/api/ask":
            return self.send_error(404)
        if self.headers.get_all("Content-Type") != ["application/json"]:
            return self.send_error(415)
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not re.fullmatch("[1-9][0-9]{0,3}", lengths[0]) or int(lengths[0]) > 4096:
            return self.send_error(413)
        try:
            body = self.rfile.read(int(lengths[0]))
            require(len(body) == int(lengths[0]), "Short read")
            result = answer(parse(body), self.server.classify)
        except (TypeError, ValueError, UnicodeError, RecursionError, KeyError):
            return self.send_error(400)
        except Unavailable:
            return self.send_error(503)
        self.respond(200, encode(result), "application/json")


class Bounded(socketserver.ThreadingMixIn):
    daemon_threads = False

    def __init__(self, address, classify):
        self.classify = classify
        self.slots = threading.BoundedSemaphore(6)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            return self.shutdown_request(request)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, *args):
        try:
            super().process_request_thread(*args)
        finally:
            self.slots.release()

    def handle_error(self, *args):
        pass


class Loopback(Bounded, socketserver.TCPServer):
    pass


def serve(classify):
    if os.name == "nt":
        with Loopback(("127.0.0.1", 8846), classify) as server:
            print("SOC Advisor", ORIGIN, flush=True)
            server.serve_forever()
        return

    class Local(Bounded, socketserver.UnixStreamServer):
        pass

    require(os.getuid() == 11010 and SOCKET.parent.resolve() == SOCKET.parent, "Unexpected account")
    os.umask(0o007)
    if os.path.lexists(SOCKET):
        st = SOCKET.lstat()
        require(stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid(), "Unexpected socket")
        SOCKET.unlink()
    with Local(str(SOCKET), classify) as server:
        SOCKET.chmod(0o660)
        print("SOC Advisor", SOCKET.name, flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    if os.name == "nt":
        parser.add_argument("--media", type=Path, required=True)
    args = parser.parse_args()
    with verified_cpu(getattr(args, "media", Path("/opt/model"))) as classify:
        try:
            serve(classify)
        except KeyboardInterrupt:
            pass
