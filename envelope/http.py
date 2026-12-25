"""Bounded loopback HTTP surface: closed fixture inputs, immutable study downloads."""

import json
import mimetypes
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .contract import Conflict, Rejected, ROOT, SCENARIOS, canonical, decode


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, store, engine):
        self.store, self.engine = store, engine
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "EnvelopeRoom/1"

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_):
        pass

    def send(
        self, status, payload, mime="application/json; charset=utf-8", download=None
    ):
        raw = payload if isinstance(payload, bytes) else canonical(payload)
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        )
        self.send_header("Connection", "close")
        if download:
            self.send_header(
                "Content-Disposition", f'attachment; filename="{download}"'
            )
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(raw)

    def allowed_origin(self):
        hosts = {
            f"127.0.0.1:{self.server.server_port}",
            f"localhost:{self.server.server_port}",
        }
        if (
            len(self.headers.get_all("Host", [])) != 1
            or self.headers.get("Host") not in hosts
        ):
            raise Rejected("Invalid local Host")
        origins = self.headers.get_all("Origin", [])
        if origins and (
            len(origins) != 1 or origins[0] not in {"http://" + host for host in hosts}
        ):
            raise Rejected("Cross-origin request rejected")

    def body(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or re.fullmatch(r"[0-9]{1,4}", lengths[0]) is None
            or self.headers.get("Transfer-Encoding")
        ):
            raise Rejected("One bounded Content-Length required")
        length = int(lengths[0])
        if length > 4096 or self.headers.get_content_type() != "application/json":
            raise Rejected("Expected JSON body at most 4096 bytes")
        remaining, chunks, expiry = length, [], time.monotonic() + 2
        while remaining:
            budget = expiry - time.monotonic()
            if budget <= 0:
                raise TimeoutError("Request body deadline")
            self.connection.settimeout(budget)
            chunk = self.rfile.read1(remaining)
            if not chunk:
                raise Rejected("Incomplete request body")
            chunks.append(chunk)
            remaining -= len(chunk)
        self.connection.settimeout(5)
        return decode(b"".join(chunks))

    def dispatch(self):
        self.allowed_origin()
        target = urlsplit(self.path)
        if target.scheme or target.netloc or target.fragment:
            raise Rejected("Invalid request target")
        path, query = target.path, target.query
        if self.command in ("GET", "HEAD"):
            if path == "/api/catalog" and not query:
                return self.send(
                    200,
                    {
                        "schema": 1,
                        "method_identity": self.server.engine.identity,
                        "vectors": self.server.engine.catalog.summary(),
                        "scenarios": SCENARIOS,
                        "source": self.server.engine.catalog.manifest,
                    },
                )
            if path == "/api/studies" and not query:
                return self.send(200, self.server.store.history())
            match = re.fullmatch(r"/api/studies/([0-9a-f]{32})", path)
            if match and query in ("", "download=1"):
                return self.send(
                    200,
                    self.server.store.get(match[1]),
                    download=f"envelope-room-{match[1]}.json" if query else None,
                )
            static = {
                "/": ROOT / "web/index.html",
                "/app.js": ROOT / "web/app.js",
                "/style.css": ROOT / "web/style.css",
                "/fonts/Fell.woff2": ROOT / "web/fonts/Fell.woff2",
                "/fonts/Alegreya.woff2": ROOT / "web/fonts/Alegreya.woff2",
                "/fonts/AlegreyaBold.woff2": ROOT / "web/fonts/AlegreyaBold.woff2",
                "/legacy/": ROOT / "legacy/index.html",
            }
            for name in ("app.js", "core.js", "worker.js", "style.css"):
                static["/legacy/" + name] = ROOT / "legacy" / name
            if path in static and not query:
                file = static[path]
                raw = file.read_bytes()
                if path == "/legacy/":
                    raw = raw.replace(b'"/style.css"', b'"/legacy/style.css"').replace(
                        b'"/app.js"', b'"/legacy/app.js"'
                    )
                if path == "/legacy/app.js":
                    raw = raw.replace(b'"/worker.js"', b'"/legacy/worker.js"').replace(
                        b"'/worker.js'", b"'/legacy/worker.js'"
                    )
                return self.send(
                    200,
                    raw,
                    mimetypes.guess_type(file.name)[0] or "application/octet-stream",
                )
        elif self.command == "POST":
            if path == "/api/studies" and not query:
                self.server.engine.assert_current()
                study, fresh = self.server.store.create(
                    self.body(), self.server.engine.identity
                )
                return self.send(201 if fresh else 200, {"id": study, "created": fresh})
            match = re.fullmatch(r"/api/studies/([0-9a-f]{32})/cancel", path)
            if match and not query:
                if self.body() != {}:
                    raise Rejected("Cancellation body must be an empty object")
                self.server.store.cancel(match[1])
                return self.send(200, {"status": "cancellation requested"})
        self.send(404, {"error": "Unknown resource"})

    def handle_request(self):
        try:
            self.dispatch()
        except Conflict as error:
            self.send(409, {"error": str(error)})
        except Rejected as error:
            self.send(400, {"error": str(error)})
        except (TimeoutError, socket.timeout):
            self.send(408, {"error": "Request deadline exceeded"})
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            self.send(
                503,
                {"error": "Local request failed; no partial study result published"},
            )

    do_GET = do_HEAD = do_POST = handle_request
