import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from envelope.contract import canonical
from envelope.controller import Controller
from envelope.engine import Engine
from envelope.http import Server
from envelope.store import Store


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.engine = Engine(root)
        self.store = Store(root / "studies.sqlite")
        self.server = Server(("127.0.0.1", 0), self.store, self.engine)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def call(self, method, path, body=None, headers=None):
        headers = dict(headers or {})
        if body is not None:
            body = body if isinstance(body, bytes) else canonical(body)
            headers.setdefault("Content-Type", "application/json")
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=8)
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        data = response.read()
        result = (response.status, dict(response.getheaders()), data)
        connection.close()
        return result

    def request(self):
        return {
            "request_key": "http-test",
            "title": "Actual HTTP",
            "vector": "m3-a3",
            "scenario": "altered-tag",
            "position": 3,
        }

    def test_actual_create_execute_download_and_head(self):
        controller = Controller(self.store, self.engine)
        controller.start()
        try:
            status, _, raw = self.call("POST", "/api/studies", self.request())
            self.assertEqual(status, 201)
            study = json.loads(raw)["id"]
            expiry = time.monotonic() + 15
            while time.monotonic() < expiry:
                _, _, raw = self.call("GET", "/api/studies/" + study)
                document = json.loads(raw)
                if document["state"] in ("completed", "failed"):
                    break
                time.sleep(0.05)
            self.assertEqual(document["state"], "completed", document.get("error"))
            self.assertEqual(self.call("POST", "/api/studies", self.request())[0], 200)
            status, headers, download = self.call(
                "GET", "/api/studies/" + study + "?download=1"
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(download), document)
            self.assertIn("attachment", headers["Content-Disposition"])
            status, head, raw = self.call("HEAD", "/api/studies/" + study)
            self.assertEqual(status, 200)
            self.assertEqual(raw, b"")
            self.assertEqual(int(head["Content-Length"]), len(download))
        finally:
            controller.close()

    def test_cross_origin_files_and_invalid_contracts(self):
        for path in (
            "/.git/config",
            "/run.py",
            "/../sources/manifest.json",
            "/api/studies?other=1",
        ):
            self.assertEqual(self.call("GET", path)[0], 404)
        self.assertEqual(
            self.call("GET", "/api/catalog", headers={"Host": "attacker.invalid"})[0],
            400,
        )
        self.assertEqual(
            self.call(
                "POST",
                "/api/studies",
                self.request(),
                {"Origin": "https://example.invalid"},
            )[0],
            400,
        )
        for raw in (b'{"a":1,"a":2}', b"[]", b'{"title":"\\ud800"}'):
            self.assertEqual(self.call("POST", "/api/studies", raw)[0], 400)
        bad = self.request()
        bad["title"] = "\ud800"
        self.assertEqual(
            self.call("POST", "/api/studies", json.dumps(bad).encode())[0], 400
        )

    def test_legacy_asset_rewrites_and_fonts(self):
        status, headers, raw = self.call("GET", "/legacy/")
        self.assertEqual(status, 200)
        self.assertIn(b"/legacy/style.css", raw)
        status, head, body = self.call("HEAD", "/legacy/")
        self.assertEqual(body, b"")
        self.assertEqual(head["Content-Length"], headers["Content-Length"])
        self.assertIn(b"/legacy/worker.js", self.call("GET", "/legacy/app.js")[2])
        self.assertEqual(self.call("GET", "/fonts/Alegreya.woff2")[0], 200)


if __name__ == "__main__":
    unittest.main()
