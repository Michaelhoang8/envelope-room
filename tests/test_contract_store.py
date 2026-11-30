import concurrent.futures
import copy
import tempfile
import threading
import unittest
from pathlib import Path

from envelope.contract import Conflict, Rejected, decode, specification
from envelope.source import Catalog
from envelope.store import Store


def request(key="fixture", **changes):
    return dict(
        request_key=key,
        title="Interop review",
        vector="m3-a1",
        scenario="altered-tag",
        position=3,
        **changes,
    )


class ContractTests(unittest.TestCase):
    def test_rejects_ambiguous_json_and_nested_shapes(self):
        for raw in (b'{"mode":0,"mode":1}', b"{}{}", b"NaN", b'"\xff"'):
            with self.subTest(raw=raw), self.assertRaises(Rejected):
                decode(raw)
        for field, value in (
            ("position", True),
            ("position", 256),
            ("scenario", []),
            ("vector", {}),
            ("title", "\ud800"),
            ("title", "bad\x7f"),
            ("request_key", "key\n"),
        ):
            bad = request()
            bad[field] = value
            with (
                self.subTest(field=field, value=repr(value)),
                self.assertRaises(Rejected),
            ):
                specification(bad)

    def test_context_modes_are_explicit(self):
        for mode, scenario in (
            (0, "wrong-psk"),
            (2, "wrong-psk"),
            (0, "wrong-sender"),
            (1, "wrong-sender"),
        ):
            bad = request()
            bad.update(vector=f"m{mode}-a1", scenario=scenario)
            with self.assertRaises(Rejected):
                specification(bad)

    def test_catalog_owns_the_accepted_original_bytes(self):
        source = Catalog()
        _, first = source.get("m0-a1")
        first["info"] = "00"
        self.assertNotEqual(source.get("m0-a1")[1]["info"], "00")
        self.assertEqual(len(source.summary()), 8)
        with tempfile.TemporaryDirectory() as folder:
            import shutil
            from envelope.contract import ROOT

            target = Path(folder)
            for name in ("manifest.json", "test-vectors.json.gz"):
                shutil.copyfile(ROOT / "sources" / name, target / name)
            p = target / "test-vectors.json.gz"
            p.write_bytes(p.read_bytes()[:-1] + b"x")
            with self.assertRaises(ValueError):
                Catalog(target)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "studies.sqlite")

    def tearDown(self):
        self.temp.cleanup()

    def claimed(self):
        study, _ = self.store.create(request(), "method")
        return self.store.claim("method")

    @staticmethod
    def report(config):
        return {
            "schema": 1,
            "method_identity": "method",
            "specification": config,
            "result": "fixture",
        }

    def test_concurrent_request_retries_share_one_receipt(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(lambda _: self.store.create(request(), "method"), range(20))
            )
        self.assertEqual(len({r[0] for r in results}), 1)
        self.assertEqual(sum(r[1] for r in results), 1)
        self.assertEqual(len(self.store.get(results[0][0])["events"]), 1)
        changed = request()
        changed["position"] = 4
        with self.assertRaises(Conflict):
            self.store.create(changed, "method")
        with self.assertRaises(Conflict):
            self.store.create(request(), "new-method")

    def test_publication_rejects_a_different_frozen_specification(self):
        study, attempt, config = self.claimed()
        bad = self.report(config)
        bad["specification"] = dict(config, vector="m0-a3")
        with self.assertRaises(Rejected):
            self.store.finish(study, attempt, "method", report=bad)
        self.assertEqual(self.store.get(study)["state"], "running")
        self.assertIsNone(self.store.get(study)["report"])
        self.store.finish(study, attempt, "method", report=self.report(config))

    def test_cancel_publish_race_has_one_terminal_outcome(self):
        study, attempt, config = self.claimed()
        barrier = threading.Barrier(2)

        def cancel():
            barrier.wait()
            try:
                self.store.cancel(study)
                return "requested"
            except Conflict:
                return "already completed"

        def publish():
            barrier.wait()
            return self.store.finish(
                study, attempt, "method", report=self.report(config)
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            c = pool.submit(cancel)
            p = pool.submit(publish)
            cancelled, terminal = c.result(), p.result()
        result = self.store.get(study)
        self.assertIn(terminal, ("completed", "cancelled"))
        self.assertEqual(result["report"] is not None, terminal == "completed")
        self.assertEqual(cancelled == "requested", terminal == "cancelled")
        self.assertEqual(
            sum(e["kind"] in ("completed", "cancelled") for e in result["events"]), 1
        )

    def test_restart_fences_attempts_and_preserves_cancel(self):
        study, old, config = self.claimed()
        self.store.recover("method")
        _, new, _ = self.store.claim("method")
        with self.assertRaises(Conflict):
            self.store.finish(study, old, "method", report=self.report(config))
        self.store.cancel(study)
        self.store.recover("method")
        self.assertEqual(self.store.get(study)["state"], "cancelled")
        self.assertIsNone(self.store.claim("method"))

    def test_method_change_fails_closed_and_events_are_immutable(self):
        study, _, _ = self.claimed()
        self.store.recover("different-method")
        self.assertEqual(self.store.get(study)["state"], "failed")
        import sqlite3

        with self.store.connection() as db:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM events")

    def test_terminal_result_and_retry_are_immutable(self):
        study, attempt, config = self.claimed()
        self.store.finish(study, attempt, "method", report=self.report(config))
        prior = self.store.get(study)
        self.assertEqual(self.store.create(request(), "method"), (study, False))
        with self.assertRaises(Conflict):
            self.store.cancel(study)
        with self.assertRaises(Conflict):
            self.store.finish(study, attempt, "method", report=self.report(config))
        self.assertEqual(self.store.get(study), prior)


if __name__ == "__main__":
    unittest.main()
