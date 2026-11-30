import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from envelope.contract import canonical, specification
from envelope.engine import Cancelled, Engine
from envelope.source import receiver, sender


class NativeInteropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.engine = Engine(cls.temp.name)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def config(self, mode=3, aead=1, scenario="clean", position=255):
        return specification(
            {
                "request_key": "test",
                "title": "Native fixture test",
                "vector": f"m{mode}-a{aead}",
                "scenario": scenario,
                "position": position,
            }
        )

    def test_all_eight_vectors_both_directions_match_reference(self):
        for mode in range(4):
            for aead in (1, 3):
                with self.subTest(mode=mode, aead=aead):
                    result = self.engine.analyze(self.config(mode, aead))
                    for path in result["paths"]:
                        opened = result["calls"][path["receiver"] + "-open"]["response"]
                        self.assertEqual(len(opened["steps"]), 257)
                        self.assertEqual(opened["steps"][-1]["sequence_after"], 257)
                        self.assertEqual(len(opened["exports"]), 3)

    def test_corruption_order_replay_and_context_binding(self):
        for scenario in (
            "altered-tag",
            "altered-aad",
            "out-of-order",
            "same-context-replay",
            "wrong-info",
            "wrong-psk",
            "wrong-sender",
            "truncated-encapsulation",
        ):
            for aead in (1, 3):
                with self.subTest(scenario=scenario, aead=aead):
                    result = self.engine.analyze(
                        self.config(aead=aead, scenario=scenario)
                    )
                    for path in result["paths"]:
                        call = result["calls"][path["receiver"] + "-open"]
                        if scenario == "truncated-encapsulation":
                            self.assertEqual(call["exit_code"], 2)
                        else:
                            failures = [
                                s
                                for s in call["response"]["steps"]
                                if s["status"] == "authentication_failed"
                            ]
                            self.assertTrue(failures)
                            self.assertTrue(
                                all(
                                    s["data"] is None
                                    and s["sequence_before"] == s["sequence_after"]
                                    for s in failures
                                )
                            )

    def raw(self, name, raw):
        result = subprocess.run(
            [str(self.engine.binaries[name])], input=raw, capture_output=True, timeout=5
        )
        return result.returncode, json.loads(result.stdout)

    def test_strict_cross_language_serialization(self):
        _, vector = self.engine.catalog.get("m0-a1")
        valid = sender(vector)
        valid["messages"] = valid["messages"][:1]
        malformed = [
            b"{}",
            canonical(valid) + b"{}",
            canonical(valid).replace(b'"schema":1', b'"schema":1,"schema":1'),
        ]
        for field, value in (
            ("mode", None),
            ("mode", True),
            ("schema", 2),
            ("pk_r", valid["pk_r"] + "00"),
            ("info", "AA"),
            ("exports", [{"context": "", "length": 65}]),
            ("messages", [{"data": "00", "aad": "", "extra": 1}]),
            ("psk", "00" * 32),
        ):
            bad = copy.deepcopy(valid)
            bad[field] = value
            malformed.append(canonical(bad))
        for name in ("rust", "go"):
            for raw in malformed:
                with self.subTest(implementation=name, raw=raw[:60]):
                    code, response = self.raw(name, raw)
                    self.assertEqual(code, 2)
                    self.assertEqual(response["status"], "invalid_request")
                    self.assertNotIn("steps", response)

    def test_zero_length_export_and_fresh_context_replay_limit(self):
        _, vector = self.engine.catalog.get("m0-a3")
        request = sender(vector)
        request["messages"] = request["messages"][:2]
        request["exports"] = [{"context": "", "length": 0}]
        sealed = self.engine.invoke("rust", request)["response"]
        self.assertEqual(sealed["exports"], [""])
        opening, _ = receiver(vector, sealed, "clean", 0)
        opening["exports"] = [{"context": "", "length": 0}]
        for name in ("rust", "go"):
            first = self.engine.invoke(name, opening)["response"]
            second = self.engine.invoke(name, opening)["response"]
            self.assertEqual(first, second)
            self.assertEqual(
                [s["status"] for s in first["steps"]], ["opened", "opened"]
            )
            self.assertEqual(first["exports"], [""])

    def test_owned_adapter_exits_normally_without_parent_eof(self):
        _, vector = self.engine.catalog.get("m0-a1")
        raw = canonical(sender(vector))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "request.json"
            path.write_bytes(raw)
            for name in ("rust", "go"):
                with (Path(folder) / (name + ".json")).open("w+b") as output:
                    process = subprocess.Popen(
                        [
                            str(self.engine.binaries[name]),
                            "--request",
                            str(path),
                            "--owned",
                        ],
                        stdin=subprocess.PIPE,
                        stdout=output,
                        stderr=subprocess.PIPE,
                    )
                    try:
                        self.assertEqual(process.wait(timeout=5), 0)
                        self.assertFalse(process.stdin.closed)
                        output.seek(0)
                        self.assertEqual(json.load(output)["status"], "completed")
                    finally:
                        if process.poll() is None:
                            process.kill()
                        process.wait(timeout=3)
                        process.stdin.close()
                        process.stderr.close()

    def test_deadline_and_cancellation_reap_real_delayed_child(self):
        _, vector = self.engine.catalog.get("m0-a1")
        request = sender(vector)
        real_popen = subprocess.Popen
        children = []

        def delayed(*args, **kwargs):
            child = real_popen(
                [sys.executable, "-c", "import time; time.sleep(60)"], **kwargs
            )
            children.append(child)
            return child

        with patch("envelope.engine.subprocess.Popen", side_effect=delayed):
            with self.assertRaisesRegex(RuntimeError, "deadline"):
                self.engine.invoke("rust", request, deadline=0.05)
            with self.assertRaises(Cancelled):
                self.engine.invoke("go", request, cancelled=lambda: True)
        self.assertEqual(len(children), 2)
        self.assertTrue(
            all(child.poll() is not None and child.stdin.closed for child in children)
        )


if __name__ == "__main__":
    unittest.main()
