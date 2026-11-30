import copy
import importlib.util
import tempfile
import unittest

from envelope.contract import ROOT, canonical, sha
from envelope.engine import Engine

spec = importlib.util.spec_from_file_location(
    "independent_oracle", ROOT / "scripts/verify_study.py"
)
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)


class OracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        engine = Engine(cls.temp.name)
        cls.report = engine.analyze(
            {
                "request_key": "oracle",
                "title": "Independent verifier fixture",
                "vector": "m3-a1",
                "scenario": "altered-tag",
                "position": 3,
            }
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_complete_native_result_is_independently_verified(self):
        proof = oracle.verify(self.report)
        self.assertEqual(proof["ciphertext_values_checked"], 514)
        self.assertEqual(proof["receiver_attempts_checked"], 516)

    def test_semantic_mutations_are_rejected_even_after_rehashing_calls(self):
        for mutation in (
            "ciphertext",
            "failed-plaintext",
            "sequence",
            "missing-step",
            "request",
            "path",
            "reference",
            "source-inventory",
        ):
            bad = copy.deepcopy(self.report)
            if mutation == "ciphertext":
                bad["calls"]["rust-seal"]["response"]["steps"][0]["data"] = "00"
            elif mutation == "failed-plaintext":
                bad["calls"]["go-open"]["response"]["steps"][3]["data"] = "00"
            elif mutation == "sequence":
                bad["calls"]["go-open"]["response"]["steps"][3]["sequence_after"] += 1
            elif mutation == "missing-step":
                bad["calls"]["rust-open"]["response"]["steps"].pop()
            elif mutation == "request":
                bad["calls"]["go-open"]["request"]["info"] = "00"
            elif mutation == "path":
                bad["paths"][0]["attempts"][3]["source_sequence"] = 4
            elif mutation == "reference":
                bad["reference"]["base_nonce"] = "00" * 12
            else:
                bad["binding"]["sources"].pop("run.py")
                bad["method_identity"] = sha(canonical(bad["binding"]))
            for call in bad["calls"].values():
                call["request_sha256"] = sha(canonical(call["request"]))
                call["response_sha256"] = sha(canonical(call["response"]))
            with self.subTest(mutation=mutation), self.assertRaises(AssertionError):
                oracle.verify(bad)


if __name__ == "__main__":
    unittest.main()
