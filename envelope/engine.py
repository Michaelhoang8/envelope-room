"""Run actual owned Rust/Go processes and publish only complete source-bound results."""

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from .contract import ROOT, canonical, decode, sha
from .source import Catalog, clamped, receiver, sender


class Cancelled(RuntimeError):
    pass


def inventory():
    files = [
        p
        for folder in ("envelope", "adapters")
        for p in (ROOT / folder).rglob("*")
        if p.is_file()
        and p.suffix in (".py", ".rs", ".go", ".toml", ".lock", ".mod", ".sum")
    ]
    files.append(ROOT / "run.py")
    return {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in sorted(files)}


class Engine:
    def __init__(self, workspace):
        self.workspace = Path(workspace)
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.catalog = Catalog()
        self.build = json.loads((ROOT / ".runtime/build.json").read_bytes())
        self.sources = inventory()
        for name, expected in self.build["source_sha256"].items():
            if self.sources.get(name) != expected:
                raise RuntimeError("Adapter source changed; rebuild")
        self.binaries = {
            name: ROOT
            / ".runtime/bin"
            / ("envelope-" + name + (".exe" if os.name == "nt" else ""))
            for name in ("rust", "go")
        }
        self.binding = {
            "sources": self.sources,
            "build": self.build,
            "source_identity": self.catalog.identity,
        }
        self.identity = sha(canonical(self.binding))
        self.assert_current()

    def assert_current(self):
        if inventory() != self.sources:
            raise RuntimeError("Method source changed during service lifetime")
        for name, path in self.binaries.items():
            if sha(path.read_bytes()) != self.build["binaries"][name]:
                raise RuntimeError("Adapter binary changed; rebuild and restart")

    def invoke(self, implementation, request, cancelled=lambda: False, deadline=10):
        self.assert_current()
        encoded = canonical(request)
        if len(encoded) > 1_048_576:
            raise ValueError("Adapter request exceeds one MiB")
        with tempfile.TemporaryDirectory(
            prefix="adapter-", dir=self.workspace
        ) as folder:
            folder = Path(folder)
            request_file = folder / "request.json"
            request_file.write_bytes(encoded)
            output, error = folder / "response.json", folder / "stderr"
            with output.open("wb") as stdout, error.open("wb") as stderr:
                started = time.perf_counter()
                child = subprocess.Popen(
                    [
                        str(self.binaries[implementation]),
                        "--request",
                        str(request_file),
                        "--owned",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=stdout,
                    stderr=stderr,
                )
                try:
                    expiry = time.monotonic() + deadline
                    while child.poll() is None:
                        if cancelled():
                            raise Cancelled("Study cancellation requested")
                        if time.monotonic() >= expiry:
                            raise RuntimeError("Adapter execution deadline exceeded")
                        if (
                            output.stat().st_size > 2_097_152
                            or error.stat().st_size > 16_384
                        ):
                            raise RuntimeError("Adapter output bound exceeded")
                        time.sleep(0.01)
                    if child.returncode not in (0, 2):
                        raise RuntimeError(
                            f"Adapter process failed with code {child.returncode}"
                        )
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=3)
                    child.stdin.close()
            if output.stat().st_size > 2_097_152 or error.stat().st_size > 16_384:
                raise RuntimeError("Adapter output bound exceeded")
            response = decode(output.read_bytes())
            if not isinstance(response, dict) or response.get("schema") != 1:
                raise RuntimeError("Invalid adapter response")
            if (child.returncode == 2) != (response.get("status") == "invalid_request"):
                raise RuntimeError("Adapter status/exit contract mismatch")
            return {
                "implementation": implementation,
                "request_sha256": sha(encoded),
                "request": request,
                "response": response,
                "response_sha256": sha(canonical(response)),
                "exit_code": child.returncode,
                "elapsed_seconds": time.perf_counter() - started,
            }

    def analyze(self, specification, cancelled=lambda: False):
        start = time.perf_counter()
        index, vector = self.catalog.get(specification["vector"])
        request = sender(vector)
        calls, paths = {}, []
        for implementation in ("rust", "go"):
            if cancelled():
                raise Cancelled("Study cancelled between adapter calls")
            call = self.invoke(implementation, request, cancelled)
            output = call["response"]
            if output.get("status") != "completed" or output["enc"] != vector["enc"]:
                raise RuntimeError("Sender differs from pinned encapsulation")
            if [s["data"] for s in output["steps"]] != [
                m["ct"] for m in vector["encryptions"]
            ]:
                raise RuntimeError("Sender ciphertext differs from pinned vector")
            if output["exports"] != [e["exported_value"] for e in vector["exports"]]:
                raise RuntimeError("Sender exporter differs from pinned vector")
            calls[implementation + "-seal"] = call
        for sending, receiving in (("rust", "go"), ("go", "rust")):
            request, attempts = receiver(
                vector,
                calls[sending + "-seal"]["response"],
                specification["scenario"],
                specification["position"],
            )
            call = self.invoke(receiving, request, cancelled)
            calls[receiving + "-open"] = call
            response = call["response"]
            if specification["scenario"] == "truncated-encapsulation":
                if call["exit_code"] != 2:
                    raise RuntimeError(
                        "Truncated encapsulation was not rejected at the boundary"
                    )
            else:
                if response.get("status") != "completed" or len(
                    response["steps"]
                ) != len(attempts):
                    raise RuntimeError(
                        "Receiver did not complete the bounded attempt trace"
                    )
                sequence = 0
                wrong_context = specification["scenario"] in (
                    "wrong-info",
                    "wrong-psk",
                    "wrong-sender",
                )
                for i, (attempt, step) in enumerate(
                    zip(attempts, response["steps"], strict=True)
                ):
                    accepted = (
                        not wrong_context
                        and attempt["source_sequence"] == sequence
                        and attempt["mutation"] not in ("altered-tag", "altered-aad")
                    )
                    expected = (
                        vector["encryptions"][sequence]["pt"] if accepted else None
                    )
                    after = sequence + int(accepted)
                    if (
                        step["position"],
                        step["sequence_before"],
                        step["sequence_after"],
                        step["status"],
                        step["data"],
                    ) != (
                        i,
                        sequence,
                        after,
                        "opened" if accepted else "authentication_failed",
                        expected,
                    ):
                        raise RuntimeError(
                            "Receiver outcome/sequence differs from exercise contract"
                        )
                    sequence = after
                if request["exports"] and response["exports"] != [
                    e["exported_value"] for e in vector["exports"]
                ]:
                    raise RuntimeError("Receiver exporter differs from pinned vector")
                serialized = response["recipient_private_serialized"]
                if serialized != (
                    clamped(vector["skRm"]) if receiving == "rust" else vector["skRm"]
                ):
                    raise RuntimeError("Unexpected serialized private-key convention")
                if response["recipient_public"] != vector["pkRm"]:
                    raise RuntimeError(
                        "Recipient public key differs from pinned vector"
                    )
            paths.append(
                {"sender": sending, "receiver": receiving, "attempts": attempts}
            )
        if cancelled():
            raise Cancelled("Study cancelled before result assembly")
        self.assert_current()
        return {
            "schema": 1,
            "method_identity": self.identity,
            "binding": self.binding,
            "specification": specification,
            "source_vector_index": index,
            "calls": calls,
            "paths": paths,
            "reference": {
                "enc": vector["enc"],
                "private_original": vector["skRm"],
                "private_clamped": clamped(vector["skRm"]),
                "base_nonce": vector["base_nonce"],
            },
            "elapsed_seconds": time.perf_counter() - start,
            "limits": [
                "Public deterministic test keys only; not a production encryption service",
                "Sequence counters shown are wrapper-observed successful operations; subsequent ciphertext acceptance checks library advancement",
                "Same-context rejection does not establish replay protection after fresh context setup",
                "Selected eight vectors do not establish complete RFC or side-channel conformance",
            ],
        }
