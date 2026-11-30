"""Execute actual adapters and separate process-loss/cancellation drills; retain native receipts."""

import argparse
import gzip
import json
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from envelope.controller import Controller, WorkspaceLock
from envelope.engine import Engine
from envelope.store import Store
from verify_study import verify


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n")


def config(key, vector="m3-a1", scenario="clean"):
    return {
        "request_key": key,
        "title": key,
        "vector": vector,
        "scenario": scenario,
        "position": 255,
    }


def receipt(output, name, document):
    proof = verify(document)
    raw = json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    (output / (name + ".json.gz")).write_bytes(gzip.compress(raw, mtime=0))
    write(output / (name + "-oracle.json"), proof)
    return proof


def wait_marker(marker, process):
    expiry = time.monotonic() + 40
    while not marker.exists():
        if process.poll() is not None:
            raise RuntimeError(
                f"Controlled worker exited before marker: {process.returncode}"
            )
        if time.monotonic() > expiry:
            raise RuntimeError("Controlled worker marker deadline")
        time.sleep(0.02)


def worker(workspace, log, marker=None):
    command = [
        sys.executable,
        "run.py",
        "--workspace",
        str(workspace),
        "--drain",
        "--owned",
    ]
    if marker:
        command += ["--pause-before-publish", str(marker)]
    return subprocess.Popen(
        command, cwd=ROOT, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT
    )


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait(timeout=5)
    process.stdin.close()


def execute(output):
    output.mkdir(parents=True, exist_ok=True)
    report = {
        "schema": 1,
        "at": datetime.now(timezone.utc).isoformat(),
        "platform": sys.platform,
        "python": sys.version,
        "studies": [],
        "recovery": [],
    }
    with tempfile.TemporaryDirectory(prefix="envelope-qualification-") as folder:
        workspace = Path(folder)
        engine = Engine(workspace)
        store = Store(workspace / "studies.sqlite")
        with WorkspaceLock(workspace):
            controller = Controller(store, engine)
            cases = [
                (f"vector-m{m}-a{a}", f"m{m}-a{a}", "clean")
                for m in range(4)
                for a in (1, 3)
            ]
            cases += [
                (scenario, "m3-a3", scenario)
                for scenario in (
                    "altered-tag",
                    "altered-aad",
                    "out-of-order",
                    "same-context-replay",
                    "wrong-info",
                    "wrong-psk",
                    "wrong-sender",
                    "truncated-encapsulation",
                )
            ]
            for name, vector, scenario in cases:
                study, _ = store.create(config(name, vector, scenario), engine.identity)
                assert controller.once()
                document = store.get(study)
                assert document["state"] == "completed", document["error"]
                report["studies"].append(
                    {
                        "name": name,
                        "study": study,
                        "oracle": receipt(output, name, document),
                    }
                )
                print(name, "passed", flush=True)
        study, _ = store.create(config("process-kill"), engine.identity)
        marker = workspace / "kill.marker"
        with (output / "kill-worker.log").open("wb") as log:
            process = worker(workspace, log, marker)
            try:
                wait_marker(marker, process)
                before = store.get(study)
                assert (
                    before["state"] == "running"
                    and before["report"] is None
                    and before["attempt"] == 1
                )
                process.kill()
                code = process.wait(timeout=5)
                report["recovery"].append(
                    {
                        "kind": "kill-before-commit",
                        "pid": process.pid,
                        "exit_code": code,
                        "before": {"state": "running", "attempt": 1, "report": None},
                    }
                )
            finally:
                stop(process)
        with (output / "restart-worker.log").open("wb") as log:
            process = worker(workspace, log)
            try:
                assert process.wait(timeout=40) == 0
            finally:
                stop(process)
        document = store.get(study)
        assert document["state"] == "completed" and document["attempt"] == 2
        report["recovery"][-1]["after"] = {
            "state": "completed",
            "attempt": 2,
            "report_sha256": document["report_sha256"],
            "oracle": receipt(output, "recovered", document),
        }
        for kind in ("cancel-before-commit", "owner-eof"):
            study, _ = store.create(config(kind), engine.identity)
            marker = workspace / (kind + ".marker")
            with (output / (kind + ".log")).open("wb") as log:
                process = worker(workspace, log, marker)
                try:
                    wait_marker(marker, process)
                    before = store.get(study)
                    assert before["report"] is None and before["state"] == "running"
                    if kind == "owner-eof":
                        started = time.monotonic()
                        process.stdin.close()
                        assert process.wait(timeout=5) == 71
                        elapsed = time.monotonic() - started
                        store.cancel(study)
                        with WorkspaceLock(workspace):
                            store.recover(engine.identity)
                    else:
                        store.cancel(study)
                        assert process.wait(timeout=5) == 0
                        elapsed = None
                    final = store.get(study)
                    assert final["state"] == "cancelled" and final["report"] is None
                    report["recovery"].append(
                        {
                            "kind": kind,
                            "pid": process.pid,
                            "exit_code": process.returncode,
                            "observed_exit_seconds": elapsed,
                            "state": final["state"],
                            "report": None,
                            "events": final["events"],
                        }
                    )
                finally:
                    stop(process)
        report["method_identity"] = engine.identity
        report["build"] = engine.build
    report["scope"] = (
        "Actual local Rust/Go executables, 16 complete native studies plus one recovered study, and three separately authored process/cancellation drills. No browser, live key or production service execution."
    )
    write(output / "qualification.json", report)
    print(
        json.dumps(
            {
                "status": "passed",
                "complete_studies": 17,
                "recovery_scenarios": 3,
                "method_identity": engine.identity,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "evidence/qualification")
    execute(parser.parse_args().output)
