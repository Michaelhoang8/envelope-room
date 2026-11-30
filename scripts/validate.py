"""Retain actual test output and the source inventory to which those checks apply."""

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    output = ROOT / "evidence/tests"
    output.mkdir(parents=True, exist_ok=True)
    steps = [
        (
            "python",
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
            ROOT,
        ),
        ("legacy-node", ["node", "--test", "tests/core.test.js"], ROOT / "legacy"),
        (
            "legacy-http",
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
            ROOT / "legacy",
        ),
        ("ui-syntax", ["node", "--check", "web/app.js"], ROOT),
        (
            "browser-script-syntax",
            [sys.executable, "-m", "py_compile", "scripts/verify_browser.py"],
            ROOT,
        ),
    ]
    inventory = {
        path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for folder in ("envelope", "adapters", "tests", "scripts", "web", "legacy")
        for path in sorted((ROOT / folder).rglob("*"))
        if path.is_file()
        and path.suffix
        in (
            ".py",
            ".rs",
            ".go",
            ".mod",
            ".sum",
            ".toml",
            ".lock",
            ".js",
            ".css",
            ".html",
        )
    }
    results = []
    for name, command, cwd in steps:
        started = datetime.now(timezone.utc).isoformat()
        result = subprocess.run(
            command,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=180,
        )
        log = output / (name + ".log")
        log.write_bytes(result.stdout.replace(b"\r\n", b"\n"))
        results.append(
            {
                "name": name,
                "command": command,
                "cwd": cwd.relative_to(ROOT).as_posix(),
                "started": started,
                "exit_code": result.returncode,
                "log": log.relative_to(ROOT).as_posix(),
                "sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
            }
        )
        print(name, result.returncode, flush=True)
        if result.returncode:
            print(result.stdout.decode("utf-8", "replace"))
            raise SystemExit(result.returncode)
    report = {
        "schema": 1,
        "at": datetime.now(timezone.utc).isoformat(),
        "platform": sys.platform,
        "python": sys.version,
        "scope": "Actual host tests, legacy tests and syntax checks. Browser execution is separate and is not claimed by this report.",
        "source_sha256": inventory,
        "checks": results,
    }
    (output / "result.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


if __name__ == "__main__":
    main()
