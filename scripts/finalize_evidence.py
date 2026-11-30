"""Check retained native receipts, exact asset hashes and local documentation links."""

import gzip
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from verify_study import verify

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "evidence/inventory.json"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def main():
    checks = []
    qualification = read(ROOT / "evidence/qualification/qualification.json")
    assert len(qualification["studies"]) == 16
    assert {row["kind"] for row in qualification["recovery"]} == {
        "kill-before-commit",
        "cancel-before-commit",
        "owner-eof",
    }
    expected = {row["name"] for row in qualification["studies"]} | {"recovered"}
    receipts = list((ROOT / "evidence/qualification").glob("*.json.gz"))
    assert {path.name.removesuffix(".json.gz") for path in receipts} == expected
    for path in receipts:
        proof = verify(json.loads(gzip.decompress(path.read_bytes())))
        assert proof == read(
            path.with_name(path.name.removesuffix(".json.gz") + "-oracle.json")
        )
        assert proof["method_identity"] == qualification["method_identity"]
        checks.append(path.relative_to(ROOT).as_posix())
    browser = ROOT / "evidence/browser-study.json"
    if browser.exists():
        verify(read(browser))
        checks.append(browser.relative_to(ROOT).as_posix())
    captures = read(ROOT / "docs/screenshots/manifest.json")
    assert len(captures["captures"]) == 10
    assert (
        digest((ROOT / captures["desktop_css_archive"]).read_bytes())
        == captures["desktop_css_sha256"]
    )
    for name, expected_hash in captures["current_ui_sha256"].items():
        assert digest((ROOT / name).read_bytes()) == expected_hash, name
    for capture in captures["captures"]:
        raw = (ROOT / capture["file"]).read_bytes()
        assert len(raw) == capture["bytes"] and digest(raw) == capture["sha256"]
        assert capture["file"] in (ROOT / "README.md").read_text(encoding="utf-8")
    fonts = read(ROOT / "web/fonts/manifest.json")
    for item in fonts["files"]:
        raw = (ROOT / "web/fonts" / item["file"]).read_bytes()
        assert len(raw) == item["bytes"] and digest(raw) == item["sha256"]
    tests = read(ROOT / "evidence/tests/result.json")
    for name, expected_hash in tests["source_sha256"].items():
        assert digest((ROOT / name).read_bytes()) == expected_hash, name
    for row in tests["checks"]:
        assert (
            row["exit_code"] == 0
            and digest((ROOT / row["log"]).read_bytes()) == row["sha256"]
        )
    links = 0
    for page in [ROOT / "README.md", *(ROOT / "docs").glob("*.md")]:
        text = page.read_text(encoding="utf-8")
        assert "\ufffd" not in text and "\u00c2\u00b7" not in text, page
        for target in re.findall(r"!?\[[^\]]*\]\(([^)]+)\)", text):
            if target.startswith(("https://", "http://", "#")):
                continue
            target = unquote(target.split("#", 1)[0].strip("<>"))
            assert (page.parent / target).exists(), (page, target)
            links += 1
    inventory = {}
    for folder in (
        "adapters",
        "envelope",
        "scripts",
        "tests",
        "docs",
        "evidence",
        "sources",
        "web",
        "legacy",
        ".github",
    ):
        for path in sorted((ROOT / folder).rglob("*")):
            if (
                path.is_file()
                and path != OUTPUT
                and "__pycache__" not in path.parts
                and "node_modules" not in path.parts
            ):
                raw = path.read_bytes()
                inventory[path.relative_to(ROOT).as_posix()] = {
                    "bytes": len(raw),
                    "sha256": digest(raw),
                }
    for name in (
        "README.md",
        "LICENSE",
        ".gitattributes",
        ".gitignore",
        "run.py",
        "package.json",
    ):
        raw = (ROOT / name).read_bytes()
        inventory[name] = {"bytes": len(raw), "sha256": digest(raw)}
    result = {
        "schema": 1,
        "at": datetime.now(timezone.utc).isoformat(),
        "passed": True,
        "method_identity": qualification["method_identity"],
        "verified_native_receipts": checks,
        "local_markdown_links_checked": links,
        "scope": "Current retained receipts, validation-source hashes, local font bytes, links and file inventory. Browser/hosted execution is claimed only by its separately retained records.",
        "files": inventory,
    }
    OUTPUT.write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        json.dumps(
            {
                "passed": True,
                "receipts": len(checks),
                "files": len(inventory),
                "links": links,
            }
        )
    )


if __name__ == "__main__":
    main()
