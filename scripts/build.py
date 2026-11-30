"""Build both actual adapters with repository-local caches and pinned dependency locks."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build(cargo=None, go=None):
    suffix = ".exe" if os.name == "nt" else ""
    local_cargo = ROOT / ".runtime/rust/bin" / ("cargo" + suffix)
    cargo = cargo or (
        str(local_cargo) if local_cargo.exists() else shutil.which("cargo")
    )
    sibling_go = (
        ROOT.parents[1]
        / "job-targeted-projects/seismic-event-pipeline/.runtime/go/bin/go.exe"
    )
    go = go or shutil.which("go") or (str(sibling_go) if sibling_go.exists() else None)
    if not cargo or not go:
        raise RuntimeError(
            "Rust >=1.87 and Go >=1.25 required; pass --cargo and --go for owned toolchains"
        )
    environment = os.environ.copy()
    environment.update(
        CARGO_HOME=str(ROOT / ".runtime/cargo-home"),
        CARGO_TARGET_DIR=str(ROOT / ".runtime/target"),
        CARGO_BUILD_JOBS="1",
        GOMODCACHE=str(ROOT / ".runtime/go-mod"),
        GOCACHE=str(ROOT / ".runtime/go-cache"),
        GOTOOLCHAIN="local",
        GOMAXPROCS="2",
    )
    environment["PATH"] = str(Path(cargo).parent) + os.pathsep + environment["PATH"]
    if os.name == "nt" and Path(cargo).resolve() == local_cargo.resolve():
        mingw = (
            ROOT.parents[1]
            / "job-targeted-projects/asset-streaming-runtime/.runtime/llvm-mingw-20261117-ucrt-x86_64/bin"
        )
        linker = os.environ.get("ENVELOPE_GNU_LINKER") or str(mingw / "gcc.exe")
        if not Path(linker).exists():
            raise RuntimeError(
                "Portable GNU Rust requires a linker; set ENVELOPE_GNU_LINKER"
            )
        environment["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"] = linker
        environment["CARGO_ENCODED_RUSTFLAGS"] = "-C\x1flink-self-contained=yes"
        environment["PATH"] = (
            str(Path(linker).parent) + os.pathsep + environment["PATH"]
        )
    destination = ROOT / ".runtime/bin"
    destination.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            cargo,
            "build",
            "--release",
            "--locked",
            "--manifest-path",
            str(ROOT / "adapters/rust/Cargo.toml"),
        ],
        env=environment,
        check=True,
        timeout=240,
    )
    shutil.copy2(
        ROOT / ".runtime/target/release" / ("envelope-rust" + suffix),
        destination / ("envelope-rust" + suffix),
    )
    subprocess.run(
        [
            go,
            "build",
            "-trimpath",
            "-mod=readonly",
            "-o",
            str(destination / ("envelope-go" + suffix)),
            ".",
        ],
        cwd=ROOT / "adapters/go",
        env=environment,
        check=True,
        timeout=180,
    )
    report = {
        "schema": 1,
        "cargo": subprocess.check_output(
            [cargo, "--version"], env=environment, text=True, timeout=10
        ).strip(),
        "rustc": subprocess.check_output(
            [str(Path(cargo).with_name("rustc" + suffix)), "--version"],
            env=environment,
            text=True,
            timeout=10,
        ).strip(),
        "go": subprocess.check_output(
            [go, "version"], env=environment, text=True, timeout=10
        ).strip(),
        "profile": "Rust release, Cargo --locked, Go -trimpath -mod=readonly; one Rust build job/two Go processors",
        "source_sha256": {
            p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted((ROOT / "adapters").rglob("*"))
            if p.is_file()
            and p.suffix in (".rs", ".go", ".toml", ".lock", ".mod", ".sum")
        },
        "binaries": {
            name: hashlib.sha256(
                (destination / ("envelope-" + name + suffix)).read_bytes()
            ).hexdigest()
            for name in ("rust", "go")
        },
    }
    (ROOT / ".runtime/build.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cargo")
    parser.add_argument("--go")
    args = parser.parse_args()
    build(args.cargo, args.go)
