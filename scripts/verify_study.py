"""Independent RFC-vector receipt verifier. Imports no application or HPKE code."""

import argparse
import gzip
import hashlib
import json
import math
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA = "61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6"


def packed(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def strict(raw):
    def pairs(items):
        result = {}
        for name, value in items:
            if name in result:
                raise ValueError("duplicate JSON field")
            result[name] = value
        return result

    return json.loads(
        raw,
        object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")),
    )


def fields(value, names):
    assert isinstance(value, dict) and set(value) == set(names.split()), (
        "exact field inventory"
    )


def verify(document):
    assert isinstance(document, dict), "document"
    report = document.get("report", document)
    fields(
        report,
        "schema method_identity binding specification source_vector_index calls paths reference elapsed_seconds limits",
    )
    assert type(report["schema"]) is int and report["schema"] == 1
    config = report["specification"]
    fields(config, "request_key title vector scenario position")
    assert isinstance(config["title"], str) and 1 <= len(config["title"]) <= 80
    config["title"].encode("utf-8")
    assert not any(ord(c) < 32 or ord(c) == 127 for c in config["title"])
    assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", config["request_key"])
    assert re.fullmatch(r"m[0-3]-a[13]", config["vector"])
    assert type(config["position"]) is int and 0 <= config["position"] <= 255
    assert config["scenario"] in {
        "clean",
        "altered-tag",
        "altered-aad",
        "out-of-order",
        "same-context-replay",
        "wrong-info",
        "wrong-psk",
        "wrong-sender",
        "truncated-encapsulation",
    }
    binding = report["binding"]
    fields(binding, "sources build source_identity")
    assert digest(packed(binding)) == report["method_identity"], "method identity"
    files = [ROOT / "run.py"]
    files += [
        p
        for directory in ("adapters", "envelope")
        for p in (ROOT / directory).rglob("*")
        if p.is_file()
        and p.suffix in (".rs", ".go", ".py", ".lock", ".toml", ".mod", ".sum")
    ]
    current = {p.relative_to(ROOT).as_posix(): digest(p.read_bytes()) for p in files}
    assert binding["sources"] == current, "complete current method inventory"
    build = binding["build"]
    fields(build, "schema cargo rustc go profile source_sha256 binaries")
    assert build["source_sha256"] == {
        k: v for k, v in current.items() if k.startswith("adapters/")
    }
    assert set(build["binaries"]) == {"rust", "go"}
    assert all(
        re.fullmatch(r"[0-9a-f]{64}", value) for value in build["binaries"].values()
    )
    assert (
        type(report["elapsed_seconds"]) in (int, float)
        and math.isfinite(report["elapsed_seconds"])
        and report["elapsed_seconds"] > 0
    )
    manifest_raw = (ROOT / "sources/manifest.json").read_bytes()
    assert digest(manifest_raw) == binding["source_identity"]
    manifest = strict(manifest_raw)
    archive = (ROOT / "sources/test-vectors.json.gz").read_bytes()
    assert digest(archive) == manifest["gzip_sha256"]
    original = gzip.decompress(archive)
    assert digest(original) == SOURCE_SHA == manifest["original_sha256"]
    vectors = strict(original)
    assert len(vectors) == 128
    index = report["source_vector_index"]
    assert type(index) is int and index in manifest["selected_indices"]
    vector = vectors[index]
    mode, aead = int(config["vector"][1]), int(config["vector"][4])
    assert (vector["kem_id"], vector["kdf_id"], vector["mode"], vector["aead_id"]) == (
        32,
        1,
        mode,
        aead,
    )
    assert len(vector["encryptions"]) == 257 and len(vector["exports"]) == 3
    assert config["scenario"] != "wrong-psk" or mode % 2 == 1
    assert config["scenario"] != "wrong-sender" or mode >= 2
    clamped = bytearray.fromhex(vector["skRm"])
    clamped[0] &= 248
    clamped[31] = (clamped[31] & 127) | 64
    assert report["reference"] == {
        "enc": vector["enc"],
        "private_original": vector["skRm"],
        "private_clamped": clamped.hex(),
        "base_nonce": vector["base_nonce"],
    }
    for sequence, item in enumerate(vector["encryptions"]):
        nonce = (int(vector["base_nonce"], 16) ^ sequence).to_bytes(12, "big").hex()
        assert item["nonce"] == nonce, "reference nonce/index contract"

    request = {
        "schema": 1,
        "operation": "seal",
        "mode": mode,
        "aead": aead,
        "info": vector["info"],
        "pk_r": vector["pkRm"],
        "sk_r": "",
        "ikm_e": vector["ikmE"],
        "enc": "",
        "sk_s": vector.get("skSm", ""),
        "pk_s": "",
        "psk": vector.get("psk", ""),
        "psk_id": vector.get("psk_id", ""),
        "messages": [
            {"data": entry["pt"], "aad": entry["aad"]}
            for entry in vector["encryptions"]
        ],
        "exports": [
            {"context": entry["exporter_context"], "length": entry["L"]}
            for entry in vector["exports"]
        ],
    }
    fields(report["calls"], "rust-seal go-seal rust-open go-open")
    implementations = {"rust": "rust-hpke/0.15.2", "go": "circl/1.6.5"}

    def check_call(name, wanted_request, wanted_response=None):
        call = report["calls"][name]
        fields(
            call,
            "implementation request_sha256 request response response_sha256 exit_code elapsed_seconds",
        )
        assert call["implementation"] == name.split("-")[0]
        assert call["request"] == wanted_request, name + " exact fixture request"
        assert call["request_sha256"] == digest(packed(wanted_request))
        assert call["response_sha256"] == digest(packed(call["response"]))
        assert (
            type(call["elapsed_seconds"]) in (int, float)
            and math.isfinite(call["elapsed_seconds"])
            and call["elapsed_seconds"] > 0
        )
        if wanted_response is not None:
            assert call["exit_code"] == 0 and call["response"] == wanted_response, (
                name + " complete response"
            )
        else:
            assert call["exit_code"] == 2
            fields(call["response"], "schema status error")
            assert (
                call["response"]["schema"] == 1
                and call["response"]["status"] == "invalid_request"
            )
            assert (
                isinstance(call["response"]["error"], str)
                and 1 <= len(call["response"]["error"]) <= 256
            )

    expected_exports = [entry["exported_value"] for entry in vector["exports"]]
    for implementation in ("rust", "go"):
        output = {
            "schema": 1,
            "implementation": implementations[implementation],
            "status": "completed",
            "enc": vector["enc"],
            "recipient_public": vector["pkRm"],
            "recipient_private_serialized": "",
            "exports": expected_exports,
            "steps": [
                {
                    "position": i,
                    "sequence_before": i,
                    "sequence_after": i + 1,
                    "status": "sealed",
                    "data": entry["ct"],
                }
                for i, entry in enumerate(vector["encryptions"])
            ],
        }
        check_call(implementation + "-seal", request, output)

    scenario, point = config["scenario"], config["position"]
    schedule = [(i, "none") for i in range(257)]
    if scenario in ("altered-tag", "altered-aad"):
        schedule = schedule[:point] + [(point, scenario)] + schedule[point:]
    elif scenario == "out-of-order":
        schedule = schedule[:point] + [(point + 1, "early")] + schedule[point:]
    elif scenario == "same-context-replay":
        schedule = schedule[: point + 1] + [(point, "replayed")] + schedule[point + 1 :]
    attempts, steps, sequence = [], [], 0
    wrong_context = scenario in ("wrong-info", "wrong-psk", "wrong-sender")
    for position, (source_sequence, mutation) in enumerate(schedule):
        value = vector["encryptions"][source_sequence]
        payload, aad = value["ct"], value["aad"]
        if mutation == "altered-tag":
            payload = payload[:-2] + f"{int(payload[-2:], 16) ^ 1:02x}"
        if mutation == "altered-aad":
            aad = aad[:-2] + f"{int(aad[-2:], 16) ^ 1:02x}"
        attempts.append(
            {
                "source_sequence": source_sequence,
                "mutation": mutation,
                "data": payload,
                "aad": aad,
            }
        )
        accepted = (
            not wrong_context
            and source_sequence == sequence
            and mutation not in ("altered-tag", "altered-aad")
        )
        steps.append(
            {
                "position": position,
                "sequence_before": sequence,
                "sequence_after": sequence + int(accepted),
                "status": "opened" if accepted else "authentication_failed",
                "data": value["pt"] if accepted else None,
            }
        )
        sequence += int(accepted)
    assert report["paths"] == [
        {"sender": left, "receiver": right, "attempts": attempts}
        for left, right in (("rust", "go"), ("go", "rust"))
    ]
    for implementation in ("rust", "go"):
        opening = dict(
            request,
            operation="open",
            pk_r="",
            sk_r=vector["skRm"],
            ikm_e="",
            enc=vector["enc"],
            sk_s="",
            pk_s=vector.get("pkSm", ""),
            messages=[{"data": a["data"], "aad": a["aad"]} for a in attempts],
        )
        if wrong_context:
            field = {"wrong-info": "info", "wrong-psk": "psk", "wrong-sender": "pk_s"}[
                scenario
            ]
            old = opening[field]
            opening[field] = old[:-2] + f"{int(old[-2:], 16) ^ 1:02x}"
            opening["exports"] = []
        if scenario == "truncated-encapsulation":
            opening["enc"] = opening["enc"][:-2]
            opening["exports"] = []
            check_call(implementation + "-open", opening)
        else:
            output = {
                "schema": 1,
                "implementation": implementations[implementation],
                "status": "completed",
                "enc": vector["enc"],
                "recipient_public": vector["pkRm"],
                "recipient_private_serialized": clamped.hex()
                if implementation == "rust"
                else vector["skRm"],
                "steps": steps,
                "exports": [] if wrong_context else expected_exports,
            }
            check_call(implementation + "-open", opening, output)
    if "report" in document:
        assert (
            document["state"] == "completed"
            and document["error"] is None
            and document["cancel_requested"] == 0
        )
        assert (
            document["request"] == config
            and document["request_key"] == config["request_key"]
        )
        assert (
            document["identity"] == report["method_identity"]
            and digest(packed(report)) == document["report_sha256"]
        )
        events = document["events"]
        assert (
            events
            and events[0]["kind"] == "queued"
            and events[-1]["kind"] == "completed"
        )
        assert len({e["seq"] for e in events}) == len(events) and all(
            e["study"] == document["id"] for e in events
        )
        assert sum(e["kind"] == "completed" for e in events) == 1
    return {
        "schema": 1,
        "status": "passed",
        "vector": config["vector"],
        "scenario": scenario,
        "source_vector_index": index,
        "ciphertext_values_checked": 514,
        "receiver_attempts_checked": 0
        if scenario == "truncated-encapsulation"
        else len(schedule) * 2,
        "exporter_values_checked": 6
        if wrong_context or scenario == "truncated-encapsulation"
        else 12,
        "method_identity": report["method_identity"],
        "scope": "Independent original-vector loading, complete request/response comparison, delivery schedule, nonce indices, explicit erratum normalization and source/receipt hashes. No application or cryptographic library imports; this verifies retained evidence, not an execution attestation.",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("study", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    raw = args.study.read_bytes()
    if args.study.suffix == ".gz":
        raw = gzip.decompress(raw)
    result = verify(strict(raw))
    text = json.dumps(result, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8", newline="\n")
    print(text)
