"""Freeze and verify the original CFRG bytes before deriving fixture requests."""

import copy
import gzip
import io
import json

from .contract import ROOT, canonical, sha

EXPECTED_SOURCE = "61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6"


class Catalog:
    def __init__(self, root=None):
        root = root or ROOT / "sources"
        self.manifest_raw = (root / "manifest.json").read_bytes()
        self.manifest = json.loads(self.manifest_raw)
        compressed = (root / "test-vectors.json.gz").read_bytes()
        if (
            len(compressed) > 6_000_000
            or sha(compressed) != self.manifest["gzip_sha256"]
        ):
            raise ValueError("Frozen vector archive changed")
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            raw = stream.read(5_892_258)
        if (
            len(raw) != 5_892_257
            or sha(raw) != EXPECTED_SOURCE
            or sha(raw) != self.manifest["original_sha256"]
        ):
            raise ValueError("Original CFRG source identity changed")
        self.raw = raw
        all_vectors = json.loads(raw)
        selected = [
            (i, v)
            for i, v in enumerate(all_vectors)
            if (v["kem_id"], v["kdf_id"]) == (32, 1) and v["aead_id"] in (1, 3)
        ]
        if (
            len(all_vectors) != 128
            or [i for i, _ in selected] != self.manifest["selected_indices"]
        ):
            raise ValueError("Vector selection inventory changed")
        self.vectors = {f"m{v['mode']}-a{v['aead_id']}": (i, v) for i, v in selected}
        if set(self.vectors) != {f"m{m}-a{a}" for m in range(4) for a in (1, 3)}:
            raise ValueError("Selected suite/mode inventory changed")
        self.identity = sha(self.manifest_raw)

    def get(self, name):
        index, value = self.vectors[name]
        return index, copy.deepcopy(value)

    def summary(self):
        return [
            {
                "id": name,
                "source_index": i,
                "mode": v["mode"],
                "aead": v["aead_id"],
                "messages": len(v["encryptions"]),
                "exports": len(v["exports"]),
            }
            for name, (i, v) in self.vectors.items()
        ]


def sender(vector):
    return {
        "schema": 1,
        "operation": "seal",
        "mode": vector["mode"],
        "aead": vector["aead_id"],
        "info": vector["info"],
        "pk_r": vector["pkRm"],
        "sk_r": "",
        "ikm_e": vector["ikmE"],
        "enc": "",
        "sk_s": vector.get("skSm", ""),
        "pk_s": "",
        "psk": vector.get("psk", ""),
        "psk_id": vector.get("psk_id", ""),
        "messages": [{"data": m["pt"], "aad": m["aad"]} for m in vector["encryptions"]],
        "exports": [
            {"context": e["exporter_context"], "length": e["L"]}
            for e in vector["exports"]
        ],
    }


def flip(value):
    data = bytearray.fromhex(value)
    data[-1] ^= 1
    return data.hex()


def receiver(vector, sealed, scenario, position):
    request = sender(vector)
    request.update(
        operation="open",
        pk_r="",
        ikm_e="",
        sk_r=vector["skRm"],
        enc=sealed["enc"],
        sk_s="",
        pk_s=vector.get("pkSm", ""),
    )
    attempts = [
        {
            "source_sequence": i,
            "mutation": "none",
            "data": s["data"],
            "aad": vector["encryptions"][i]["aad"],
        }
        for i, s in enumerate(sealed["steps"])
    ]
    if scenario in ("altered-tag", "altered-aad"):
        bad = dict(attempts[position], mutation=scenario)
        field = "data" if scenario == "altered-tag" else "aad"
        bad[field] = flip(bad[field])
        attempts.insert(position, bad)
    elif scenario == "out-of-order":
        attempts.insert(position, dict(attempts[position + 1], mutation="early"))
    elif scenario == "same-context-replay":
        attempts.insert(position + 1, dict(attempts[position], mutation="replayed"))
    elif scenario == "wrong-info":
        request["info"] = flip(request["info"])
        request["exports"] = []
    elif scenario == "wrong-psk":
        request["psk"] = flip(request["psk"])
        request["exports"] = []
    elif scenario == "wrong-sender":
        request["pk_s"] = flip(request["pk_s"])
        request["exports"] = []
    elif scenario == "truncated-encapsulation":
        request["enc"] = request["enc"][:-2]
        request["exports"] = []
    request["messages"] = [{"data": a["data"], "aad": a["aad"]} for a in attempts]
    return request, attempts


def clamped(value):
    data = bytearray.fromhex(value)
    data[0] &= 248
    data[31] &= 127
    data[31] |= 64
    return data.hex()
