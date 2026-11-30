"""Closed application contracts; no uploaded keys, messages or executable options."""

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = (
    "clean",
    "altered-tag",
    "altered-aad",
    "out-of-order",
    "same-context-replay",
    "wrong-info",
    "wrong-psk",
    "wrong-sender",
    "truncated-encapsulation",
)


class Rejected(ValueError):
    pass


class Conflict(Rejected):
    pass


def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Rejected("Duplicate JSON field")
            result[key] = value
        return result

    try:
        return json.loads(
            raw,
            object_pairs_hook=object_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(Rejected("Nonfinite JSON")),
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise Rejected("Malformed JSON") from error


def key(value):
    if (
        not isinstance(value, str)
        or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value) is None
    ):
        raise Rejected("Expected a 1–64 character request key")


def specification(value):
    if not isinstance(value, dict) or set(value) != {
        "request_key",
        "title",
        "vector",
        "scenario",
        "position",
    }:
        raise Rejected("Exact study fields are required")
    key(value["request_key"])
    title = value["title"]
    if (
        not isinstance(title, str)
        or not 1 <= len(title.strip()) <= 80
        or any(ord(c) < 32 or ord(c) == 127 for c in title)
    ):
        raise Rejected("Title must contain 1–80 printable characters")
    try:
        title.encode("utf-8", errors="strict")
    except UnicodeError as error:
        raise Rejected("Title must contain valid Unicode scalar values") from error
    if not isinstance(value["vector"], str) or value["vector"] not in {
        f"m{m}-a{a}" for m in range(4) for a in (1, 3)
    }:
        raise Rejected("Unknown selected vector")
    if not isinstance(value["scenario"], str) or value["scenario"] not in SCENARIOS:
        raise Rejected("Unknown delivery exercise")
    if type(value["position"]) is not int or not 0 <= value["position"] <= 255:
        raise Rejected("Mutation position must be an integer from 0 through 255")
    mode = int(value["vector"][1])
    if value["scenario"] == "wrong-psk" and mode % 2 != 1:
        raise Rejected("Wrong PSK requires PSK or AuthPSK mode")
    if value["scenario"] == "wrong-sender" and mode < 2:
        raise Rejected("Wrong sender requires Auth or AuthPSK mode")
    return dict(value, title=title.strip())
