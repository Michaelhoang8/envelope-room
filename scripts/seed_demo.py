"""Create real local fixture studies through the same durable executor as the UI."""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from envelope.controller import Controller, WorkspaceLock
from envelope.engine import Engine
from envelope.store import Store


def seed(workspace):
    with WorkspaceLock(workspace):
        engine = Engine(workspace)
        store = Store(workspace / "studies.sqlite")
        controller = Controller(store, engine)
        for key, title, vector, scenario in (
            ("reference", "Base / reference sequence", "m0-a1", "clean"),
            ("context", "ChaCha20 / context mismatch", "m1-a3", "wrong-info"),
            ("boundary", "AuthPSK / authentication boundary", "m3-a1", "altered-tag"),
        ):
            study, _ = store.create(
                {
                    "request_key": "demo-" + key,
                    "title": title,
                    "vector": vector,
                    "scenario": scenario,
                    "position": 3,
                },
                engine.identity,
            )
            store.recover(engine.identity)
            while controller.once():
                pass
            result = store.get(study)
            if result["state"] != "completed":
                raise RuntimeError(result["error"])
            print(study, title, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, default=ROOT / ".runtime/demo")
    seed(parser.parse_args().workspace)
