"""Serve the local public-fixture workbench or execute durable queued studies."""

import argparse
import os
import sys
import threading
from pathlib import Path

from envelope.controller import Controller, WorkspaceLock
from envelope.engine import Engine
from envelope.http import Server
from envelope.store import Store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path(".runtime/demo"))
    parser.add_argument("--port", type=int, default=8918)
    parser.add_argument("--drain", action="store_true")
    parser.add_argument(
        "--owned",
        action="store_true",
        help="Exit when the invoking owner's private stdin pipe closes",
    )
    parser.add_argument(
        "--pause-before-publish",
        type=Path,
        help="Explicit CLI-only recovery drill gate",
    )
    args = parser.parse_args()
    if args.pause_before_publish and not args.drain:
        parser.error("The publication gate is only available with --drain")
    if args.owned:

        def parent_watch():
            while os.read(sys.stdin.fileno(), 1):
                pass
            os._exit(71)

        threading.Thread(target=parent_watch, name="parent-owner", daemon=True).start()
    with WorkspaceLock(args.workspace):
        engine = Engine(args.workspace)
        store = Store(args.workspace / "studies.sqlite")
        controller = Controller(store, engine, args.pause_before_publish)
        if args.drain:
            store.recover(engine.identity)
            while controller.once():
                pass
            return
        server = Server(("127.0.0.1", args.port), store, engine)
        controller.start()
        print(f"Envelope Room: http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            controller.close()


if __name__ == "__main__":
    main()
