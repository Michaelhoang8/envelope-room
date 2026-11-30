"""A single local executor; stdin ownership lets native children observe parent loss."""

import os
import threading
from pathlib import Path

from .engine import Cancelled


class WorkspaceLock:
    def __init__(self, path):
        self.path = Path(path) / "owner.lock"
        self.file = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = self.path.open("a+b")
        self.file.seek(0)
        if not self.file.read(1):
            self.file.write(b"0")
            self.file.flush()
        self.file.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            self.file.close()
            raise RuntimeError("Workspace already has an executor") from error
        return self

    def __exit__(self, *_):
        self.file.close()


class Controller:
    def __init__(self, store, engine, gate=None):
        self.store, self.engine, self.gate = store, engine, gate
        self.stop = threading.Event()
        self.thread = threading.Thread(
            target=self.loop, name="fixture-executor", daemon=True
        )

    def start(self):
        self.store.recover(self.engine.identity)
        self.thread.start()

    def once(self):
        claim = self.store.claim(self.engine.identity)
        if not claim:
            return False
        study, attempt, specification = claim
        try:
            report = self.engine.analyze(
                specification,
                lambda: self.stop.is_set() or self.store.wants_cancel(study, attempt),
            )
            if self.gate:
                self.gate.write_text(f"{study}:{attempt}\n", encoding="utf-8")
                while not self.stop.wait(0.05):
                    if self.store.wants_cancel(study, attempt):
                        break
            if not self.stop.is_set():
                self.engine.assert_current()
                self.store.finish(study, attempt, self.engine.identity, report=report)
        except Cancelled:
            if not self.stop.is_set():
                self.store.finish(
                    study,
                    attempt,
                    self.engine.identity,
                    error="Cancelled during adapter execution",
                )
        except Exception as error:
            if not self.stop.is_set():
                self.store.finish(
                    study, attempt, self.engine.identity, error=str(error)
                )
        return True

    def loop(self):
        while not self.stop.is_set():
            if not self.once():
                self.stop.wait(0.1)

    def close(self):
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError("Executor did not stop within shutdown bound")
