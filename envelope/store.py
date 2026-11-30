"""Bounded immutable study receipts with transactional attempt/cancellation fencing."""

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .contract import Conflict, Rejected, canonical, sha, specification


def now():
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS studies (
                    id TEXT PRIMARY KEY, request_key TEXT UNIQUE NOT NULL, request TEXT NOT NULL,
                    identity TEXT NOT NULL, state TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
                    cancel_requested INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL, updated TEXT NOT NULL,
                    report TEXT, report_sha256 TEXT, error TEXT);
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY, study TEXT NOT NULL REFERENCES studies(id),
                    at TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS immutable_report BEFORE UPDATE ON studies
                    WHEN OLD.state='completed' BEGIN SELECT RAISE(ABORT,'immutable completed study'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_event_update BEFORE UPDATE ON events
                    BEGIN SELECT RAISE(ABORT,'immutable event'); END;
                CREATE TRIGGER IF NOT EXISTS immutable_event_delete BEFORE DELETE ON events
                    BEGIN SELECT RAISE(ABORT,'immutable event'); END;
            """)

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        try:
            yield db
        finally:
            db.close()

    @contextmanager
    def transaction(self):
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @staticmethod
    def event(db, study, kind, detail):
        db.execute(
            "INSERT INTO events(study,at,kind,detail) VALUES(?,?,?,?)",
            (study, now(), kind, detail),
        )

    def create(self, value, identity):
        value = specification(value)
        encoded = canonical(value).decode()
        with self.transaction() as db:
            prior = db.execute(
                "SELECT * FROM studies WHERE request_key=?", (value["request_key"],)
            ).fetchone()
            if prior:
                if prior["request"] != encoded or prior["identity"] != identity:
                    raise Conflict(
                        "Request key already identifies a different study or method"
                    )
                return prior["id"], False
            if db.execute("SELECT COUNT(*) FROM studies").fetchone()[0] >= 128:
                raise Rejected("Workspace study limit is 128; use a new workspace")
            study = uuid.uuid4().hex
            db.execute(
                "INSERT INTO studies(id,request_key,request,identity,state,created,updated) VALUES(?,?,?,?,?,?,?)",
                (
                    study,
                    value["request_key"],
                    encoded,
                    identity,
                    "queued",
                    now(),
                    now(),
                ),
            )
            self.event(db, study, "queued", "Awaiting the single owned executor")
            return study, True

    def recover(self, identity):
        with self.transaction() as db:
            for row in db.execute(
                "SELECT * FROM studies WHERE state IN ('running','queued') ORDER BY created"
            ).fetchall():
                if row["cancel_requested"]:
                    state, reason = "cancelled", "Cancellation retained across restart"
                elif row["identity"] != identity:
                    state, reason = (
                        "failed",
                        "Recorded method differs from this executor",
                    )
                elif row["attempt"] >= 3:
                    state, reason = "failed", "Recovery attempt bound reached"
                elif row["state"] == "running":
                    state, reason = (
                        "queued",
                        "Incomplete attempt recovered; no partial result published",
                    )
                else:
                    continue
                db.execute(
                    "UPDATE studies SET state=?,updated=?,error=? WHERE id=?",
                    (state, now(), reason if state == "failed" else None, row["id"]),
                )
                self.event(
                    db, row["id"], "recovered" if state == "queued" else state, reason
                )

    def claim(self, identity):
        with self.transaction() as db:
            row = db.execute(
                "SELECT * FROM studies WHERE state='queued' ORDER BY created,id LIMIT 1"
            ).fetchone()
            if not row:
                return None
            if (
                row["identity"] != identity
                or row["cancel_requested"]
                or row["attempt"] >= 3
            ):
                raise RuntimeError("Unreconciled queued study")
            attempt = row["attempt"] + 1
            db.execute(
                "UPDATE studies SET state='running',attempt=?,updated=? WHERE id=?",
                (attempt, now(), row["id"]),
            )
            self.event(db, row["id"], "running", f"Owned executor attempt {attempt}")
            return row["id"], attempt, json.loads(row["request"])

    def wants_cancel(self, study, attempt):
        with self.connection() as db:
            row = db.execute(
                "SELECT state,attempt,cancel_requested FROM studies WHERE id=?",
                (study,),
            ).fetchone()
            return (
                not row
                or row["state"] != "running"
                or row["attempt"] != attempt
                or bool(row["cancel_requested"])
            )

    def cancel(self, study):
        with self.transaction() as db:
            row = db.execute("SELECT * FROM studies WHERE id=?", (study,)).fetchone()
            if not row:
                raise Rejected("Unknown study")
            if row["state"] not in ("queued", "running") or row["cancel_requested"]:
                raise Conflict(
                    "Study is terminal or cancellation was already requested"
                )
            state = "cancelled" if row["state"] == "queued" else "running"
            db.execute(
                "UPDATE studies SET cancel_requested=1,state=?,updated=? WHERE id=?",
                (state, now(), study),
            )
            self.event(
                db,
                study,
                "cancelled" if state == "cancelled" else "cancel-requested",
                "Requested through the local workbench",
            )

    def finish(self, study, attempt, identity, report=None, error=None):
        if report is not None and (
            not isinstance(report, dict) or report.get("schema") != 1
        ):
            raise Rejected("Invalid report contract")
        encoded = canonical(report).decode() if report is not None else None
        if encoded is not None and (
            len(encoded.encode()) > 4_194_304
            or report.get("method_identity") != identity
        ):
            raise Rejected("Result identity or size mismatch")
        with self.transaction() as db:
            row = db.execute("SELECT * FROM studies WHERE id=?", (study,)).fetchone()
            if (
                not row
                or row["state"] != "running"
                or row["attempt"] != attempt
                or row["identity"] != identity
            ):
                raise Conflict("Stale executor cannot publish")
            if (
                report is not None
                and canonical(report.get("specification")).decode() != row["request"]
            ):
                raise Rejected("Report specification differs from the frozen request")
            if row["cancel_requested"]:
                state, encoded, error = "cancelled", None, None
            elif error is not None:
                state, encoded = "failed", None
            elif encoded is None:
                raise Rejected("A complete report is required")
            else:
                state = "completed"
            digest = sha(encoded.encode()) if encoded else None
            db.execute(
                "UPDATE studies SET state=?,updated=?,report=?,report_sha256=?,error=? WHERE id=?",
                (
                    state,
                    now(),
                    encoded,
                    digest,
                    str(error)[:500] if error else None,
                    study,
                ),
            )
            self.event(
                db,
                study,
                state,
                "Atomic result " + digest if digest else "No result published",
            )
            return state

    def get(self, study):
        with self.connection() as db:
            row = db.execute("SELECT * FROM studies WHERE id=?", (study,)).fetchone()
            if not row:
                raise Rejected("Unknown study")
            result = dict(row)
            result["request"] = json.loads(result["request"])
            result["events"] = [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM events WHERE study=? ORDER BY seq", (study,)
                )
            ]
            if result["report"]:
                if sha(result["report"].encode()) != result["report_sha256"]:
                    raise RuntimeError("Stored result checksum mismatch")
                result["report"] = json.loads(result["report"])
            return result

    def history(self):
        with self.connection() as db:
            return [
                dict(r, request=json.loads(r["request"]))
                for r in db.execute(
                    "SELECT id,request,identity,state,attempt,cancel_requested,created,updated,error FROM studies ORDER BY created DESC,id DESC"
                )
            ]
