"""SQLite persistence for zone versions.

A publish is one transaction: insert version row + all record rows + move
the current_version pointer. Any failure rolls the whole thing back, so the
database never holds a half-written version and the previous version stays
current. A restart simply reloads whatever the pointer names."""

import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS versions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS records (
    version_id INTEGER NOT NULL REFERENCES versions(id),
    name       TEXT NOT NULL,
    rtype      TEXT NOT NULL CHECK (rtype IN ('A', 'CNAME')),
    value      TEXT NOT NULL,
    ttl        INTEGER NOT NULL,
    UNIQUE (version_id, name, rtype, value)
);
CREATE INDEX IF NOT EXISTS idx_records_version ON records(version_id);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS challenges (
    order_id   TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    value      TEXT NOT NULL,
    state      TEXT NOT NULL CHECK (state IN ('active', 'deleted')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_challenges_name_state ON challenges(name, state);
"""


class ChallengeError(Exception):
    """Base class for rejected ACME challenge operations."""


class ChallengeNameConflict(ChallengeError):
    """A validation name cannot hold TXT challenge data: either a full-version
    publish tried to add a CNAME for a name with active challenges, or a
    registration targeted a name that already has a CNAME."""

    def __init__(self, names):
        self.names = sorted(names)
        super().__init__(
            "ACME challenge / CNAME conflict for: " + ", ".join(self.names)
        )


class ChallengeValueConflict(ChallengeError):
    """An existing order id was re-registered with a different value/name."""


class ChallengeAlreadyCleaned(ChallengeError):
    """A late registration tried to revive an order that was cleaned up."""


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path):
        self.path = path

    def _connect(self):
        # autocommit mode; transactions are opened explicitly
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    def init(self):
        conn = self._connect()
        try:
            conn.executescript(SCHEMA)
        finally:
            conn.close()

    def publish(self, rows, note=""):
        """Atomically store a full version and make it current.

        rows: list of (name, rtype, value, ttl).
        Raises ChallengeNameConflict if the version adds a CNAME for a name
        that has active ACME challenges. That check runs inside the same write
        transaction as the insert, so a concurrent registration cannot slip in
        between.
        Returns (new version id, created_at). Raises on any write failure;
        the previous current version is untouched.
        """
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            # read in the same write transaction: a register that committed
            # first is visible here, and one that starts later will see our
            # new version. That is what makes the two interleavings safe.
            blockers = {
                r["name"]
                for r in conn.execute(
                    "SELECT DISTINCT name FROM challenges WHERE state = 'active'"
                ).fetchall()
            }
            offending = sorted(
                {name for name, rtype, _value, _ttl in rows
                 if rtype == "CNAME" and name in blockers}
            )
            if offending:
                conn.execute("ROLLBACK")
                raise ChallengeNameConflict(offending)
            created = utcnow()
            cur = conn.execute(
                "INSERT INTO versions (created_at, note) VALUES (?, ?)",
                (created, note),
            )
            vid = cur.lastrowid
            conn.executemany(
                "INSERT INTO records (version_id, name, rtype, value, ttl)"
                " VALUES (?, ?, ?, ?, ?)",
                [(vid, n, t, v, ttl) for n, t, v, ttl in rows],
            )
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('current_version', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(vid),),
            )
            conn.execute("COMMIT")
            return vid, created
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def current_version_id(self):
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'current_version'"
            ).fetchone()
            return int(row["value"]) if row else None
        finally:
            conn.close()

    def load_version(self, vid):
        conn = self._connect()
        try:
            v = conn.execute(
                "SELECT id, created_at, note FROM versions WHERE id = ?", (vid,)
            ).fetchone()
            if v is None:
                return None
            rows = conn.execute(
                "SELECT name, rtype, value, ttl FROM records"
                " WHERE version_id = ? ORDER BY name, rtype, value",
                (vid,),
            ).fetchall()
            return {
                "id": v["id"],
                "created_at": v["created_at"],
                "note": v["note"],
                "rows": [(r["name"], r["rtype"], r["value"], r["ttl"]) for r in rows],
            }
        finally:
            conn.close()

    def load_current(self):
        vid = self.current_version_id()
        return None if vid is None else self.load_version(vid)

    def list_versions(self, limit=50):
        conn = self._connect()
        try:
            current = self.current_version_id()
            rows = conn.execute(
                "SELECT v.id, v.created_at, v.note, COUNT(r.rowid) AS n_records"
                " FROM versions v LEFT JOIN records r ON r.version_id = v.id"
                " GROUP BY v.id ORDER BY v.id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "created_at": r["created_at"],
                    "note": r["note"],
                    "records": r["n_records"],
                    "current": r["id"] == current,
                }
                for r in rows
            ]
        finally:
            conn.close()

    # ------------------------------------------------------ ACME DNS-01 state
    def challenge(self, order_id):
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT order_id, name, value, state, created_at, updated_at"
                " FROM challenges WHERE order_id = ?",
                (order_id,),
            ).fetchone()
            return None if row is None else dict(row)
        finally:
            conn.close()

    def active_challenges(self):
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT order_id, name, value, state, created_at, updated_at"
                " FROM challenges WHERE state = 'active' ORDER BY name, order_id"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def active_challenge_names(self):
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT DISTINCT name FROM challenges WHERE state = 'active'"
            ).fetchall()
            return {r["name"] for r in rows}
        finally:
            conn.close()

    def register_challenge(self, order_id, name, value):
        """Record (or idempotently re-confirm) one order's TXT challenge.

        Raises ChallengeNameConflict if a CNAME already exists for `name` in
        the current version -- checked in the same write transaction so a
        concurrent publish cannot create one in between.
        Raises ChallengeValueConflict when an active order id is re-used with
        a different name/value, and ChallengeAlreadyCleaned when the order was
        already cleaned up (a late registration must not revive it).
        Returns True when a new challenge row was created, False on retry.
        """
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            now = utcnow()
            existing = conn.execute(
                "SELECT name, value, state FROM challenges WHERE order_id = ?",
                (order_id,),
            ).fetchone()
            if existing is not None:
                if existing["state"] != "active":
                    conn.execute("ROLLBACK")
                    raise ChallengeAlreadyCleaned(
                        f"order {order_id} was already cleaned up and cannot be re-registered"
                    )
                if existing["name"] != name:
                    conn.execute("ROLLBACK")
                    raise ChallengeValueConflict(
                        f"order {order_id} is already registered for {existing['name']}"
                    )
                if existing["value"] != value:
                    conn.execute("ROLLBACK")
                    raise ChallengeValueConflict(
                        f"order {order_id} is already registered with a different TXT value"
                    )
                conn.execute(
                    "UPDATE challenges SET updated_at = ? WHERE order_id = ?", (now, order_id)
                )
                conn.execute("COMMIT")
                return False
            # a validation name that is already a CNAME cannot carry TXT data
            vid_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'current_version'"
            ).fetchone()
            if vid_row is not None:
                cname = conn.execute(
                    "SELECT 1 FROM records WHERE version_id = ? AND name = ?"
                    " AND rtype = 'CNAME' LIMIT 1",
                    (int(vid_row["value"]), name),
                ).fetchone()
                if cname is not None:
                    conn.execute("ROLLBACK")
                    raise ChallengeNameConflict([name])
            conn.execute(
                "INSERT INTO challenges (order_id, name, value, state, created_at, updated_at)"
                " VALUES (?, ?, ?, 'active', ?, ?)",
                (order_id, name, value, now, now),
            )
            conn.execute("COMMIT")
            return True
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def delete_challenge(self, order_id):
        """Mark one order's challenge deleted (idempotent).

        The row is kept so a late registration with the same order id cannot
        resurrect it. Returns ``(row, was_active)`` where row carries name/value
        so callers can recompute what is still referenced, or ``(None, False)``
        when the order id was never registered.
        """
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT order_id, name, value, state FROM challenges WHERE order_id = ?",
                (order_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return None, False
            was_active = row["state"] == "active"
            if was_active:
                conn.execute(
                    "UPDATE challenges SET state = 'deleted', updated_at = ?"
                    " WHERE order_id = ?",
                    (utcnow(), order_id),
                )
            conn.execute("COMMIT")
            return ({"order_id": row["order_id"], "name": row["name"],
                     "value": row["value"], "state": "deleted"}, was_active)
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()
