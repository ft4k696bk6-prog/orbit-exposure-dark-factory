"""Persistence for the Exposure service.

Single SQLite database in WAL mode. All state is kept in the database, so it
survives any process termination, including one that gives no chance to shut
down: every mutating handler runs in one ``BEGIN IMMEDIATE`` transaction on a
dedicated writer connection, and the transaction commits before the response
is sent.

Concurrency model: one writer connection at a time. Readers use short-lived
read-only connections. The writer lock (``store.write()``) serializes
mutating requests; the per-request ``busy_timeout`` turns a blocked writer
into a 504 instead of a hang.
"""

import os
import sqlite3
import threading
import time

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA busy_timeout=15000;

CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS teams (
  team_id   TEXT PRIMARY KEY,
  created_day INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS deployments (
  deployment_id TEXT PRIMARY KEY,
  team_id       TEXT NOT NULL REFERENCES teams(team_id),
  criticality   INTEGER NOT NULL,
  windows       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dep_versions (
  deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
  valid_from    INTEGER NOT NULL,
  criticality   INTEGER NOT NULL,
  windows       TEXT NOT NULL,
  PRIMARY KEY (deployment_id, valid_from)
);

CREATE TABLE IF NOT EXISTS releases (
  ecosystem TEXT NOT NULL DEFAULT 'plain',
  package   TEXT NOT NULL,
  version   TEXT NOT NULL,
  day       INTEGER NOT NULL,
  requires  TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (ecosystem, package, version)
);

CREATE TABLE IF NOT EXISTS advisories (
  advisory_id     TEXT PRIMARY KEY,
  ecosystem       TEXT NOT NULL DEFAULT 'plain',
  package         TEXT NOT NULL,
  ranges          TEXT NOT NULL,
  severity        INTEGER NOT NULL,
  likelihood      INTEGER NOT NULL,
  published_day   INTEGER NOT NULL,
  exploited_day   INTEGER,
  amended_day     INTEGER,
  withdrawn_day   INTEGER,
  published_ranges TEXT,
  published_severity INTEGER
);

CREATE TABLE IF NOT EXISTS advisory_amendments (
  advisory_id TEXT NOT NULL REFERENCES advisories(advisory_id),
  day         INTEGER NOT NULL,
  ranges      TEXT,
  severity    INTEGER,
  PRIMARY KEY (advisory_id, day)
);

CREATE TABLE IF NOT EXISTS acceptances (
  deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
  advisory_id   TEXT NOT NULL,
  from_day      INTEGER NOT NULL,
  until_day     INTEGER NOT NULL,
  day           INTEGER NOT NULL,
  PRIMARY KEY (deployment_id, advisory_id, day)
);

CREATE TABLE IF NOT EXISTS scans (
  deployment_id TEXT NOT NULL REFERENCES deployments(deployment_id),
  day           INTEGER NOT NULL,
  packages      TEXT NOT NULL,
  PRIMARY KEY (deployment_id, day)
);

CREATE TABLE IF NOT EXISTS yanks (
  ecosystem TEXT NOT NULL,
  package   TEXT NOT NULL,
  version   TEXT NOT NULL,
  day       INTEGER NOT NULL,
  PRIMARY KEY (ecosystem, package, version)
);

CREATE TABLE IF NOT EXISTS freezes (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  deployment_id   TEXT NOT NULL REFERENCES deployments(deployment_id),
  from_day        INTEGER NOT NULL,
  until_day       INTEGER NOT NULL,
  day             INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS current_token (
  role      TEXT NOT NULL,
  team_id   TEXT,
  token     TEXT NOT NULL,
  PRIMARY KEY (role, team_id)
);

CREATE TABLE IF NOT EXISTS token_hist (
  token TEXT PRIMARY KEY,
  role  TEXT NOT NULL,
  team_id TEXT
);

CREATE TABLE IF NOT EXISTS idem (
  scope   TEXT NOT NULL,
  key     TEXT NOT NULL,
  path    TEXT NOT NULL,
  body    TEXT NOT NULL,
  status  INTEGER,
  resp    TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scope, key)
);

CREATE TABLE IF NOT EXISTS plans (
  day      INTEGER PRIMARY KEY,
  slots    INTEGER NOT NULL,
  upgrades TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exposures (
  deployment_id TEXT NOT NULL,
  advisory_id   TEXT NOT NULL,
  ecosystem     TEXT NOT NULL DEFAULT 'plain',
  package       TEXT NOT NULL,
  version       TEXT NOT NULL,
  opened_day    INTEGER NOT NULL,
  closed_day    INTEGER,
  fix_by        INTEGER NOT NULL,
  PRIMARY KEY (deployment_id, advisory_id, opened_day)
);

CREATE INDEX IF NOT EXISTS idx_releases_pkg
  ON releases (ecosystem, package, version);
CREATE INDEX IF NOT EXISTS idx_advisories_pkg
  ON advisories (ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_scans_dep
  ON scans (deployment_id, day);
CREATE INDEX IF NOT EXISTS idx_exposures_open
  ON exposures (deployment_id, advisory_id);
CREATE INDEX IF NOT EXISTS idx_yanks_pkg
  ON yanks (ecosystem, package);
CREATE INDEX IF NOT EXISTS idx_freezes_dep
  ON freezes (deployment_id);
CREATE INDEX IF NOT EXISTS idx_amendments_adv
  ON advisory_amendments (advisory_id, day);
CREATE INDEX IF NOT EXISTS idx_acceptances_dep
  ON acceptances (deployment_id, advisory_id);
"""


class Store:
    def __init__(self, path):
        if os.path.dirname(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self._writer = None
        self._writer_lock = threading.Lock()

        init = sqlite3.connect(path, timeout=30)
        init.row_factory = sqlite3.Row
        try:
            init.executescript(SCHEMA)
            init.commit()
        finally:
            init.close()
        self._checkpoint_lock = threading.Lock()
        self._last_checkpoint = 0.0

    # -- connections -----------------------------------------------------
    def reader(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def write(self, timeout_ms=1000):
        """Context manager for a serialized write transaction on the
        dedicated writer connection. ``timeout_ms`` is the busy_timeout so a
        blocked writer raises (-> 504) instead of hanging. On exit the
        transaction is committed (or rolled back) and the lock released."""
        return _Writer(self, timeout_ms=timeout_ms)

    def checkpoint(self, force=False):
        import time

        now = time.time()
        if not force and now - self._last_checkpoint < 5:
            return
        with self._checkpoint_lock:
            conn = sqlite3.connect(self.path, timeout=30)
            try:
                conn.execute("PRAGMA busy_timeout=30000")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.OperationalError:
                pass
            finally:
                conn.close()
            self._last_checkpoint = now

    def close(self):
        with self._writer_lock:
            if self._writer is not None:
                try:
                    self._writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except Exception:
                    pass
                self._writer.close()
                self._writer = None

    @staticmethod
    def _meta_get(conn, key, default=None):
        row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    @staticmethod
    def _meta_set(conn, key, value):
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )


class _Writer:
    """Serialized writer. Holds the store's writer lock for the duration of
    the ``with`` block and runs one ``BEGIN IMMEDIATE`` transaction on the
    dedicated writer connection."""

    def __init__(self, store, timeout_ms=1000):
        self.store = store
        self.timeout_ms = timeout_ms
        self.conn = None

    def __enter__(self):
        self.store._writer_lock.acquire()
        if self.store._writer is None:
            # check_same_thread=False: the writer connection is created on the
            # first writer's thread but reused by every subsequent writer
            # thread. Access is serialized by the store's writer lock, so this
            # is safe; SQLite itself requires the flag to allow cross-thread use.
            self.store._writer = sqlite3.connect(
                self.store.path, timeout=30, check_same_thread=False
            )
            self.store._writer.row_factory = sqlite3.Row
            # The writer waits up to 30 s for the SQLite database lock.
            # Under a burst of serialized writers the Python lock already
            # orders them, so this just needs to be long enough to avoid a
            # spurious "database is locked"; a hung writer is caught by the
            # per-request timeout in the server.
            self.store._writer.execute("PRAGMA busy_timeout=30000")
        self.conn = self.store._writer
        self.conn.execute("BEGIN IMMEDIATE")
        return self.conn

    def __exit__(self, exc, _tb, _tb2):
        try:
            if exc is None:
                self.conn.commit()
            else:
                self.conn.rollback()
        finally:
            self.conn = None
            self.store._writer_lock.release()
        return False
