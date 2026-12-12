"""
Module 4 - Backend: database layer (SQLite).

SQLite keeps the whole database in one file (backend/soc.db) and needs no
installation, which is ideal for a prototype. The SQL is standard, so moving
to PostgreSQL later (as in the plan) mostly means changing connect().

Tables:
  events           every event received, with the AI prediction
  incidents        one row per security incident
  incident_events  which events belong to which incident (correlation)
  audit_log        every action: who, what, when (plan: auditable record)
"""

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "soc.db"

# SQLite allows one writer at a time; this lock makes requests take turns.
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id         TEXT PRIMARY KEY,
    timestamp        TEXT,
    received_at      TEXT NOT NULL,
    source           TEXT,
    event_type       TEXT,
    source_ip        TEXT,
    destination_ip   TEXT,
    destination_port INTEGER,
    host             TEXT,
    user             TEXT,
    features         TEXT,          -- JSON
    simulated_label  TEXT,          -- ground truth (simulated events only)
    attack_type      TEXT,
    attack_class     TEXT,
    is_attack        INTEGER,
    confidence       REAL,
    model            TEXT,
    anomaly_score    REAL,
    incident_id      TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id      TEXT PRIMARY KEY,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    attack_type      TEXT,
    attack_class     TEXT,
    source_ip        TEXT,
    destination_ip   TEXT,
    host             TEXT,
    user             TEXT,
    risk_score       INTEGER,
    risk_level       TEXT,
    mitre_technique  TEXT,
    assessment       TEXT,          -- JSON: full threat assessment
    status           TEXT NOT NULL, -- OPEN / INVESTIGATING / RESOLVED / FALSE_POSITIVE
    response_status  TEXT NOT NULL, -- PENDING / EXECUTED / FAILED / REJECTED / MANUAL_REVIEW
    playbook         TEXT,
    response_result  TEXT,          -- JSON
    event_count      INTEGER NOT NULL DEFAULT 1,
    owner            TEXT
);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id TEXT NOT NULL,
    event_id    TEXT NOT NULL,
    PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    actor       TEXT NOT NULL,      -- "system" or the analyst's name
    action      TEXT NOT NULL,
    incident_id TEXT,
    details     TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at);
CREATE INDEX IF NOT EXISTS idx_incidents_lookup ON incidents(source_ip, attack_class, status);
"""

JSON_FIELDS = ("features", "assessment", "response_result")


def utc_now():
    """Current UTC time as an ISO string, e.g. 2026-12-12T10:00:00+00:00."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connect():
    """Open the database, commit if everything worked, always close it."""
    with _lock:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row  # rows behave like dicts
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db():
    with connect() as conn:
        conn.executescript(SCHEMA)


def to_dict(row):
    """Convert a database row to a dict and decode the JSON columns."""
    if row is None:
        return None
    d = dict(row)
    for field in JSON_FIELDS:
        if d.get(field):
            d[field] = json.loads(d[field])
    return d


def add_audit(conn, actor, action, incident_id=None, details=None):
    conn.execute(
        "INSERT INTO audit_log (timestamp, actor, action, incident_id, details) "
        "VALUES (?, ?, ?, ?, ?)",
        (utc_now(), actor, action, incident_id, details))
