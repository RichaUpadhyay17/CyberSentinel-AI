"""Store each analysis, its events, and individual reasons in one transaction."""

from contextlib import closing, contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
import json
import sqlite3

import pandas as pd

from . import postgres
from .config import is_postgres_url
from .detection import MODEL_WINDOW_MINUTES, RuleSettings


INVESTIGATION_STATUSES = {
    "new": "New", "investigating": "Investigating", "resolved": "Resolved",
    "false_positive": "False Positive",
}
ENTITY_COLUMNS = {"ip": "ip_address", "username": "username"}
INVESTIGATION_FILTERS = {"open": "Open (new or investigating)", **INVESTIGATION_STATUSES}

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY,
    filename TEXT NOT NULL,
    file_bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    rule_settings TEXT NOT NULL,
    model_version TEXT,
    model_message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    source_row INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    epoch_seconds INTEGER NOT NULL,
    username TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('success', 'failed')),
    rule_flag INTEGER NOT NULL,
    ml_flag INTEGER NOT NULL,
    anomaly_score REAL,
    PRIMARY KEY (analysis_id, position),
    UNIQUE (analysis_id, source_row)
);
CREATE TABLE IF NOT EXISTS alerts (
    analysis_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    method TEXT NOT NULL CHECK (method IN ('Rule', 'ML')),
    name TEXT NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY (analysis_id, position, method, name),
    FOREIGN KEY (analysis_id, position) REFERENCES events (analysis_id, position) ON DELETE CASCADE
);
"""

MIGRATION_1 = """
CREATE TABLE IF NOT EXISTS detection_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    settings TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigation_history (
    id INTEGER PRIMARY KEY,
    analysis_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT CHECK (status IN ('new', 'investigating', 'resolved', 'false_positive')),
    note TEXT CHECK (length(note) BETWEEN 1 AND 2000),
    CHECK (status IS NOT NULL OR note IS NOT NULL),
    FOREIGN KEY (analysis_id, position) REFERENCES events (analysis_id, position) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS investigation_by_event
    ON investigation_history (analysis_id, position, id);
CREATE INDEX IF NOT EXISTS investigation_status_by_event
    ON investigation_history (analysis_id, position, id) WHERE status IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_by_ip ON events (analysis_id, ip_address, position);
CREATE INDEX IF NOT EXISTS events_by_username ON events (analysis_id, username, position);
"""

CURRENT_STATUS = """COALESCE((
    SELECT h.status FROM investigation_history h
    WHERE h.analysis_id = e.analysis_id AND h.position = e.position AND h.status IS NOT NULL
    ORDER BY h.id DESC LIMIT 1
), 'new')"""

MIGRATION_2 = """
CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL
);
ALTER TABLE analyses ADD COLUMN account_id INTEGER REFERENCES accounts(id);
CREATE INDEX analyses_by_account ON analyses (account_id, id);
CREATE TABLE account_settings (
    account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    settings TEXT NOT NULL
);
"""

MIGRATION_3 = """
ALTER TABLE accounts ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1));
CREATE TABLE admin_sessions (
    token_hash TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE INDEX admin_sessions_by_account ON admin_sessions (account_id);
CREATE INDEX admin_sessions_by_expiry ON admin_sessions (expires_at);
CREATE TABLE analysis_sequence (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_id INTEGER NOT NULL
);
INSERT INTO analysis_sequence SELECT 1, COALESCE(MAX(id), 0) FROM analyses;
"""

MIGRATION_4 = """
ALTER TABLE accounts ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1));
ALTER TABLE accounts ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0;
CREATE TABLE analysis_uploads (
    analysis_id INTEGER PRIMARY KEY REFERENCES analyses(id) ON DELETE CASCADE,
    payload BLOB NOT NULL
);
CREATE TABLE admin_audit (
    id INTEGER PRIMARY KEY,
    actor_id INTEGER REFERENCES accounts(id),
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX flagged_events_by_time ON events (epoch_seconds DESC, analysis_id DESC, position DESC)
    WHERE rule_flag OR ml_flag;
"""


MIGRATION_5 = """
CREATE TABLE email_codes (
    digest TEXT PRIMARY KEY,
    purpose TEXT NOT NULL CHECK(purpose IN ('signup', 'reset')),
    email TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE email_requests (address_digest TEXT NOT NULL, requested_at INTEGER NOT NULL);
"""

# Older codes did not distinguish local previews from links delivered by email.
MIGRATION_6 = """
ALTER TABLE accounts ADD COLUMN local_only INTEGER NOT NULL DEFAULT 0 CHECK(local_only IN (0, 1));
DELETE FROM email_codes;
"""

MIGRATIONS = (
    SCHEMA + MIGRATION_1 + "ALTER TABLE analyses ADD COLUMN model_training_data TEXT;",
    MIGRATION_2, MIGRATION_3, MIGRATION_4, MIGRATION_5, MIGRATION_6,
)


def connect(path):
    if is_postgres_url(path):
        return postgres.Database(path)
    database = sqlite3.connect(path)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys = ON")
    return database


def begin_write(database):
    if isinstance(database, postgres.Database):
        database.begin_write()
    elif not database.in_transaction:
        database.execute("BEGIN IMMEDIATE")


@contextmanager
def read_transaction(database):
    with database:
        if isinstance(database, postgres.Database):
            database.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        else:
            database.execute("BEGIN")
        yield


def initialize(path):
    if is_postgres_url(path):
        return postgres.initialize(path, MIGRATIONS)
    with closing(connect(path)) as database:
        # Acquire the write lock before checking the version so concurrent starts migrate once.
        with database:
            begin_write(database)
            version = database.execute("PRAGMA user_version").fetchone()[0]
            for number, migration in enumerate(MIGRATIONS, start=1):
                if version < number:
                    for statement in migration.split(";"):
                        if statement.strip():
                            database.execute(statement)
                    database.execute(f"PRAGMA user_version = {number}")
    return "sqlite"


class AdditionalAdministratorError(ValueError):
    """An existing administrator prevents adding another."""


def sole_admin_enabled(database):
    if isinstance(database, postgres.Database):
        return database.execute("""
            SELECT 1 FROM pg_indexes
            WHERE schemaname = current_schema() AND tablename = 'accounts' AND indexname = 'accounts_sole_admin'
        """).fetchone() is not None
    return database.execute("SELECT 1 FROM sqlite_schema WHERE name = 'accounts_sole_admin'").fetchone() is not None


def set_sole_admin(database, username, previous_username, password_hash):
    """Rotate an existing account's credentials and revoke all other administrator roles."""
    with database:
        begin_write(database)
        account = database.execute("SELECT id FROM accounts WHERE username = ?", (username,)).fetchone()
        if account is None:
            account = database.execute("SELECT id FROM accounts WHERE username = ?", (previous_username,)).fetchone()
        if account is None:
            return None

        account_id = account["id"]
        demoted = database.execute("""
            UPDATE accounts SET is_admin = 0, session_version = session_version + 1
            WHERE id <> ? AND is_admin = 1 RETURNING id
        """, (account_id,)).fetchall()
        for row in demoted:
            database.execute("DELETE FROM admin_sessions WHERE account_id = ?", (row["id"],))
            record_admin_action(database, None, "Revoked administrator access", "Account", row["id"])

        database.execute("""
            UPDATE accounts SET username = ?, password_hash = ?, is_admin = 1, is_active = 1,
                session_version = session_version + 1
            WHERE id = ?
        """, (username, password_hash, account_id))
        database.execute("DELETE FROM admin_sessions WHERE account_id = ?", (account_id,))
        record_admin_action(database, None, "Updated administrator credentials", "Account", account_id)
        database.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS accounts_sole_admin ON accounts (is_admin) WHERE is_admin = 1
        """)
    return account_id


def create_account(database, username, password_hash, *, is_admin=False, update_existing=False, first_admin_only=False,
                   signup_code=None, local_only=False):
    with database:
        begin_write(database)
        if signup_code is not None and not consume_email_code(database, signup_code, "signup", username):
            return None
        if first_admin_only and database.execute("SELECT 1 FROM accounts WHERE is_admin = 1 LIMIT 1").fetchone():
            raise AdditionalAdministratorError("An administrator already exists.")
        if is_admin and sole_admin_enabled(database) and database.execute(
            "SELECT 1 FROM accounts WHERE is_admin = 1 AND username <> ?", (username,)
        ).fetchone():
            raise AdditionalAdministratorError("This database allows only one administrator.")
        first_account = database.execute("SELECT 1 FROM accounts LIMIT 1").fetchone() is None
        created = database.execute("""
            INSERT INTO accounts (username, password_hash, is_admin, local_only) VALUES (?, ?, ?, ?)
            ON CONFLICT (username) DO NOTHING RETURNING id
        """, (username, password_hash, int(is_admin), int(local_only))).fetchone()
        if created is None:
            if not (is_admin and update_existing):
                return None
            account_id = database.execute("""
                UPDATE accounts SET password_hash = ?, is_admin = 1, is_active = 1,
                    session_version = session_version + 1
                WHERE username = ? RETURNING id
            """, (password_hash, username)).fetchone()["id"]
            database.execute("DELETE FROM admin_sessions WHERE account_id = ?", (account_id,))
            record_admin_action(database, None, "Updated administrator credentials", "Account", account_id)
            return account_id
        account_id = created["id"]
        if signup_code is not None:
            database.execute("DELETE FROM email_codes WHERE purpose = 'signup' AND email = ?", (username,))
        if is_admin:
            record_admin_action(database, None, "Created administrator", "Account", account_id)
        if first_account:
            database.execute("UPDATE analyses SET account_id = ? WHERE account_id IS NULL", (account_id,))
            database.execute("""
                INSERT INTO account_settings (account_id, settings)
                SELECT ?, settings FROM detection_settings WHERE id = 1
            """, (account_id,))
    return account_id


def issue_email_code(database, address_digest, email, purpose, code_digest, now, expires_at):
    with database:
        begin_write(database)
        database.execute("DELETE FROM email_requests WHERE requested_at <= ?", (now - 3600,))
        database.execute("DELETE FROM email_codes WHERE expires_at <= ?", (now,))
        counts = database.execute("""
            SELECT COUNT(*) FILTER (WHERE address_digest = ?) AS per_address, COUNT(*) AS total FROM email_requests
        """, (address_digest,)).fetchone()
        if counts["per_address"] >= 5 or counts["total"] >= 60:
            return False
        database.execute("INSERT INTO email_requests VALUES (?, ?)", (address_digest, now))
        account = database.execute("SELECT is_active, local_only FROM accounts WHERE username = ?", (email,)).fetchone()
        if purpose == "signup" and account is not None:
            return False
        if purpose == "reset" and not (account and account["is_active"] and not account["local_only"]):
            return False
        database.execute("INSERT INTO email_codes VALUES (?, ?, ?, ?)", (code_digest, purpose, email, expires_at))
    return True


def email_for_code(database, digest, purpose, now):
    row = database.execute("""
        SELECT email FROM email_codes WHERE digest = ? AND purpose = ? AND expires_at > ?
    """, (digest, purpose, now)).fetchone()
    return row["email"] if row else None


def consume_email_code(database, code, purpose, email):
    digest, now = code
    cursor = database.execute("""
        DELETE FROM email_codes WHERE digest = ? AND purpose = ? AND email = ? AND expires_at > ?
    """, (digest, purpose, email, now))
    return cursor.rowcount == 1


def reset_account_password(database, email, password_hash, code):
    with database:
        begin_write(database)
        if not consume_email_code(database, code, "reset", email):
            return False
        account = database.execute("""
            UPDATE accounts SET password_hash = ?, session_version = session_version + 1
            WHERE username = ? AND is_active = 1 AND local_only = 0 RETURNING id
        """, (password_hash, email)).fetchone()
        if account is None:
            return False
        database.execute("DELETE FROM admin_sessions WHERE account_id = ?", (account["id"],))
        database.execute("DELETE FROM email_codes WHERE purpose = 'reset' AND email = ?", (email,))
    return True


def load_settings(database, account_id):
    row = database.execute("SELECT settings FROM account_settings WHERE account_id = ?", (account_id,)).fetchone()
    return RuleSettings(**json.loads(row["settings"])) if row else RuleSettings()


def save_settings(database, account_id, settings):
    with database:
        database.execute("""
            INSERT INTO account_settings (account_id, settings) VALUES (?, ?)
            ON CONFLICT (account_id) DO UPDATE SET settings = excluded.settings
        """, (account_id, json.dumps(asdict(settings))))


def analysis_settings(analysis):
    # Version-zero snapshots omitted the switches because all three rules were enabled.
    return RuleSettings(**json.loads(analysis["rule_settings"]))


def record_admin_action(database, actor_id, action, target_type, target_id):
    """Insert the audit entry in the transaction that changes the record."""
    database.execute("""
        INSERT INTO admin_audit (actor_id, action, target_type, target_id, created_at)
        VALUES (?, ?, ?, ?, ?)
    """, (actor_id, action, target_type, str(target_id), datetime.now(timezone.utc).isoformat(timespec="microseconds")))


def record_investigation(database, analysis_id, position, status, note, *, actor_id=None):
    with database:
        begin_write(database)
        event = database.execute(f"""
            SELECT {CURRENT_STATUS} AS status FROM events e
            WHERE e.analysis_id = ? AND e.position = ? AND (e.rule_flag OR e.ml_flag)
        """, (analysis_id, position)).fetchone()
        if event is None:
            return None
        changed_status = status if status and status != event["status"] else None
        if not changed_status and not note:
            return False
        database.execute("""
            INSERT INTO investigation_history (analysis_id, position, created_at, status, note)
            VALUES (?, ?, ?, ?, ?)
        """, (analysis_id, position, datetime.now(timezone.utc).isoformat(timespec="microseconds"),
              changed_status, note or None))
        if actor_id is not None:
            action = f"Set review status to {INVESTIGATION_STATUSES[changed_status]}" if changed_status else "Added investigation note"
            record_admin_action(database, actor_id, action, "Alert", f"{analysis_id}/{position}")
    return True


def save_analysis(database, filename, file_bytes, events, alerts, scores, settings, model_version,
                  model_message, model_training_data=None, *, account_id, payload=None):
    rows = []
    reasons = []
    for position, (event, score) in enumerate(zip(events.itertuples(index=False), scores, strict=True), start=1):
        rules = alerts.get(event.source_row, ())
        ml_flag = score is not None and score < 0
        rows.append((position, event.source_row, event.timestamp.isoformat().replace("+00:00", "Z"),
                     event.timestamp.value // 1_000_000_000, event.username, event.ip_address,
                     event.status, bool(rules), ml_flag, score))
        reasons.extend((position, "Rule", name, reason) for name, reason in rules)
        if ml_flag:
            reasons.append((position, "ML", "Isolation Forest",
                            "Negative anomaly score. The login pattern was unusual relative to the synthetic baseline."))

    with database:
        # Keep links and open forms bound to the original record after a deletion.
        analysis_id = database.execute(
            "UPDATE analysis_sequence SET last_id = last_id + 1 WHERE id = 1 RETURNING last_id"
        ).fetchone()[0]
        database.execute(
            """INSERT INTO analyses (id, filename, file_bytes, created_at, rule_settings, model_version,
                                     model_message, model_training_data, account_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (analysis_id, filename, file_bytes, datetime.now(timezone.utc).isoformat(timespec="seconds"),
             json.dumps(asdict(settings)), model_version, model_message, model_training_data, account_id),
        )
        event_rows = ((analysis_id, *row) for row in rows)
        alert_rows = ((analysis_id, *reason) for reason in reasons)
        if isinstance(database, postgres.Database):
            database.copy_rows("events", (
                "analysis_id", "position", "source_row", "timestamp", "epoch_seconds", "username",
                "ip_address", "status", "rule_flag", "ml_flag", "anomaly_score",
            ), event_rows)
            if reasons:
                database.copy_rows("alerts", ("analysis_id", "position", "method", "name", "reason"), alert_rows)
        else:
            database.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", event_rows)
            database.executemany("INSERT INTO alerts VALUES (?, ?, ?, ?, ?)", alert_rows)
        if payload is not None:
            database.execute("INSERT INTO analysis_uploads (analysis_id, payload) VALUES (?, ?)",
                             (analysis_id, payload))
    return analysis_id


def history(database, account_id):
    return database.execute("""
        SELECT a.*, COUNT(e.position) AS total, COUNT(CASE WHEN e.rule_flag OR e.ml_flag THEN 1 END) AS suspicious
        FROM analyses a JOIN events e ON e.analysis_id = a.id
        WHERE a.account_id = ?
        GROUP BY a.id ORDER BY a.id DESC
    """, (account_id,)).fetchall()


def dashboard_data(database, analysis_id):
    totals = database.execute("""
        SELECT COUNT(*) AS total, COUNT(CASE WHEN status = 'success' THEN 1 END) AS successful,
               COUNT(CASE WHEN status = 'failed' THEN 1 END) AS failed,
               COUNT(CASE WHEN rule_flag OR ml_flag THEN 1 END) AS suspicious,
               COUNT(CASE WHEN rule_flag THEN 1 END) AS rules, COUNT(CASE WHEN ml_flag THEN 1 END) AS ml,
               COUNT(CASE WHEN rule_flag AND NOT ml_flag THEN 1 END) AS rule_only,
               COUNT(CASE WHEN ml_flag AND NOT rule_flag THEN 1 END) AS ml_only,
               COUNT(CASE WHEN rule_flag AND ml_flag THEN 1 END) AS combined,
               COUNT(anomaly_score) AS scored,
               MIN(epoch_seconds) AS earliest, MAX(epoch_seconds) AS latest
        FROM events WHERE analysis_id = ?
    """, (analysis_id,)).fetchone()
    top_ips = database.execute("""
        SELECT ip_address, COUNT(*) AS total FROM events
        WHERE analysis_id = ? AND (rule_flag OR ml_flag)
        GROUP BY ip_address ORDER BY total DESC, ip_address LIMIT 8
    """, (analysis_id,)).fetchall()

    if not totals["total"]:
        return totals, top_ips, [], 60
    span = totals["latest"] - totals["earliest"]
    choices = (60, 300, 900, 3600, 3 * 3600, 12 * 3600, 86400, 7 * 86400, 30 * 86400)
    width = next((seconds for seconds in choices if span < 38 * seconds), max(1, (span + 36) // 37))
    start = totals["earliest"] // width * width
    activity = {row["bucket"]: row["total"] for row in database.execute("""
        SELECT (epoch_seconds - ?) / ? AS bucket, COUNT(*) AS total
        FROM events WHERE analysis_id = ? GROUP BY bucket
    """, (start, width, analysis_id))}
    timestamp_format = "%Y-%m-%d %H:%M:%S" if width % 60 else "%Y-%m-%d %H:%M"
    timeline = [
        {"label": datetime.fromtimestamp(start + bucket * width, timezone.utc).strftime(timestamp_format),
         "total": activity.get(bucket, 0)}
        for bucket in range((totals["latest"] - start) // width + 1)
    ]
    return totals, top_ips, timeline, width


DETECTION_FILTERS = {
    "suspicious": "(e.rule_flag OR e.ml_flag)",
    "rule": "e.rule_flag AND NOT e.ml_flag",
    "ml": "e.ml_flag AND NOT e.rule_flag",
    "both": "e.rule_flag AND e.ml_flag",
    "clear": "NOT e.rule_flag AND NOT e.ml_flag",
}


def event_query(analysis_id, detection, status="", search="", investigation="", entity=None):
    conditions = ["e.analysis_id = ?"]
    values = [analysis_id]
    if detection in DETECTION_FILTERS:
        conditions.append(DETECTION_FILTERS[detection])
    if status in ("success", "failed"):
        conditions.append("e.status = ?")
        values.append(status)
    if search:
        conditions.append("(instr(lower(e.username), lower(?)) > 0 OR instr(lower(e.ip_address), lower(?)) > 0)")
        values.extend([search, search])
    if investigation == "open":
        conditions.extend([DETECTION_FILTERS["suspicious"], f"{CURRENT_STATUS} IN (?, ?)"])
        values.extend(("new", "investigating"))
    elif investigation in INVESTIGATION_STATUSES:
        conditions.extend([DETECTION_FILTERS["suspicious"], f"{CURRENT_STATUS} = ?"])
        values.append(investigation)
    if entity:
        kind, value = entity
        conditions.append(f"e.{ENTITY_COLUMNS[kind]} = ?")
        values.append(value)
    return " AND ".join(conditions), values


def fetch_events(database, where, values, limit=None, offset=0, *, newest_first=False):
    direction = "DESC" if newest_first else "ASC"
    reason_query = """
        SELECT json_group_array(json_object('method', method, 'name', name, 'reason', reason))
        FROM (SELECT method, name, reason FROM alerts a
              WHERE a.analysis_id = e.analysis_id AND a.position = e.position
              ORDER BY method DESC, name)
    """
    if isinstance(database, postgres.Database):
        reason_query = """
            SELECT COALESCE(json_agg(json_build_object('method', method, 'name', name, 'reason', reason)
                                     ORDER BY method DESC, name), '[]'::json)::text
            FROM alerts a WHERE a.analysis_id = e.analysis_id AND a.position = e.position
        """
    query = f"""
        SELECT e.*, CASE WHEN e.rule_flag OR e.ml_flag THEN {CURRENT_STATUS} END AS investigation_status,
               ({reason_query}) AS reasons
        FROM events e WHERE {where} ORDER BY e.position {direction}
    """
    if limit is not None:
        query += " LIMIT ? OFFSET ?"
        values = [*values, limit, offset]
    for row in database.execute(query, values):
        yield {**dict(row), "reasons": json.loads(row["reasons"]),
               "rule_flag": int(row["rule_flag"]), "ml_flag": int(row["ml_flag"])}


def count_events(database, where, values):
    return database.execute(f"SELECT COUNT(*) FROM events e WHERE {where}", values).fetchone()[0]


def entity_totals(database, analysis_id, entity):
    where, values = event_query(analysis_id, "all", entity=entity)
    return database.execute(f"""
        SELECT COUNT(*) AS total, COUNT(CASE WHEN status = 'success' THEN 1 END) AS successful,
               COUNT(CASE WHEN status = 'failed' THEN 1 END) AS failed,
               COUNT(CASE WHEN rule_flag OR ml_flag THEN 1 END) AS suspicious
        FROM events e WHERE {where}
    """, values).fetchone()


def count_investigation(database, analysis_id, position):
    return database.execute("""
        SELECT COUNT(*) FROM investigation_history WHERE analysis_id = ? AND position = ?
    """, (analysis_id, position)).fetchone()[0]


def investigation_history(database, analysis_id, position, limit, offset):
    return database.execute("""
        SELECT created_at, status, note FROM investigation_history
        WHERE analysis_id = ? AND position = ? ORDER BY id DESC LIMIT ? OFFSET ?
    """, (analysis_id, position, limit, offset)).fetchall()


def context_query(event, reason, settings):
    """Find the earlier records used by a reason, with the detector's inclusive UTC cutoff."""
    is_ml = reason == "Isolation Forest"
    minutes = MODEL_WINDOW_MINUTES if is_ml else settings.window_minutes
    cutoff_ns = pd.Timestamp(event["timestamp"]).value - minutes * 60 * 1_000_000_000
    cutoff = pd.Timestamp(max(pd.Timestamp.min.value, cutoff_ns), unit="ns", tz="UTC")
    login_status = "failed" if reason in ("Repeated IP failures", "Success after failures") else ""
    where, values = event_query(event["analysis_id"], "all", login_status, entity=("ip", event["ip_address"]))
    # Stripping Z keeps whole-second and fractional ISO timestamps in chronological order.
    where += " AND e.position < ? AND substr(e.timestamp, 1, length(e.timestamp) - 1) >= ?"
    values.extend([event["position"], cutoff.isoformat().removesuffix("+00:00")])
    if reason == "Success after failures":
        where += " AND e.username = ?"
        values.append(event["username"])
    return where, values
