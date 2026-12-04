"""Store each analysis, its events, and individual reasons in one transaction."""

from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
import json
import sqlite3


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


def connect(path):
    database = sqlite3.connect(path)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys = ON")
    return database


def initialize(path):
    with closing(connect(path)) as database:
        database.executescript(SCHEMA)


def save_analysis(database, filename, file_bytes, events, alerts, scores, settings, model_version, model_message):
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
        cursor = database.execute(
            """INSERT INTO analyses (filename, file_bytes, created_at, rule_settings, model_version, model_message)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (filename, file_bytes, datetime.now(timezone.utc).isoformat(timespec="seconds"),
             json.dumps(asdict(settings)), model_version, model_message),
        )
        analysis_id = cursor.lastrowid
        database.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             ((analysis_id, *row) for row in rows))
        database.executemany("INSERT INTO alerts VALUES (?, ?, ?, ?, ?)",
                             ((analysis_id, *reason) for reason in reasons))
    return analysis_id


def history(database):
    return database.execute("""
        SELECT a.*, COUNT(e.position) AS total, SUM(e.rule_flag OR e.ml_flag) AS suspicious
        FROM analyses a JOIN events e ON e.analysis_id = a.id
        GROUP BY a.id ORDER BY a.id DESC
    """).fetchall()


def dashboard_data(database, analysis_id):
    totals = database.execute("""
        SELECT COUNT(*) AS total, SUM(status = 'success') AS successful, SUM(status = 'failed') AS failed,
               SUM(rule_flag OR ml_flag) AS suspicious, SUM(rule_flag) AS rules, SUM(ml_flag) AS ml,
               MIN(epoch_seconds) AS earliest, MAX(epoch_seconds) AS latest
        FROM events WHERE analysis_id = ?
    """, (analysis_id,)).fetchone()
    top_ips = database.execute("""
        SELECT ip_address, COUNT(*) AS total FROM events
        WHERE analysis_id = ? AND (rule_flag OR ml_flag)
        GROUP BY ip_address ORDER BY total DESC, ip_address LIMIT 8
    """, (analysis_id,)).fetchall()

    span = totals["latest"] - totals["earliest"]
    choices = (60, 300, 900, 3600, 3 * 3600, 12 * 3600, 86400, 7 * 86400, 30 * 86400)
    width = next((seconds for seconds in choices if span < 38 * seconds), max(1, (span + 36) // 37))
    start = totals["earliest"] // width * width
    activity = dict(database.execute("""
        SELECT (epoch_seconds - ?) / ? AS bucket, COUNT(*)
        FROM events WHERE analysis_id = ? GROUP BY bucket
    """, (start, width, analysis_id)))
    timeline = [
        {"label": datetime.fromtimestamp(start + bucket * width, timezone.utc).strftime("%Y-%m-%d %H:%M"),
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


def event_query(analysis_id, detection, status="", search=""):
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
    return " AND ".join(conditions), values


def fetch_events(database, where, values, limit=None, offset=0):
    query = f"""
        SELECT e.*, (
            SELECT json_group_array(json_object('method', method, 'name', name, 'reason', reason))
            FROM (SELECT method, name, reason FROM alerts a
                  WHERE a.analysis_id = e.analysis_id AND a.position = e.position
                  ORDER BY method DESC, name)
        ) AS reasons
        FROM events e WHERE {where} ORDER BY e.position
    """
    if limit is not None:
        query += " LIMIT ? OFFSET ?"
        values = [*values, limit, offset]
    for row in database.execute(query, values):
        yield {**dict(row), "reasons": json.loads(row["reasons"])}
