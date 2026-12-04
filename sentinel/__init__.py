"""Flask routes for a local, single-user login analysis application."""

import csv
from hmac import compare_digest
import io
import json
import os
from pathlib import Path
import secrets

from flask import Flask, abort, g, redirect, render_template, request, send_from_directory, session, url_for

from . import storage
from .detection import RuleSettings, rule_alerts
from .ingest import InvalidCSV, MAX_BYTES, parse_csv
from .model import load_model, score_events


ROOT = Path(__file__).resolve().parents[1]
PAGE_SIZE = 25
DETECTION_LABELS = {
    "suspicious": "All flagged", "all": "All events", "rule": "Rules only",
    "ml": "ML only", "both": "Rules + ML", "clear": "Unflagged",
}


def detection_label(event):
    if event["rule_flag"] and event["ml_flag"]:
        return "Rules + ML"
    if event["rule_flag"]:
        return "Rules only"
    if event["ml_flag"]:
        return "ML only"
    return "Unflagged"


def safe_cell(value):
    if isinstance(value, str):
        leading = value.lstrip()
        if value.startswith(("\t", "\r", "\n")) or leading.startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠")):
            return "'" + value
    return value


def create_app(config=None):
    app = Flask(__name__, instance_path=str(ROOT / "instance"))
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SENTINEL_SECRET_KEY") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=MAX_BYTES + 128 * 1024,
        MAX_FORM_PARTS=12,
        SESSION_COOKIE_SAMESITE="Strict",
        TRUSTED_HOSTS=["127.0.0.1", "localhost", "[::1]"],
        DATABASE=ROOT / "instance" / "analyses.sqlite3",
        MODEL_PATH=ROOT / "instance" / "isolation_forest.joblib",
    )
    if config:
        app.config.update(config)
    database_path = Path(app.config["DATABASE"])
    database_path.parent.mkdir(parents=True, exist_ok=True)
    storage.initialize(database_path)

    def database():
        if "database" not in g:
            g.database = storage.connect(database_path)
        return g.database

    @app.teardown_appcontext
    def close_connection(_error):
        connection = g.pop("database", None)
        if connection is not None:
            connection.close()

    def get_analysis(analysis_id):
        analysis = database().execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        if analysis is None:
            abort(404)
        return analysis

    def csrf_token():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)
        return session["csrf_token"]

    app.jinja_env.globals.update(csrf_token=csrf_token, detection_label=detection_label)

    def upload_page(errors=(), status=200, settings=None):
        return render_template("upload.html", errors=errors, settings=settings or vars(RuleSettings()),
                               model_ready=Path(app.config["MODEL_PATH"]).is_file()), status

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        return response

    @app.get("/")
    def index():
        return redirect(url_for("upload"))

    @app.route("/upload", methods=["GET", "POST"])
    def upload():
        if request.method == "GET":
            return upload_page()

        submitted = request.form.get("csrf_token", "")
        token = session.get("csrf_token", "")
        if not token or not compare_digest(submitted.encode("utf-8"), token.encode("utf-8")):
            return upload_page(["The form expired. Reload the upload page and try again."], 400)

        submitted_settings = {name: request.form.get(name, str(default)) for name, default in vars(RuleSettings()).items()}
        try:
            bounds = {"window_minutes": 1440, "ip_failures": 50_000,
                      "distinct_usernames": 50_000, "prior_pair_failures": 50_000}
            settings = RuleSettings(**{name: int(value) for name, value in submitted_settings.items()})
            if any(value > bounds[name] for name, value in vars(settings).items()):
                raise ValueError
        except ValueError:
            return upload_page(["Use whole numbers from 1 to 1,440 for minutes and 1 to 50,000 for counts."],
                               400, submitted_settings)

        uploaded = request.files.get("file")
        filename = uploaded.filename.replace("\\", "/").rsplit("/", 1)[-1] if uploaded and uploaded.filename else ""
        if not filename.lower().endswith(".csv"):
            return upload_page(["Choose a file with a .csv extension."], 400, submitted_settings)
        payload = uploaded.stream.read(MAX_BYTES + 1)
        try:
            events = parse_csv(payload)
        except InvalidCSV as error:
            status = 413 if len(payload) > MAX_BYTES else 400
            return upload_page(error.messages, status, submitted_settings)

        rules = rule_alerts(events, settings)
        bundle, message = load_model(app.config["MODEL_PATH"])
        scores = score_events(events, bundle)
        model_version = bundle["metadata"]["version"] if bundle is not None else None
        analysis_id = storage.save_analysis(database(), filename[:255], len(payload), events, rules,
                                            scores, settings, model_version, message)
        return redirect(url_for("dashboard", analysis_id=analysis_id), code=303)

    @app.errorhandler(413)
    def oversized(_error):
        return upload_page(["The upload exceeds the 10 MB file limit."], 413)

    @app.get("/samples/<kind>.csv")
    def sample(kind):
        if kind not in ("normal", "suspicious"):
            abort(404)
        return send_from_directory(ROOT / "samples", kind + ".csv", as_attachment=True)

    @app.get("/analyses/<int:analysis_id>")
    def dashboard(analysis_id):
        analysis = get_analysis(analysis_id)
        totals, ips, timeline, bucket_seconds = storage.dashboard_data(database(), analysis_id)
        charts = {"activity": timeline, "outcomes": [totals["successful"], totals["failed"]],
                  "ips": [dict(ip) for ip in ips]}
        return render_template("dashboard.html", analysis=analysis, totals=totals, ips=ips, timeline=timeline,
                               charts=charts, bucket_seconds=bucket_seconds,
                               settings=json.loads(analysis["rule_settings"]))

    @app.get("/analyses/<int:analysis_id>/events")
    def events_view(analysis_id):
        analysis = get_analysis(analysis_id)
        detection = request.args.get("detection", "suspicious")
        if detection not in DETECTION_LABELS:
            detection = "suspicious"
        status = request.args.get("status", "")
        if status not in ("success", "failed"):
            status = ""
        search = request.args.get("q", "").strip()[:200]
        where, values = storage.event_query(analysis_id, detection, status, search)
        count = database().execute(f"SELECT COUNT(*) FROM events e WHERE {where}", values).fetchone()[0]
        pages = max(1, (count + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(pages, max(1, request.args.get("page", 1, type=int)))
        offset = (page - 1) * PAGE_SIZE
        events = list(storage.fetch_events(database(), where, values, PAGE_SIZE, offset))
        return render_template("events.html", analysis=analysis, events=events, filters=DETECTION_LABELS,
                               detection=detection, status=status, search=search, count=count,
                               offset=offset, page=page, pages=pages)

    @app.get("/analyses/<int:analysis_id>/report/<kind>.csv")
    def report(analysis_id, kind):
        analysis = get_analysis(analysis_id)
        if kind not in ("all", "suspicious"):
            abort(404)
        where, values = storage.event_query(analysis_id, kind)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["source_row", "timestamp_utc", "username", "ip_address", "status", "detection",
                         "rule_flag", "ml_flag", "anomaly_score", "detection_reasons", "model_version"])
        for event in storage.fetch_events(database(), where, values):
            reasons = " | ".join(f"{alert['name']}: {alert['reason']}" for alert in event["reasons"])
            cells = (event["source_row"], event["timestamp"], event["username"], event["ip_address"],
                     event["status"], detection_label(event), event["rule_flag"], event["ml_flag"],
                     event["anomaly_score"], reasons, analysis["model_version"])
            writer.writerow([safe_cell(value) for value in cells])
        return app.response_class(
            output.getvalue(), content_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="analysis-{analysis_id}-{kind}.csv"'},
        )

    @app.get("/history")
    def history():
        return render_template("history.html", analyses=storage.history(database()))

    @app.get("/about")
    def about():
        return render_template("about.html")

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("missing.html"), 404

    return app
