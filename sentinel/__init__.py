"""Flask routes for a local login analysis application."""

import csv
from dataclasses import asdict
from datetime import datetime, timezone
import io
import os
from pathlib import Path
import secrets

from flask import Flask, abort, g, jsonify, redirect, render_template, request, send_file, send_from_directory, session, url_for
from werkzeug.security import generate_password_hash

from . import storage
from .admin import register_admin
from .auth import (
    ACCOUNT_USERNAME, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH,
    active_admin_session, authenticate, csrf_token, end_session, start_admin_session, start_session, valid_csrf,
)
from .config import DATABASE_NAME, MODEL_NAME, ROOT, runtime_directory, trusted_hosts
from .detection import RULE_LIMITS, RULES, RuleSettings, rule_alerts
from .ingest import InvalidCSV, MAX_BYTES, parse_csv
from .model import load_model, score_events
from .pdf_report import build_pdf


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


def rule_form_fields(form, defaults=None):
    names = [*RULE_LIMITS, *(name for name, _, _, _ in RULES)]
    fallback = asdict(defaults) if defaults else {}
    return {name: form.get(name, fallback.get(name, "")) for name in names}


def parse_rule_form(fields):
    counts = {name: int(fields[name]) for name in RULE_LIMITS}
    switches = {}
    for name, _, _, _ in RULES:
        value = fields[name]
        if value not in (True, False, "1", "0"):
            raise ValueError("Choose Enabled or Disabled for each rule.")
        switches[name] = value in (True, "1")
    return RuleSettings(**counts, **switches)


def interval_label(seconds):
    for unit, duration in (("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1)):
        if seconds % duration == 0:
            count = seconds // duration
            return f"{count} {unit}{'s' if count != 1 else ''}"


def safe_cell(value):
    if isinstance(value, str):
        leading = value.lstrip()
        if value.startswith(("\t", "\r", "\n")) or leading.startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠")):
            return "'" + value
    return value


def analysis_url(endpoint, **values):
    if request.blueprint == "admin":
        endpoint = f"admin.{endpoint}"
    return url_for(endpoint, **values)


def create_app(config=None):
    runtime = runtime_directory()
    on_render = os.environ.get("RENDER") == "true"
    secret_key = os.environ.get("SENTINEL_SECRET_KEY", "")
    if on_render and len(secret_key.strip()) < 32:
        raise RuntimeError("Set SENTINEL_SECRET_KEY to a private random value of at least 32 characters on Render.")

    app = Flask(__name__, instance_path=str(runtime))
    app.config.from_mapping(
        DEBUG=False,
        SECRET_KEY=secret_key or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=MAX_BYTES + 128 * 1024,
        MAX_FORM_PARTS=12,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=on_render or os.environ.get("SENTINEL_SECURE_COOKIE") == "1",
        TRUSTED_HOSTS=trusted_hosts(),
        DATABASE=runtime / DATABASE_NAME,
        MODEL_PATH=runtime / MODEL_NAME,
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
        if analysis_id > (1 << 63) - 1:
            abort(404)
        if request.blueprint == "admin":
            analysis = database().execute("""
                SELECT a.*, EXISTS(SELECT 1 FROM analysis_uploads WHERE analysis_id = a.id) AS original_available
                FROM analyses a WHERE a.id = ?
            """, (analysis_id,)).fetchone()
        else:
            analysis = database().execute("SELECT * FROM analyses WHERE id = ? AND account_id = ?",
                                          (analysis_id, g.account["id"])).fetchone()
        if analysis is None:
            abort(404)
        return analysis

    app.jinja_env.globals.update(csrf_token=csrf_token, detection_label=detection_label,
                                 analysis_url=analysis_url,
                                 rules=RULES, rule_limits=RULE_LIMITS,
                                 investigation_statuses=storage.INVESTIGATION_STATUSES)

    @app.before_request
    def load_account():
        account_id = session.get("account_id")
        g.account = None
        g.admin_authorized = False
        if account_id is not None:
            g.account = database().execute(
                "SELECT id, username, is_admin, session_version FROM accounts WHERE id = ? AND is_active = 1",
                (account_id,),
            ).fetchone()
            if g.account is None or g.account["session_version"] != session.get("account_version", 0):
                session.clear()
                g.account = None
        token = session.get("admin_token")
        if token:
            g.admin_authorized = bool(g.account and active_admin_session(database(), account_id, token))
            if not g.admin_authorized:
                session.clear()
                g.account = None
        if g.account or request.blueprint == "admin" or request.endpoint in (None, "index", "static", "login", "register"):
            return
        if request.accept_mimetypes.best == "application/json":
            return jsonify(errors=["Log in to continue."]), 401
        return redirect(url_for("login"), code=303)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.admin_authorized:
            return redirect(url_for("admin.index"), code=303)
        if g.account and not g.account["is_admin"]:
            return redirect(url_for("upload"), code=303)
        if request.method == "GET":
            return render_template("auth.html")
        if not valid_csrf():
            return render_template("auth.html", error="The form expired. Enter your details and try again."), 400

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        connection = database()
        account = authenticate(connection, username, password)
        if account:
            if not account["is_admin"]:
                start_session(connection, account["id"], account["session_version"])
                return redirect(url_for("upload"), code=303)
            if start_admin_session(connection, account):
                return redirect(url_for("admin.index"), code=303)
        return render_template("auth.html", username=username[:32], error="Incorrect username or password."), 401

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.account:
            return redirect(url_for("upload"), code=303)
        if request.method == "GET":
            return render_template("auth.html")
        if not valid_csrf():
            return render_template("auth.html", error="The form expired. Enter your details and try again."), 400

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not ACCOUNT_USERNAME.fullmatch(username):
            field, error = "username", "Use 3 to 32 letters, numbers, dots, hyphens, or underscores."
        elif not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
            field, error = "password", "Enter a password with 12 to 128 characters."
        elif password != request.form.get("confirm_password"):
            field, error = "confirm_password", "The passwords must match."
        else:
            account_id = storage.create_account(database(), username, generate_password_hash(password))
            if account_id is not None:
                start_session(database(), account_id)
                return redirect(url_for("upload"), code=303)
            return render_template("auth.html", username=username,
                                   field_errors={"username": "That username is already taken."}), 409
        return render_template("auth.html", username=username[:32], field_errors={field: error}), 400

    @app.post("/logout")
    def logout():
        if not valid_csrf():
            abort(400, description="The form expired. Reload and try again.")
        end_session(database())
        return redirect(url_for("login"), code=303)

    def upload_page(errors=(), status=200, settings=None, override=False):
        if errors and request.accept_mimetypes.best == "application/json":
            return jsonify(errors=errors), status
        return render_template("upload.html", errors=errors, override=override,
                               settings=settings or asdict(storage.load_settings(database(), g.account["id"])),
                               max_bytes=MAX_BYTES,
                               model_ready=Path(app.config["MODEL_PATH"]).is_file()), status

    @app.route("/settings", methods=["GET", "POST"])
    def settings():
        current = asdict(storage.load_settings(database(), g.account["id"]))
        if request.method == "GET":
            return render_template("settings.html", settings=current, saved=request.args.get("saved") == "1")
        if not valid_csrf():
            return render_template("settings.html", settings=current,
                                   error="The form expired. Reload and try again."), 400
        fields = rule_form_fields(request.form)
        try:
            updated = parse_rule_form(fields)
        except ValueError:
            return render_template("settings.html", settings=fields, error=(
                "Enter whole numbers from 1 to 1,440 for minutes and 1 to 50,000 for counts, "
                "and choose Enabled or Disabled for each rule."
            )), 400
        storage.save_settings(database(), g.account["id"], updated)
        return redirect(url_for("settings", saved=1), code=303)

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
        return redirect(url_for("upload" if g.account else "login"))

    @app.route("/upload", methods=["GET", "POST"])
    def upload():
        if request.method == "GET":
            return upload_page()

        if not valid_csrf():
            return upload_page(["The form expired. Reload the upload page and try again."], 400)

        defaults = storage.load_settings(database(), g.account["id"])
        override = request.form.get("override_rules") == "1"
        use_defaults = request.form.get("upload_form") == "1" and not override
        submitted_settings = asdict(defaults) if use_defaults else rule_form_fields(request.form, defaults)
        try:
            settings = parse_rule_form(submitted_settings)
        except ValueError:
            return upload_page(["Check that counts are 1 to 50,000, minutes are 1 to 1,440, "
                                "and each rule is Enabled or Disabled."],
                               400, submitted_settings, override)

        uploaded = request.files.get("file")
        filename = uploaded.filename.replace("\\", "/").rsplit("/", 1)[-1] if uploaded and uploaded.filename else ""
        if not filename.lower().endswith(".csv"):
            return upload_page(["Choose a file with a .csv extension."], 400, submitted_settings, override)
        payload = uploaded.stream.read(MAX_BYTES + 1)
        try:
            events = parse_csv(payload)
        except InvalidCSV as error:
            status = 413 if len(payload) > MAX_BYTES else 400
            return upload_page(error.messages, status, submitted_settings, override)

        rules = rule_alerts(events, settings)
        bundle, message = load_model(app.config["MODEL_PATH"])
        scores = score_events(events, bundle)
        metadata = bundle["metadata"] if bundle is not None else {}
        analysis_id = storage.save_analysis(database(), filename[:255], len(payload), events, rules,
                                            scores, settings, metadata.get("version"), message,
                                            metadata.get("training_data"), account_id=g.account["id"], payload=payload)
        location = url_for("dashboard", analysis_id=analysis_id)
        if request.accept_mimetypes.best == "application/json":
            return jsonify(location=location), 201
        return redirect(location, code=303)

    @app.errorhandler(413)
    def oversized(error):
        if request.endpoint == "upload" and g.account:
            return upload_page(["The upload exceeds the 10 MB file limit."], 413)
        return error

    @app.get("/samples/<kind>.csv")
    def sample(kind):
        if kind not in ("normal", "suspicious"):
            abort(404)
        return send_from_directory(ROOT / "samples", kind + ".csv", as_attachment=True)

    @app.get("/analyses/<int:analysis_id>")
    def dashboard(analysis_id):
        analysis = get_analysis(analysis_id)
        totals, ips, timeline, bucket_seconds = storage.dashboard_data(database(), analysis_id)
        where, values = storage.event_query(analysis_id, "suspicious")
        recent = list(storage.fetch_events(database(), where, values, limit=5, newest_first=True))
        log_range = [
            datetime.fromtimestamp(totals[key], timezone.utc) for key in ("earliest", "latest")
        ] if totals["total"] else []
        charts = {"activity": timeline, "outcomes": [totals["successful"], totals["failed"]],
                  "ips": [dict(ip) for ip in ips]}
        return render_template("dashboard.html", analysis=analysis, totals=totals, ips=ips, timeline=timeline,
                               charts=charts, interval=interval_label(bucket_seconds), log_range=log_range,
                               recent=recent, ml_available=bool(totals["scored"] or totals["ml"]),
                               settings=asdict(storage.analysis_settings(analysis)))

    @app.get("/analyses/<int:analysis_id>/events")
    def events_view(analysis_id):
        analysis = get_analysis(analysis_id)
        return event_list(analysis)

    @app.get("/analyses/<int:analysis_id>/investigate/<kind>")
    def entity_view(analysis_id, kind):
        analysis = get_analysis(analysis_id)
        value = request.args.get("value", "")
        if kind not in storage.ENTITY_COLUMNS or not value or len(value) > 200:
            abort(404)
        entity = (kind, value)
        totals = storage.entity_totals(database(), analysis_id, entity)
        if not totals["total"]:
            abort(404)
        return event_list(analysis, entity, totals)

    def pagination(count, parameter="page"):
        pages = max(1, (count + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(pages, max(1, request.args.get(parameter, 1, type=int)))
        return page, pages, (page - 1) * PAGE_SIZE

    def event_list(analysis, entity=None, totals=None):
        default = "all" if entity else "suspicious"
        detection = request.args.get("detection", default)
        if detection not in DETECTION_LABELS:
            detection = default
        status = request.args.get("status", "")
        if status not in ("success", "failed"):
            status = ""
        search = request.args.get("q", "").strip()[:200]
        investigation = request.args.get("investigation", "")
        if investigation not in storage.INVESTIGATION_STATUSES:
            investigation = ""
        where, values = storage.event_query(analysis["id"], detection, status, search, investigation, entity)
        count = storage.count_events(database(), where, values)
        page, pages, offset = pagination(count)
        events = list(storage.fetch_events(database(), where, values, PAGE_SIZE, offset))
        list_args = {"analysis_id": analysis["id"]}
        if entity:
            list_args.update(kind=entity[0], value=entity[1])
        return render_template("events.html", analysis=analysis, events=events, filters=DETECTION_LABELS,
                               detection=detection, status=status, search=search, count=count,
                               offset=offset, page=page, pages=pages, investigation=investigation,
                               entity=entity, totals=totals, list_args=list_args)

    @app.route("/analyses/<int:analysis_id>/alerts/<int:position>", methods=["GET", "POST"])
    def alert_view(analysis_id, position):
        analysis = get_analysis(analysis_id)
        if position > (1 << 63) - 1:
            abort(404)
        where, values = storage.event_query(analysis_id, "suspicious")
        event = next(storage.fetch_events(database(), where + " AND e.position = ?", [*values, position]), None)
        if event is None:
            abort(404)
        error = ""
        note = ""
        new_status = ""
        if request.method == "POST":
            if not valid_csrf():
                error = "The form expired. Reload and try again."
            else:
                new_status = request.form.get("investigation_status", "")
                note = request.form.get("note", "").strip()
                if new_status and new_status not in storage.INVESTIGATION_STATUSES:
                    error = "Choose a valid investigation status."
                elif len(note) > 2000 or "\x00" in note:
                    error = "Use up to 2,000 characters of plain text for the note."
                elif storage.record_investigation(database(), analysis_id, position, new_status, note,
                                                 actor_id=g.account["id"] if g.admin_authorized and
                                                 request.blueprint == "admin" else None):
                    return redirect(analysis_url("alert_view", analysis_id=analysis_id, position=position,
                                            saved=1, _anchor="investigation"), code=303)
                else:
                    error = "Choose a different status or enter a note."

        history_count = storage.count_investigation(database(), analysis_id, position)
        notes_page, notes_pages, notes_offset = pagination(history_count, "history_page")
        history = storage.investigation_history(database(), analysis_id, position, PAGE_SIZE, notes_offset)
        reason = request.args.get("reason", "")
        context, page, pages = [], 1, 1
        if reason:
            if reason not in {item["name"] for item in event["reasons"]}:
                abort(404)
            where, values = storage.context_query(event, reason, storage.analysis_settings(analysis))
            page, pages, offset = pagination(storage.count_events(database(), where, values))
            context = list(storage.fetch_events(database(), where, values, PAGE_SIZE, offset))
        return render_template("alert.html", analysis=analysis, event=event, history=history,
                               notes_page=notes_page, notes_pages=notes_pages, reason=reason, context=context,
                               page=page, pages=pages, note=note[:2000], new_status=new_status,
                               saved=request.args.get("saved") == "1", error=error), 400 if error else 200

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

    @app.get("/analyses/<int:analysis_id>/report.pdf")
    def pdf_report(analysis_id, *, download=True):
        connection = database()
        # Keep the totals and investigation statuses on the same SQLite snapshot.
        with connection:
            connection.execute("BEGIN")
            analysis = get_analysis(analysis_id)
            totals, _, _, _ = storage.dashboard_data(connection, analysis_id)
            where, values = storage.event_query(analysis_id, "suspicious")
            output = build_pdf(analysis, totals, storage.analysis_settings(analysis),
                               storage.fetch_events(connection, where, values), detection_label)
        return send_file(output, mimetype="application/pdf", as_attachment=download,
                         download_name=f"analysis-{analysis_id}.pdf")

    @app.get("/history")
    def history():
        return render_template("history.html", analyses=storage.history(database(), g.account["id"]))

    @app.get("/about")
    def about():
        return render_template("about.html")

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("missing.html"), 404

    register_admin(app, database, pagination, PAGE_SIZE)
    return app
