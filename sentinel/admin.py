"""Administrative views for accounts, analyses, investigations, and reports."""

from datetime import date, datetime, timedelta, timezone
from io import BytesIO

import click
from flask import Blueprint, abort, flash, g, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import generate_password_hash

from . import storage
from .auth import (
    ACCOUNT_USERNAME, MAX_EMAIL_LENGTH, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH,
    active_admin_session, authenticate, end_session, normalize_email, start_admin_session, valid_csrf,
)


ANALYSIS_VIEWS = {"dashboard", "events_view", "entity_view", "alert_view", "report", "pdf_report"}
DETECTIONS = {"suspicious": "Any flagged", "rule": "Rules only", "ml": "ML only", "both": "Rules + ML"}
ROLES = {"admin": "Administrator", "regular": "Regular user"}
STATES = {"active": "Active", "inactive": "Deactivated"}
ACCOUNT_COLUMNS = """SELECT u.id, u.username, u.is_admin, u.is_active,
    (SELECT COUNT(*) FROM analyses a WHERE a.account_id = u.id) AS analyses"""
ANALYSIS_RECORDS = "FROM analyses a LEFT JOIN accounts u ON u.id = a.account_id"
ANALYSIS_COLUMNS = """
    SELECT a.id, a.filename, a.created_at, u.username, u.id AS owner_id,
           (SELECT COUNT(*) FROM events e WHERE e.analysis_id = a.id) AS total,
           (SELECT COUNT(*) FROM events e WHERE e.analysis_id = a.id AND (e.rule_flag OR e.ml_flag)) AS flagged
"""
ALERT_RECORDS = """
    FROM events e JOIN analyses a ON a.id = e.analysis_id
    LEFT JOIN accounts u ON u.id = a.account_id
"""
ALERT_COLUMNS = f"""
    SELECT e.analysis_id, e.position, e.source_row, e.timestamp, e.rule_flag, e.ml_flag,
           a.filename, u.username, {storage.CURRENT_STATUS} AS investigation_status
"""
ALERT_ORDER = "e.epoch_seconds DESC, e.analysis_id DESC, e.position DESC"
AUDIT_RECORDS = "FROM admin_audit h LEFT JOIN accounts u ON u.id = h.actor_id"
AUDIT_COLUMNS = "SELECT h.*, COALESCE(u.username, 'CLI') AS actor"


def text_filter(name="q"):
    return request.args.get(name, "").strip()[:MAX_EMAIL_LENGTH]


def choice_filter(name, choices):
    choice = request.args.get(name, "")
    return choice if choice in choices else ""


def dates_filter(column, conditions, values):
    if not request.args.get("from") and not request.args.get("to"):
        return {}
    dates = {}
    for name, operator in (("from", ">="), ("to", "<=")):
        value = request.args.get(name, "")
        if not value:
            continue
        try:
            dates[name] = date.fromisoformat(value).isoformat()
        except ValueError:
            abort(400, description="Enter valid start and end dates.")
        conditions.append(f"substr({column}, 1, 10) {operator} ?")
        values.append(dates[name])
    if dates.get("from") and dates.get("to") and dates["from"] > dates["to"]:
        abort(400, description="The start date must be on or before the end date.")
    return dates


def active_admins(connection):
    return connection.execute("SELECT COUNT(*) FROM accounts WHERE is_admin = 1 AND is_active = 1").fetchone()[0]


def register_admin(app, database, pagination, page_size):
    admin = Blueprint("admin", __name__, url_prefix="/admin")

    @admin.before_request
    def require_admin():
        if request.endpoint == "admin.login":
            return
        if not g.admin_authorized:
            if request.endpoint != "admin.index" and g.account and not g.account["is_admin"]:
                abort(403, description="Your account does not have administrator access.")
            return redirect(url_for("admin.login"), code=303)
        if request.method == "POST":
            if not valid_csrf():
                abort(400, description="The form expired. Reload the page and try again.")
            if request.endpoint != "admin.logout":
                # Serialize permission checks, writes, and their audit entries.
                connection = database()
                connection.execute("BEGIN IMMEDIATE")
                if not active_admin_session(connection, g.account["id"], session["admin_token"]):
                    abort(403, description="Your administrator session has ended. Sign in again.")

    @admin.errorhandler(400)
    @admin.errorhandler(403)
    @admin.errorhandler(404)
    @admin.errorhandler(409)
    def admin_error(error):
        return render_template("admin/error.html", error=error), error.code

    @admin.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            if g.admin_authorized:
                return redirect(url_for("admin.index"), code=303)
            return render_template("auth.html")
        if not valid_csrf():
            return render_template("auth.html", error="The form expired. Enter your details and try again."), 400

        username = request.form.get("username", "").strip()
        connection = database()
        account = authenticate(connection, username, request.form.get("password", ""))
        if account and account["is_admin"] and start_admin_session(connection, account):
            return redirect(url_for("admin.index"), code=303)
        return render_template("auth.html", username=username[:MAX_EMAIL_LENGTH],
                               error="Incorrect administrator credentials."), 401

    @admin.post("/logout")
    def logout():
        end_session(database())
        return redirect(url_for("admin.login"), code=303)

    def paged(columns, source, conditions, values, order):
        where = "WHERE " + " AND ".join(conditions) if conditions else ""
        connection = database()
        count = connection.execute(f"SELECT COUNT(*) {source} {where}", values).fetchone()[0]
        page, pages, offset = pagination(count)
        records = connection.execute(f"{columns} {source} {where} ORDER BY {order} LIMIT ? OFFSET ?",
                                     [*values, page_size, offset]).fetchall()
        return dict(records=records, count=count, page=page, pages=pages)

    @admin.get("/", strict_slashes=False)
    def index():
        connection = database()
        totals = connection.execute("""
            SELECT (SELECT COUNT(*) FROM accounts) AS accounts,
                   (SELECT COUNT(*) FROM accounts WHERE is_admin = 1 AND is_active = 1) AS admins,
                   (SELECT COUNT(*) FROM analyses) AS analyses,
                   (SELECT COUNT(*) FROM analyses) AS uploads,
                   COUNT(*) AS events,
                   COUNT(CASE WHEN status = 'failed' THEN 1 END) AS failed,
                   COUNT(CASE WHEN rule_flag OR ml_flag THEN 1 END) AS flagged,
                   COUNT(CASE WHEN rule_flag AND NOT ml_flag THEN 1 END) AS rule_only,
                   COUNT(CASE WHEN ml_flag AND NOT rule_flag THEN 1 END) AS ml_only,
                   COUNT(CASE WHEN rule_flag AND ml_flag THEN 1 END) AS combined
            FROM events
        """).fetchone()
        recent = connection.execute(f"{ANALYSIS_COLUMNS} {ANALYSIS_RECORDS} ORDER BY a.id DESC LIMIT 5").fetchall()
        alerts = connection.execute(f"""
            {ALERT_COLUMNS} {ALERT_RECORDS} WHERE (e.rule_flag OR e.ml_flag) ORDER BY {ALERT_ORDER} LIMIT 5
        """).fetchall()
        today = datetime.now(timezone.utc).date()
        days = [(today - timedelta(days=ago)).isoformat() for ago in range(29, -1, -1)]
        daily = dict(connection.execute("""
            SELECT substr(created_at, 1, 10), COUNT(*) FROM analyses
            WHERE created_at >= ? AND created_at < ? GROUP BY substr(created_at, 1, 10)
        """, (days[0], (today + timedelta(days=1)).isoformat())))
        activity = [{"day": day, "total": daily.get(day, 0)} for day in days]
        breakdown = {key: totals[key] for key in ("rule_only", "ml_only", "combined")}
        return render_template("admin/dashboard.html", totals=totals, records=recent, alerts=alerts,
                               activity=activity, breakdown=breakdown)

    @admin.get("/accounts")
    def accounts():
        search = text_filter()
        role = choice_filter("role", ROLES)
        state = choice_filter("state", STATES)
        conditions = ["instr(lower(u.username), lower(?)) > 0"]
        values = [search]
        if role:
            conditions.append("u.is_admin = ?")
            values.append(int(role == "admin"))
        if state:
            conditions.append("u.is_active = ?")
            values.append(int(state == "active"))
        return render_template("admin/accounts.html", **paged(ACCOUNT_COLUMNS, "FROM accounts u",
                               conditions, values, "u.username"), filters={"q": search, "role": role, "state": state},
                               roles=ROLES, states=STATES)

    def get_account(account_id):
        if account_id > (1 << 63) - 1:
            abort(404)
        account = database().execute(f"{ACCOUNT_COLUMNS} FROM accounts u WHERE u.id = ?", (account_id,)).fetchone()
        if account is None:
            abort(404)
        return account

    @admin.get("/accounts/<int:account_id>")
    def account_detail(account_id):
        account = get_account(account_id)
        rows = paged(ANALYSIS_COLUMNS, ANALYSIS_RECORDS, ["a.account_id = ?"], [account_id], "a.id DESC")
        connection = database()
        return render_template("admin/account.html", account=account, **rows, filters={},
                               sole_admin=storage.sole_admin_enabled(connection),
                               can_remove=not account["is_admin"] or not account["is_active"] or active_admins(connection) > 1)

    @admin.route("/accounts/<int:account_id>/role", methods=["GET", "POST"])
    @admin.route("/accounts/<int:account_id>/status", methods=["GET", "POST"], endpoint="status")
    def role(account_id):
        account = get_account(account_id)
        changing_role = request.endpoint == "admin.role"
        field, column, options = ("role", "is_admin", ROLES) if changing_role else ("state", "is_active", STATES)
        enable = "admin" if changing_role else "active"
        if changing_role and not account["is_admin"] and storage.sole_admin_enabled(database()):
            abort(403, description="This database allows only one administrator.")
        if account[column] and account["is_admin"] and account["is_active"] and active_admins(database()) == 1:
            abort(403, description="The last active administrator must keep administrator access and remain active.")

        if request.method == "POST":
            desired = request.form.get(field)
            if request.form.get("confirm") != "yes" or desired not in options:
                abort(400, description="Confirm the account change before submitting.")
            enabled = desired == enable
            if enabled == bool(account[column]):
                abort(409, description="The account already has the selected role or status.")
            connection = database()
            with connection:
                if changing_role:
                    connection.execute("UPDATE accounts SET is_admin = ? WHERE id = ?", (enabled, account_id))
                    action = "Granted administrator access" if enabled else "Revoked administrator access"
                else:
                    connection.execute("""
                        UPDATE accounts SET is_active = ?, session_version = session_version + 1 WHERE id = ?
                    """, (enabled, account_id))
                    action = "Activated account" if enabled else "Deactivated account"
                if not enabled:
                    connection.execute("DELETE FROM admin_sessions WHERE account_id = ?", (account_id,))
                storage.record_admin_action(connection, g.account["id"], action, "Account", account_id)
            if account_id == g.account["id"]:
                end_session(connection)
                flash(f"{action} for {account['username']}.", "success")
                return redirect(url_for("admin.login"), code=303)
            if changing_role:
                flash(f"Administrator access {'granted to' if enabled else 'revoked for'} {account['username']}.",
                      "success")
            else:
                flash(f"{action} for {account['username']}.", "success")
            return redirect(url_for("admin.accounts"), code=303)
        return render_template("admin/confirm.html", account=account, changing_role=changing_role)

    @admin.get("/analyses")
    @admin.get("/reports", endpoint="reports")
    def analyses():
        reports = request.endpoint == "admin.reports"
        search = text_filter()
        owner = text_filter("owner")
        choices = {"flagged": "Any flagged", "rule": "Rules only", "ml": "ML only",
                   "both": "Rules + ML", "clear": "No flagged events"}
        category = choice_filter("flags", choices)
        conditions = ["""(instr(lower(a.filename), lower(?)) > 0
                       OR instr(lower(COALESCE(u.username, '')), lower(?)) > 0 OR CAST(a.id AS TEXT) = ?)"""]
        values = [search, search, search]
        if owner:
            conditions.append("u.username = ? COLLATE NOCASE")
            values.append(owner)
        if category:
            detection = storage.DETECTION_FILTERS["suspicious" if category in {"flagged", "clear"} else category]
            exists = "NOT EXISTS" if category == "clear" else "EXISTS"
            conditions.append(f"{exists} (SELECT 1 FROM events e WHERE e.analysis_id = a.id AND ({detection}))")
        dates = dates_filter("a.created_at", conditions, values)
        return render_template("admin/analyses.html", **paged(ANALYSIS_COLUMNS, ANALYSIS_RECORDS, conditions, values,
                               "a.id DESC"), reports=reports, choices=choices,
                               filters={"q": search, "owner": owner, "flags": category, **dates})

    @admin.get("/alerts")
    def alerts():
        owner = text_filter("owner")
        category = choice_filter("detection", DETECTIONS)
        state = choice_filter("status", storage.INVESTIGATION_STATUSES)
        conditions = ["(e.rule_flag OR e.ml_flag)"]
        values = []
        if owner:
            conditions.append("u.username = ? COLLATE NOCASE")
            values.append(owner)
        if category:
            conditions.append(f"({storage.DETECTION_FILTERS[category]})")
        if state:
            conditions.append(f"{storage.CURRENT_STATUS} = ?")
            values.append(state)
        dates = dates_filter("e.timestamp", conditions, values)
        return render_template("admin/alerts.html", **paged(ALERT_COLUMNS, ALERT_RECORDS, conditions, values,
                               ALERT_ORDER), choices=DETECTIONS,
                               filters={"owner": owner, "detection": category, "status": state, **dates})

    @admin.get("/audit")
    def audit():
        search = text_filter()
        where = """instr(lower(COALESCE(u.username, 'CLI') || ' ' || h.action || ' ' ||
                           h.target_type || ' ' || h.target_id), lower(?)) > 0"""
        return render_template("admin/audit.html", **paged(AUDIT_COLUMNS, AUDIT_RECORDS, [where], [search], "h.id DESC"),
                               filters={"q": search})

    @admin.get("/analyses/<int:analysis_id>/upload.csv")
    def upload_csv(analysis_id):
        if analysis_id > (1 << 63) - 1:
            abort(404)
        upload = database().execute("SELECT payload FROM analysis_uploads WHERE analysis_id = ?", (analysis_id,)).fetchone()
        if upload is None:
            abort(404)
        return send_file(BytesIO(upload["payload"]), mimetype="text/csv", as_attachment=True,
                         download_name=f"upload-{analysis_id}.csv")

    @admin.get("/analyses/<int:analysis_id>/preview.pdf")
    def preview_report(analysis_id):
        return app.view_functions["pdf_report"](analysis_id, download=False)

    @admin.route("/analyses/<int:analysis_id>/delete", methods=["GET", "POST"])
    def delete_analysis(analysis_id):
        if analysis_id > (1 << 63) - 1:
            abort(404)
        connection = database()
        analysis = connection.execute(f"{ANALYSIS_COLUMNS} {ANALYSIS_RECORDS} WHERE a.id = ?",
                                      (analysis_id,)).fetchone()
        if analysis is None:
            abort(404)
        if request.method == "POST":
            if request.form.get("confirm") != "yes":
                abort(400, description="Confirm the deletion before submitting.")
            with connection:
                connection.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
                storage.record_admin_action(connection, g.account["id"], "Deleted analysis", "Analysis", analysis_id)
            flash("Analysis deleted.", "success")
            return redirect(url_for("admin.analyses"), code=303)
        return render_template("admin/confirm.html", analysis=analysis)

    for rule in app.url_map.iter_rules():
        if rule.endpoint in ANALYSIS_VIEWS:
            admin.add_url_rule(rule.rule, rule.endpoint, app.view_functions[rule.endpoint],
                               methods=rule.methods - {"HEAD", "OPTIONS"})
    app.register_blueprint(admin)

    def validate_username(username):
        if not ACCOUNT_USERNAME.fullmatch(username):
            raise click.ClickException("Use 3 to 32 letters, numbers, dots, hyphens, or underscores.")

    def save_admin_credentials(username, password, *, update_existing=False):
        try:
            return storage.create_account(database(), username, generate_password_hash(password),
                                          is_admin=True, update_existing=update_existing)
        except storage.AdditionalAdministratorError as error:
            raise click.ClickException(str(error)) from error

    @app.cli.command("create-admin")
    @click.argument("username")
    def create_admin(username):
        """Create an administrator with a password entered at a hidden prompt."""
        validate_username(username)
        password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
        if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
            raise click.ClickException("Enter a password with 12 to 128 characters.")
        if save_admin_credentials(username, password) is None:
            raise click.ClickException("That username is already taken. Use grant-admin for an existing account.")
        click.echo(f"Created administrator {username}.")

    @app.cli.command("setup-admin")
    @click.argument("username")
    def setup_admin(username):
        """Create or update a local administrator using a hidden password prompt."""
        validate_username(username)
        password = click.prompt("Password", hide_input=True, confirmation_prompt=True, type=str)
        if not 1 <= len(password) <= MAX_PASSWORD_LENGTH:
            raise click.ClickException(f"Enter a password with 1 to {MAX_PASSWORD_LENGTH} characters.")
        save_admin_credentials(username, password, update_existing=True)
        click.echo(f"Administrator {username} is ready.")

    @app.cli.command("set-sole-admin")
    @click.argument("username")
    @click.option("--rename-from", required=True, help="Account to rename if the requested username is available.")
    def set_sole_admin(username, rename_from):
        """Set the password for the only administrator and revoke other administrator roles."""
        validate_username(username)
        validate_username(rename_from)
        password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
        if not 1 <= len(password) <= MAX_PASSWORD_LENGTH:
            raise click.ClickException(f"Enter a password with 1 to {MAX_PASSWORD_LENGTH} characters.")
        if storage.set_sole_admin(database(), username, rename_from, generate_password_hash(password)) is None:
            raise click.ClickException("No account found with either username.")
        click.echo(f"{username} is the only administrator.")

    @app.cli.command("grant-admin")
    @click.argument("username")
    def grant_admin(username):
        """Grant administrator access to an existing active account."""
        if normalize_email(username) is None:
            validate_username(username)
        with database() as connection:
            connection.execute("BEGIN IMMEDIATE")
            account = connection.execute(
                "SELECT id, username, is_admin, is_active FROM accounts WHERE username = ?", (username,)
            ).fetchone()
            if account is None or not account["is_active"]:
                raise click.ClickException("No active account found with that username.")
            if not account["is_admin"]:
                if storage.sole_admin_enabled(connection):
                    raise click.ClickException("This database allows only one administrator.")
                connection.execute("UPDATE accounts SET is_admin = 1 WHERE id = ?", (account["id"],))
                storage.record_admin_action(connection, None, "Granted administrator access", "Account", account["id"])
        click.echo(f"{account['username']} has administrator access.")
