from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
import html
import json
import re

import pytest
from werkzeug.security import check_password_hash

from sentinel.detection import RuleSettings
from sentinel.ingest import parse_csv
from sentinel.storage import connect, save_analysis

from test_app import SAMPLES, app, credentials, email_registered_client, metrics, registered_client, token, upload


def grant_admin(app, username):
    result = app.test_cli_runner().invoke(args=["grant-admin", username])
    assert result.exit_code == 0, result.output


def admin_client(app, username="Operator"):
    registered_client(app, username)
    grant_admin(app, username)
    client = app.test_client()
    assert credentials(client, "/admin/login", username).headers["Location"] == "/admin/"
    return client


def test_admin_login_access_logout_and_cookie_revocation(app):
    regular = registered_client(app, "Regular")
    analysis = upload(regular).headers["Location"]
    private_paths = [
        "/admin/accounts", "/admin/accounts/1", "/admin/accounts/1/role",
        "/admin/accounts/1/status", "/admin/analyses", "/admin/alerts", "/admin/reports", "/admin/audit",
        f"/admin{analysis}", f"/admin{analysis}/events", f"/admin{analysis}/alerts/1",
        f"/admin{analysis}/report/all.csv", f"/admin{analysis}/report.pdf", f"/admin{analysis}/delete",
        f"/admin{analysis}/upload.csv", f"/admin{analysis}/preview.pdf",
    ]
    guest = app.test_client()
    assert b"Administrator login" in guest.get("/admin/login").data
    assert guest.get("/admin/").headers["Location"] == "/admin/login"
    for path in private_paths:
        assert guest.get(path).headers["Location"] == "/admin/login"
        assert regular.get(path).status_code == 403
    for path in ("/admin/logout", "/admin/accounts/1/role", "/admin/accounts/1/status",
                 f"/admin{analysis}/delete", f"/admin{analysis}/alerts/1"):
        assert guest.post(path).headers["Location"] == "/admin/login"
        assert regular.post(path, data={"csrf_token": token(regular, "/history")}).status_code == 403
    assert credentials(guest, "/admin/login", "Regular").status_code == 401
    assert credentials(guest, "/admin/login", "Missing").status_code == 401
    assert credentials(guest, "/admin/login", csrf_token="bad").status_code == 400
    assert b"Administration" not in regular.get("/history").data

    assert credentials(guest, "/admin/login", "Regular", password="wrong").status_code == 401
    assert app.test_cli_runner().invoke(args=["grant-admin", "Missing"]).exit_code == 1
    grant_admin(app, "regular")
    assert regular.get("/admin/").headers["Location"] == "/admin/login"
    old_token = token(regular, "/admin/login")
    response = credentials(regular, "/admin/login", "Regular")
    assert response.headers["Location"] == "/admin/"
    assert "HttpOnly" in response.headers["Set-Cookie"] and "SameSite=Strict" in response.headers["Set-Cookie"]
    assert regular.get("/admin/").headers["Cache-Control"] == "no-store"
    assert token(regular, "/admin/") != old_token
    assert regular.get("/admin/logout").status_code == 405
    assert regular.post("/admin/logout", data={"csrf_token": old_token}).status_code == 400
    replay_cookie = regular.get_cookie("session").value
    assert regular.post("/admin/logout", data={"csrf_token": token(regular, "/admin/")}).headers["Location"] == "/admin/login"
    assert regular.get("/admin/").headers["Location"] == "/admin/login"
    guest.set_cookie("session", replay_cookie)
    assert guest.get("/admin/").headers["Location"] == "/admin/login"
    guest.set_cookie("session", replay_cookie)
    assert guest.get("/history").headers["Location"] == "/login"

    assert credentials(guest, "/admin/login", "Regular").status_code == 303
    with closing(connect(app.config["DATABASE"])) as database, database:
        database.execute("UPDATE admin_sessions SET expires_at = 0")
    assert guest.get("/admin/").headers["Location"] == "/admin/login"


def test_regular_user_can_open_admin_login_and_switch_accounts(app):
    regular = registered_client(app, "Regular")
    admin_client(app, "Owner")

    for path in ("/admin", "/admin/"):
        response = regular.get(path, follow_redirects=True)
        assert response.request.path == "/admin/login"
        assert response.status_code == 200 and b"Administrator login" in response.data

    admin_form = response.get_data(as_text=True)
    assert re.search(r'<input [^>]*id="admin-username"[^>]*autocomplete="off"[^>]*value=""[^>]*data-admin-credential', admin_form)
    assert re.search(r'<input [^>]*id="admin-password"[^>]*autocomplete="off"[^>]*data-admin-credential', admin_form)
    assert b'id="account-username" name="username" autocomplete="username"' in app.test_client().get("/login").data

    assert credentials(regular, "/admin/login", "Owner", csrf_token="bad").status_code == 400
    assert credentials(regular, "/admin/login", "Regular").status_code == 401
    assert regular.get("/history").status_code == 200
    assert regular.get("/admin/accounts").status_code == 403

    assert credentials(regular, "/admin/login", "Owner").headers["Location"] == "/admin/"
    assert regular.get("/admin/").status_code == 200


def test_setup_admin_updates_in_place_and_uses_shared_login(app):
    cli = app.test_cli_runner()
    initial = "first local password"
    replacement = "newpass"

    def setup(username, password):
        result = cli.invoke(args=["setup-admin", username], input=f"{password}\n{password}\n")
        assert result.exit_code == 0, result.output
        assert password not in result.output

    setup("Owner", initial)
    owner = app.test_client()
    assert credentials(owner, "/login", "Owner", password=initial).headers["Location"] == "/admin/"
    assert owner.get("/admin/").status_code == 200

    member = registered_client(app, "Member")
    analysis = upload(member).headers["Location"]
    with member.session_transaction() as member_session:
        member_id = member_session["account_id"]
    assert member.get("/admin/accounts").status_code == 403

    setup("MEMBER", replacement)
    assert member.get("/history").headers["Location"] == "/login"
    assert credentials(member, "/login", "Member").status_code == 401
    assert credentials(member, "/login", "Member", password=replacement).headers["Location"] == "/admin/"
    assert member.get("/admin" + analysis).status_code == 200
    with closing(connect(app.config["DATABASE"])) as database:
        accounts = database.execute("SELECT * FROM accounts WHERE username = 'Member'").fetchall()
        assert len(accounts) == 1 and accounts[0]["id"] == member_id
        assert accounts[0]["is_admin"] and accounts[0]["is_active"]
        assert check_password_hash(accounts[0]["password_hash"], replacement)


@pytest.mark.parametrize("target_exists", (False, True))
def test_set_sole_admin_preserves_accounts_and_revokes_sessions(app, target_exists):
    legacy = admin_client(app, "Previous")
    former_admin = admin_client(app, "OtherAdmin")
    previous_path = upload(legacy).headers["Location"]
    with legacy.session_transaction() as state:
        previous_id = state["account_id"]
    with former_admin.session_transaction() as state:
        former_admin_id = state["account_id"]

    target = registered_client(app, "NEWOWNER") if target_exists else legacy
    with target.session_transaction() as state:
        expected_admin_id = state["account_id"]

    cli = app.test_cli_runner()
    password = "replacement password"
    result = cli.invoke(args=["set-sole-admin", "NewOwner", "--rename-from", "Previous"],
                        input=f"{password}\n{password}\n")
    assert result.exit_code == 0, result.output
    assert password not in result.output
    for client in (legacy, former_admin, target):
        assert client.get("/history").headers["Location"] == "/login"

    with closing(connect(app.config["DATABASE"])) as database:
        accounts = database.execute("SELECT id, username, is_admin, password_hash FROM accounts ORDER BY id").fetchall()
        assert len(accounts) == (3 if target_exists else 2)
        admin, = [account for account in accounts if account["is_admin"]]
        assert (admin["id"], admin["username"]) == (expected_admin_id, "NewOwner")
        assert check_password_hash(admin["password_hash"], password)
        assert database.execute("SELECT account_id FROM analyses").fetchone()[0] == previous_id
        assert database.execute("SELECT COUNT(*) FROM admin_sessions").fetchone()[0] == 0
        if target_exists:
            assert (accounts[0]["id"], accounts[0]["username"]) == (previous_id, "Previous")

    assert credentials(target, "/login", "NewOwner", password=password).headers["Location"] == "/admin/"
    assert target.get("/admin/").status_code == 200
    assert target.get("/admin" + previous_path).status_code == 200
    assert credentials(former_admin, "/login", "OtherAdmin").headers["Location"] == "/upload"
    role_path = f"/admin/accounts/{former_admin_id}/role"
    assert former_admin.get("/admin").headers["Location"] == "/admin/login"
    assert former_admin.get("/admin/login").status_code == 200
    for path in (role_path, "/admin/reports", "/admin" + previous_path):
        assert former_admin.get(path).status_code == 403
    assert former_admin.post(role_path, data={"role": "admin"}).status_code == 403
    assert target.post(role_path, data={"role": "admin", "confirm": "yes",
                                       "csrf_token": token(target, "/admin/")}).status_code == 403
    assert cli.invoke(args=["grant-admin", "OtherAdmin"]).exit_code == 1
    for command in ("setup-admin", "create-admin"):
        assert cli.invoke(args=[command, "AnotherOwner"], input=f"{password}\n{password}\n").exit_code == 1


def test_manage_analyses_and_investigations(app):
    owner = registered_client(app, "Analyst")
    normal = upload(owner, (SAMPLES / "normal.csv").read_bytes(), "normal.csv").headers["Location"]
    flagged = upload(owner, filename="alerts.csv").headers["Location"]
    flagged_id = int(flagged.rsplit("/", 1)[1])
    admin = admin_client(app)
    dashboard = admin.get("/admin/")
    assert metrics(dashboard) == {
        "accounts": 2, "admins": 1, "analyses": 2, "uploads": 2, "events": 17, "failed": 10, "flagged": 6,
    }
    assert b"Recent alerts" in dashboard.data and b'class="admin-theme"' in dashboard.data
    chart_data = re.search(r'data-charts="([^"]+)"', dashboard.get_data(as_text=True))[1]
    chart = json.loads(html.unescape(chart_data))
    assert sum(point["total"] for point in chart["activity"]) == 2
    assert chart["breakdown"] == {"rule_only": 6, "ml_only": 0, "combined": 0}
    assert admin.get(flagged).status_code == 404
    overview = admin.get(f"/admin{flagged}")
    assert overview.status_code == 200
    assert f"/admin{flagged}/events".encode() in overview.data
    assert admin.get(f"/admin{flagged}/report/all.csv").status_code == 200
    assert admin.get(f"/admin{flagged}/report.pdf").status_code == 200
    original = admin.get(f"/admin{flagged}/upload.csv")
    assert original.data == (SAMPLES / "suspicious.csv").read_bytes()
    assert original.headers["Content-Disposition"] == f"attachment; filename=upload-{flagged_id}.csv"
    preview = admin.get(f"/admin{flagged}/preview.pdf")
    assert preview.headers["Content-Disposition"].startswith("inline") and preview.data.startswith(b"%PDF")
    assert f"/admin{flagged}/preview.pdf".encode() in admin.get("/admin/reports?owner=Analyst").data
    filtered = admin.get("/admin/analyses?q=analyst&flags=flagged")
    assert b"alerts.csv" in filtered.data and b"normal.csv" not in filtered.data
    assert b"normal.csv" in admin.get("/admin/analyses?q=normal&flags=clear").data
    assert b"alerts.csv" in admin.get(f"/admin/analyses?q={flagged_id}").data
    today = datetime.now(timezone.utc).date().isoformat()
    assert b"alerts.csv" in admin.get(f"/admin/analyses?owner=analyst&from={today}&to={today}").data
    assert b"alerts.csv" not in admin.get("/admin/analyses?owner=Operator").data
    assert admin.get("/admin/analyses?from=2025-11-03&to=2025-11-02").status_code == 400
    assert admin.get("/admin/alerts?from=2025-13-01").status_code == 400
    assert b"alerts.csv" in admin.get("/admin/alerts?owner=Analyst&detection=rule&status=new&from=2025-01-06").data
    assert b"No alerts found" in admin.get("/admin/alerts?to=2025-01-05").data

    events_path = f"/admin{flagged}/events?status=failed&detection=suspicious"
    listing = admin.get(events_path)
    alert = re.search(rb'href="(/admin/analyses/[0-9]+/alerts/[0-9]+)"', listing.data)[1].decode()
    details = admin.get(alert)
    assert b"View preceding events" in details.data
    entity = re.search(rb'href="(/admin/analyses/[0-9]+/investigate/[^"]+)"', details.data)[1].decode()
    assert admin.get(entity).status_code == 200
    assert admin.post(alert, data={"note": "bad csrf"}).status_code == 400
    csrf = token(admin, alert)
    assert admin.post(alert, data={"csrf_token": csrf, "investigation_status": "bad"}).status_code == 400
    for review in ("investigating", "new"):
        assert admin.post(alert, data={"csrf_token": csrf, "investigation_status": review}).status_code == 303
        assert b"alerts.csv" in admin.get(f"/admin/alerts?status={review}").data
    saved = admin.post(alert, data={"csrf_token": csrf, "investigation_status": "resolved",
                                   "note": "Reviewed by admin."}, follow_redirects=True)
    assert b"Investigation saved." in saved.data and b"Reviewed by admin." in saved.data
    assert b"Reviewed by admin." in owner.get(alert.removeprefix("/admin")).data
    assert b"alerts.csv" in admin.get("/admin/alerts?status=resolved").data
    audit = admin.get("/admin/audit?q=resolved")
    assert b"Set review status to Resolved" in audit.data and b"Operator" in audit.data
    assert b"Reviewed by admin." not in audit.data

    delete = f"/admin{flagged}/delete"
    assert b"Permanently delete" in admin.get(delete).data
    assert owner.get(flagged).status_code == 200
    assert admin.post(delete, data={"confirm": "yes"}).status_code == 400
    assert admin.post(delete, data={"csrf_token": csrf}).status_code == 400
    result = admin.post(delete, data={"csrf_token": csrf, "confirm": "yes"}, follow_redirects=True)
    assert b"Analysis deleted." in result.data and b"alerts.csv" not in result.data
    assert owner.get(flagged).status_code == 404
    assert owner.get(normal).status_code == 200
    with closing(connect(app.config["DATABASE"])) as database:
        for table in ("events", "alerts", "investigation_history", "analysis_uploads"):
            assert database.execute(f"SELECT COUNT(*) FROM {table} WHERE analysis_id = ?", (flagged_id,)).fetchone()[0] == 0
        change = database.execute("SELECT actor_id, action, target_type, target_id, created_at FROM admin_audit "
                                  "WHERE action = 'Deleted analysis'").fetchone()
        assert change["actor_id"] and change["target_type"] == "Analysis" and change["target_id"] == str(flagged_id)
        assert datetime.fromisoformat(change["created_at"]).utcoffset().total_seconds() == 0
    assert admin.get(f"/admin{flagged}/upload.csv").status_code == 404
    replacement = upload(owner).headers["Location"]
    assert replacement != flagged
    assert admin.post(delete, data={"csrf_token": csrf, "confirm": "yes"}).status_code == 404


def test_change_roles_and_revoke_active_admin_access(app):
    admin = admin_client(app)
    analyst = registered_client(app, "Analyst")
    with analyst.session_transaction() as user_session:
        role_path = f"/admin/accounts/{user_session['account_id']}/role"
    with admin.session_transaction() as user_session:
        self_path = f"/admin/accounts/{user_session['account_id']}/role"
    assert b"Analyst" in admin.get("/admin/accounts?q=anal&role=regular").data
    assert b"Analyst" not in admin.get("/admin/accounts?role=admin").data
    assert admin.get(self_path).status_code == 403
    assert b"Grant admin access" in admin.get(role_path).data
    csrf = token(admin, role_path)
    assert admin.post(role_path, data={"csrf_token": csrf, "role": "admin"}).status_code == 400
    assert admin.post(role_path, data={"csrf_token": csrf, "confirm": "yes", "role": "other"}).status_code == 400
    promoted = admin.post(role_path, data={"csrf_token": csrf, "confirm": "yes", "role": "admin"}, follow_redirects=True)
    assert b"Administrator access granted to Analyst." in promoted.data
    assert analyst.get("/admin/").headers["Location"] == "/admin/login"
    assert credentials(analyst, "/admin/login", "Analyst").status_code == 303
    assert analyst.get("/admin/").status_code == 200
    assert b"Revoke admin access" in admin.get(role_path).data
    revoked = admin.post(role_path, data={"csrf_token": csrf, "confirm": "yes", "role": "regular"}, follow_redirects=True)
    assert b"Administrator access revoked for Analyst." in revoked.data
    assert analyst.get("/admin/").headers["Location"] == "/admin/login"
    assert credentials(analyst, "/admin/login", "Analyst").status_code == 401
    assert credentials(analyst, "/login", "Analyst").status_code == 303
    assert analyst.get("/admin/accounts").status_code == 403


def test_bootstrap_admin_and_deactivation_invalidates_all_existing_sessions(app):
    cli = app.test_cli_runner()
    bootstrap = cli.invoke(args=["create-admin", "RootOwner"], input="temporary secret phrase\ntemporary secret phrase\n")
    assert bootstrap.exit_code == 0 and "temporary secret phrase" not in bootstrap.output
    assert cli.invoke(args=["create-admin", "RootOwner"], input="temporary secret phrase\ntemporary secret phrase\n").exit_code == 1
    with closing(connect(app.config["DATABASE"])) as database:
        account = database.execute("SELECT id, password_hash, is_active, is_admin FROM accounts").fetchone()
        root_id = account["id"]
        assert account["password_hash"].startswith("scrypt:") and account["is_active"] and account["is_admin"]
    root = app.test_client()
    assert credentials(root, "/admin/login", "RootOwner", password="temporary secret phrase").status_code == 303
    root_csrf = token(root, "/admin/")
    for action, field, value in (("status", "state", "inactive"), ("role", "role", "regular")):
        target = f"/admin/accounts/{root_id}/{action}"
        blocked = root.post(target, data={"confirm": "yes", "csrf_token": root_csrf, field: value})
        assert blocked.status_code == 403 and b"last active administrator" in blocked.data

    member_email = "member@example.test"
    member = email_registered_client(app, member_email, is_admin="1", is_active="0", role="admin")
    path = upload(member, filename="members-only.csv").headers["Location"]
    assert member.get("/admin/accounts").status_code == 403
    with member.session_transaction() as state:
        member_id = state["account_id"]
    member_cookie = member.get_cookie("session").value
    details = root.get(f"/admin/accounts/{member_id}").data
    assert b"members-only.csv" in details and b"password_hash" not in details and b"scrypt:" not in details
    assert b"members-only.csv" not in root.get(f"/admin/accounts/{root_id}").data
    grant_admin(app, member_email)
    admin_member = app.test_client()
    assert credentials(admin_member, "/admin/login", member_email).status_code == 303
    admin_cookie = admin_member.get_cookie("session").value

    status = f"/admin/accounts/{member_id}/status"
    assert b"Deactivate account" in root.get(status).data
    assert root.post(status, data={"csrf_token": root_csrf, "state": "inactive"}).status_code == 400
    for state in ("inactive", "active"):
        assert root.post(status, data={"csrf_token": root_csrf, "state": state, "confirm": "yes"}).status_code == 303
        for stale_cookie in (member_cookie, admin_cookie):
            member.set_cookie("session", stale_cookie)
            assert member.get(path).headers["Location"] == "/login"
            member.set_cookie("session", stale_cookie)
            assert member.get("/admin/").headers["Location"] == "/admin/login"
        if state == "inactive":
            assert credentials(member, "/login", member_email).status_code == 401
            assert credentials(admin_member, "/admin/login", member_email).status_code == 401
            assert member_email.encode() in root.get("/admin/accounts?state=inactive").data
            assert root.post(f"/admin/accounts/{root_id}/status",
                             data={"csrf_token": root_csrf, "state": "inactive", "confirm": "yes"}).status_code == 403
    assert credentials(member, "/login", member_email).status_code == 303
    assert member.get(path).status_code == 200
    history = root.get("/admin/audit").data
    for action in (b"Created administrator", b"Granted administrator access", b"Deactivated account", b"Activated account"):
        assert action in history


def test_admin_detection_categories_and_paginated_search(app):
    owner = registered_client(app)
    admin = admin_client(app)
    with owner.session_transaction() as state:
        owner_id = state["account_id"]
    payload = (SAMPLES / "normal.csv").read_bytes()
    events = parse_csv(payload)
    with closing(connect(app.config["DATABASE"])) as database:
        analysis_id = save_analysis(database, "mixed.csv", len(payload), events, {2: [("Rule", "Example")]},
                                    [-1, -1, 1, 1, 1], RuleSettings(), "test-model", "", account_id=owner_id)
        with database:
            password_hash = database.execute("SELECT password_hash FROM accounts WHERE id = ?", (owner_id,)).fetchone()[0]
            database.executemany("INSERT INTO accounts (username, password_hash) VALUES (?, ?)",
                                 [(f"PageUser{i:02d}", password_hash) for i in range(26)])
    for category in ("ml", "both"):
        assert b"mixed.csv" in admin.get(f"/admin/analyses?flags={category}").data
        alerts = admin.get(f"/admin/alerts?detection={category}").data
        assert b"1 alerts found" in alerts and b"mixed.csv" in alerts
    old_analysis = f"/admin/analyses/{analysis_id}"
    assert b"Export stored events CSV" in admin.get(old_analysis).data
    assert admin.get(old_analysis + "/upload.csv").status_code == 404
    assert admin.get(old_analysis + "/report/all.csv").status_code == 200
    first = admin.get("/admin/accounts?q=PageUser").data
    assert b"Page 1 of 2" in first and b"PageUser25" not in first
    second = admin.get("/admin/accounts?q=PageUser&page=2").data
    assert b"Page 2 of 2" in second and b"PageUser25" in second
    csrf = token(admin, "/admin/")
    role = f"/admin/accounts/{owner_id}/role"
    for i in range(26):
        desired = "admin" if i % 2 == 0 else "regular"
        assert admin.post(role, data={"csrf_token": csrf, "confirm": "yes", "role": desired}).status_code == 303
    assert b"Page 2 of 2" in admin.get("/admin/audit?q=administrator&page=2").data


def test_concurrent_admin_changes_keep_one_active_administrator(app):
    clients = [admin_client(app, "FirstAdmin"), admin_client(app, "SecondAdmin")]
    submissions = []
    for action, client in zip(("status", "role"), clients):
        with client.session_transaction() as state:
            account_id = state["account_id"]
        submissions.append((client, f"/admin/accounts/{account_id}/{action}", token(client, "/admin/")))

    def submit(change):
        client, path, csrf = change
        return client.post(path, data={"csrf_token": csrf, "confirm": "yes",
                                      "role": "regular", "state": "inactive"}).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(submit, submissions)) == [303, 403]
    with closing(connect(app.config["DATABASE"])) as database:
        assert database.execute("SELECT COUNT(*) FROM accounts WHERE is_active = 1 AND is_admin = 1").fetchone()[0] == 1
