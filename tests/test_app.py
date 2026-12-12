import csv
from contextlib import closing
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from queue import Queue
import re
from types import SimpleNamespace

from pypdf import PdfReader
import pytest
from werkzeug.security import generate_password_hash

from scripts.generate_baseline import generate_baseline
from scripts.train_model import train_model
from sentinel import create_app, safe_cell
from sentinel.detection import RuleSettings
from sentinel import email_auth
from sentinel.ingest import COLUMNS, MAX_BYTES, parse_csv
from sentinel.model import load_model
from sentinel.storage import SCHEMA, connect, create_account, save_analysis

HEADER = ",".join(COLUMNS) + "\n"
SAMPLES = Path(__file__).resolve().parents[1] / "samples"


@pytest.fixture
def app(tmp_path, monkeypatch):
    mail = Queue()

    class MailConnection:
        def __init__(self, host, timeout):
            assert host == "api.resend.com"

        def request(self, method, path, body, headers):
            assert method == "POST" and path == "/emails"
            assert headers["Authorization"] == "Bearer test-mail-key"
            mail.put(json.loads(body))

        def getresponse(self):
            return SimpleNamespace(status=200)

        def close(self):
            pass

    monkeypatch.setattr(email_auth, "HTTPSConnection", MailConnection)
    app = create_app({"TESTING": True, "DATABASE": tmp_path / "test.sqlite3",
                      "MODEL_PATH": tmp_path / "test-model.joblib", "ALLOW_LOCAL_ACCOUNTS": True,
                      "PUBLIC_URL": "https://sentinel.example.test",
                      "RESEND_API_KEY": "test-mail-key", "BREVO_API_KEY": "", "MAIL_FROM": "accounts@example.test"})
    app.extensions["test_mail"] = mail
    return app


def token(client, path):
    response = client.get(path)
    return re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))[1]


def credentials(client, path, username="Analyst", **changes):
    password = "correct horse battery staple"
    return client.post(path, data={
        "csrf_token": token(client, path), "username": username,
        "password": password, "confirm_password": password, **changes,
    })


def registered_client(app, username="Analyst"):
    with closing(connect(app.config["DATABASE"])) as database:
        create_account(database, username, generate_password_hash("correct horse battery staple"))
    client = app.test_client()
    assert credentials(client, "/login", username).status_code == 303
    return client


def request_email(client, path, address, **changes):
    return client.post(path, data={
        "csrf_token": token(client, path), "email": address, **changes,
    })


def latest_code(app, path):
    message = app.extensions["test_mail"].get(timeout=3)
    return re.search(rf"https://sentinel.example.test{path}#([A-Za-z0-9_-]{{43}})", message["text"])[1]


def email_registered_client(app, address="Analyst@example.test", **changes):
    client = app.test_client()
    assert request_email(client, "/register", address).status_code == 303
    code = latest_code(app, "/register/verify")
    assert credentials(client, "/register/verify", code=code, **changes).headers["Location"] == "/upload"
    return client


def upload(client, data=None, filename="login.csv", **fields):
    csrf_token = token(client, "/upload")
    data = (SAMPLES / "suspicious.csv").read_bytes() if data is None else data
    return client.post("/upload", data={"csrf_token": csrf_token, "file": (BytesIO(data), filename), **fields})


def read_report(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["Content-Disposition"].startswith("attachment")
    return list(csv.DictReader(StringIO(response.get_data(as_text=True))))


def metrics(response):
    return {key: int(value.replace(",", "")) for key, value in
            re.findall(r'data-metric="(\w+)">([0-9,]+)', response.get_data(as_text=True))}


def test_account_registration_login_and_logout(app):
    client = app.test_client()
    address = "Analyst@example.test"
    assert client.get("/", follow_redirects=True).request.path == "/login"
    assert client.get("/history").headers["Location"] == "/login"
    assert client.post("/upload", headers={"Accept": "application/json"}).status_code == 401
    form = client.get("/register")
    assert b'name="email"' in form.data and b"Send verification email" in form.data
    assert b'name="password"' not in form.data and b"Generate test link" not in form.data
    assert request_email(client, "/register", address, csrf_token="wrong").status_code == 400
    assert request_email(client, "/register", address).status_code == 303
    code = latest_code(app, "/register/verify")
    assert credentials(client, "/register/verify", code=code, password="too short").status_code == 400
    assert credentials(client, "/register/verify", code=code, confirm_password="different").status_code == 400
    assert credentials(client, "/register/verify", code=code).headers["Location"] == "/upload"
    with closing(connect(app.config["DATABASE"])) as database:
        account = database.execute("SELECT username, password_hash, is_admin, local_only FROM accounts").fetchone()
        assert account["username"] == "analyst@example.test"
        assert account["password_hash"].startswith("scrypt:") and account["is_admin"] == 0 and account["local_only"] == 0
        assert database.execute("SELECT COUNT(*) FROM email_codes").fetchone()[0] == 0
    assert client.post("/logout", data={"csrf_token": "wrong"}).status_code == 400
    assert client.post("/logout", data={"csrf_token": token(client, "/history")}).headers["Location"] == "/login"
    assert client.get("/history").headers["Location"] == "/login"
    duplicate = request_email(client, "/register", "ANALYST@example.test")
    assert duplicate.status_code == 303 and app.extensions["test_mail"].empty()
    assert credentials(client, "/login", address, password="incorrect password").status_code == 401
    assert credentials(client, "/login", "ANALYST@EXAMPLE.TEST").headers["Location"] == "/upload"


@pytest.mark.parametrize("address", ["", "missing@", "double..dot@example.test", "user@localhost", "user @example.test"])
def test_signup_rejects_invalid_email(app, address):
    response = request_email(app.test_client(), "/register", address)
    assert response.status_code == 400
    assert b"Enter a valid email address." in response.data
    assert app.extensions["test_mail"].empty()


def test_local_account_and_session_are_unavailable_on_hosted_app(app):
    address = "local@example.test"
    with closing(connect(app.config["DATABASE"])) as database:
        create_account(database, address, generate_password_hash("correct horse battery staple"), local_only=True)
    owner = app.test_client()
    assert credentials(owner, "/login", address).status_code == 303
    hosted = create_app({"TESTING": True, "DATABASE": app.config["DATABASE"], "SECRET_KEY": app.secret_key})
    guest = hosted.test_client()
    guest.set_cookie("session", owner.get_cookie("session").value)
    assert guest.get("/history").headers["Location"] == "/login"
    assert credentials(guest, "/login", address).status_code == 401


def test_expired_reset_code_cannot_change_password(app):
    address = "expired@example.test"
    email_registered_client(app, address)
    client = app.test_client()
    assert request_email(client, "/forgot-password", address).status_code == 303
    code = latest_code(app, "/reset-password")
    with closing(connect(app.config["DATABASE"])) as database, database:
        database.execute("UPDATE email_codes SET expires_at = 0")
    assert credentials(client, "/reset-password", code=code).status_code == 400


def test_password_reset_is_private_and_revokes_sessions(app):
    address = "analyst@example.test"
    owner = email_registered_client(app, address)
    analysis = upload(owner, filename="retained.csv").headers["Location"]
    guest = app.test_client()
    missing = request_email(guest, "/forgot-password", "absent@example.test")
    assert missing.status_code == 303 and app.extensions["test_mail"].empty()
    missing_notice = guest.get(missing.headers["Location"]).data
    requested = request_email(guest, "/forgot-password", address)
    assert requested.status_code == 303
    assert missing.headers["Location"] == requested.headers["Location"] == "/reset-password"
    code = latest_code(app, "/reset-password")
    delivered_notice = guest.get(requested.headers["Location"]).data
    assert b"Check your inbox and spam folder." in missing_notice and missing_notice == delivered_notice
    assert b'name="code"' in delivered_notice and b'Password reset code' in delivered_notice
    assert code.encode() not in delivered_notice and b"Open password reset link" not in delivered_notice
    new_password = "a new test passphrase"
    changed = credentials(guest, "/reset-password", code=code, password=new_password, confirm_password=new_password)
    assert changed.headers["Location"] == "/login"
    assert owner.get(analysis).headers["Location"] == "/login"
    assert credentials(guest, "/reset-password", code=code, password=new_password, confirm_password=new_password).status_code == 400
    assert credentials(guest, "/login", address).status_code == 401
    assert credentials(guest, "/login", address, password=new_password).headers["Location"] == "/upload"
    assert b"retained.csv" in guest.get("/history").data


def test_email_requests_are_rate_limited(app):
    client = app.test_client()
    email_registered_client(app, "limited@example.test")
    for _ in range(4):
        assert request_email(client, "/forgot-password", "limited@example.test").status_code == 303
        latest_code(app, "/reset-password")
    assert request_email(client, "/forgot-password", "limited@example.test").status_code == 303
    with closing(connect(app.config["DATABASE"])) as database:
        assert database.execute("SELECT COUNT(*) FROM email_codes WHERE purpose = 'reset'").fetchone()[0] == 4


def test_signup_requires_a_single_use_code_from_email(app):
    client = app.test_client()
    response = request_email(client, "/register", "ANALYST@EXAMPLE.TEST")
    assert response.status_code == 303
    assert response.headers["Location"] == "/register/verify"
    mail = app.extensions["test_mail"].get(timeout=3)
    assert mail["to"] == ["analyst@example.test"] and mail["from"] == "accounts@example.test"
    code = re.search(r"https://sentinel.example.test/register/verify#([A-Za-z0-9_-]{43})", mail["text"])[1]
    notice = client.get(response.headers["Location"]).data
    assert b'name="code"' in notice and b"Email verification code" in notice
    assert b"Check your inbox and spam folder." in notice
    assert code.encode() not in notice and b"Open verification link" not in notice
    with closing(connect(app.config["DATABASE"])) as database:
        assert database.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
        assert database.execute("SELECT digest FROM email_codes").fetchone()[0] == sha256(code.encode()).hexdigest()
    assert credentials(client, "/register/verify", code=code).headers["Location"] == "/upload"
    assert credentials(app.test_client(), "/register/verify", code=code).status_code == 400
    with closing(connect(app.config["DATABASE"])) as database:
        assert database.execute("SELECT local_only FROM accounts").fetchone()[0] == 0


def test_brevo_account_emails_keep_codes_out_of_links(tmp_path, monkeypatch):
    mail = Queue()

    class BrevoConnection:
        def __init__(self, host, timeout):
            assert host == "api.brevo.com"

        def request(self, method, path, body, headers):
            assert method == "POST" and path == "/v3/smtp/email"
            assert headers["api-key"] == "test-brevo-key" and "Authorization" not in headers
            mail.put(json.loads(body))

        def getresponse(self):
            return SimpleNamespace(status=201)

        def close(self):
            pass

    monkeypatch.setattr(email_auth, "HTTPSConnection", BrevoConnection)
    app = create_app({"TESTING": True, "DATABASE": tmp_path / "test.sqlite3",
                      "PUBLIC_URL": "https://sentinel.example.test", "MAIL_FROM": "sender@example.test",
                      "BREVO_API_KEY": "test-brevo-key", "RESEND_API_KEY": "test-resend-key"})
    address = "analyst@example.test"
    client = app.test_client()
    for request_path, finish_path, next_path in (
        ("/register", "/register/verify", "/upload"),
        ("/forgot-password", "/reset-password", "/login"),
    ):
        requested = request_email(client, request_path, address)
        assert requested.status_code == 303
        assert requested.headers["Location"] == finish_path
        message = mail.get(timeout=3)
        assert message["sender"] == {"name": "CyberSentinel AI", "email": "sender@example.test"}
        assert message["to"] == [{"email": address}]
        link = f"https://sentinel.example.test{finish_path}"
        assert f'href="{link}"' in message["htmlContent"]
        code = re.search(r"<code>([A-Za-z0-9_-]{43})</code>", message["htmlContent"])[1]
        assert f"\n\n{code}\n\n" in message["textContent"]
        assert code.encode() not in client.get(requested.headers["Location"]).data
        assert credentials(client, finish_path, code=code).headers["Location"] == next_path


def test_unconfigured_account_email_shows_no_form_but_allows_login(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": tmp_path / "test.sqlite3", "ALLOW_LOCAL_ACCOUNTS": True,
                      "PUBLIC_URL": "https://sentinel.example.test", "RESEND_API_KEY": "",
                      "BREVO_API_KEY": "", "MAIL_FROM": ""})
    client = app.test_client()
    login = client.get("/login")
    assert login.status_code == 200
    assert b"/forgot-password" not in login.data and b"/register" not in login.data
    for path in ("/register", "/forgot-password"):
        for response in (client.get(path), client.post(path, data={
            "csrf_token": token(client, "/login"), "email": "analyst@example.test",
        })):
            assert response.status_code == 503 and b"Account email is currently unavailable." in response.data
            assert b'name="email"' not in response.data and b"Local testing" not in response.data
    assert registered_client(app).get("/history").status_code == 200
    with closing(connect(app.config["DATABASE"])) as database:
        assert database.execute("SELECT COUNT(*) FROM email_codes").fetchone()[0] == 0


def test_existing_username_with_leading_separator_can_still_log_in(app):
    password = "existing test account password"
    with closing(connect(app.config["DATABASE"])) as database:
        create_account(database, ".existing", generate_password_hash(password))
    response = credentials(app.test_client(), "/login", ".EXISTING", password=password)
    assert response.headers["Location"] == "/upload"


def test_new_account_goes_directly_to_upload(app):
    client = email_registered_client(app)
    first_visit = client.get("/upload")
    assert first_visit.status_code == 200
    assert b"Run analysis" in first_visit.data and b"Required CSV columns" in first_visit.data
    assert b"Your account is ready." not in first_visit.data and b"/samples/" not in first_visit.data
    assert client.get("/samples/suspicious.csv").status_code == 404


def test_accounts_have_private_analyses_and_settings(app):
    owner = registered_client(app)
    path = upload(owner, filename="private.csv").headers["Location"]
    assert owner.post("/settings", data=settings_form(owner, window_minutes="12")).status_code == 303
    other = registered_client(app, "Other")
    assert b"private.csv" in owner.get("/history").data
    assert b"No analyses yet" in other.get("/history").data
    assert b'name="window_minutes" min="1" max="1440" value="5"' in other.get("/settings").data
    for suffix in ("", "/events", "/alerts/1", "/investigate/ip?value=192.0.2.1", "/report/all.csv", "/report.pdf"):
        assert other.get(path + suffix).status_code == 404
    assert other.post(path + "/alerts/1", data={
        "csrf_token": token(other, "/history"), "note": "Unrelated account",
    }).status_code == 404


def pdf_pages(client, path):
    response = client.get(path + "/report.pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.headers["Content-Disposition"].startswith("attachment")
    return [page.extract_text() for page in PdfReader(BytesIO(response.data)).pages]


def test_complete_rules_only_upload_dashboard_reports_history(app):
    client = registered_client(app)
    assert b"No analyses yet" in client.get("/history").data
    assert client.get("/about").status_code == 200
    assert client.get("/analyses/999").status_code == 404
    response = upload(client)
    assert response.status_code == 303
    path = response.headers["Location"]
    dashboard = client.get(path)
    assert f'href="{path}/report.pdf">Download PDF</a>'.encode() in dashboard.data
    assert metrics(dashboard) == {"total": 12, "successful": 3, "failed": 9, "suspicious": 6, "rules": 6}
    assert b'data-metric="ml">Unavailable' in dashboard.data
    assert b"Model missing. Run python -m scripts.train_model" in dashboard.data
    all_events = read_report(client, path + "/report/all.csv")
    flagged = read_report(client, path + "/report/suspicious.csv")
    assert len(all_events) == 12
    assert len(flagged) == 6
    assert all_events[0]["source_row"] == "3"
    assert all(row["anomaly_score"] == "" for row in all_events)
    assert any("Repeated IP failures" in row["detection_reasons"] and "Multiple usernames" in row["detection_reasons"] for row in flagged)
    assert any("Success after failures" in row["detection_reasons"] for row in flagged)
    assert b"Showing 1" in client.get(path + "/events").data
    assert b"login.csv" in client.get("/history").data

    next_upload = upload(client, (SAMPLES / "normal.csv").read_bytes(), "normal.csv")
    assert next_upload.headers["Location"] != path
    assert metrics(client.get(next_upload.headers["Location"]))["total"] == 5
    assert metrics(client.get(path))["total"] == 12


def test_csrf_and_host_rejection(app):
    client = registered_client(app)
    assert client.post("/upload", data={"csrf_token": "wrong"}).status_code == 400
    assert upload(client, csrf_token="wrong").status_code == 400
    assert client.get("/upload", base_url="http://untrusted.example").status_code == 400


def test_wrong_extension_invalid_rows_and_oversize_not_stored(app):
    client = registered_client(app)
    assert upload(client, filename="bad.txt").status_code == 400
    invalid = upload(client, (HEADER + "bad,,broken,maybe\n").encode(), "invalid.CSV")
    assert invalid.status_code == 400
    assert all(f"Row 2 ({name})".encode() in invalid.data for name in ("timestamp", "username", "ip_address", "status"))
    assert upload(client, b"x" * (MAX_BYTES + 1)).status_code == 413
    assert upload(client, b"x" * (MAX_BYTES + 150_000)).status_code == 413
    assert b"No analyses yet" in client.get("/history").data


def test_enhanced_upload_returns_validation_feedback_and_success_location(app):
    client = registered_client(app)
    headers = {"Accept": "application/json"}
    csrf = token(client, "/upload")

    def submit(data, csrf_token):
        return client.post("/upload", data={"csrf_token": csrf_token, "file": (BytesIO(data), "login.csv")},
                           headers=headers)

    rejected = submit((HEADER + "invalid,,broken,unknown\n").encode(), csrf)
    assert rejected.status_code == 400
    assert any("Row 2 (timestamp)" in error for error in rejected.json["errors"])
    assert submit(b"x" * (MAX_BYTES + 150_000), csrf).json["errors"]
    assert submit((SAMPLES / "normal.csv").read_bytes(), "incorrect").status_code == 400
    assert b"No analyses yet" in client.get("/history").data
    accepted = submit((SAMPLES / "normal.csv").read_bytes(), csrf)
    assert accepted.status_code == 201
    assert metrics(client.get(accepted.json["location"]))["total"] == 5


def test_dashboard_breakdown_and_recent_alerts_use_current_analysis(app):
    client = registered_client(app)
    payload = HEADER + "".join(
        f"2025-01-01T{hour}:00:00Z,{user},192.0.2.10,failed\n"
        for hour, user in (("10", "rule-user"), ("11", "ml-user"), ("12", "both-user"), ("13", "clear-user"))
    )
    events = parse_csv(payload.encode())
    with client.session_transaction() as session:
        account_id = session["account_id"]
    with closing(connect(app.config["DATABASE"])) as database:
        saved = save_analysis(database, "audit.csv", len(payload), events,
                              {2: [("Rule A", "Original reason"), ("Rule B", "Second reason")],
                               4: [("Rule A", "Combined reason")]},
                              [0.2, -0.1, -0.4, 0.3], RuleSettings(), "test-model", "Loaded",
                              "synthetic demonstration data", account_id=account_id)
        save_analysis(database, "other.csv", len(payload), events, {},
                      [-0.2] * 4, RuleSettings(), "other-model", "", account_id=account_id)
    path = f"/analyses/{saved}"
    dashboard = client.get(path)
    html = dashboard.get_data(as_text=True)
    counts = metrics(dashboard)
    breakdown = dict(re.findall(r'data-breakdown="(\w+)">(\d+)', html))
    rule_only, ml_only, both = (int(breakdown[key]) for key in ("rule_only", "ml_only", "combined"))
    assert (rule_only, ml_only, both) == (1, 1, 1)
    assert counts["total"] == 4
    assert counts["suspicious"] == rule_only + ml_only + both
    assert counts["rules"] == rule_only + both
    assert counts["ml"] == ml_only + both
    assert "Login attempts every 5 minutes · UTC" in html
    assert "Log date range (UTC)" in html and "Analyzed (UTC)" in html
    assert "2025-01-01 10:00:00" in html and "2025-01-01 13:00:00" in html
    assert "Synthetic demonstration data" in html
    assert "Original reason" in html and "Second reason" in html and "investigation-new" in html
    assert "clear-user" not in html and "other.csv" not in html
    assert html.index("both-user") < html.index("ml-user") < html.index("rule-user")
    assert f'{path}/investigate/username?value=both-user' in html
    assert f'{path}/investigate/ip?value=192.0.2.10' in html
    assert f'{path}/alerts/3' in html


def test_dashboard_empty_alerts_and_scored_zero_with_missing_metadata(app):
    client = registered_client(app)
    path = upload(client, (SAMPLES / "normal.csv").read_bytes()).headers["Location"]
    dashboard = client.get(path)
    assert b"No alerts were flagged in this analysis." in dashboard.data
    assert b'data-metric="ml">Unavailable' in dashboard.data
    assert b"<dd class=\"break\">Unavailable</dd>" in dashboard.data
    assert b'detection=all' in dashboard.data
    with closing(connect(app.config["DATABASE"])) as database:
        with database:
            database.execute("UPDATE events SET anomaly_score = 0.42")
    dashboard = client.get(path)
    assert metrics(dashboard)["ml"] == 0
    assert b"No ML scores were recorded" not in dashboard.data
    assert b"No alerts were flagged in this analysis." in dashboard.data


def test_html_escapes_stored_fields_and_csv_neutralizes_formula_text(app):
    client = registered_client(app)
    payload = (
        HEADER + '2025-01-01T10:00Z,<script>alert(1)</script>,192.0.2.1,success\n'
        '2025-01-01T10:01Z,"=HYPERLINK(""test"")",192.0.2.2,failed\n'
    ).encode()
    response = upload(client, payload, "<script>name.csv", ip_failures="1")
    path = response.headers["Location"]
    html = client.get(path + "/events?detection=all")
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in html.data
    assert b"<script>alert(1)</script>" not in html.data
    assert b"&lt;script&gt;name.csv" in html.data
    report = read_report(client, path + "/report/all.csv")
    assert report[1]["username"] == '\'=HYPERLINK("test")'


@pytest.mark.parametrize("formula", ["=2+2", "  +1+1", "-2+7", "@SUM(1)", "\tdata", "\rdata", "\ndata", "＝2+2"])
def test_spreadsheet_neutralization(formula):
    assert safe_cell(formula) == "'" + formula
    assert safe_cell(-0.25) == -0.25
    assert safe_cell("alice") == "alice"


def test_result_filters_and_pagination(app):
    client = registered_client(app)
    lines = [f"2025-01-01T10:00Z,user{index:02},192.0.2.1,success\n" for index in range(30)]
    path = upload(client, (HEADER + "".join(lines)).encode()).headers["Location"]
    events_url = path + "/events"
    page = client.get(events_url + "?detection=all&page=2")
    assert b"Page 2 of 2" in page.data
    assert b"user29" in page.data and b"user24" not in page.data
    filtered = client.get(events_url + "?detection=all&q=UsEr00&status=success")
    assert b"user00" in filtered.data and b"user01" not in filtered.data
    assert b"No matching events" in client.get(events_url + "?status=failed").data


def test_offline_training_scoring_and_overlap_use_one_stored_event(app, tmp_path):
    baseline = tmp_path / "baseline.csv"
    repeat = tmp_path / "repeat.csv"
    generate_baseline(baseline)
    generate_baseline(repeat)
    assert baseline.read_bytes() == repeat.read_bytes()
    model = app.config["MODEL_PATH"]
    metadata = train_model(baseline, model)
    bundle, error = load_model(model)
    assert not error
    assert list(bundle["estimator"].feature_names_in_) == metadata["features"]
    assert metadata["training_data"] == "synthetic demonstration data"
    assert metadata["training_rows"] == 4000
    before = sha256(model.read_bytes()).hexdigest()
    client = registered_client(app)
    path = upload(client).headers["Location"]
    assert sha256(model.read_bytes()).hexdigest() == before
    all_events = read_report(client, path + "/report/all.csv")
    flagged = read_report(client, path + "/report/suspicious.csv")
    totals = metrics(client.get(path))
    assert totals["total"] == len(all_events)
    assert totals["suspicious"] == len(flagged)
    assert totals["rules"] == sum(int(row["rule_flag"]) for row in flagged)
    assert totals["ml"] == sum(int(row["ml_flag"]) for row in flagged)
    assert totals["rules"] + totals["ml"] > totals["suspicious"]
    assert len({row["source_row"] for row in flagged}) == len(flagged)
    assert all(row["model_version"] == metadata["version"] for row in all_events)
    assert all((float(row["anomaly_score"]) < 0) == (row["ml_flag"] == "1") for row in all_events)
    assert any(row["detection"] == "Rules + ML" and "Isolation Forest" in row["detection_reasons"] for row in flagged)
    assert b"Rules + ML" in client.get(path + "/events?detection=both").data
    pdf = "\n".join(pdf_pages(client, path))
    for key, label in (("total", "Total events"), ("suspicious", "Unique suspicious events"),
                       ("rules", "Rule-flagged events"), ("ml", "ML-flagged events")):
        assert f"{label}: {totals[key]}" in pdf
    for key, label in (("successful", "Successful logins"), ("failed", "Failed logins")):
        assert re.search(rf"{label}\s+{totals[key]}\b", pdf)
    html = client.get(path).get_data(as_text=True)
    for key, label in (("rule_only", "Rules only"), ("ml_only", "ML only"), ("combined", "Rules + ML")):
        count = sum(event["detection"] == label for event in flagged)
        assert f'data-breakdown="{key}">{count}' in html
        assert re.search(rf"{re.escape(label)}\s+{count}\b", pdf)
    assert metadata["version"] in pdf
    assert "Training data: synthetic demonstration data" in pdf

    with closing(connect(app.config["DATABASE"])) as database:
        analysis = database.execute("SELECT model_version FROM analyses").fetchone()
        assert analysis["model_version"] == metadata["version"]


def test_incompatible_model_allows_rule_only(app):
    app.config["MODEL_PATH"].write_bytes(b"invalid artifact")
    client = registered_client(app)
    path = upload(client).headers["Location"]
    assert b"Model unavailable or incompatible" in client.get(path).data


def settings_form(client, **changes):
    return {
        "csrf_token": token(client, "/settings"), "window_minutes": "5", "ip_failures": "5",
        "distinct_usernames": "5", "prior_pair_failures": "5", "repeated_ip_enabled": "1",
        "multiple_users_enabled": "1", "success_after_failures_enabled": "1", **changes,
    }


def test_settings_persist_and_new_uploads_use_defaults_without_changing_history(app):
    client = registered_client(app)
    first = upload(client).headers["Location"]
    assert client.post("/settings", data=settings_form(
        client, window_minutes="12", ip_failures="2", repeated_ip_enabled="0",
        multiple_users_enabled="0", success_after_failures_enabled="0",
    )).status_code == 303
    restarted = create_app(app.config).test_client()
    assert credentials(restarted, "/login").status_code == 303
    assert b'name="window_minutes" min="1" max="1440" value="12"' in restarted.get("/settings").data

    # A browser form loaded before the settings changed still uses the latest saved defaults.
    second = upload(restarted, upload_form="1", window_minutes="5").headers["Location"]
    third = upload(restarted, upload_form="1", override_rules="1", repeated_ip_enabled="1").headers["Location"]
    assert metrics(restarted.get(first))["suspicious"] == 6
    assert metrics(restarted.get(second))["suspicious"] == 0
    assert metrics(restarted.get(third))["suspicious"] > 0
    assert "Rolling rule window: 5 minutes" in "\n".join(pdf_pages(restarted, first))
    assert "Rolling rule window: 12 minutes" in "\n".join(pdf_pages(restarted, second))
    assert "No suspicious events were recorded." in "\n".join(pdf_pages(restarted, second))


@pytest.mark.parametrize("field,value", [
    ("window_minutes", "0"), ("window_minutes", "1441"), ("ip_failures", "2.5"),
    ("distinct_usernames", "50001"), ("prior_pair_failures", ""), ("multiple_users_enabled", "maybe"),
    ("csrf_token", "incorrect"),
])
def test_settings_reject_invalid_fields_without_saving(app, field, value):
    client = registered_client(app)
    assert client.post("/settings", data=settings_form(client, **{field: value})).status_code == 400
    with closing(connect(app.config["DATABASE"])) as database:
        assert database.execute("SELECT COUNT(*) FROM account_settings").fetchone()[0] == 0


def test_alert_status_notes_persist_and_detection_is_unchanged(app):
    client = registered_client(app)
    payload = (HEADER + "2025-01-01T10:00Z,<script>user</script>,192.0.2.1,failed\n"
               "2025-01-01T10:01Z,other,192.0.2.2,success\n").encode()
    path = upload(client, payload, ip_failures="1").headers["Location"]
    alert = path + "/alerts/1"
    dashboard = client.get(path)
    before = metrics(dashboard)
    review = path + "/events?investigation=open"
    assert f'href="{review}">Review alerts (1)</a>'.encode() in dashboard.data
    assert b"Alerts to review" in client.get(review).data
    assert b"of 1 events" in client.get(review).data
    report = read_report(client, path + "/report/suspicious.csv")
    assert b'investigation-new' in client.get(path + "/events?investigation=new").data
    csrf = token(client, alert)
    assert client.post(alert, data={"investigation_status": "resolved"}).status_code == 400
    assert client.post(alert, data={"csrf_token": csrf, "investigation_status": "unknown"}).status_code == 400
    assert client.post(alert, data={"csrf_token": csrf, "note": "x" * 2001}).status_code == 400
    assert client.post(alert, data={"csrf_token": csrf}).status_code == 400
    assert client.post(path + "/alerts/2", data={"csrf_token": csrf, "note": "unflagged"}).status_code == 404
    assert client.post(alert, data={"csrf_token": csrf, "investigation_status": "investigating",
                                   "note": "<script>alert(1)</script>"}).status_code == 303
    assert b"investigation-investigating" in client.get(review).data
    assert client.post(alert, data={"csrf_token": csrf, "note": "Follow-up"}).status_code == 303
    assert client.post(alert, data={"csrf_token": csrf, "investigation_status": "false_positive"}).status_code == 303
    restarted = create_app(app.config).test_client()
    assert credentials(restarted, "/login").status_code == 303
    html = restarted.get(alert).data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in html and b"<script>alert(1)</script>" not in html
    assert b"&lt;script&gt;user&lt;/script&gt;" in html
    assert b"Follow-up" in html
    assert b"False Positive" in restarted.get(path + "/events?investigation=false_positive").data
    assert b"No matching events" in restarted.get(path + "/events?investigation=new").data
    assert b"No matching events" in restarted.get(review).data
    dashboard = restarted.get(path)
    assert b"Review alerts (" not in dashboard.data and b"View alerts" in dashboard.data
    assert metrics(dashboard) == before
    assert read_report(restarted, path + "/report/suspicious.csv") == report
    assert "False Positive" in "\n".join(pdf_pages(restarted, path))
    with closing(connect(app.config["DATABASE"])) as database:
        changes = database.execute("SELECT status, note, created_at FROM investigation_history ORDER BY id").fetchall()
    assert [row["status"] for row in changes] == ["investigating", None, "false_positive"]
    assert all(row["created_at"].endswith("+00:00") for row in changes)


def test_entity_scope_filters_pagination_and_escaping(app):
    client = registered_client(app)
    username = "<script>malicious/#</script>"
    lines = [
        f"2025-01-01T10:{minute:02}Z,{username if minute == 0 else f'user{minute}'},2001:db8::1,failed\n"
        for minute in range(30)
    ]
    path = upload(client, (HEADER + "".join(lines)).encode(), ip_failures="1").headers["Location"]
    upload(client, (HEADER + f"2025-01-01T11:00Z,{username},2001:db8::1,success\n"
                    "2025-01-01T11:00Z,other-file,2001:db8::1,success\n").encode(), "other.csv")
    ip = path + "/investigate/ip"
    page = client.get(ip, query_string={"value": "2001:db8::1", "page": 2})
    assert metrics(page) == {"total": 30, "successful": 0, "failed": 30, "suspicious": 30}
    assert b"Page 2 of 2" in page.data and b"user29" in page.data and b"user24" not in page.data
    assert b"No matching events" in client.get(ip, query_string={"value": "2001:db8::1", "q": "other-file"}).data
    lookup = client.get(path + "/investigate/username", query_string={"value": username})
    assert metrics(lookup)["total"] == 1
    assert b"<script>malicious" not in lookup.data and b"&lt;script&gt;malicious/#" in lookup.data
    assert b"Login timeline (UTC)" in lookup.data
    assert client.get(ip, query_string={"value": "' OR 1=1 --"}).status_code == 404
    assert client.get(path + "/investigate/username", query_string={"value": "other-file"}).status_code == 404
    filtered = client.get(ip, query_string={"value": "2001:db8::1", "q": "user29", "status": "failed",
                                           "detection": "rule", "investigation": "new"})
    assert b"of 1 events" in filtered.data and b"Repeated IP failures" in filtered.data


def test_preceding_events_respect_saved_window_precision_and_ties(app):
    client = registered_client(app)
    events = [
        ("09:59:59.999999999", "too-early"),
        ("10:00:00", "exact-boundary"),
        ("10:00:00.000000001", "inside-window"),
        ("10:02:00", "selected-event"),
        ("10:02:00", "later-tie"),
    ]
    payload = HEADER + "".join(f"2025-01-01T{time}Z,{user},192.0.2.1,failed\n" for time, user in events)
    path = upload(client, payload.encode(), window_minutes="2", ip_failures="2").headers["Location"]
    assert client.post("/settings", data=settings_form(client, window_minutes="60")).status_code == 303
    page = client.get(path + "/alerts/4", query_string={"reason": "Repeated IP failures"})
    assert b"exact-boundary" in page.data and b"inside-window" in page.data
    assert b"too-early" not in page.data and b"later-tie" not in page.data


def test_pdf_repeats_headers_and_keeps_long_text_as_text(app):
    client = registered_client(app)
    username = "a" * 180 + "<b>plain</b>"
    payload = HEADER + "".join(f"2025-01-01T10:00Z,{username},192.0.2.1,failed\n" for _ in range(41))
    payload += "2025-01-01T10:00Z,用户,192.0.2.1,failed\n"
    path = upload(client, payload.encode(), "<b>log & data.csv", ip_failures="1").headers["Location"]
    pages = pdf_pages(client, path)
    assert len(pages) >= 2
    assert "Filename: <b>log & data.csv" in pages[0]
    assert sum(page.count("Detection reasons") for page in pages) == len(pages)
    assert "CSV row 43" in pages[-1]
    assert "<b>plain</b>" in "\n".join(pages)
    assert re.search(r"\[U\+7528\]\s*\[U\+6237\]", pages[-1])
    assert "Suspicious events require investigation and do not confirm an attack." in pages[0]


def test_startup_migration_preserves_legacy_analysis_events_and_reasons(tmp_path):
    path = tmp_path / "version-zero.sqlite3"
    assert not path.exists()
    with closing(connect(path)) as database:
        database.executescript(SCHEMA)
        with database:
            database.execute("INSERT INTO analyses VALUES (?, ?, ?, ?, ?, ?, ?)", (
                42, "old.csv", 120, "2025-01-01T10:00:00+00:00",
                '{"window_minutes":7,"ip_failures":2,"distinct_usernames":3,"prior_pair_failures":4}',
                "old-model-version", "",
            ))
            database.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
                42, 1, 2, "2025-01-01T10:00:00Z", 1735725600, "legacy-user", "192.0.2.1", "failed", 1, 0, 0.1,
            ))
            database.execute("INSERT INTO alerts VALUES (42, 1, 'Rule', 'Repeated IP failures', 'Legacy reason')")

    config = {"TESTING": True, "DATABASE": path}
    create_app(config)
    with closing(connect(path)) as database, database:
        database.execute("INSERT INTO detection_settings VALUES (1, ?)", ('{"window_minutes":17}',))
    client = registered_client(create_app(config))
    assert b'name="window_minutes" min="1" max="1440" value="17"' in client.get("/settings").data
    assert b"old.csv" in client.get("/history").data
    assert b"Legacy reason" in client.get("/analyses/42/events").data
    assert b"investigation-new" in client.get("/analyses/42/events").data
    assert read_report(client, "/analyses/42/report/all.csv")[0]["username"] == "legacy-user"
    pdf = "\n".join(pdf_pages(client, "/analyses/42"))
    assert "Rolling rule window: 7 minutes" in pdf
    assert "Repeated IP failures (Enabled)" in pdf
    assert "Description unavailable for this analysis" in pdf
    with closing(connect(path)) as database:
        assert database.execute("PRAGMA user_version").fetchone()[0] == 6
        assert not database.execute("PRAGMA foreign_key_check").fetchall()
