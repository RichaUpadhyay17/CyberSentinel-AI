"""Run against a fresh local PostgreSQL database provided by the test runner."""

from contextlib import closing
import os
from urllib.parse import urlsplit

import pytest

from scripts.migrate_database import copy_sqlite_backup
from sentinel import create_app, storage
from test_admin import grant_admin
from test_app import SAMPLES, app, credentials, email_registered_client, latest_code, request_email, upload


@pytest.fixture
def postgres_url(monkeypatch):
    url = os.environ.get("SENTINEL_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("Set SENTINEL_TEST_POSTGRES_URL to a fresh local PostgreSQL database.")
    assert urlsplit(url).hostname in {"localhost", "127.0.0.1", "::1"}
    monkeypatch.delenv("RENDER", raising=False)
    return url


def test_postgres_import_and_restarts_preserve_accounts_and_uploads(app, postgres_url):
    email = "analyst@example.test"
    analyst = email_registered_client(app, email)
    page = upload(analyst).headers["Location"]
    grant_admin(app, email)
    copy_sqlite_backup(app.config["DATABASE"], postgres_url)
    hosted = create_app(dict(app.config, DATABASE=postgres_url))
    client = hosted.test_client()
    with client.session_transaction() as session:
        session.update(account_id=1, account_version=0, database_id="sqlite")
    assert client.get("/history").headers["Location"] == "/login"
    assert credentials(client, "/admin/login", email.upper()).headers["Location"] == "/admin/"
    assert client.get(f"/admin{page}/upload.csv").data == (SAMPLES / "suspicious.csv").read_bytes()
    assert client.get(f"/admin{page}").status_code == 200
    assert b"login.csv" in client.get("/admin/analyses", query_string={"owner": email.upper()}).data
    assert client.get(f"/admin{page}/preview.pdf").data.startswith(b"%PDF-")

    hosted.extensions["test_mail"] = app.extensions["test_mail"]
    regular_email = "regular@example.test"
    regular = email_registered_client(hosted, regular_email)
    regular_page = upload(regular, filename="persistent.csv").headers["Location"]
    assert regular.get(page).status_code == 404
    guest = hosted.test_client()
    assert request_email(guest, "/forgot-password", regular_email).headers["Location"] == "/reset-password"
    code = latest_code(hosted, "/reset-password")
    password = "a new test passphrase"
    assert credentials(guest, "/reset-password", code=code, password=password,
                       confirm_password=password).headers["Location"] == "/login"
    assert regular.get("/history").headers["Location"] == "/login"

    restarted = create_app(dict(app.config, DATABASE=postgres_url,
                                MODEL_PATH=app.config["MODEL_PATH"].with_name("after-restart.joblib")))
    assert restarted.config["DATABASE_ID"] == hosted.config["DATABASE_ID"]
    regular = restarted.test_client()
    assert credentials(regular, "/login", regular_email, password=password).headers["Location"] == "/upload"
    assert b"persistent.csv" in regular.get("/history").data
    assert regular.get(regular_page).status_code == 200
    client = restarted.test_client()
    assert credentials(client, "/admin/login", email).headers["Location"] == "/admin/"
    second = upload(client).headers["Location"]
    assert second != page
    assert client.get(f"/admin{second}/upload.csv").data == (SAMPLES / "suspicious.csv").read_bytes()
    with pytest.raises(ValueError, match="already contains records"):
        copy_sqlite_backup(app.config["DATABASE"], postgres_url)
    with closing(storage.connect(postgres_url)) as database:
        assert database.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 2
        assert database.execute("SELECT COUNT(*) FROM analysis_uploads").fetchone()[0] == 3
