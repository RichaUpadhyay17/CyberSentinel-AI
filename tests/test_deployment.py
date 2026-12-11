from contextlib import closing
import secrets
import sys

import pytest
from werkzeug.security import check_password_hash, generate_password_hash

from scripts import migrate_database, start_render
from sentinel import create_app, storage
from sentinel.config import DATABASE_NAME, MODEL_NAME
from sentinel.model import load_model


@pytest.fixture
def render_runtime(monkeypatch, tmp_path):
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", "sentinel.onrender.com")
    monkeypatch.setenv("SENTINEL_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setenv("SENTINEL_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.delenv("SENTINEL_TRUSTED_HOSTS", raising=False)
    monkeypatch.delenv("SENTINEL_BOOTSTRAP_ADMIN_USERNAME", raising=False)
    monkeypatch.delenv("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    return tmp_path


def test_render_factory_trusts_configured_hosts_and_uses_secure_sessions(render_runtime, monkeypatch):
    monkeypatch.setenv("SENTINEL_TRUSTED_HOSTS", " App.Example.com, reports.example.com ")
    monkeypatch.setenv("FLASK_DEBUG", "1")
    app = create_app()
    client = app.test_client()

    assert not app.debug
    assert app.config["DATABASE"] == render_runtime / DATABASE_NAME
    assert app.config["MODEL_PATH"] == render_runtime / MODEL_NAME
    assert app.secret_key == create_app().secret_key
    for host in ("sentinel.onrender.com", "app.example.com", "reports.example.com"):
        assert client.get("/login", base_url=f"https://{host}").status_code == 200
    cookie = app.test_client().get("/login", base_url="https://sentinel.onrender.com").headers["Set-Cookie"]
    assert {"Secure", "HttpOnly", "SameSite=Strict"}.issubset(part.strip() for part in cookie.split(";"))
    assert client.get("/login", base_url="https://other.onrender.com").status_code == 400


def test_local_http_and_migration_use_the_same_runtime_directory(tmp_path, monkeypatch):
    for name in ("RENDER", "RENDER_EXTERNAL_HOSTNAME", "SENTINEL_SECURE_COOKIE", "SENTINEL_SECRET_KEY",
                 "SENTINEL_TRUSTED_HOSTS"):
        monkeypatch.delenv(name, raising=False)
    runtime = tmp_path / "runtime"
    monkeypatch.setenv("SENTINEL_RUNTIME_DIR", str(runtime))
    migrate_database.main()
    assert (runtime / DATABASE_NAME).is_file()
    response = create_app().test_client().get("/login", base_url="http://127.0.0.1:5000")
    assert response.status_code == 200
    assert "; Secure" not in response.headers["Set-Cookie"]


def test_render_rejects_missing_secret_and_wildcard_host(render_runtime, monkeypatch):
    monkeypatch.delenv("SENTINEL_SECRET_KEY")
    with pytest.raises(RuntimeError, match="SENTINEL_SECRET_KEY"):
        create_app()
    assert not (render_runtime / DATABASE_NAME).exists()

    monkeypatch.setenv("SENTINEL_SECRET_KEY", secrets.token_hex(32))
    monkeypatch.setenv("SENTINEL_TRUSTED_HOSTS", ".onrender.com")
    with pytest.raises(RuntimeError, match="exact hostnames"):
        create_app()


def test_render_start_bootstraps_once_and_keeps_database_and_model(render_runtime, monkeypatch):
    monkeypatch.setenv("PORT", "11000")
    password = secrets.token_urlsafe(24)

    def verify_exec(executable, args):
        assert executable == sys.executable
        assert args[:5] == [executable, "-m", "gunicorn", "--bind", "0.0.0.0:11000"]
        assert args[-1] == "sentinel:create_app()"
        assert "SENTINEL_BOOTSTRAP_ADMIN_USERNAME" not in start_render.os.environ
        assert "SENTINEL_BOOTSTRAP_ADMIN_PASSWORD" not in start_render.os.environ

    monkeypatch.setattr(start_render.os, "execv", verify_exec)
    monkeypatch.setenv("SENTINEL_BOOTSTRAP_ADMIN_USERNAME", "first-admin")
    monkeypatch.setenv("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", password)
    start_render.main()

    model = render_runtime / MODEL_NAME
    bundle, error = load_model(model)
    assert bundle is not None, error
    original_mtime = model.stat().st_mtime_ns

    monkeypatch.setenv("SENTINEL_BOOTSTRAP_ADMIN_USERNAME", "first-admin")
    monkeypatch.setenv("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", secrets.token_urlsafe(24))
    start_render.main()
    assert model.stat().st_mtime_ns == original_mtime
    with closing(storage.connect(render_runtime / DATABASE_NAME)) as database:
        (account,) = database.execute("SELECT username, password_hash, is_admin FROM accounts").fetchall()
        assert account["username"] == "first-admin" and account["is_admin"] == 1
        assert check_password_hash(account["password_hash"], password)
        assert database.execute("SELECT COUNT(*) FROM admin_audit").fetchone()[0] == 1


def test_bootstrap_refuses_to_take_over_a_registered_username(render_runtime):
    app = create_app()
    password_hash = generate_password_hash(secrets.token_urlsafe(24))
    with closing(storage.connect(app.config["DATABASE"])) as database:
        storage.create_account(database, "existing-user", password_hash)
        with pytest.raises(ValueError, match="already in use"):
            start_render.bootstrap_admin(database, "existing-user", secrets.token_urlsafe(24))
        account = database.execute("SELECT password_hash, is_admin FROM accounts").fetchone()
        assert account["is_admin"] == 0 and account["password_hash"] == password_hash


def test_legacy_analyses_require_an_admin_before_serving(render_runtime):
    path = render_runtime / DATABASE_NAME
    with closing(storage.connect(path)) as database:
        database.executescript(storage.SCHEMA)
        with database:
            database.execute("INSERT INTO analyses VALUES (1, 'legacy.csv', 10, '2025-01-01', '{}', NULL, '')")

    create_app()
    with closing(storage.connect(path)) as database:
        with pytest.raises(ValueError, match="unowned analyses"):
            start_render.bootstrap_admin(database, "", "")
        start_render.bootstrap_admin(database, "first-admin", secrets.token_urlsafe(24))
        row = database.execute("""
            SELECT a.filename, u.username FROM analyses a JOIN accounts u ON a.account_id = u.id WHERE a.id = 1
        """).fetchone()
        assert tuple(row) == ("legacy.csv", "first-admin")
