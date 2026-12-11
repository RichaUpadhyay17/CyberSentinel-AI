"""Account verification and shared Flask session handling."""

from hashlib import sha256
from hmac import compare_digest
import re
import secrets
import time

from flask import request, session
from werkzeug.security import check_password_hash, generate_password_hash


ACCOUNT_USERNAME = re.compile(r"[a-zA-Z0-9_.-]{3,32}")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
ADMIN_SESSION_SECONDS = 8 * 60 * 60


def authenticate(database, username, password):
    if not ACCOUNT_USERNAME.fullmatch(username) or not 1 <= len(password) <= MAX_PASSWORD_LENGTH:
        return None
    account = database.execute(
        "SELECT id, password_hash, is_admin, is_active, session_version FROM accounts WHERE username = ?", (username,)
    ).fetchone()
    if account is None:
        # Use the same hashing work for an unknown username.
        generate_password_hash(password)
    elif check_password_hash(account["password_hash"], password) and account["is_active"]:
        return account
    return None


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def valid_csrf():
    submitted = request.form.get("csrf_token", "")
    token = session.get("csrf_token", "")
    return token and compare_digest(submitted.encode("utf-8"), token.encode("utf-8"))


def admin_token_hash(token):
    return sha256(token.encode("utf-8")).hexdigest()


def active_admin_session(database, account_id, token):
    return database.execute("""
        SELECT 1 FROM admin_sessions s JOIN accounts u ON u.id = s.account_id
        WHERE s.token_hash = ? AND s.account_id = ? AND s.expires_at > ? AND u.is_admin = 1 AND u.is_active = 1
    """, (admin_token_hash(token), account_id, int(time.time()))).fetchone() is not None


def end_session(database):
    token = session.get("admin_token")
    if token:
        with database:
            database.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (admin_token_hash(token),))
    session.clear()


def start_session(database, account_id, session_version=0):
    end_session(database)
    session["account_id"] = account_id
    session["account_version"] = session_version


def start_admin_session(database, account):
    token = secrets.token_hex(32)
    now = int(time.time())
    with database:
        database.execute("DELETE FROM admin_sessions WHERE expires_at <= ?", (now,))
        result = database.execute("""
            INSERT INTO admin_sessions (token_hash, account_id, expires_at)
            SELECT ?, id, ? FROM accounts
            WHERE id = ? AND is_admin = 1 AND is_active = 1 AND session_version = ?
        """, (admin_token_hash(token), now + ADMIN_SESSION_SECONDS, account["id"], account["session_version"]))
    if result.rowcount == 0:
        return False
    start_session(database, account["id"], account["session_version"])
    session["admin_token"] = token
    return True
