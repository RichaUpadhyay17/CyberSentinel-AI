"""Account verification and shared Flask session handling."""

from hashlib import sha256
from hmac import compare_digest
from ipaddress import ip_address
import re
import secrets
import time
from urllib.parse import urlsplit

from flask import current_app, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from . import storage


MIN_USERNAME_LENGTH = 3
MAX_USERNAME_LENGTH = 32
USERNAME_CHARACTER = r"[A-Za-z0-9_.-]"
ACCOUNT_USERNAME = re.compile(rf"{USERNAME_CHARACTER}{{{MIN_USERNAME_LENGTH},{MAX_USERNAME_LENGTH}}}")
MAX_EMAIL_LENGTH = 254
EMAIL_LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
EMAIL_DOMAIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
ADMIN_SESSION_SECONDS = 8 * 60 * 60


def normalize_email(address):
    local, separator, domain = address.partition("@")
    labels = domain.split(".")
    if (separator and len(address) <= MAX_EMAIL_LENGTH and len(local) <= 64 and EMAIL_LOCAL.fullmatch(local)
            and len(labels) >= 2 and all(EMAIL_DOMAIN.fullmatch(label) for label in labels)):
        return address.lower()
    return None


def can_use_local_account():
    config = current_app.config
    return (config["ALLOW_LOCAL_ACCOUNTS"]
            and request.remote_addr is not None and ip_address(request.remote_addr).is_loopback
            and urlsplit(f"//{request.host}").hostname in {"127.0.0.1", "localhost", "::1"})


def authenticate(database, username, password):
    if not 1 <= len(password) <= MAX_PASSWORD_LENGTH:
        return None
    if not ACCOUNT_USERNAME.fullmatch(username):
        username = normalize_email(username)
        if username is None:
            return None
    account = database.execute(
        "SELECT id, password_hash, is_admin, is_active, session_version, local_only FROM accounts WHERE username = ?",
        (username,),
    ).fetchone()
    if account is None:
        # Use the same hashing work for an unknown username.
        generate_password_hash(password)
    elif (check_password_hash(account["password_hash"], password) and account["is_active"]
          and (not account["local_only"] or can_use_local_account())):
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
    session["database_id"] = current_app.config["DATABASE_ID"]


def start_admin_session(database, account):
    token = secrets.token_hex(32)
    now = int(time.time())
    with database:
        storage.begin_write(database)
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
