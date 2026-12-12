"""Email verification and password recovery for workspace accounts."""

from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
import json
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlsplit

from flask import flash, g, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

from . import storage
from .auth import (
    MAX_EMAIL_LENGTH, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, end_session, local_account_mode,
    normalize_email, start_session, valid_csrf,
)


PUBLIC_ENDPOINTS = frozenset({"register", "complete_registration", "forgot_password", "reset_password"})
EMAIL_CODE = re.compile(r"[A-Za-z0-9_-]{43}")
EMAIL_TEMPLATES = {
    "signup": ("complete_registration", "Verify your CyberSentinel AI email", 30),
    "reset": ("reset_password", "Reset your CyberSentinel AI password", 15),
}


def digest(value):
    return sha256(value.encode()).hexdigest()


def password_error(password, confirmation):
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        return {"password": f"Use {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters."}
    if password != confirmation:
        return {"confirm_password": "The passwords must match."}
    return {}


def register_email_auth(app, database):
    public_url = app.config["PUBLIC_URL"].rstrip("/")
    provider_key = app.config["RESEND_API_KEY"]
    sender = app.config["MAIL_FROM"]
    if public_url:
        parsed = urlsplit(public_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.path or parsed.query or parsed.fragment):
            raise RuntimeError("SENTINEL_PUBLIC_URL must be an HTTPS origin such as https://app.example.com.")
    live_mail = bool(public_url and provider_key and sender)
    workers = ThreadPoolExecutor(max_workers=2) if live_mail else None

    def send_live_email(recipient, subject, body):
        connection = HTTPSConnection("api.resend.com", timeout=8)
        try:
            connection.request("POST", "/emails", json.dumps({
                "from": sender, "to": [recipient], "subject": subject, "text": body,
            }), {"Authorization": f"Bearer {provider_key}", "Content-Type": "application/json",
                 "User-Agent": "CyberSentinelAI/1.0"})
            response = connection.getresponse()
            if not 200 <= response.status < 300:
                app.logger.warning("Account email provider returned HTTP %s.", response.status)
        except (OSError, HTTPException):
            app.logger.warning("Unable to deliver an account email.")
        finally:
            connection.close()

    def send_email(recipient, purpose, code):
        endpoint, subject, minutes = EMAIL_TEMPLATES[purpose]
        origin = public_url if live_mail else f"http://{request.host}"
        link = f"{origin}{url_for(endpoint)}#{code}"
        body = (f"Open this link to continue:\n{link}\n\n"
                f"You can also paste this code into the form: {code}\n\n"
                f"The code expires in {minutes} minutes. If you did not request this email, you can ignore it.")
        if live_mail:
            workers.submit(send_live_email, recipient, subject, body)
            return
        message = EmailMessage()
        message["Subject"] = subject
        message["To"] = recipient
        message["From"] = "CyberSentinel AI <no-reply@example.test>"
        message.set_content(body)
        outbox = Path(app.config["DATABASE"]).parent / "mail-outbox"
        outbox.mkdir(mode=0o700, parents=True, exist_ok=True)
        (outbox / f"{time.time_ns()}-{secrets.token_hex(6)}.eml").write_bytes(message.as_bytes())

    def render_form(status=200, **context):
        return render_template("auth.html", password_min=MIN_PASSWORD_LENGTH, password_max=MAX_PASSWORD_LENGTH,
                               email_max=MAX_EMAIL_LENGTH, **context), status

    def account_ready(account_id):
        start_session(database(), account_id)
        return redirect(url_for("upload"), code=303)

    def register_locally():
        if request.method == "GET":
            return render_form(local_signup=True)
        entered = request.form.get("email", "").strip()[:MAX_EMAIL_LENGTH + 1]
        if not valid_csrf():
            return render_form(400, local_signup=True, email=entered, error="The form expired. Please try again.")
        email = normalize_email(entered)
        password = request.form.get("password", "")
        errors = password_error(password, request.form.get("confirm_password"))
        if email is None:
            errors["email"] = "Enter a valid email address."
        if errors:
            return render_form(400, local_signup=True, email=entered, field_errors=errors)
        account_id = storage.create_account(database(), email, generate_password_hash(password), local_only=True)
        if account_id is None:
            return render_form(409, local_signup=True, email=entered,
                               field_errors={"email": "An account already uses this email. Log in to continue."})
        return account_ready(account_id)

    def request_code(purpose):
        local_test = local_account_mode()
        if request.method == "GET":
            return render_form(local_test=local_test)
        entered = request.form.get("email", "").strip()
        if not valid_csrf():
            return render_form(400, email=entered[:MAX_EMAIL_LENGTH], local_test=local_test,
                               error="The form expired. Please try again.")
        email = normalize_email(entered)
        if email is None:
            return render_form(400, email=entered[:MAX_EMAIL_LENGTH], local_test=local_test,
                               field_errors={"email": "Enter a valid email address."})
        if not (live_mail or local_test):
            return render_form(503, email=entered, error="Account email is unavailable. Try again later or contact the administrator.")
        code = secrets.token_urlsafe(32)
        now = int(time.time())
        endpoint, _, minutes = EMAIL_TEMPLATES[purpose]
        issued = storage.issue_email_code(database(), digest(email), email, purpose, digest(code), now,
                                          now + minutes * 60, local_only=local_test)
        if issued:
            send_email(email, purpose, code)
        if local_test:
            if issued:
                return render_form(email=entered, local_test=True, local_link=url_for(endpoint, _anchor=code))
            return render_form(email=entered, local_test=True,
                               error="No new test link was created. Check whether you already have an account or try again later.")
        flash("If this address is eligible, you’ll receive a link by email. Check your inbox and spam folder.", "account-email")
        return redirect(url_for(request.endpoint), code=303)

    def finish_with_password(purpose):
        if request.method == "GET":
            return render_form()
        code = request.form.get("code", "").strip()
        if not valid_csrf():
            return render_form(400, code=code[:43], error="The form expired. Re-enter your password and try again.")
        code_digest = digest(code) if EMAIL_CODE.fullmatch(code) else ""
        email = storage.email_for_code(database(), code_digest, purpose, int(time.time())) if code_digest else None
        invalid_code = "This code is invalid or has expired. Request a new email and try again."
        if email is None:
            return render_form(400, code=code[:43], field_errors={"code": invalid_code})
        password = request.form.get("password", "")
        errors = password_error(password, request.form.get("confirm_password"))
        if errors:
            return render_form(400, code=code, field_errors=errors)
        password_hash = generate_password_hash(password)
        use_code = (code_digest, int(time.time()))
        if purpose == "signup":
            account_id = storage.create_account(database(), email, password_hash, signup_code=use_code)
            if account_id is not None:
                return account_ready(account_id)
        elif storage.reset_account_password(database(), email, password_hash, use_code, local_only=local_account_mode()):
            end_session(database())
            flash("Password saved. Log in with your new password.", "account-email")
            return redirect(url_for("login"), code=303)
        return render_form(400, field_errors={"code": invalid_code})

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.account:
            return redirect(url_for("upload"), code=303)
        if local_account_mode():
            return register_locally()
        return request_code("signup")

    @app.route("/register/verify", methods=["GET", "POST"])
    def complete_registration():
        if g.account:
            return redirect(url_for("upload"), code=303)
        if local_account_mode():
            return redirect(url_for("register"), code=303)
        return finish_with_password("signup")

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        return request_code("reset")

    @app.route("/reset-password", methods=["GET", "POST"])
    def reset_password():
        return finish_with_password("reset")
