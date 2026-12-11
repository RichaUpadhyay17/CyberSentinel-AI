"""Prepare Render's runtime files, then replace this process with Gunicorn."""

from contextlib import closing
import os
import sys

from werkzeug.security import generate_password_hash

from scripts.train_model import initialize_model
from sentinel import create_app, storage
from sentinel.auth import ACCOUNT_USERNAME, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH


def bootstrap_admin(database, username, password):
    if database.execute("SELECT 1 FROM accounts WHERE is_admin = 1 LIMIT 1").fetchone():
        return
    if not (username or password):
        if database.execute("SELECT 1 FROM analyses WHERE account_id IS NULL LIMIT 1").fetchone():
            raise ValueError("Set the bootstrap administrator secrets before serving a database with unowned analyses.")
        return
    if not ACCOUNT_USERNAME.fullmatch(username) or not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError("Set both bootstrap secrets with a valid username and a 12 to 128 character password.")
    try:
        account_id = storage.create_account(database, username, generate_password_hash(password),
                                            is_admin=True, first_admin_only=True)
    except storage.AdditionalAdministratorError:
        # Another startup finished the bootstrap while this one was preparing the password hash.
        return
    if account_id is None:
        raise ValueError("The bootstrap administrator username is already in use. Choose an unused username.")


def main():
    username = os.environ.pop("SENTINEL_BOOTSTRAP_ADMIN_USERNAME", "")
    password = os.environ.pop("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", "")
    try:
        app = create_app()
        with closing(storage.connect(app.config["DATABASE"])) as database:
            bootstrap_admin(database, username, password)
    except (RuntimeError, ValueError) as error:
        raise SystemExit(str(error)) from None
    initialize_model(app.config["MODEL_PATH"])

    port = os.environ.get("PORT", "10000")
    os.execv(sys.executable, [
        sys.executable, "-m", "gunicorn", "--bind", f"0.0.0.0:{port}",
        "--workers", "1", "--threads", "2", "--timeout", "120", "sentinel:create_app()",
    ])


if __name__ == "__main__":
    main()
