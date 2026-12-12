"""Start the local application with PowerShell: python app.py."""

from sentinel import create_app


if __name__ == "__main__":
    create_app({"LOCAL_MAIL_OUTBOX": True}).run(host="127.0.0.1", port=5000, debug=False)
