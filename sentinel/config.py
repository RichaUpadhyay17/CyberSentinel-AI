"""Runtime paths and host configuration shared by the app and local tools."""

import os
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
DATABASE_NAME = "analyses.sqlite3"
MODEL_NAME = "isolation_forest.joblib"
BASELINE_NAME = "synthetic_baseline.csv"
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def runtime_directory():
    override = os.environ.get("SENTINEL_RUNTIME_DIR")
    return Path(override).expanduser().resolve() if override else ROOT / "instance"


def is_postgres_url(value):
    return isinstance(value, str) and value.startswith(("postgresql://", "postgres://"))


def database_location(runtime):
    url = os.environ.get("SENTINEL_DATABASE_URL")
    if url is not None:
        url = url.strip()
        if not is_postgres_url(url):
            raise RuntimeError("SENTINEL_DATABASE_URL must contain a PostgreSQL connection URL.")
        return url
    return runtime / DATABASE_NAME


def trusted_hosts():
    hosts = ["127.0.0.1", "localhost", "[::1]"]
    extra_hosts = os.environ.get("SENTINEL_TRUSTED_HOSTS", "").split(",")
    for value in [os.environ.get("RENDER_EXTERNAL_HOSTNAME", ""), *extra_hosts]:
        host = value.strip().lower()
        if not host:
            continue
        if len(host) > 253 or not all(HOST_LABEL.fullmatch(label) for label in host.split(".")):
            raise RuntimeError("Trusted hosts must be exact hostnames without schemes, ports, or wildcards.")
        if host not in hosts:
            hosts.append(host)
    return hosts
