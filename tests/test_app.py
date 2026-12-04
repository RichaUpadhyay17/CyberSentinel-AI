import csv
from contextlib import closing
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
import re

import pytest

from scripts.generate_baseline import generate_baseline
from scripts.train_model import train_model
from sentinel import create_app, safe_cell
from sentinel.ingest import COLUMNS, MAX_BYTES
from sentinel.model import load_model
from sentinel.storage import connect

HEADER = ",".join(COLUMNS) + "\n"
SAMPLES = Path(__file__).resolve().parents[1] / "samples"


@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": tmp_path / "test.sqlite3",
                       "MODEL_PATH": tmp_path / "test-model.joblib"})


def upload(client, data=None, filename="login.csv", **fields):
    response = client.get("/upload")
    token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))[1]
    data = (SAMPLES / "suspicious.csv").read_bytes() if data is None else data
    return client.post("/upload", data={"csrf_token": token, "file": (BytesIO(data), filename), **fields})


def read_report(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["Content-Disposition"].startswith("attachment")
    return list(csv.DictReader(StringIO(response.get_data(as_text=True))))


def metrics(response):
    return {key: int(value.replace(",", "")) for key, value in
            re.findall(r'data-metric="(\w+)">([0-9,]+)', response.get_data(as_text=True))}


def test_complete_rules_only_upload_dashboard_reports_history(app):
    client = app.test_client()
    assert b"No analyses yet" in client.get("/history").data
    assert client.get("/samples/normal.csv").data == (SAMPLES / "normal.csv").read_bytes()
    assert client.get("/samples/suspicious.csv").status_code == 200
    assert client.get("/about").status_code == 200
    assert client.get("/analyses/999").status_code == 404
    response = upload(client)
    assert response.status_code == 303
    path = response.headers["Location"]
    dashboard = client.get(path)
    assert metrics(dashboard) == {"total": 12, "successful": 3, "failed": 9, "suspicious": 6, "rules": 6, "ml": 0}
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
    client = app.test_client()
    assert client.post("/upload", data={"csrf_token": "wrong"}).status_code == 400
    assert upload(client, csrf_token="wrong").status_code == 400
    assert client.get("/upload", base_url="http://untrusted.example").status_code == 400


def test_wrong_extension_invalid_rows_and_oversize_not_stored(app):
    client = app.test_client()
    assert upload(client, filename="bad.txt").status_code == 400
    invalid = upload(client, (HEADER + "bad,,broken,maybe\n").encode(), "invalid.CSV")
    assert invalid.status_code == 400
    assert all(f"Row 2 ({name})".encode() in invalid.data for name in ("timestamp", "username", "ip_address", "status"))
    assert upload(client, b"x" * (MAX_BYTES + 1)).status_code == 413
    assert upload(client, b"x" * (MAX_BYTES + 150_000)).status_code == 413
    assert b"No analyses yet" in client.get("/history").data


def test_html_escapes_stored_fields_and_csv_neutralizes_formula_text(app):
    client = app.test_client()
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
    client = app.test_client()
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
    client = app.test_client()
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

    with closing(connect(app.config["DATABASE"])) as database:
        analysis = database.execute("SELECT model_version FROM analyses").fetchone()
        assert analysis["model_version"] == metadata["version"]


def test_incompatible_model_allows_rule_only(app):
    app.config["MODEL_PATH"].write_bytes(b"invalid artifact")
    client = app.test_client()
    path = upload(client).headers["Location"]
    assert b"Model unavailable or incompatible" in client.get(path).data
