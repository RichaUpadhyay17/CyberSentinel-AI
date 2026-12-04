import pytest

from sentinel import ingest
from sentinel.ingest import InvalidCSV, parse_csv


HEADER = "timestamp,username,ip_address,status\n"


def test_normalizes_and_sorts_without_losing_source_rows():
    rows = parse_csv((HEADER +
        "2025-02-01T08:10:00Z, Bob ,2001:0DB8:0::1, FAILED \n"
        "2025-02-01T13:30:00+05:30, Alice,192.0.2.1,SUCCESS\n"
        "2025-02-01 08:00:00, carol,192.0.2.2,success\n").encode())
    assert rows["source_row"].tolist() == [3, 4, 2]
    assert rows["username"].tolist() == ["Alice", "carol", "Bob"]
    assert rows["ip_address"].tolist() == ["192.0.2.1", "192.0.2.2", "2001:db8::1"]
    assert rows["status"].tolist() == ["success", "success", "failed"]
    assert [date.isoformat() for date in rows["timestamp"][:2]] == ["2025-02-01T08:00:00+00:00"] * 2


@pytest.mark.parametrize(("payload", "error"), [
    (b"timestamp,username,status\n", "Row 1 is missing columns: ip_address"),
    (b"timestamp,username,ip_address,status,status\n", "Row 1 has duplicate"),
    (HEADER.encode(), "header but no login records"),
    ((HEADER + '2025-01-01T10:00Z,"unfinished\n').encode(), "Row 2: malformed CSV"),
    ((HEADER + "2025-01-01T10:00Z,bob,192.0.2.1\n").encode(), "Row 2: expected 4 fields"),
    ((HEADER + "2025-02-30T10:00Z,bob,192.0.2.1,success\n").encode(), "Row 2 (timestamp)"),
    ((HEADER + "2025-01-01,bob,192.0.2.1,success\n").encode(), "Row 2 (timestamp)"),
    ((HEADER + "2025-01-01T10:00+12:60,bob,192.0.2.1,success\n").encode(), "Row 2 (timestamp)"),
    ((HEADER + "2025-01-01T10:00Z,bob,255.123.500.1,success\n").encode(), "Row 2 (ip_address)"),
    ((HEADER + "2025-01-01T10:00Z,bob,192.0.2.1,pass\n").encode(), "Row 2 (status)"),
    ((HEADER + "2025-01-01T10:00Z,,192.0.2.1,success\n").encode(), "Row 2 (username): value is required"),
    (b"\xff", "UTF-8"),
])
def test_invalid_csv(payload, error):
    with pytest.raises(InvalidCSV) as raised:
        parse_csv(payload)
    assert any(error in message for message in raised.value.messages)


def test_line_number_after_multiline_optional_field():
    payload = (
        "timestamp,username,ip_address,status,note\n"
        '2025-01-01T10:00Z,alice,192.0.2.1,success,"line one\nline two"\n'
        '2025-01-01T10:01Z,bob,192.0.2.2,failed,"normal"\n'
    ).encode()
    assert parse_csv(payload)["source_row"].tolist() == [2, 4]


def test_record_limit():
    row = b"2025-01-01T10:00Z,bob,192.0.2.1,success\n"
    with pytest.raises(InvalidCSV) as raised:
        parse_csv(HEADER.encode() + row * (ingest.MAX_RECORDS + 1))
    assert raised.value.messages == ["Row 50002: the CSV exceeds 50,000 records."]
