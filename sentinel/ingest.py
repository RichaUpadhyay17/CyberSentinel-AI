"""Read and validate login records while retaining physical CSV line numbers."""

import csv
import io
import ipaddress

import pandas as pd


MAX_BYTES = 10 * 1024 * 1024
MAX_RECORDS = 50_000
COLUMNS = ("timestamp", "username", "ip_address", "status")
OFFSET_PATTERN = r"(?:Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)"
TIMESTAMP_PATTERN = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?" + OFFSET_PATTERN + "?"
csv.field_size_limit(MAX_BYTES)


class InvalidCSV(ValueError):
    def __init__(self, messages):
        super().__init__("Invalid CSV")
        self.messages = messages


def read_rows(payload):
    if len(payload) > MAX_BYTES:
        raise InvalidCSV(["The CSV exceeds the 10 MB file limit."])
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise InvalidCSV(["Save the CSV as UTF-8 and try again."]) from error

    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    line = 1
    try:
        header = next(reader, [])
        header = [name.strip().lower() for name in header]
        if len(header) != len(set(header)):
            raise InvalidCSV(["Row 1 has duplicate column names."])
        missing = sorted(set(COLUMNS) - set(header))
        if missing:
            raise InvalidCSV(["Row 1 is missing columns: " + ", ".join(missing) + "."])
        indexes = [header.index(name) for name in COLUMNS]
        rows = []
        while True:
            line = reader.line_num + 1
            row = next(reader, None)
            if row is None:
                break
            if len(rows) == MAX_RECORDS:
                raise InvalidCSV([f"Row {line}: the CSV exceeds 50,000 records."])
            if len(row) != len(header):
                raise InvalidCSV([f"Row {line}: expected {len(header)} fields, found {len(row)}."])
            rows.append((line, *(row[index] for index in indexes)))
    except csv.Error as error:
        raise InvalidCSV([f"Row {line}: malformed CSV ({error})."]) from error
    if not rows:
        raise InvalidCSV(["The CSV has a header but no login records."])
    return rows


def normalize_ip(address):
    if "%" in address:
        return None
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return None


def parse_csv(payload):
    events = pd.DataFrame(read_rows(payload), columns=("source_row", *COLUMNS))
    for column in COLUMNS:
        events[column] = events[column].str.strip()

    raw_timestamps = events["timestamp"]
    # Make UTC explicit before parsing a column that may mix naive and offset timestamps.
    zoned = raw_timestamps.where(raw_timestamps.str.contains(OFFSET_PATTERN + "$"), raw_timestamps + "Z")
    timestamps = pd.to_datetime(zoned.where(raw_timestamps.str.fullmatch(TIMESTAMP_PATTERN)),
                                format="ISO8601", errors="coerce", utc=True)
    addresses = events["ip_address"].map(normalize_ip)
    statuses = events["status"].str.lower()
    checks = {
        "timestamp": (timestamps.isna(), "use an ISO 8601 date and time"),
        "username": (~events["username"].str.fullmatch(r"[^\x00-\x1f\x7f]{1,200}"), "use 1 to 200 characters without control characters"),
        "ip_address": (addresses.isna(), "enter a valid IPv4 or IPv6 address"),
        "status": (~statuses.isin(["success", "failed"]), "use success or failed"),
    }

    messages = []
    error_count = 0
    for column, (invalid, guidance) in checks.items():
        error_count += int(invalid.sum())
        for index in events.index[invalid][: max(0, 25 - len(messages))]:
            issue = "value is required" if not events.at[index, column] else guidance
            messages.append(f"Row {events.at[index, 'source_row']} ({column}): {issue}.")
    if messages:
        if error_count > len(messages):
            messages.append(f"{error_count - len(messages)} additional field errors. Fix the listed rows and try again.")
        raise InvalidCSV(messages)

    return (
        events.assign(timestamp=timestamps, ip_address=addresses, status=statuses)
        .sort_values(["timestamp", "source_row"])
        .reset_index(drop=True)
    )
