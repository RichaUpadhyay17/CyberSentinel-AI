"""Generate a reproducible CSV of fictional routine login activity."""

import argparse
import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random

from sentinel.ingest import COLUMNS


SEED = 42
DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "instance" / "synthetic_baseline.csv"


def generate_baseline(path, seed=SEED, records=4000):
    randomizer = random.Random(seed)
    start = datetime(2025, 1, 6, 8, tzinfo=timezone.utc)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(COLUMNS)
        for index in range(records):
            day, slot = divmod(index, 500)
            timestamp = start + timedelta(days=day, seconds=slot * 78 + randomizer.randrange(50))
            account = randomizer.randint(1, 60)
            writer.writerow((timestamp.isoformat(), f"employee_{account:02}",
                             f"192.0.2.{(account - 1) // 2 + 1}",
                             "failed" if randomizer.random() < 0.05 else "success"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    options = parser.parse_args()
    generate_baseline(options.output)
    print(f"Synthetic baseline written to {options.output}")
