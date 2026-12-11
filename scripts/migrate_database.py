"""Apply the same SQLite migration that runs at application startup."""

from sentinel import ROOT, storage


def main():
    database = ROOT / "instance" / "analyses.sqlite3"
    database.parent.mkdir(parents=True, exist_ok=True)
    storage.initialize(database)
    print(f"Database schema is up to date: {database}")


if __name__ == "__main__":
    main()
