"""Apply the same SQLite migration that runs at application startup."""

from sentinel import storage
from sentinel.config import DATABASE_NAME, runtime_directory


def main():
    database = runtime_directory() / DATABASE_NAME
    database.parent.mkdir(parents=True, exist_ok=True)
    storage.initialize(database)
    print(f"Database schema is up to date: {database}")


if __name__ == "__main__":
    main()
