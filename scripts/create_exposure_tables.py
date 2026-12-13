"""Create the exposure management tables and add the newer columns (idempotent)."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import inspect, text  # noqa: E402

from database import engine  # noqa: E402
from models import Base  # noqa: E402
import exposure_models  # noqa: E402,F401 - registers the tables on Base

# Columns added after the first release of the tables: (table, column, DDL type).
ADDED_COLUMNS = (
    ("exposure_services", "script_results", "TEXT NOT NULL DEFAULT '{}'"),
)


def add_missing_columns(bind) -> list[str]:
    added = []
    inspector = inspect(bind)
    for table, column, ddl in ADDED_COLUMNS:
        if column not in {item["name"] for item in inspector.get_columns(table)}:
            with bind.begin() as connection:
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))
            added.append(f"{table}.{column}")
    return added


def main() -> None:
    tables = [table for name, table in Base.metadata.tables.items() if name.startswith("exposure_")]
    Base.metadata.create_all(bind=engine, tables=tables)
    added = add_missing_columns(engine)
    print("exposure tables ready: " + ", ".join(sorted(table.name for table in tables)))
    if added:
        print("columns added: " + ", ".join(added))


if __name__ == "__main__":
    main()
