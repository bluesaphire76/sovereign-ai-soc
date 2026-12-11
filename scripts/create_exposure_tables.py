"""Create the exposure management tables (idempotent)."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database import engine  # noqa: E402
from models import Base  # noqa: E402
import exposure_models  # noqa: E402,F401 - registers the tables on Base


def main() -> None:
    tables = [table for name, table in Base.metadata.tables.items() if name.startswith("exposure_")]
    Base.metadata.create_all(bind=engine, tables=tables)
    print("exposure tables ready: " + ", ".join(sorted(table.name for table in tables)))


if __name__ == "__main__":
    main()
