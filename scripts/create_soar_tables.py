import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from database import engine
from models import Base, SoarAction, SoarAlert, SoarDevice, SoarLookup


def main() -> None:
    tables = [model.__table__ for model in (SoarAlert, SoarDevice, SoarAction, SoarLookup)]
    Base.metadata.create_all(bind=engine, tables=tables)
    print("SOAR tables are ready.")


if __name__ == "__main__":
    main()
