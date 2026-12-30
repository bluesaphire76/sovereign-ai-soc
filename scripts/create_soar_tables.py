import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from database import engine
from models import Base, SoarAlert


def main() -> None:
    Base.metadata.create_all(bind=engine, tables=[SoarAlert.__table__])
    print("SOAR tables are ready.")


if __name__ == "__main__":
    main()
