import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from database import engine
from exposure_models import ExposureAsset
from models import Base, SoarAction, SoarAlert, SoarDevice, SoarLookup


def main() -> None:
    # The names of the hosts come from the inventory of the exposure module.
    models = (SoarAlert, SoarDevice, SoarAction, SoarLookup, ExposureAsset)
    Base.metadata.create_all(bind=engine, tables=[model.__table__ for model in models])
    print("SOAR tables are ready.")


if __name__ == "__main__":
    main()
