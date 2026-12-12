#!/usr/bin/env python3
"""Fill DNS telemetry from the Suricata DNS events already in network_events.

New DNS events reach dns_events through the Suricata ingest worker; this script
adds the ones imported before. It can run more than once: rows are keyed by the
same fingerprint as the worker's, so nothing is counted twice.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sqlalchemy import text


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from database import engine  # noqa: E402
from suricata_dns import UPSERT_DNS_EVENT_SQL, dns_row  # noqa: E402


SELECT_DNS_EVENTS_SQL = text("""
SELECT id, raw_event
FROM network_events
WHERE event_type = 'dns' AND id > :after
ORDER BY id
LIMIT :limit
""")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch-size", type=int, default=2000)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    after = 0
    read = 0
    questions = 0
    while True:
        with engine.begin() as conn:
            batch = conn.execute(
                SELECT_DNS_EVENTS_SQL,
                {"after": after, "limit": args.batch_size},
            ).fetchall()
            if not batch:
                break
            for event_id, raw_event in batch:
                event = raw_event if isinstance(raw_event, dict) else json.loads(raw_event or "{}")
                row = dns_row(event)
                if row is None:
                    continue
                questions += 1
                if not args.dry_run:
                    conn.execute(UPSERT_DNS_EVENT_SQL, row)
            read += len(batch)
            after = batch[-1][0]
    with engine.connect() as conn:
        total = conn.execute(
            text("SELECT count(*) FROM dns_events WHERE source = 'suricata'")
        ).scalar()
    print(
        json.dumps(
            {
                "suricata_dns_events_read": read,
                "dns_questions": questions,
                "dns_events_from_suricata": total,
                "dry_run": args.dry_run,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
