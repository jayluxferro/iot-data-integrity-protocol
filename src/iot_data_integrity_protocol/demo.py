from __future__ import annotations

import json

from .integrity import build_record, verify_chain


def main() -> None:
    first = build_record(
        device_id="sensor-01",
        timestamp="2026-03-12T19:00:00Z",
        payload={"temperature": 24.2, "humidity": 48},
    )
    second = build_record(
        device_id="sensor-01",
        timestamp="2026-03-12T19:01:00Z",
        payload={"temperature": 24.4, "humidity": 47},
        prev_record_hash=first.record_hash,
    )
    chain = [first, second]
    for record in chain:
        print(json.dumps(record.to_dict(), sort_keys=True))
    print(f"chain_valid={verify_chain(chain)}")


if __name__ == "__main__":
    main()
