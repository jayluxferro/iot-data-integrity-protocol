from __future__ import annotations

import json

from .integrity import build_record, verify_chain


DEVICE_KEYS = {"sensor-01": "lab-secret-01"}


def main() -> None:
    first = build_record(
        device_id="sensor-01",
        timestamp="2026-03-12T19:00:00Z",
        payload={"temperature": 24.2, "humidity": 48},
        signing_key=DEVICE_KEYS["sensor-01"],
        key_id="device-root-v1",
    )
    second = build_record(
        device_id="sensor-01",
        timestamp="2026-03-12T19:01:00Z",
        payload={"temperature": 24.4, "humidity": 47},
        prev_record_hash=first.record_hash,
        signing_key=DEVICE_KEYS["sensor-01"],
        key_id="device-root-v1",
    )
    chain = [first, second]
    for record in chain:
        print(json.dumps(record.to_dict(), sort_keys=True))
    print(f"chain_valid={verify_chain(chain, signing_keys=DEVICE_KEYS, require_signatures=True)}")


if __name__ == "__main__":
    main()
