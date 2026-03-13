from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class IntegrityRecord:
    device_id: str
    timestamp: str
    payload: dict[str, Any]
    prev_record_hash: str | None = None
    record_hash: str | None = None

    def core_fields(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "prev_record_hash": self.prev_record_hash,
        }

    def finalize(self) -> "IntegrityRecord":
        self.record_hash = _sha256_hex(_canonical_json(self.core_fields()))
        return self

    def verify(self) -> bool:
        if not self.record_hash:
            return False
        return self.record_hash == _sha256_hex(_canonical_json(self.core_fields()))

    def to_dict(self) -> dict[str, Any]:
        if not self.record_hash:
            self.finalize()
        return {
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "prev_record_hash": self.prev_record_hash,
            "record_hash": self.record_hash,
        }


def build_record(
    device_id: str,
    timestamp: str,
    payload: dict[str, Any],
    prev_record_hash: str | None = None,
) -> IntegrityRecord:
    return IntegrityRecord(
        device_id=device_id,
        timestamp=timestamp,
        payload=payload,
        prev_record_hash=prev_record_hash,
    ).finalize()


def verify_chain(records: list[IntegrityRecord]) -> bool:
    previous_hash: str | None = None
    for record in records:
        if not record.verify():
            return False
        if record.prev_record_hash != previous_hash:
            return False
        previous_hash = record.record_hash
    return True
