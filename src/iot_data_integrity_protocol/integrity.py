from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Any


_ENROLLMENT_BUNDLE_SCHEMA = "iot-enrollment-bundle/v1"
_ENROLLMENT_DELTA_SCHEMA = "iot-enrollment-delta/v1"
_VERIFICATION_FIXTURE_SCHEMA = "iot-verification-fixture/v1"
_SKIP_PREVIOUS_DELTA_HASH_VALIDATION = object()


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_payload_hash(payload: dict[str, Any]) -> str:
    return _sha256_hex(_canonical_json(payload))


def _enrollment_delta_signature(payload: dict[str, Any], delta_signing_key: str) -> str:
    return hmac.new(
        delta_signing_key.encode("utf-8"),
        _canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _stored_enrollment_delta_hash_matches(
    delta: dict[str, Any], payload: dict[str, Any]
) -> bool:
    stored_hash = delta.get("delta_hash")
    if stored_hash is None:
        return True
    return hmac.compare_digest(str(stored_hash), _canonical_payload_hash(payload))


def _optional_int(value: Any, *, field_name: str) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer when provided") from exc


def _parse_timestamp(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalize_reference_time(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return _parse_timestamp(value)


def _format_timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class DeviceEnrollment:
    device_id: str
    key_id: str
    signing_key: str
    trust_anchor: str
    status: str = "active"
    not_before: str | None = None
    not_after: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def is_active(self) -> bool:
        return self.status == "active"

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "key_id": self.key_id,
            "trust_anchor": self.trust_anchor,
            "status": self.status,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True, slots=True)
class VerificationIssue:
    code: str
    record_index: int
    device_id: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "record_index": self.record_index,
            "device_id": self.device_id,
            "message": self.message,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class ChainVerificationReport:
    ok: bool
    issues: tuple[VerificationIssue, ...] = ()
    verified_records: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "verified_records": self.verified_records,
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass(slots=True)
class IntegrityRecord:
    device_id: str
    timestamp: str
    payload: dict[str, Any]
    prev_record_hash: str | None = None
    record_hash: str | None = None
    key_id: str | None = None
    signature: str | None = None

    def core_fields(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "prev_record_hash": self.prev_record_hash,
        }

    def signature_fields(self) -> dict[str, Any]:
        return {
            **self.core_fields(),
            "record_hash": self.record_hash,
            "key_id": self.key_id,
        }

    def finalize(self, signing_key: str | None = None) -> IntegrityRecord:
        self.record_hash = _sha256_hex(_canonical_json(self.core_fields()))
        if signing_key is not None:
            self.signature = hmac.new(
                signing_key.encode("utf-8"),
                _canonical_json(self.signature_fields()).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
        return self

    def verify(
        self, signing_key: str | None = None, require_signature: bool = False
    ) -> bool:
        if not self.record_hash:
            return False
        if self.record_hash != _sha256_hex(_canonical_json(self.core_fields())):
            return False
        if require_signature and not self.signature:
            return False
        if self.signature:
            if signing_key is None:
                return False
            expected_signature = hmac.new(
                signing_key.encode("utf-8"),
                _canonical_json(self.signature_fields()).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            return hmac.compare_digest(self.signature, expected_signature)
        return True

    def to_dict(self) -> dict[str, Any]:
        if not self.record_hash:
            self.finalize()
        return {
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "prev_record_hash": self.prev_record_hash,
            "record_hash": self.record_hash,
            "key_id": self.key_id,
            "signature": self.signature,
        }


def enroll_device(
    device_id: str,
    *,
    key_id: str,
    signing_key: str,
    trust_anchor: str,
    status: str = "active",
    not_before: str | datetime | None = None,
    not_after: str | datetime | None = None,
    metadata: dict[str, Any] | None = None,
) -> DeviceEnrollment:
    normalized_not_before = _format_timestamp(_normalize_reference_time(not_before))
    normalized_not_after = _format_timestamp(_normalize_reference_time(not_after))
    return DeviceEnrollment(
        device_id=device_id,
        key_id=key_id,
        signing_key=signing_key,
        trust_anchor=trust_anchor,
        status=status,
        not_before=normalized_not_before,
        not_after=normalized_not_after,
        metadata=dict(metadata or {}),
    )


def build_record(
    device_id: str,
    timestamp: str,
    payload: dict[str, Any],
    prev_record_hash: str | None = None,
    signing_key: str | None = None,
    key_id: str | None = None,
) -> IntegrityRecord:
    return IntegrityRecord(
        device_id=device_id,
        timestamp=timestamp,
        payload=payload,
        prev_record_hash=prev_record_hash,
        key_id=key_id,
    ).finalize(signing_key=signing_key)


def _enrollment_bundle_device_payload(enrollment: DeviceEnrollment) -> dict[str, Any]:
    return {
        "device_id": enrollment.device_id,
        "key_id": enrollment.key_id,
        "signing_key": enrollment.signing_key,
        "trust_anchor": enrollment.trust_anchor,
        "status": enrollment.status,
        "not_before": enrollment.not_before,
        "not_after": enrollment.not_after,
        "metadata": dict(enrollment.metadata),
    }


def _registry_payload(
    device_registry: dict[str, DeviceEnrollment],
) -> list[dict[str, Any]]:
    return [
        _enrollment_bundle_device_payload(device_registry[device_id])
        for device_id in sorted(device_registry)
    ]


def _registry_state_hash(device_registry: dict[str, DeviceEnrollment]) -> str:
    return _sha256_hex(_canonical_json({"devices": _registry_payload(device_registry)}))


def _canonicalize_delta_payload(delta: dict[str, Any]) -> dict[str, Any]:
    changes = delta.get("changes")
    if not isinstance(changes, list):
        raise ValueError("enrollment delta must contain a list of changes")
    canonical_changes: list[dict[str, Any]] = []
    for entry in changes:
        if not isinstance(entry, dict):
            raise ValueError("enrollment delta changes must be dictionaries")
        operation = str(entry.get("op") or "")
        if operation == "remove":
            canonical_changes.append(
                {"op": "remove", "device_id": str(entry["device_id"])}
            )
            continue
        if operation != "upsert":
            raise ValueError(f"unsupported enrollment delta operation: {operation!r}")
        device = entry.get("device")
        if not isinstance(device, dict):
            raise ValueError(
                "upsert enrollment delta changes must include a device payload"
            )
        canonical_changes.append(
            {
                "op": "upsert",
                "device": {
                    "device_id": str(device["device_id"]),
                    "key_id": str(device["key_id"]),
                    "signing_key": str(device["signing_key"]),
                    "trust_anchor": str(device["trust_anchor"]),
                    "status": str(device.get("status", "active")),
                    "not_before": device.get("not_before"),
                    "not_after": device.get("not_after"),
                    "metadata": dict(device.get("metadata") or {}),
                },
            }
        )
    canonical_changes.sort(
        key=lambda entry: (
            str(entry.get("device_id") or entry["device"]["device_id"]),
            str(entry["op"]),
        )
    )
    return {
        "schema": str(delta.get("schema") or _ENROLLMENT_DELTA_SCHEMA),
        "delta_key_id": str(delta["delta_key_id"]),
        "generated_at": str(delta["generated_at"]),
        "sequence_number": _optional_int(
            delta.get("sequence_number"), field_name="sequence_number"
        ),
        "previous_delta_hash": (
            None
            if delta.get("previous_delta_hash") is None
            else str(delta.get("previous_delta_hash"))
        ),
        "base_registry_hash": str(delta["base_registry_hash"]),
        "changes": canonical_changes,
        "metadata": dict(delta.get("metadata") or {}),
    }


def _canonicalize_bundle_payload(bundle: dict[str, Any]) -> dict[str, Any]:
    devices = bundle.get("devices")
    if not isinstance(devices, list):
        raise ValueError("enrollment bundle must contain a list of devices")
    canonical_devices: list[dict[str, Any]] = []
    for entry in devices:
        if not isinstance(entry, dict):
            raise ValueError("enrollment bundle device entries must be dictionaries")
        canonical_devices.append(
            {
                "device_id": str(entry["device_id"]),
                "key_id": str(entry["key_id"]),
                "signing_key": str(entry["signing_key"]),
                "trust_anchor": str(entry["trust_anchor"]),
                "status": str(entry.get("status", "active")),
                "not_before": entry.get("not_before"),
                "not_after": entry.get("not_after"),
                "metadata": dict(entry.get("metadata") or {}),
            }
        )
    canonical_devices.sort(key=lambda entry: entry["device_id"])
    return {
        "schema": str(bundle.get("schema") or _ENROLLMENT_BUNDLE_SCHEMA),
        "bundle_key_id": str(bundle["bundle_key_id"]),
        "generated_at": str(bundle["generated_at"]),
        "devices": canonical_devices,
        "metadata": dict(bundle.get("metadata") or {}),
    }


def export_enrollment_bundle(
    device_registry: dict[str, DeviceEnrollment],
    *,
    bundle_signing_key: str,
    bundle_key_id: str,
    generated_at: str | datetime | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    normalized_generated_at = _format_timestamp(
        _normalize_reference_time(generated_at) or datetime.now(timezone.utc)
    )
    assert normalized_generated_at is not None
    payload = {
        "schema": _ENROLLMENT_BUNDLE_SCHEMA,
        "bundle_key_id": bundle_key_id,
        "generated_at": normalized_generated_at,
        "devices": _registry_payload(device_registry),
        "metadata": dict(metadata or {}),
    }
    signature = hmac.new(
        bundle_signing_key.encode("utf-8"),
        _canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {**payload, "bundle_signature": signature}


def verify_enrollment_bundle(
    bundle: dict[str, Any],
    *,
    bundle_signing_key: str,
    require_signature: bool = True,
) -> bool:
    if bundle.get("schema") != _ENROLLMENT_BUNDLE_SCHEMA:
        return False
    signature = bundle.get("bundle_signature")
    if require_signature and not signature:
        return False
    try:
        payload = _canonicalize_bundle_payload(bundle)
    except (KeyError, TypeError, ValueError):
        return False
    expected_signature = hmac.new(
        bundle_signing_key.encode("utf-8"),
        _canonical_json(payload).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if signature is None:
        return True
    return hmac.compare_digest(str(signature), expected_signature)


def load_enrollment_bundle(
    bundle: dict[str, Any],
    *,
    bundle_signing_key: str | None = None,
    require_signature: bool = True,
) -> dict[str, DeviceEnrollment]:
    if bundle.get("schema") != _ENROLLMENT_BUNDLE_SCHEMA:
        raise ValueError(
            f"unsupported enrollment bundle schema: {bundle.get('schema')!r}"
        )
    if require_signature:
        if bundle_signing_key is None:
            raise ValueError(
                "bundle_signing_key is required when require_signature=True"
            )
        if not verify_enrollment_bundle(
            bundle, bundle_signing_key=bundle_signing_key, require_signature=True
        ):
            raise ValueError("enrollment bundle signature verification failed")
    payload = _canonicalize_bundle_payload(bundle)
    registry: dict[str, DeviceEnrollment] = {}
    for entry in payload["devices"]:
        registry[entry["device_id"]] = enroll_device(
            entry["device_id"],
            key_id=entry["key_id"],
            signing_key=entry["signing_key"],
            trust_anchor=entry["trust_anchor"],
            status=entry["status"],
            not_before=entry.get("not_before"),
            not_after=entry.get("not_after"),
            metadata=dict(entry.get("metadata") or {}),
        )
    return registry


def _integrity_record_from_dict(payload: dict[str, Any]) -> IntegrityRecord:
    return IntegrityRecord(
        device_id=str(payload["device_id"]),
        timestamp=str(payload["timestamp"]),
        payload=dict(payload["payload"]),
        prev_record_hash=(
            None
            if payload.get("prev_record_hash") is None
            else str(payload.get("prev_record_hash"))
        ),
        record_hash=(
            None
            if payload.get("record_hash") is None
            else str(payload.get("record_hash"))
        ),
        key_id=(None if payload.get("key_id") is None else str(payload.get("key_id"))),
        signature=(
            None if payload.get("signature") is None else str(payload.get("signature"))
        ),
    )


def _device_registry_from_payload(
    devices: list[dict[str, Any]],
) -> dict[str, DeviceEnrollment]:
    registry: dict[str, DeviceEnrollment] = {}
    for entry in devices:
        enrollment = enroll_device(
            str(entry["device_id"]),
            key_id=str(entry["key_id"]),
            signing_key=str(entry["signing_key"]),
            trust_anchor=str(entry["trust_anchor"]),
            status=str(entry.get("status", "active")),
            not_before=entry.get("not_before"),
            not_after=entry.get("not_after"),
            metadata=dict(entry.get("metadata") or {}),
        )
        registry[enrollment.device_id] = enrollment
    return registry


def export_verification_fixture(
    records: list[IntegrityRecord],
    *,
    fixture_id: str,
    generated_at: str | datetime | None = None,
    signing_keys: dict[str, str] | None = None,
    require_signatures: bool = False,
    device_registry: dict[str, DeviceEnrollment] | None = None,
    require_registered_devices: bool = False,
    trusted_anchors: set[str] | None = None,
    require_monotonic_timestamps: bool = False,
    reference_time: str | datetime | None = None,
    max_record_age_seconds: int | None = None,
    max_future_skew_seconds: int | None = None,
    metadata: dict[str, Any] | None = None,
    transport_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    normalized_generated_at = _format_timestamp(
        _normalize_reference_time(generated_at) or datetime.now(timezone.utc)
    )
    assert normalized_generated_at is not None
    normalized_reference_time = _format_timestamp(
        _normalize_reference_time(reference_time)
    )
    report = verify_chain_report(
        records,
        signing_keys=signing_keys,
        require_signatures=require_signatures,
        device_registry=device_registry,
        require_registered_devices=require_registered_devices,
        trusted_anchors=trusted_anchors,
        require_monotonic_timestamps=require_monotonic_timestamps,
        reference_time=reference_time,
        max_record_age_seconds=max_record_age_seconds,
        max_future_skew_seconds=max_future_skew_seconds,
    )
    return {
        "schema": _VERIFICATION_FIXTURE_SCHEMA,
        "fixture_id": fixture_id,
        "generated_at": normalized_generated_at,
        "records": [record.to_dict() for record in records],
        "device_registry": None
        if device_registry is None
        else _registry_payload(device_registry),
        "signing_keys": None
        if signing_keys is None
        else {device_id: signing_keys[device_id] for device_id in sorted(signing_keys)},
        "verification_policy": {
            "require_signatures": require_signatures,
            "require_registered_devices": require_registered_devices,
            "trusted_anchors": None
            if trusted_anchors is None
            else sorted(trusted_anchors),
            "require_monotonic_timestamps": require_monotonic_timestamps,
            "reference_time": normalized_reference_time,
            "max_record_age_seconds": max_record_age_seconds,
            "max_future_skew_seconds": max_future_skew_seconds,
        },
        "expected_report": report.to_dict(),
        "metadata": dict(metadata or {}),
        "transport_profile": dict(transport_profile or {}),
    }


def replay_verification_fixture(fixture: dict[str, Any]) -> dict[str, Any]:
    if fixture.get("schema") != _VERIFICATION_FIXTURE_SCHEMA:
        raise ValueError(
            f"unsupported verification fixture schema: {fixture.get('schema')!r}"
        )
    records_payload = fixture.get("records")
    if not isinstance(records_payload, list):
        raise ValueError("verification fixture must contain a list of records")
    policy = dict(fixture.get("verification_policy") or {})
    records = [_integrity_record_from_dict(dict(entry)) for entry in records_payload]
    registry_payload = fixture.get("device_registry")
    device_registry = None
    if registry_payload is not None:
        if not isinstance(registry_payload, list):
            raise ValueError(
                "verification fixture device_registry must be a list when provided"
            )
        device_registry = _device_registry_from_payload(
            [dict(entry) for entry in registry_payload]
        )
    signing_keys_payload = fixture.get("signing_keys")
    signing_keys = None
    if signing_keys_payload is not None:
        if not isinstance(signing_keys_payload, dict):
            raise ValueError(
                "verification fixture signing_keys must be a mapping when provided"
            )
        signing_keys = {
            str(device_id): str(key) for device_id, key in signing_keys_payload.items()
        }
    trusted_anchors_payload = policy.get("trusted_anchors")
    trusted_anchors = None
    if trusted_anchors_payload is not None:
        if not isinstance(trusted_anchors_payload, list):
            raise ValueError(
                "verification fixture trusted_anchors must be a list when provided"
            )
        trusted_anchors = {str(anchor) for anchor in trusted_anchors_payload}
    report = verify_chain_report(
        records,
        signing_keys=signing_keys,
        require_signatures=bool(policy.get("require_signatures", False)),
        device_registry=device_registry,
        require_registered_devices=bool(
            policy.get("require_registered_devices", False)
        ),
        trusted_anchors=trusted_anchors,
        require_monotonic_timestamps=bool(
            policy.get("require_monotonic_timestamps", False)
        ),
        reference_time=policy.get("reference_time"),
        max_record_age_seconds=_optional_int(
            policy.get("max_record_age_seconds"), field_name="max_record_age_seconds"
        ),
        max_future_skew_seconds=_optional_int(
            policy.get("max_future_skew_seconds"), field_name="max_future_skew_seconds"
        ),
    )
    actual_report = report.to_dict()
    expected_report = fixture.get("expected_report")
    return {
        "ok": actual_report.get("ok") is True,
        "fixture_id": fixture.get("fixture_id"),
        "generated_at": fixture.get("generated_at"),
        "verification_policy": {
            "require_signatures": bool(policy.get("require_signatures", False)),
            "require_registered_devices": bool(
                policy.get("require_registered_devices", False)
            ),
            "trusted_anchors": None
            if trusted_anchors is None
            else sorted(trusted_anchors),
            "require_monotonic_timestamps": bool(
                policy.get("require_monotonic_timestamps", False)
            ),
            "reference_time": policy.get("reference_time"),
            "max_record_age_seconds": _optional_int(
                policy.get("max_record_age_seconds"),
                field_name="max_record_age_seconds",
            ),
            "max_future_skew_seconds": _optional_int(
                policy.get("max_future_skew_seconds"),
                field_name="max_future_skew_seconds",
            ),
        },
        "report": actual_report,
        "expected_report": expected_report,
        "matches_expected_report": actual_report == expected_report,
    }


def export_enrollment_delta(
    base_registry: dict[str, DeviceEnrollment],
    updated_registry: dict[str, DeviceEnrollment],
    *,
    delta_signing_key: str,
    delta_key_id: str,
    generated_at: str | datetime | None = None,
    sequence_number: int | None = None,
    previous_delta_hash: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    normalized_generated_at = _format_timestamp(
        _normalize_reference_time(generated_at) or datetime.now(timezone.utc)
    )
    assert normalized_generated_at is not None
    changes: list[dict[str, Any]] = []
    for device_id in sorted(set(base_registry) | set(updated_registry)):
        base_payload = (
            _enrollment_bundle_device_payload(base_registry[device_id])
            if device_id in base_registry
            else None
        )
        updated_payload = (
            _enrollment_bundle_device_payload(updated_registry[device_id])
            if device_id in updated_registry
            else None
        )
        if updated_payload is None:
            changes.append({"op": "remove", "device_id": device_id})
            continue
        if base_payload != updated_payload:
            changes.append({"op": "upsert", "device": updated_payload})

    payload = {
        "schema": _ENROLLMENT_DELTA_SCHEMA,
        "delta_key_id": delta_key_id,
        "generated_at": normalized_generated_at,
        "sequence_number": _optional_int(sequence_number, field_name="sequence_number"),
        "previous_delta_hash": previous_delta_hash,
        "base_registry_hash": _registry_state_hash(base_registry),
        "changes": changes,
        "metadata": dict(metadata or {}),
    }
    canonical_payload = _canonicalize_delta_payload(payload)
    signature = _enrollment_delta_signature(canonical_payload, delta_signing_key)
    delta_hash = _canonical_payload_hash(canonical_payload)
    return {
        **canonical_payload,
        "delta_signature": signature,
        "delta_hash": delta_hash,
    }


def verify_enrollment_delta(
    delta: dict[str, Any],
    *,
    delta_signing_key: str,
    require_signature: bool = True,
) -> bool:
    if delta.get("schema") != _ENROLLMENT_DELTA_SCHEMA:
        return False
    signature = delta.get("delta_signature")
    if require_signature and not signature:
        return False
    try:
        payload = _canonicalize_delta_payload(delta)
    except (KeyError, TypeError, ValueError):
        return False
    if not _stored_enrollment_delta_hash_matches(delta, payload):
        return False
    expected_signature = _enrollment_delta_signature(payload, delta_signing_key)
    if signature is None:
        return True
    return hmac.compare_digest(str(signature), expected_signature)


def apply_enrollment_delta(
    device_registry: dict[str, DeviceEnrollment],
    delta: dict[str, Any],
    *,
    delta_signing_key: str | None = None,
    require_signature: bool = True,
    allow_base_registry_mismatch: bool = False,
    expected_previous_delta_hash: str
    | None
    | object = _SKIP_PREVIOUS_DELTA_HASH_VALIDATION,
    expected_sequence_number: int | None = None,
) -> dict[str, DeviceEnrollment]:
    if delta.get("schema") != _ENROLLMENT_DELTA_SCHEMA:
        raise ValueError(
            f"unsupported enrollment delta schema: {delta.get('schema')!r}"
        )

    payload = _canonicalize_delta_payload(delta)
    if not _stored_enrollment_delta_hash_matches(delta, payload):
        raise ValueError(
            "enrollment delta stored delta hash does not match the canonical payload"
        )
    if require_signature:
        if delta_signing_key is None:
            raise ValueError(
                "delta_signing_key is required when require_signature=True"
            )
        if not verify_enrollment_delta(
            delta, delta_signing_key=delta_signing_key, require_signature=True
        ):
            raise ValueError("enrollment delta signature verification failed")

    if (
        expected_sequence_number is not None
        and payload.get("sequence_number") != expected_sequence_number
    ):
        raise ValueError(
            "enrollment delta sequence number does not match the expected value"
        )
    if (
        expected_previous_delta_hash is not _SKIP_PREVIOUS_DELTA_HASH_VALIDATION
        and expected_previous_delta_hash != payload.get("previous_delta_hash")
    ):
        raise ValueError(
            "enrollment delta previous hash does not match the expected lineage"
        )
    expected_base_hash = _registry_state_hash(device_registry)
    if (
        not allow_base_registry_mismatch
        and payload["base_registry_hash"] != expected_base_hash
    ):
        raise ValueError(
            "enrollment delta base registry hash does not match the provided registry"
        )

    updated_registry = dict(device_registry)
    for change in payload["changes"]:
        if change["op"] == "remove":
            updated_registry.pop(change["device_id"], None)
            continue
        entry = change["device"]
        updated_registry[entry["device_id"]] = enroll_device(
            entry["device_id"],
            key_id=entry["key_id"],
            signing_key=entry["signing_key"],
            trust_anchor=entry["trust_anchor"],
            status=entry["status"],
            not_before=entry.get("not_before"),
            not_after=entry.get("not_after"),
            metadata=dict(entry.get("metadata") or {}),
        )
    return updated_registry


def enrollment_delta_hash(delta: dict[str, Any]) -> str:
    payload = _canonicalize_delta_payload(delta)
    return _canonical_payload_hash(payload)


def apply_enrollment_delta_chain(
    device_registry: dict[str, DeviceEnrollment],
    deltas: list[dict[str, Any]],
    *,
    delta_signing_key: str | None = None,
    require_signature: bool = True,
    allow_base_registry_mismatch: bool = False,
    require_lineage: bool = True,
    require_sequence: bool = True,
    initial_previous_delta_hash: str | None = None,
    initial_sequence_number: int = 1,
) -> dict[str, DeviceEnrollment]:
    updated_registry = dict(device_registry)
    previous_delta_hash = initial_previous_delta_hash
    next_sequence_number = initial_sequence_number
    for delta in deltas:
        expected_sequence_number = next_sequence_number if require_sequence else None
        expected_previous_hash = (
            previous_delta_hash
            if require_lineage
            else _SKIP_PREVIOUS_DELTA_HASH_VALIDATION
        )
        updated_registry = apply_enrollment_delta(
            updated_registry,
            delta,
            delta_signing_key=delta_signing_key,
            require_signature=require_signature,
            allow_base_registry_mismatch=allow_base_registry_mismatch,
            expected_previous_delta_hash=expected_previous_hash,
            expected_sequence_number=expected_sequence_number,
        )
        previous_delta_hash = enrollment_delta_hash(delta)
        if require_sequence:
            next_sequence_number += 1
    return updated_registry


def verify_chain(
    records: list[IntegrityRecord],
    signing_keys: dict[str, str] | None = None,
    require_signatures: bool = False,
    device_registry: dict[str, DeviceEnrollment] | None = None,
    require_registered_devices: bool = False,
    trusted_anchors: set[str] | None = None,
    require_monotonic_timestamps: bool = False,
    reference_time: str | datetime | None = None,
    max_record_age_seconds: int | None = None,
    max_future_skew_seconds: int | None = None,
) -> bool:
    return verify_chain_report(
        records,
        signing_keys=signing_keys,
        require_signatures=require_signatures,
        device_registry=device_registry,
        require_registered_devices=require_registered_devices,
        trusted_anchors=trusted_anchors,
        require_monotonic_timestamps=require_monotonic_timestamps,
        reference_time=reference_time,
        max_record_age_seconds=max_record_age_seconds,
        max_future_skew_seconds=max_future_skew_seconds,
    ).ok


def verify_chain_report(
    records: list[IntegrityRecord],
    signing_keys: dict[str, str] | None = None,
    require_signatures: bool = False,
    device_registry: dict[str, DeviceEnrollment] | None = None,
    require_registered_devices: bool = False,
    trusted_anchors: set[str] | None = None,
    require_monotonic_timestamps: bool = False,
    reference_time: str | datetime | None = None,
    max_record_age_seconds: int | None = None,
    max_future_skew_seconds: int | None = None,
) -> ChainVerificationReport:
    previous_hash: str | None = None
    previous_timestamp: datetime | None = None
    normalized_reference_time = _normalize_reference_time(reference_time)
    for record_index, record in enumerate(records):
        enrollment = None
        signing_key = None
        if device_registry is not None:
            enrollment = device_registry.get(record.device_id)
            if enrollment is None:
                if require_registered_devices:
                    return ChainVerificationReport(
                        ok=False,
                        verified_records=record_index,
                        issues=(
                            VerificationIssue(
                                code="unknown_device",
                                record_index=record_index,
                                device_id=record.device_id,
                                message="Record device is not present in the device registry.",
                            ),
                        ),
                    )
            else:
                if not enrollment.is_active():
                    return ChainVerificationReport(
                        ok=False,
                        verified_records=record_index,
                        issues=(
                            VerificationIssue(
                                code="inactive_device",
                                record_index=record_index,
                                device_id=record.device_id,
                                message="Device enrollment is not active.",
                                details={"status": enrollment.status},
                            ),
                        ),
                    )
                if record.key_id != enrollment.key_id:
                    return ChainVerificationReport(
                        ok=False,
                        verified_records=record_index,
                        issues=(
                            VerificationIssue(
                                code="key_id_mismatch",
                                record_index=record_index,
                                device_id=record.device_id,
                                message="Record key_id does not match the enrolled device key.",
                                details={
                                    "expected_key_id": enrollment.key_id,
                                    "observed_key_id": record.key_id,
                                },
                            ),
                        ),
                    )
                if (
                    trusted_anchors is not None
                    and enrollment.trust_anchor not in trusted_anchors
                ):
                    return ChainVerificationReport(
                        ok=False,
                        verified_records=record_index,
                        issues=(
                            VerificationIssue(
                                code="untrusted_anchor",
                                record_index=record_index,
                                device_id=record.device_id,
                                message="Device enrollment trust anchor is not in the trusted anchor set.",
                                details={
                                    "trust_anchor": enrollment.trust_anchor,
                                    "trusted_anchors": sorted(trusted_anchors),
                                },
                            ),
                        ),
                    )
                signing_key = enrollment.signing_key
        if signing_key is None and signing_keys is not None:
            signing_key = signing_keys.get(record.device_id)
        if require_signatures and not record.signature:
            return ChainVerificationReport(
                ok=False,
                verified_records=record_index,
                issues=(
                    VerificationIssue(
                        code="missing_signature",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Record signature is required but missing.",
                    ),
                ),
            )
        if record.signature and signing_key is None:
            return ChainVerificationReport(
                ok=False,
                verified_records=record_index,
                issues=(
                    VerificationIssue(
                        code="missing_signing_key",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="No signing key is available to validate the record signature.",
                    ),
                ),
            )
        if not record.record_hash:
            return ChainVerificationReport(
                ok=False,
                verified_records=record_index,
                issues=(
                    VerificationIssue(
                        code="missing_record_hash",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Record hash is missing.",
                    ),
                ),
            )
        expected_record_hash = _sha256_hex(_canonical_json(record.core_fields()))
        if record.record_hash != expected_record_hash:
            return ChainVerificationReport(
                ok=False,
                verified_records=record_index,
                issues=(
                    VerificationIssue(
                        code="record_hash_mismatch",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Record payload does not match the recorded hash.",
                        details={
                            "expected_record_hash": expected_record_hash,
                            "observed_record_hash": record.record_hash,
                        },
                    ),
                ),
            )
        if record.signature and signing_key is not None:
            expected_signature = hmac.new(
                signing_key.encode("utf-8"),
                _canonical_json(record.signature_fields()).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(record.signature, expected_signature):
                return ChainVerificationReport(
                    ok=False,
                    verified_records=record_index,
                    issues=(
                        VerificationIssue(
                            code="signature_mismatch",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Record signature does not match the expected HMAC.",
                            details={"key_id": record.key_id},
                        ),
                    ),
                )
        if record.prev_record_hash != previous_hash:
            return ChainVerificationReport(
                ok=False,
                verified_records=record_index,
                issues=(
                    VerificationIssue(
                        code="broken_linkage",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Record prev_record_hash does not match the prior record hash.",
                        details={
                            "expected_prev_record_hash": previous_hash,
                            "observed_prev_record_hash": record.prev_record_hash,
                        },
                    ),
                ),
            )
        try:
            parsed_timestamp = _parse_timestamp(record.timestamp)
        except ValueError:
            return ChainVerificationReport(
                ok=False,
                verified_records=record_index,
                issues=(
                    VerificationIssue(
                        code="invalid_timestamp",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Record timestamp is not a valid ISO-8601 value.",
                        details={"timestamp": record.timestamp},
                    ),
                ),
            )
        if enrollment is not None and enrollment.not_before is not None:
            not_before = _parse_timestamp(enrollment.not_before)
            if parsed_timestamp < not_before:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=record_index,
                    issues=(
                        VerificationIssue(
                            code="device_enrollment_not_yet_valid",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Record timestamp predates the device enrollment validity window.",
                            details={
                                "not_before": enrollment.not_before,
                                "observed_timestamp": _format_timestamp(
                                    parsed_timestamp
                                ),
                            },
                        ),
                    ),
                )
        if enrollment is not None and enrollment.not_after is not None:
            not_after = _parse_timestamp(enrollment.not_after)
            if parsed_timestamp > not_after:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=record_index,
                    issues=(
                        VerificationIssue(
                            code="device_enrollment_expired",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Record timestamp exceeds the device enrollment validity window.",
                            details={
                                "not_after": enrollment.not_after,
                                "observed_timestamp": _format_timestamp(
                                    parsed_timestamp
                                ),
                            },
                        ),
                    ),
                )
        if (
            require_monotonic_timestamps
            and previous_timestamp is not None
            and parsed_timestamp <= previous_timestamp
        ):
            return ChainVerificationReport(
                ok=False,
                verified_records=record_index,
                issues=(
                    VerificationIssue(
                        code="non_monotonic_timestamp",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Record timestamp must be strictly newer than the prior record.",
                        details={
                            "previous_timestamp": previous_timestamp.isoformat().replace(
                                "+00:00", "Z"
                            ),
                            "observed_timestamp": parsed_timestamp.isoformat().replace(
                                "+00:00", "Z"
                            ),
                        },
                    ),
                ),
            )
        if normalized_reference_time is not None and max_record_age_seconds is not None:
            age_seconds = (normalized_reference_time - parsed_timestamp).total_seconds()
            if age_seconds > max_record_age_seconds:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=record_index,
                    issues=(
                        VerificationIssue(
                            code="stale_timestamp",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Record timestamp falls outside the allowed freshness window.",
                            details={
                                "reference_time": normalized_reference_time.isoformat().replace(
                                    "+00:00", "Z"
                                ),
                                "observed_timestamp": parsed_timestamp.isoformat().replace(
                                    "+00:00", "Z"
                                ),
                                "age_seconds": age_seconds,
                                "max_record_age_seconds": max_record_age_seconds,
                            },
                        ),
                    ),
                )
        if (
            normalized_reference_time is not None
            and max_future_skew_seconds is not None
        ):
            future_seconds = (
                parsed_timestamp - normalized_reference_time
            ).total_seconds()
            if future_seconds > max_future_skew_seconds:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=record_index,
                    issues=(
                        VerificationIssue(
                            code="future_timestamp",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Record timestamp exceeds the allowed future clock skew.",
                            details={
                                "reference_time": normalized_reference_time.isoformat().replace(
                                    "+00:00", "Z"
                                ),
                                "observed_timestamp": parsed_timestamp.isoformat().replace(
                                    "+00:00", "Z"
                                ),
                                "future_seconds": future_seconds,
                                "max_future_skew_seconds": max_future_skew_seconds,
                            },
                        ),
                    ),
                )
        previous_hash = record.record_hash
        previous_timestamp = parsed_timestamp
    return ChainVerificationReport(ok=True, verified_records=len(records))
