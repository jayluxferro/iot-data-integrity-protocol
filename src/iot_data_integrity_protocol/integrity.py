from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Any


from .crypto import (
    ALGORITHM_HMAC_SHA256,
    is_asymmetric_algorithm,
    normalize_algorithm,
    sign_bytes,
    validate_public_key,
    verify_bytes,
)

_ENROLLMENT_BUNDLE_SCHEMA = "iot-enrollment-bundle/v1"
_ENROLLMENT_BUNDLE_SCHEMA_V2 = "iot-enrollment-bundle/v2"
_ENROLLMENT_DELTA_SCHEMA = "iot-enrollment-delta/v1"
_ENROLLMENT_DELTA_SCHEMA_V2 = "iot-enrollment-delta/v2"
_VERIFICATION_FIXTURE_SCHEMA = "iot-verification-fixture/v1"
_SKIP_PREVIOUS_DELTA_HASH_VALIDATION = object()


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_payload_hash(payload: dict[str, Any]) -> str:
    return _sha256_hex(_canonical_json(payload))


def _stored_enrollment_delta_hash_matches(
    delta: dict[str, Any], payload: dict[str, Any]
) -> bool:
    stored_hash = delta.get("delta_hash")
    if stored_hash is None:
        return payload.get("schema") != _ENROLLMENT_DELTA_SCHEMA_V2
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
    signing_key: str | None
    trust_anchor: str
    status: str = "active"
    not_before: str | None = None
    not_after: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    algorithm: str = ALGORITHM_HMAC_SHA256
    public_key: str | None = None

    def is_active(self) -> bool:
        return self.status == "active"

    def verification_key(self) -> str | None:
        if is_asymmetric_algorithm(self.algorithm):
            return self.public_key
        return self.signing_key

    def to_dict(self) -> dict[str, Any]:
        base: dict[str, Any] = {
            "device_id": self.device_id,
            "key_id": self.key_id,
            "trust_anchor": self.trust_anchor,
            "status": self.status,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "metadata": dict(self.metadata),
        }
        if is_asymmetric_algorithm(self.algorithm):
            base["algorithm"] = self.algorithm
            base["public_key"] = self.public_key
        return base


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
    signature_alg: str | None = None
    batch_id: str | None = None
    batch_length: int | None = None

    def core_fields(self) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "prev_record_hash": self.prev_record_hash,
        }
        if self.batch_id is not None:
            fields["batch_id"] = self.batch_id
        if self.batch_length is not None:
            fields["batch_length"] = self.batch_length
        return fields

    def signature_fields(self) -> dict[str, Any]:
        fields: dict[str, Any] = {
            **self.core_fields(),
            "record_hash": self.record_hash,
            "key_id": self.key_id,
        }
        if self.signature_alg is not None:
            fields["signature_alg"] = self.signature_alg
        return fields

    def finalize(
        self,
        signing_key: str | None = None,
        *,
        private_key: str | None = None,
        signature_alg: str | None = None,
    ) -> IntegrityRecord:
        if signing_key is not None and private_key is not None:
            raise ValueError("specify only one of signing_key or private_key")
        self.record_hash = _sha256_hex(_canonical_json(self.core_fields()))
        if signature_alg is not None:
            self.signature_alg = normalize_algorithm(signature_alg)
        if private_key is not None:
            alg = normalize_algorithm(self.signature_alg)
            if not is_asymmetric_algorithm(alg):
                raise ValueError(f"private_key cannot be used with symmetric {alg!r}")
            self.signature = sign_bytes(
                alg,
                private_key,
                _canonical_json(self.signature_fields()).encode("utf-8"),
            )
        elif signing_key is not None:
            alg = normalize_algorithm(self.signature_alg)
            if is_asymmetric_algorithm(alg):
                raise ValueError(f"signing_key cannot be used with asymmetric {alg!r}")
            self.signature = sign_bytes(
                alg,
                signing_key,
                _canonical_json(self.signature_fields()).encode("utf-8"),
            )
        return self

    def verify(
        self,
        signing_key: str | None = None,
        require_signature: bool = False,
        *,
        public_key: str | None = None,
        expected_algorithm: str | None = None,
    ) -> bool:
        if signing_key is not None and public_key is not None:
            return False
        if not self.record_hash:
            return False
        if self.record_hash != _sha256_hex(_canonical_json(self.core_fields())):
            return False
        if require_signature and not self.signature:
            return False
        if self.signature:
            if self.signature_alg == "":
                return False
            try:
                alg = normalize_algorithm(self.signature_alg)
            except ValueError:
                return False
            if expected_algorithm is not None:
                try:
                    if alg != normalize_algorithm(expected_algorithm):
                        return False
                except ValueError:
                    return False
            # Strict key-type separation: never allow public_key as HMAC secret (RS256->HS256 guard)
            if public_key is not None:
                if not is_asymmetric_algorithm(alg):
                    return False
                effective_key = public_key
            elif signing_key is not None:
                if is_asymmetric_algorithm(alg):
                    return False
                effective_key = signing_key
            else:
                return False
            return verify_bytes(
                alg,
                effective_key,
                _canonical_json(self.signature_fields()).encode("utf-8"),
                self.signature,
            )
        return True

    def to_dict(self) -> dict[str, Any]:
        if not self.record_hash:
            self.finalize()
        data: dict[str, Any] = {
            "device_id": self.device_id,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "prev_record_hash": self.prev_record_hash,
            "record_hash": self.record_hash,
            "key_id": self.key_id,
            "signature": self.signature,
        }
        if self.signature_alg is not None:
            data["signature_alg"] = self.signature_alg
        if self.batch_id is not None:
            data["batch_id"] = self.batch_id
        if self.batch_length is not None:
            data["batch_length"] = self.batch_length
        return data


def enroll_device(
    device_id: str,
    *,
    key_id: str,
    signing_key: str | None = None,
    trust_anchor: str,
    status: str = "active",
    not_before: str | datetime | None = None,
    not_after: str | datetime | None = None,
    metadata: dict[str, Any] | None = None,
    algorithm: str = ALGORITHM_HMAC_SHA256,
    public_key: str | None = None,
) -> DeviceEnrollment:
    alg = normalize_algorithm(algorithm)
    if is_asymmetric_algorithm(alg):
        if not public_key:
            raise ValueError(
                f"public_key is required for asymmetric algorithm {alg!r}"
            )
        if signing_key is not None:
            raise ValueError(
                f"signing_key (shared secret) must not be set for asymmetric algorithm {alg!r}"
            )
        validate_public_key(alg, public_key)
    else:
        if signing_key is None:
            raise ValueError("signing_key is required for hmac-sha256 enrollments")
    dt_not_before = _normalize_reference_time(not_before)
    dt_not_after = _normalize_reference_time(not_after)
    if (
        dt_not_before is not None
        and dt_not_after is not None
        and dt_not_before > dt_not_after
    ):
        raise ValueError("enrollment not_before must not be later than not_after")
    normalized_not_before = _format_timestamp(dt_not_before)
    normalized_not_after = _format_timestamp(dt_not_after)
    return DeviceEnrollment(
        device_id=device_id,
        key_id=key_id,
        signing_key=signing_key,
        trust_anchor=trust_anchor,
        status=status,
        not_before=normalized_not_before,
        not_after=normalized_not_after,
        metadata=dict(metadata or {}),
        algorithm=alg,
        public_key=public_key,
    )


def build_record(
    device_id: str,
    timestamp: str,
    payload: dict[str, Any],
    prev_record_hash: str | None = None,
    signing_key: str | None = None,
    key_id: str | None = None,
    *,
    private_key: str | None = None,
    signature_alg: str | None = None,
    batch_id: str | None = None,
    batch_length: int | None = None,
) -> IntegrityRecord:
    return IntegrityRecord(
        device_id=device_id,
        timestamp=timestamp,
        payload=dict(payload),
        prev_record_hash=prev_record_hash,
        key_id=key_id,
        signature_alg=(
            normalize_algorithm(signature_alg) if signature_alg is not None else None
        ),
        batch_id=batch_id,
        batch_length=_optional_int(batch_length, field_name="batch_length"),
    ).finalize(signing_key=signing_key, private_key=private_key)


def build_checkpointed_chain(
    device_id: str,
    samples: list[tuple[str, dict[str, Any]]],
    *,
    checkpoint_interval: int = 1,
    key_id: str | None = None,
    signing_key: str | None = None,
    private_key: str | None = None,
    signature_alg: str | None = None,
    prev_record_hash: str | None = None,
    batch_id: str | None = None,
    include_batch_completeness: bool = False,
) -> list[IntegrityRecord]:
    """Build a SHA-256 chained telemetry sequence with amortized chain-tip checkpoint signing.

    Every K-th record (plus the terminal chain tip) carries a cryptographic signature under
    ``signature_alg``; intermediate records bind their payloads via quantum-resistant SHA-256
    chaining while omitting per-record signatures to avoid PQC MTU fragmentation. When
    ``include_batch_completeness=True``, the signed terminal checkpoint additionally commits to
    ``batch_length = len(samples)`` to prevent checkpoint-boundary suffix truncation.
    """
    if checkpoint_interval < 1:
        raise ValueError("checkpoint_interval must be >= 1")
    records: list[IntegrityRecord] = []
    prev_hash = prev_record_hash
    total = len(samples)
    for idx, (timestamp, payload) in enumerate(samples):
        is_terminal = idx == total - 1
        is_checkpoint = ((idx + 1) % checkpoint_interval == 0) or is_terminal
        record = build_record(
            device_id=device_id,
            timestamp=timestamp,
            payload=payload,
            prev_record_hash=prev_hash,
            signing_key=signing_key if is_checkpoint else None,
            private_key=private_key if is_checkpoint else None,
            key_id=key_id,
            signature_alg=signature_alg if is_checkpoint else None,
            batch_id=batch_id,
            batch_length=(
                total if (include_batch_completeness and is_terminal) else None
            ),
        )
        records.append(record)
        prev_hash = record.record_hash
    return records


def _enrollment_bundle_device_payload(enrollment: DeviceEnrollment) -> dict[str, Any]:
    if is_asymmetric_algorithm(enrollment.algorithm):
        return {
            "device_id": enrollment.device_id,
            "key_id": enrollment.key_id,
            "algorithm": enrollment.algorithm,
            "public_key": enrollment.public_key,
            "trust_anchor": enrollment.trust_anchor,
            "status": enrollment.status,
            "not_before": enrollment.not_before,
            "not_after": enrollment.not_after,
            "metadata": dict(enrollment.metadata),
        }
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


def _registry_has_asymmetric_devices(
    device_registry: dict[str, DeviceEnrollment],
) -> bool:
    return any(
        is_asymmetric_algorithm(entry.algorithm) for entry in device_registry.values()
    )


_ASYM_DEVICE_ENTRY_KEYS = frozenset(
    {
        "device_id",
        "key_id",
        "algorithm",
        "public_key",
        "trust_anchor",
        "status",
        "not_before",
        "not_after",
        "metadata",
    }
)
_SYM_DEVICE_ENTRY_KEYS = frozenset(
    {
        "device_id",
        "key_id",
        "algorithm",
        "signing_key",
        "trust_anchor",
        "status",
        "not_before",
        "not_after",
        "metadata",
    }
)


def _canonicalize_device_entry(entry: dict[str, Any]) -> dict[str, Any]:
    alg = normalize_algorithm(entry.get("algorithm"))
    if is_asymmetric_algorithm(alg):
        extra = set(entry.keys()) - _ASYM_DEVICE_ENTRY_KEYS
        if extra:
            raise ValueError(f"unexpected keys in asymmetric device entry: {sorted(extra)}")
        pub = entry.get("public_key")
        if not pub:
            raise ValueError(f"asymmetric device entry missing public_key for {alg!r}")
        return {
            "device_id": str(entry["device_id"]),
            "key_id": str(entry["key_id"]),
            "algorithm": alg,
            "public_key": str(pub),
            "trust_anchor": str(entry["trust_anchor"]),
            "status": str(entry.get("status", "active")),
            "not_before": entry.get("not_before"),
            "not_after": entry.get("not_after"),
            "metadata": dict(entry.get("metadata") or {}),
        }
    extra = set(entry.keys()) - _SYM_DEVICE_ENTRY_KEYS
    if extra:
        raise ValueError(f"unexpected keys in symmetric device entry: {sorted(extra)}")
    return {
        "device_id": str(entry["device_id"]),
        "key_id": str(entry["key_id"]),
        "signing_key": str(entry["signing_key"]),
        "trust_anchor": str(entry["trust_anchor"]),
        "status": str(entry.get("status", "active")),
        "not_before": entry.get("not_before"),
        "not_after": entry.get("not_after"),
        "metadata": dict(entry.get("metadata") or {}),
    }


def _enroll_from_canonical_entry(entry: dict[str, Any]) -> DeviceEnrollment:
    alg = normalize_algorithm(entry.get("algorithm"))
    if is_asymmetric_algorithm(alg):
        return enroll_device(
            str(entry["device_id"]),
            key_id=str(entry["key_id"]),
            trust_anchor=str(entry["trust_anchor"]),
            status=str(entry.get("status", "active")),
            not_before=entry.get("not_before"),
            not_after=entry.get("not_after"),
            metadata=dict(entry.get("metadata") or {}),
            algorithm=alg,
            public_key=str(entry["public_key"]),
        )
    return enroll_device(
        str(entry["device_id"]),
        key_id=str(entry["key_id"]),
        signing_key=str(entry["signing_key"]),
        trust_anchor=str(entry["trust_anchor"]),
        status=str(entry.get("status", "active")),
        not_before=entry.get("not_before"),
        not_after=entry.get("not_after"),
        metadata=dict(entry.get("metadata") or {}),
    )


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
    seen_device_ids: set[str] = set()
    for entry in changes:
        if not isinstance(entry, dict):
            raise ValueError("enrollment delta changes must be dictionaries")
        operation = str(entry.get("op") or "")
        if operation == "remove":
            if set(entry.keys()) != {"op", "device_id"}:
                raise ValueError(f"unexpected keys in remove delta entry: {sorted(entry.keys())}")
            dev_id = str(entry["device_id"])
            if dev_id in seen_device_ids:
                raise ValueError(f"duplicate delta operation for device_id {dev_id!r}")
            seen_device_ids.add(dev_id)
            canonical_changes.append({"op": "remove", "device_id": dev_id})
            continue
        if operation != "upsert":
            raise ValueError(f"unsupported enrollment delta operation: {operation!r}")
        if set(entry.keys()) != {"op", "device"}:
            raise ValueError(f"unexpected keys in upsert delta entry: {sorted(entry.keys())}")
        device = entry.get("device")
        if not isinstance(device, dict):
            raise ValueError(
                "upsert enrollment delta changes must include a device payload"
            )
        canon_dev = _canonicalize_device_entry(device)
        dev_id = canon_dev["device_id"]
        if dev_id in seen_device_ids:
            raise ValueError(f"duplicate delta operation for device_id {dev_id!r}")
        seen_device_ids.add(dev_id)
        canonical_changes.append({"op": "upsert", "device": canon_dev})
    canonical_changes.sort(
        key=lambda entry: (
            str(entry.get("device_id") or entry["device"]["device_id"]),
            str(entry["op"]),
        )
    )
    schema = str(delta.get("schema") or _ENROLLMENT_DELTA_SCHEMA)
    payload: dict[str, Any] = {
        "schema": schema,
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
    if schema == _ENROLLMENT_DELTA_SCHEMA_V2:
        actual_secrets = any(
            ch["op"] == "upsert" and "signing_key" in ch["device"]
            for ch in canonical_changes
        )
        declared_secrets = bool(delta.get("contains_secret_material", False))
        if declared_secrets != actual_secrets:
            raise ValueError(
                "enrollment delta contains_secret_material flag does not match payload"
            )
        payload["delta_signature_alg"] = normalize_algorithm(
            delta.get("delta_signature_alg")
        )
        payload["contains_secret_material"] = actual_secrets
    return payload


def _canonicalize_bundle_payload(bundle: dict[str, Any]) -> dict[str, Any]:
    devices = bundle.get("devices")
    if not isinstance(devices, list):
        raise ValueError("enrollment bundle must contain a list of devices")
    canonical_devices: list[dict[str, Any]] = []
    seen_device_ids: set[str] = set()
    for entry in devices:
        if not isinstance(entry, dict):
            raise ValueError("enrollment bundle device entries must be dictionaries")
        canon_dev = _canonicalize_device_entry(entry)
        dev_id = canon_dev["device_id"]
        if dev_id in seen_device_ids:
            raise ValueError(f"duplicate device_id {dev_id!r} in enrollment bundle")
        seen_device_ids.add(dev_id)
        canonical_devices.append(canon_dev)
    canonical_devices.sort(key=lambda entry: entry["device_id"])
    schema = str(bundle.get("schema") or _ENROLLMENT_BUNDLE_SCHEMA)
    payload: dict[str, Any] = {
        "schema": schema,
        "bundle_key_id": str(bundle["bundle_key_id"]),
        "generated_at": str(bundle["generated_at"]),
        "devices": canonical_devices,
        "metadata": dict(bundle.get("metadata") or {}),
    }
    if schema == _ENROLLMENT_BUNDLE_SCHEMA_V2:
        actual_secrets = any("signing_key" in d for d in canonical_devices)
        declared_secrets = bool(bundle.get("contains_secret_material", False))
        if declared_secrets != actual_secrets:
            raise ValueError(
                "enrollment bundle contains_secret_material flag does not match payload"
            )
        payload["bundle_signature_alg"] = normalize_algorithm(
            bundle.get("bundle_signature_alg")
        )
        payload["contains_secret_material"] = actual_secrets
        if bundle.get("bundle_epoch") is not None:
            payload["bundle_epoch"] = _optional_int(
                bundle.get("bundle_epoch"), field_name="bundle_epoch"
            )
        if bundle.get("expires_at") is not None:
            payload["expires_at"] = str(bundle["expires_at"])
    return payload


def export_enrollment_bundle(
    device_registry: dict[str, DeviceEnrollment],
    *,
    bundle_signing_key: str | None = None,
    bundle_private_key: str | None = None,
    bundle_key_id: str,
    signature_alg: str = ALGORITHM_HMAC_SHA256,
    generated_at: str | datetime | None = None,
    bundle_epoch: int | None = None,
    expires_at: str | datetime | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if bundle_signing_key is not None and bundle_private_key is not None:
        raise ValueError("specify only one of bundle_signing_key or bundle_private_key")
    alg = normalize_algorithm(signature_alg)
    if is_asymmetric_algorithm(alg):
        if bundle_private_key is None:
            raise ValueError(f"bundle_private_key is required for asymmetric {alg!r}")
        effective_key = bundle_private_key
    else:
        if bundle_signing_key is None:
            raise ValueError("bundle_signing_key is required for hmac-sha256")
        effective_key = bundle_signing_key
    normalized_generated_at = _format_timestamp(
        _normalize_reference_time(generated_at) or datetime.now(timezone.utc)
    )
    assert normalized_generated_at is not None
    use_v2 = (
        is_asymmetric_algorithm(alg)
        or _registry_has_asymmetric_devices(device_registry)
        or bundle_epoch is not None
        or expires_at is not None
    )
    payload: dict[str, Any] = {
        "schema": _ENROLLMENT_BUNDLE_SCHEMA_V2 if use_v2 else _ENROLLMENT_BUNDLE_SCHEMA,
        "bundle_key_id": bundle_key_id,
        "generated_at": normalized_generated_at,
        "devices": _registry_payload(device_registry),
        "metadata": dict(metadata or {}),
    }
    if use_v2:
        payload["bundle_signature_alg"] = alg
        payload["contains_secret_material"] = any(
            not is_asymmetric_algorithm(entry.algorithm)
            for entry in device_registry.values()
        )
        if bundle_epoch is not None:
            payload["bundle_epoch"] = int(bundle_epoch)
        if expires_at is not None:
            payload["expires_at"] = _format_timestamp(
                _normalize_reference_time(expires_at)
            )
    signature = sign_bytes(alg, effective_key, _canonical_json(payload).encode("utf-8"))
    return {**payload, "bundle_signature": signature}


def verify_enrollment_bundle(
    bundle: dict[str, Any],
    *,
    bundle_signing_key: str | None = None,
    bundle_public_key: str | None = None,
    require_signature: bool = True,
    expected_algorithm: str | None = None,
    expected_key_id: str | None = None,
    min_bundle_epoch: int | None = None,
    reference_time: str | datetime | None = None,
    require_secret_free: bool = False,
) -> bool:
    if bundle_signing_key is not None and bundle_public_key is not None:
        return False
    schema = bundle.get("schema")
    if schema not in (_ENROLLMENT_BUNDLE_SCHEMA, _ENROLLMENT_BUNDLE_SCHEMA_V2):
        return False
    signature = bundle.get("bundle_signature")
    if require_signature and not signature:
        return False
    try:
        payload = _canonicalize_bundle_payload(bundle)
    except (KeyError, TypeError, ValueError):
        return False
    # Reject unknown unsigned top-level fields on v2 bundles
    if schema == _ENROLLMENT_BUNDLE_SCHEMA_V2:
        allowed_keys = set(payload.keys()) | {"bundle_signature"}
        if set(bundle.keys()) - allowed_keys:
            return False
        if require_secret_free and payload.get("contains_secret_material") is not False:
            return False
    elif require_secret_free:
        return False
    if expected_key_id is not None and payload["bundle_key_id"] != expected_key_id:
        return False
    if min_bundle_epoch is not None:
        epoch = payload.get("bundle_epoch")
        if epoch is None or int(epoch) < min_bundle_epoch:
            return False
    if reference_time is not None and payload.get("expires_at") is not None:
        try:
            ref_dt = _normalize_reference_time(reference_time)
            exp_dt = _parse_timestamp(str(payload["expires_at"]))
        except (TypeError, ValueError):
            return False
        if ref_dt is not None and ref_dt > exp_dt:
            return False
    if not require_signature and bundle_signing_key is None and bundle_public_key is None:
        return True
    if signature is None:
        return not require_signature
    alg = (
        payload["bundle_signature_alg"]
        if schema == _ENROLLMENT_BUNDLE_SCHEMA_V2
        else ALGORITHM_HMAC_SHA256
    )
    if expected_algorithm is not None:
        try:
            if alg != normalize_algorithm(expected_algorithm):
                return False
        except ValueError:
            return False
    # CRITICAL-1 guard: strict public_key vs symmetric signing_key separation
    if bundle_public_key is not None:
        if schema != _ENROLLMENT_BUNDLE_SCHEMA_V2 or not is_asymmetric_algorithm(alg):
            return False
        effective_key = bundle_public_key
    elif bundle_signing_key is not None:
        if is_asymmetric_algorithm(alg):
            return False
        effective_key = bundle_signing_key
    else:
        return False
    return verify_bytes(
        alg, effective_key, _canonical_json(payload).encode("utf-8"), str(signature)
    )


def load_enrollment_bundle(
    bundle: dict[str, Any],
    *,
    bundle_signing_key: str | None = None,
    bundle_public_key: str | None = None,
    require_signature: bool = True,
    expected_algorithm: str | None = None,
    expected_key_id: str | None = None,
    min_bundle_epoch: int | None = None,
    reference_time: str | datetime | None = None,
    require_secret_free: bool = False,
) -> dict[str, DeviceEnrollment]:
    schema = bundle.get("schema")
    if schema not in (_ENROLLMENT_BUNDLE_SCHEMA, _ENROLLMENT_BUNDLE_SCHEMA_V2):
        raise ValueError(
            f"unsupported enrollment bundle schema: {bundle.get('schema')!r}"
        )
    if require_signature and bundle_signing_key is None and bundle_public_key is None:
        raise ValueError(
            "bundle_signing_key is required when require_signature=True"
        )
    if not verify_enrollment_bundle(
        bundle,
        bundle_signing_key=bundle_signing_key,
        bundle_public_key=bundle_public_key,
        require_signature=require_signature,
        expected_algorithm=expected_algorithm,
        expected_key_id=expected_key_id,
        min_bundle_epoch=min_bundle_epoch,
        reference_time=reference_time,
        require_secret_free=require_secret_free,
    ):
        raise ValueError(
            "enrollment bundle signature verification failed"
            if require_signature
            else "enrollment bundle policy verification failed"
        )
    payload = _canonicalize_bundle_payload(bundle)
    registry: dict[str, DeviceEnrollment] = {}
    for entry in payload["devices"]:
        registry[entry["device_id"]] = _enroll_from_canonical_entry(entry)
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
        signature_alg=(
            None
            if payload.get("signature_alg") is None
            else str(payload.get("signature_alg"))
        ),
        batch_id=(
            None
            if payload.get("batch_id") is None
            else str(payload.get("batch_id"))
        ),
        batch_length=_optional_int(
            payload.get("batch_length"), field_name="batch_length"
        ),
    )


def _device_registry_from_payload(
    devices: list[dict[str, Any]],
) -> dict[str, DeviceEnrollment]:
    registry: dict[str, DeviceEnrollment] = {}
    for entry in devices:
        enrollment = _enroll_from_canonical_entry(entry)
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
    delta_signing_key: str | None = None,
    delta_private_key: str | None = None,
    delta_key_id: str,
    signature_alg: str = ALGORITHM_HMAC_SHA256,
    generated_at: str | datetime | None = None,
    sequence_number: int | None = None,
    previous_delta_hash: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if delta_signing_key is not None and delta_private_key is not None:
        raise ValueError("specify only one of delta_signing_key or delta_private_key")
    alg = normalize_algorithm(signature_alg)
    if is_asymmetric_algorithm(alg):
        if delta_private_key is None:
            raise ValueError(f"delta_private_key is required for asymmetric {alg!r}")
        effective_key = delta_private_key
    else:
        if delta_signing_key is None:
            raise ValueError("delta_signing_key is required for hmac-sha256")
        effective_key = delta_signing_key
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

    use_v2 = (
        is_asymmetric_algorithm(alg)
        or _registry_has_asymmetric_devices(base_registry)
        or _registry_has_asymmetric_devices(updated_registry)
    )
    payload: dict[str, Any] = {
        "schema": _ENROLLMENT_DELTA_SCHEMA_V2 if use_v2 else _ENROLLMENT_DELTA_SCHEMA,
        "delta_key_id": delta_key_id,
        "generated_at": normalized_generated_at,
        "sequence_number": _optional_int(sequence_number, field_name="sequence_number"),
        "previous_delta_hash": previous_delta_hash,
        "base_registry_hash": _registry_state_hash(base_registry),
        "changes": changes,
        "metadata": dict(metadata or {}),
    }
    if use_v2:
        payload["delta_signature_alg"] = alg
        payload["contains_secret_material"] = any(
            change.get("op") == "upsert" and "signing_key" in change.get("device", {})
            for change in changes
        )
    canonical_payload = _canonicalize_delta_payload(payload)
    signature = sign_bytes(
        alg, effective_key, _canonical_json(canonical_payload).encode("utf-8")
    )
    delta_hash = _canonical_payload_hash(canonical_payload)
    return {
        **canonical_payload,
        "delta_signature": signature,
        "delta_hash": delta_hash,
    }


def verify_enrollment_delta(
    delta: dict[str, Any],
    *,
    delta_signing_key: str | None = None,
    delta_public_key: str | None = None,
    require_signature: bool = True,
    expected_algorithm: str | None = None,
    expected_key_id: str | None = None,
) -> bool:
    if delta_signing_key is not None and delta_public_key is not None:
        return False
    schema = delta.get("schema")
    if schema not in (_ENROLLMENT_DELTA_SCHEMA, _ENROLLMENT_DELTA_SCHEMA_V2):
        return False
    signature = delta.get("delta_signature")
    if require_signature and not signature:
        return False
    try:
        payload = _canonicalize_delta_payload(delta)
    except (KeyError, TypeError, ValueError):
        return False
    if schema == _ENROLLMENT_DELTA_SCHEMA_V2:
        allowed_keys = set(payload.keys()) | {"delta_signature", "delta_hash"}
        if set(delta.keys()) - allowed_keys:
            return False
    if expected_key_id is not None and payload["delta_key_id"] != expected_key_id:
        return False
    if not _stored_enrollment_delta_hash_matches(delta, payload):
        return False
    if not require_signature and delta_signing_key is None and delta_public_key is None:
        return True
    if signature is None:
        return not require_signature
    alg = (
        payload["delta_signature_alg"]
        if schema == _ENROLLMENT_DELTA_SCHEMA_V2
        else ALGORITHM_HMAC_SHA256
    )
    if expected_algorithm is not None:
        try:
            if alg != normalize_algorithm(expected_algorithm):
                return False
        except ValueError:
            return False
    # CRITICAL-1 guard: strict public_key vs symmetric signing_key separation
    if delta_public_key is not None:
        if schema != _ENROLLMENT_DELTA_SCHEMA_V2 or not is_asymmetric_algorithm(alg):
            return False
        effective_key = delta_public_key
    elif delta_signing_key is not None:
        if is_asymmetric_algorithm(alg):
            return False
        effective_key = delta_signing_key
    else:
        return False
    return verify_bytes(
        alg, effective_key, _canonical_json(payload).encode("utf-8"), str(signature)
    )


def apply_enrollment_delta(
    device_registry: dict[str, DeviceEnrollment],
    delta: dict[str, Any],
    *,
    delta_signing_key: str | None = None,
    delta_public_key: str | None = None,
    require_signature: bool = True,
    allow_base_registry_mismatch: bool = False,
    expected_previous_delta_hash: str
    | None
    | object = _SKIP_PREVIOUS_DELTA_HASH_VALIDATION,
    expected_sequence_number: int | None = None,
    expected_algorithm: str | None = None,
    expected_key_id: str | None = None,
) -> dict[str, DeviceEnrollment]:
    schema = delta.get("schema")
    if schema not in (_ENROLLMENT_DELTA_SCHEMA, _ENROLLMENT_DELTA_SCHEMA_V2):
        raise ValueError(
            f"unsupported enrollment delta schema: {delta.get('schema')!r}"
        )

    payload = _canonicalize_delta_payload(delta)
    if not _stored_enrollment_delta_hash_matches(delta, payload):
        raise ValueError(
            "enrollment delta stored delta hash does not match the canonical payload"
        )
    if require_signature and delta_signing_key is None and delta_public_key is None:
        raise ValueError(
            "delta_signing_key is required when require_signature=True"
        )
    if not verify_enrollment_delta(
        delta,
        delta_signing_key=delta_signing_key,
        delta_public_key=delta_public_key,
        require_signature=require_signature,
        expected_algorithm=expected_algorithm,
        expected_key_id=expected_key_id,
    ):
        raise ValueError(
            "enrollment delta signature verification failed"
            if require_signature
            else "enrollment delta policy verification failed"
        )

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
        updated_registry[entry["device_id"]] = _enroll_from_canonical_entry(entry)
    return updated_registry


def enrollment_delta_hash(delta: dict[str, Any]) -> str:
    payload = _canonicalize_delta_payload(delta)
    return _canonical_payload_hash(payload)


def apply_enrollment_delta_chain(
    device_registry: dict[str, DeviceEnrollment],
    deltas: list[dict[str, Any]],
    *,
    delta_signing_key: str | None = None,
    delta_public_key: str | None = None,
    require_signature: bool = True,
    allow_base_registry_mismatch: bool = False,
    require_lineage: bool = True,
    require_sequence: bool = True,
    initial_previous_delta_hash: str | None = None,
    initial_sequence_number: int = 1,
    expected_algorithm: str | None = None,
    expected_key_id: str | None = None,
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
            delta_public_key=delta_public_key,
            require_signature=require_signature,
            allow_base_registry_mismatch=allow_base_registry_mismatch,
            expected_previous_delta_hash=expected_previous_hash,
            expected_sequence_number=expected_sequence_number,
            expected_algorithm=expected_algorithm,
            expected_key_id=expected_key_id,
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
    *,
    max_checkpoint_interval: int | None = None,
    allowed_algorithms: set[str] | None = None,
    expected_device_id: str | None = None,
    expected_prev_record_hash: str | None = None,
    expected_batch_id: str | None = None,
    require_batch_completeness: bool = False,
    allow_empty: bool = False,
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
        max_checkpoint_interval=max_checkpoint_interval,
        allowed_algorithms=allowed_algorithms,
        expected_device_id=expected_device_id,
        expected_prev_record_hash=expected_prev_record_hash,
        expected_batch_id=expected_batch_id,
        require_batch_completeness=require_batch_completeness,
        allow_empty=allow_empty,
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
    *,
    max_checkpoint_interval: int | None = None,
    allowed_algorithms: set[str] | None = None,
    expected_device_id: str | None = None,
    expected_prev_record_hash: str | None = None,
    expected_batch_id: str | None = None,
    require_batch_completeness: bool = False,
    allow_empty: bool = False,
) -> ChainVerificationReport:
    if max_checkpoint_interval is not None and max_checkpoint_interval < 1:
        raise ValueError("max_checkpoint_interval must be >= 1 when provided")
    # CRITICAL-3 guard: reject empty chains unless explicitly opted in
    if not records:
        if allow_empty:
            return ChainVerificationReport(ok=True, verified_records=0)
        return ChainVerificationReport(
            ok=False,
            verified_records=0,
            issues=(
                VerificationIssue(
                    code="empty_chain",
                    record_index=0,
                    device_id=expected_device_id or "",
                    message="Record chain must not be empty.",
                ),
            ),
        )
    # MAJOR-6 guard: setting max_checkpoint_interval always enforces checkpoint signatures
    enforce_signatures = require_signatures or (max_checkpoint_interval is not None)
    normalized_allowed_algs = (
        {normalize_algorithm(alg) for alg in allowed_algorithms}
        if allowed_algorithms is not None
        else None
    )
    previous_hash: str | None = expected_prev_record_hash
    previous_timestamp: datetime | None = None
    normalized_reference_time = _normalize_reference_time(reference_time)
    unsigned_run = 0
    unsigned_owner_device_id: str | None = None
    anchored_records = 0
    total_records = len(records)

    for record_index, record in enumerate(records):
        # R1-M8(c): when signatures are enforced, never count unsigned trailing records
        # after the last verified checkpoint as verified on failure.
        verified_so_far = anchored_records if enforce_signatures else record_index
        is_terminal = record_index == total_records - 1
        # 1. Expected device, batch binding, batch completeness & registry/enrollment checks
        if not is_terminal and record.batch_length is not None:
            return ChainVerificationReport(
                ok=False,
                verified_records=verified_so_far,
                issues=(
                    VerificationIssue(
                        code="unexpected_batch_length",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Only the terminal checkpoint record may carry a signed batch_length commitment.",
                        details={"observed_batch_length": record.batch_length},
                    ),
                ),
            )
        if is_terminal and (require_batch_completeness or record.batch_length is not None):
            if record.batch_length is None:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="incomplete_batch_truncation",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Terminal record lacks a signed batch_length completeness commitment.",
                            details={"observed_records": total_records},
                        ),
                    ),
                )
            if record.batch_length != total_records:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="batch_length_mismatch",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Signed batch_length does not match the number of received records.",
                            details={
                                "expected_batch_length": record.batch_length,
                                "observed_records": total_records,
                            },
                        ),
                    ),
                )
        if expected_batch_id is not None and record.batch_id != expected_batch_id:
            return ChainVerificationReport(
                ok=False,
                verified_records=verified_so_far,
                issues=(
                    VerificationIssue(
                        code="batch_id_mismatch",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Record signed batch_id does not match the expected batch_id.",
                        details={
                            "expected_batch_id": expected_batch_id,
                            "observed_batch_id": record.batch_id,
                        },
                    ),
                ),
            )
        if expected_device_id is not None and record.device_id != expected_device_id:
            return ChainVerificationReport(
                ok=False,
                verified_records=verified_so_far,
                issues=(
                    VerificationIssue(
                        code="unexpected_device_id",
                        record_index=record_index,
                        device_id=record.device_id,
                        message="Record device_id does not match the requested device identity.",
                        details={
                            "expected_device_id": expected_device_id,
                            "observed_device_id": record.device_id,
                        },
                    ),
                ),
            )
        # CRITICAL-2 guard: unsigned records in a checkpoint window must all share
        # the exact same device_id as the checkpoint signer that anchors them.
        if (
            unsigned_run > 0
            and unsigned_owner_device_id is not None
            and record.device_id != unsigned_owner_device_id
        ):
            return ChainVerificationReport(
                ok=False,
                verified_records=verified_so_far,
                issues=(
                    VerificationIssue(
                        code="cross_device_checkpoint_attribution",
                        record_index=record_index,
                        device_id=record.device_id,
                        message=(
                            "A device cannot anchor or extend an unsigned checkpoint run "
                            "belonging to a different device_id."
                        ),
                        details={
                            "unsigned_owner_device_id": unsigned_owner_device_id,
                            "observed_device_id": record.device_id,
                        },
                    ),
                ),
            )

        enrollment = None
        verification_key = None
        if device_registry is not None:
            enrollment = device_registry.get(record.device_id)
            if enrollment is None:
                if require_registered_devices:
                    return ChainVerificationReport(
                        ok=False,
                        verified_records=verified_so_far,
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
                        verified_records=verified_so_far,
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
                        verified_records=verified_so_far,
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
                        verified_records=verified_so_far,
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
                verification_key = enrollment.verification_key()
        if verification_key is None and signing_keys is not None:
            verification_key = signing_keys.get(record.device_id)

        # 2. Cheap structural hash & chain linkage checks (Algorithm 1 order — before PQC verify!)
        if not record.record_hash:
            return ChainVerificationReport(
                ok=False,
                verified_records=verified_so_far,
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
                verified_records=verified_so_far,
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
        if record.prev_record_hash != previous_hash:
            return ChainVerificationReport(
                ok=False,
                verified_records=verified_so_far,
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

        # 3. Cheap timestamp, enrollment validity-window, monotonicity, freshness & skew checks
        try:
            parsed_timestamp = _parse_timestamp(record.timestamp)
        except ValueError:
            return ChainVerificationReport(
                ok=False,
                verified_records=verified_so_far,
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
                    verified_records=verified_so_far,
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
                    verified_records=verified_so_far,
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
                verified_records=verified_so_far,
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
                    verified_records=verified_so_far,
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
                    verified_records=verified_so_far,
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

        # 4. Checkpoint gap/tail & expensive cryptographic signature verification LAST
        if enforce_signatures and not record.signature:
            if max_checkpoint_interval is None:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="missing_signature",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Record signature is required but missing.",
                        ),
                    ),
                )
            unsigned_run += 1
            if unsigned_owner_device_id is None:
                unsigned_owner_device_id = record.device_id
            if unsigned_run >= max_checkpoint_interval:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="checkpoint_gap_exceeded",
                            record_index=record_index,
                            device_id=record.device_id,
                            message=(
                                "Contiguous unsigned record run reached the allowed "
                                "checkpoint interval without an anchoring signature."
                            ),
                            details={
                                "unsigned_run": unsigned_run,
                                "max_checkpoint_interval": max_checkpoint_interval,
                            },
                        ),
                    ),
                )
            if record_index == total_records - 1:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="unanchored_chain_tail",
                            record_index=record_index,
                            device_id=record.device_id,
                            message=(
                                "Terminal record in a checkpointed chain must carry an "
                                "anchoring signature."
                            ),
                            details={
                                "unsigned_run": unsigned_run,
                                "max_checkpoint_interval": max_checkpoint_interval,
                            },
                        ),
                    ),
                )
        elif record.signature:
            if verification_key is None:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="missing_signing_key",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="No signing key is available to validate the record signature.",
                        ),
                    ),
                )
            # Explicit empty-string signature_alg guard (MAJOR-6)
            if record.signature_alg == "":
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="disallowed_signature_algorithm",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Record signature_alg must not be an empty string.",
                            details={"observed_algorithm": record.signature_alg},
                        ),
                    ),
                )
            raw_alg = (
                record.signature_alg
                if record.signature_alg is not None
                else (enrollment.algorithm if enrollment is not None else None)
            )
            try:
                effective_alg = normalize_algorithm(raw_alg)
            except ValueError:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="disallowed_signature_algorithm",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Record signature algorithm is unsupported.",
                            details={"observed_algorithm": record.signature_alg},
                        ),
                    ),
                )
            if enrollment is not None and effective_alg != enrollment.algorithm:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="signature_algorithm_mismatch",
                            record_index=record_index,
                            device_id=record.device_id,
                            message=(
                                "Record signature algorithm does not match the enrolled "
                                "device key algorithm."
                            ),
                            details={
                                "expected_algorithm": enrollment.algorithm,
                                "observed_algorithm": effective_alg,
                            },
                        ),
                    ),
                )
            # If using fallback symmetric signing_keys without enrollment, disallow asymmetric alg
            if enrollment is None and is_asymmetric_algorithm(effective_alg):
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="disallowed_signature_algorithm",
                            record_index=record_index,
                            device_id=record.device_id,
                            message="Asymmetric verification requires a public-key device enrollment.",
                            details={"observed_algorithm": effective_alg},
                        ),
                    ),
                )
            if (
                normalized_allowed_algs is not None
                and effective_alg not in normalized_allowed_algs
            ):
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="disallowed_signature_algorithm",
                            record_index=record_index,
                            device_id=record.device_id,
                            message=(
                                "Record signature algorithm is not permitted by verifier policy."
                            ),
                            details={
                                "observed_algorithm": effective_alg,
                                "allowed_algorithms": sorted(normalized_allowed_algs),
                            },
                        ),
                    ),
                )
            sig_ok = verify_bytes(
                effective_alg,
                verification_key,
                _canonical_json(record.signature_fields()).encode("utf-8"),
                record.signature,
            )
            if not sig_ok:
                return ChainVerificationReport(
                    ok=False,
                    verified_records=verified_so_far,
                    issues=(
                        VerificationIssue(
                            code="signature_mismatch",
                            record_index=record_index,
                            device_id=record.device_id,
                            message=(
                                f"Record signature does not match the expected {effective_alg} verification."
                            ),
                            details={
                                "key_id": record.key_id,
                                "algorithm": effective_alg,
                            },
                        ),
                    ),
                )
            unsigned_run = 0
            unsigned_owner_device_id = None
            anchored_records = record_index + 1

        previous_hash = record.record_hash
        previous_timestamp = parsed_timestamp
    return ChainVerificationReport(ok=True, verified_records=len(records))
