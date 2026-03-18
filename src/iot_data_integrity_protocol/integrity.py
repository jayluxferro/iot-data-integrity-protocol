from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class DeviceEnrollment:
    device_id: str
    key_id: str
    signing_key: str
    trust_anchor: str
    status: str = "active"
    metadata: dict[str, Any] = field(default_factory=dict)

    def is_active(self) -> bool:
        return self.status == "active"

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "key_id": self.key_id,
            "trust_anchor": self.trust_anchor,
            "status": self.status,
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

    def verify(self, signing_key: str | None = None, require_signature: bool = False) -> bool:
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
    metadata: dict[str, Any] | None = None,
) -> DeviceEnrollment:
    return DeviceEnrollment(
        device_id=device_id,
        key_id=key_id,
        signing_key=signing_key,
        trust_anchor=trust_anchor,
        status=status,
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


def verify_chain(
    records: list[IntegrityRecord],
    signing_keys: dict[str, str] | None = None,
    require_signatures: bool = False,
    device_registry: dict[str, DeviceEnrollment] | None = None,
    require_registered_devices: bool = False,
    trusted_anchors: set[str] | None = None,
) -> bool:
    return verify_chain_report(
        records,
        signing_keys=signing_keys,
        require_signatures=require_signatures,
        device_registry=device_registry,
        require_registered_devices=require_registered_devices,
        trusted_anchors=trusted_anchors,
    ).ok


def verify_chain_report(
    records: list[IntegrityRecord],
    signing_keys: dict[str, str] | None = None,
    require_signatures: bool = False,
    device_registry: dict[str, DeviceEnrollment] | None = None,
    require_registered_devices: bool = False,
    trusted_anchors: set[str] | None = None,
) -> ChainVerificationReport:
    previous_hash: str | None = None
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
                                details={"expected_key_id": enrollment.key_id, "observed_key_id": record.key_id},
                            ),
                        ),
                    )
                if trusted_anchors is not None and enrollment.trust_anchor not in trusted_anchors:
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
                        details={"expected_record_hash": expected_record_hash, "observed_record_hash": record.record_hash},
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
                        details={"expected_prev_record_hash": previous_hash, "observed_prev_record_hash": record.prev_record_hash},
                    ),
                ),
            )
        previous_hash = record.record_hash
    return ChainVerificationReport(ok=True, verified_records=len(records))
