from __future__ import annotations

import argparse
import base64
import json
import random
import statistics
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .crypto import (
    ALGORITHM_ED25519,
    ALGORITHM_HMAC_SHA256,
    ALGORITHM_HYBRID_ED25519_ML_DSA_44,
    ALGORITHM_ML_DSA_44,
    ALGORITHM_ML_DSA_65,
    ALGORITHM_ML_DSA_87,
    ALGORITHM_SLH_DSA_SHA2_128S,
    PreloadedKeyContext,
    generate_keypair,
    is_asymmetric_algorithm,
    is_post_quantum_algorithm,
    openssl_version_string,
    raw_public_key_size,
    raw_signature_size,
    sign_bytes,
    verify_bytes,
)
from .integrity import (
    apply_enrollment_delta_chain,
    build_checkpointed_chain,
    build_record,
    enroll_device,
    enrollment_delta_hash,
    export_enrollment_bundle,
    export_enrollment_delta,
    load_enrollment_bundle,
    verify_chain_report,
    verify_enrollment_delta,
)
from .levis_bridge import (
    HOP_SECURITY_AEAD,
    HOP_SECURITY_HMAC_JSON,
    HOP_SECURITY_NONE,
    LevisIntegrityServer,
    analyze_levis_fragmentation,
    evaluate_pool_gateway_zipf_and_poisoning,
    fetch_and_verify_over_levis,
    pack_enrollment_bundle_response,
    pack_enrollment_delta_response,
    pack_telemetry_chain_response,
    unpack_enrollment_bundle_fragments,
    unpack_enrollment_delta_fragments,
)


def _make_samples(
    count: int, *, start: str = "2026-12-19T08:00:00Z", step_seconds: int = 5
) -> list[tuple[str, dict[str, Any]]]:
    base = datetime.fromisoformat(start.replace("Z", "+00:00")).astimezone(timezone.utc)
    samples: list[tuple[str, dict[str, Any]]] = []
    for idx in range(count):
        ts = (base + timedelta(seconds=idx * step_seconds)).isoformat().replace(
            "+00:00", "Z"
        )
        samples.append(
            (
                ts,
                {
                    "seq": idx + 1,
                    "temperature_c": round(22.5 + (idx % 10) * 0.15, 2),
                    "humidity_pct": 48 + (idx % 6),
                    "battery_mv": 3720 - idx,
                },
            )
        )
    return samples


def _stats_us(samples_ns: list[int]) -> dict[str, float]:
    ordered = sorted(samples_ns)
    us_vals = [x / 1000.0 for x in ordered]
    mean_us = statistics.fmean(us_vals)
    stdev_us = statistics.stdev(us_vals) if len(us_vals) > 1 else 0.0
    p50_us = us_vals[len(us_vals) // 2]
    p95_idx = min(len(us_vals) - 1, int(len(us_vals) * 0.95))
    p95_us = us_vals[p95_idx]
    return {
        "mean_us": round(mean_us, 2),
        "stdev_us": round(stdev_us, 2),
        "p50_us": round(p50_us, 2),
        "p95_us": round(p95_us, 2),
        "ops_per_sec": round(1_000_000.0 / mean_us, 1) if mean_us > 0 else 0.0,
    }


def _stats_ms(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    mean_ms = statistics.fmean(ordered)
    stdev_ms = statistics.stdev(ordered) if len(ordered) > 1 else 0.0
    p50_ms = ordered[len(ordered) // 2]
    p95_idx = min(len(ordered) - 1, int(len(ordered) * 0.95))
    p95_ms = ordered[p95_idx]
    return {
        "mean_ms": round(mean_ms, 4),
        "stdev_ms": round(stdev_ms, 4),
        "p50_ms": round(p50_ms, 4),
        "p95_ms": round(p95_ms, 4),
    }


def run_primitive_microbenchmarks(
    *, iterations: int = 300, keygen_iterations: int = 50, slh_iterations: int = 12
) -> list[dict[str, Any]]:
    """Experiment 1: Native OpenSSL 3.5 keygen/sign/verify microbenchmarks (preloaded & cold DER)."""
    sample_msg = (
        b'{"device_id":"sensor-01","key_id":"k1","payload":{"temperature_c":23.4},'
        b'"prev_record_hash":null,"record_hash":"'
        + (b"a" * 64)
        + b'","signature_alg":"ml-dsa-44","timestamp":"2026-12-19T08:00:00Z"}'
    )
    results: list[dict[str, Any]] = []
    for alg in (
        ALGORITHM_HMAC_SHA256,
        ALGORITHM_ED25519,
        ALGORITHM_ML_DSA_44,
        ALGORITHM_ML_DSA_65,
        ALGORITHM_ML_DSA_87,
        ALGORITHM_HYBRID_ED25519_ML_DSA_44,
        ALGORITHM_SLH_DSA_SHA2_128S,
    ):
        n_iter = slh_iterations if alg == ALGORITHM_SLH_DSA_SHA2_128S else iterations
        kg_iter = 8 if alg == ALGORITHM_SLH_DSA_SHA2_128S else keygen_iterations

        keygen_ns: list[int] = []
        kp = generate_keypair(alg)
        for _ in range(kg_iter):
            t0 = time.perf_counter_ns()
            kp = generate_keypair(alg)
            keygen_ns.append(time.perf_counter_ns() - t0)

        # Warmup
        sig = sign_bytes(alg, kp.private_key, sample_msg)
        assert verify_bytes(alg, kp.public_key, sample_msg, sig)

        # 1a. Cold DER-parse sign/verify (stateless per-packet path)
        sign_ns: list[int] = []
        for _ in range(n_iter):
            t0 = time.perf_counter_ns()
            sig = sign_bytes(alg, kp.private_key, sample_msg)
            sign_ns.append(time.perf_counter_ns() - t0)

        verify_ns: list[int] = []
        for _ in range(n_iter):
            t0 = time.perf_counter_ns()
            ok = verify_bytes(alg, kp.public_key, sample_msg, sig)
            verify_ns.append(time.perf_counter_ns() - t0)
            assert ok

        # 1b. Preloaded EVP_PKEY handle sign/verify (zero-reparse native OpenSSL C speed)
        sign_pre_ns: list[int] = []
        verify_pre_ns: list[int] = []
        with PreloadedKeyContext(
            alg, private_key=kp.private_key, public_key=kp.public_key
        ) as ctx:
            pre_sig = ctx.sign(sample_msg)
            assert ctx.verify(sample_msg, pre_sig)
            for _ in range(n_iter):
                t0 = time.perf_counter_ns()
                pre_sig = ctx.sign(sample_msg)
                sign_pre_ns.append(time.perf_counter_ns() - t0)
            for _ in range(n_iter):
                t0 = time.perf_counter_ns()
                ok = ctx.verify(sample_msg, pre_sig)
                verify_pre_ns.append(time.perf_counter_ns() - t0)
                assert ok

        if alg == ALGORITHM_HMAC_SHA256:
            spki_der_bytes = 0
            pkcs8_der_bytes = len(kp.private_key.encode("utf-8"))
        elif alg == ALGORITHM_HYBRID_ED25519_ML_DSA_44:
            pub_obj = json.loads(kp.public_key)
            priv_obj = json.loads(kp.private_key)
            spki_der_bytes = len(base64.b64decode(pub_obj["ed25519"])) + len(
                base64.b64decode(pub_obj["ml-dsa-44"])
            )
            pkcs8_der_bytes = len(base64.b64decode(priv_obj["ed25519"])) + len(
                base64.b64decode(priv_obj["ml-dsa-44"])
            )
        else:
            spki_der_bytes = len(base64.b64decode(kp.public_key))
            pkcs8_der_bytes = len(base64.b64decode(kp.private_key))

        results.append(
            {
                "algorithm": alg,
                "asymmetric": is_asymmetric_algorithm(alg),
                "post_quantum": is_post_quantum_algorithm(alg),
                "iterations": n_iter,
                "keygen_iterations": kg_iter,
                "raw_signature_bytes": raw_signature_size(alg),
                "encoded_signature_bytes": len(sig.encode("utf-8")),
                "raw_public_key_bytes": raw_public_key_size(alg),
                "spki_der_public_key_bytes": spki_der_bytes,
                "pkcs8_der_private_key_bytes": pkcs8_der_bytes,
                "keygen": _stats_us(keygen_ns),
                "sign": _stats_us(sign_ns),
                "verify": _stats_us(verify_ns),
                "sign_preloaded": _stats_us(sign_pre_ns),
                "verify_preloaded": _stats_us(verify_pre_ns),
            }
        )
    return results


def _estimate_cbor_binary_batch_bytes(
    *, record_count: int, signed_checkpoints: int, alg: str, mtu: int = 1200
) -> int:
    """Analytical lower-bound Levis wire size (including 39 B fragment headers) using CBOR raw binary."""
    import math

    per_record_binary = 129
    raw_sig = raw_signature_size(alg)
    payload_bytes = record_count * per_record_binary + signed_checkpoints * (raw_sig + 16) + 48
    max_frag_payload = max(1, mtu - 39)
    frags = max(1, math.ceil(payload_bytes / max_frag_payload))
    return payload_bytes + frags * 39


def run_fragmentation_and_amortization_sweep(
    *,
    chain_length: int = 50,
    checkpoint_intervals: tuple[int, ...] = (1, 2, 5, 10, 25, 50),
    mtu: int = 1200,
    repetitions: int = 30,
) -> dict[str, Any]:
    """Experiment 2: PQC Fragmentation Cliff + statistical K-amortization & K-tradeoff sweep."""
    samples = _make_samples(chain_length)
    single_sample = samples[:1]
    single_record_mtus = (128, 256, 512, 1200)

    single_record_cliff: list[dict[str, Any]] = []
    for alg in (
        ALGORITHM_HMAC_SHA256,
        ALGORITHM_ED25519,
        ALGORITHM_ML_DSA_44,
        ALGORITHM_ML_DSA_65,
        ALGORITHM_ML_DSA_87,
        ALGORITHM_HYBRID_ED25519_ML_DSA_44,
        ALGORITHM_SLH_DSA_SHA2_128S,
    ):
        kp = generate_keypair(alg)
        rec = build_record(
            "sensor-01",
            single_sample[0][0],
            single_sample[0][1],
            signing_key=kp.private_key if not is_asymmetric_algorithm(alg) else None,
            private_key=kp.private_key if is_asymmetric_algorithm(alg) else None,
            key_id=f"key-{alg}-v1",
            signature_alg=alg,
        )
        per_mtu: dict[str, Any] = {}
        for m in single_record_mtus:
            _, frags = pack_telemetry_chain_response(
                "sensor-01",
                [rec],
                batch_id="single",
                checkpoint_interval=1,
                signature_alg=alg,
                mtu=m,
            )
            per_mtu[str(m)] = analyze_levis_fragmentation(frags, record_count=1, mtu=m)
        single_record_cliff.append(
            {
                "algorithm": alg,
                "record_json_bytes": len(
                    json.dumps(rec.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
                ),
                "by_mtu": per_mtu,
            }
        )

    amortization_rows: list[dict[str, Any]] = []
    for alg in (
        ALGORITHM_HMAC_SHA256,
        ALGORITHM_ED25519,
        ALGORITHM_ML_DSA_44,
        ALGORITHM_HYBRID_ED25519_ML_DSA_44,
    ):
        kp = generate_keypair(alg)
        enrollment = enroll_device(
            "sensor-01",
            key_id=f"key-{alg}-v1",
            signing_key=kp.private_key if not is_asymmetric_algorithm(alg) else None,
            public_key=kp.public_key if is_asymmetric_algorithm(alg) else None,
            algorithm=alg,
            trust_anchor="pqc-ca-2026",
        )
        registry = {"sensor-01": enrollment}

        for k in checkpoint_intervals:
            # Warmup
            chain = build_checkpointed_chain(
                "sensor-01",
                samples,
                checkpoint_interval=k,
                key_id=enrollment.key_id,
                signing_key=kp.private_key if not is_asymmetric_algorithm(alg) else None,
                private_key=kp.private_key if is_asymmetric_algorithm(alg) else None,
                signature_alg=alg,
            )
            rep = verify_chain_report(
                chain,
                require_signatures=True,
                device_registry=registry,
                require_registered_devices=True,
                trusted_anchors={"pqc-ca-2026"},
                require_monotonic_timestamps=True,
                max_checkpoint_interval=k,
                allowed_algorithms={alg},
                expected_device_id="sensor-01",
            )
            assert rep.ok, f"amortization verify failed for {alg} K={k}: {rep}"

            build_ms_samples: list[float] = []
            verify_ms_samples: list[float] = []
            for _ in range(repetitions):
                tb0 = time.perf_counter_ns()
                chain = build_checkpointed_chain(
                    "sensor-01",
                    samples,
                    checkpoint_interval=k,
                    key_id=enrollment.key_id,
                    signing_key=kp.private_key if not is_asymmetric_algorithm(alg) else None,
                    private_key=kp.private_key if is_asymmetric_algorithm(alg) else None,
                    signature_alg=alg,
                )
                tb1 = time.perf_counter_ns()
                build_ms_samples.append((tb1 - tb0) / 1_000_000.0)

                tv0 = time.perf_counter_ns()
                report = verify_chain_report(
                    chain,
                    require_signatures=True,
                    device_registry=registry,
                    require_registered_devices=True,
                    trusted_anchors={"pqc-ca-2026"},
                    require_monotonic_timestamps=True,
                    max_checkpoint_interval=k,
                    allowed_algorithms={alg},
                    expected_device_id="sensor-01",
                )
                tv1 = time.perf_counter_ns()
                assert report.ok
                verify_ms_samples.append((tv1 - tv0) / 1_000_000.0)

            build_stats = _stats_ms(build_ms_samples)
            verify_stats = _stats_ms(verify_ms_samples)

            _, frags = pack_telemetry_chain_response(
                "sensor-01",
                chain,
                batch_id=f"batch-k{k}",
                checkpoint_interval=k,
                signature_alg=alg,
                mtu=mtu,
            )
            frag_stats = analyze_levis_fragmentation(
                frags, record_count=chain_length, mtu=mtu
            )
            signed_count = sum(1 for r in chain if r.signature is not None)

            # Per-record streaming mode (sending each record individually as a Levis packet)
            per_rec_frags = 0
            per_rec_wire = 0
            unsigned_record_bytes = 0
            for idx, r in enumerate(chain):
                _, r_frags = pack_telemetry_chain_response(
                    "sensor-01",
                    [r],
                    batch_id=f"rec-{idx}",
                    checkpoint_interval=k,
                    signature_alg=alg,
                    mtu=mtu,
                )
                per_rec_frags += len(r_frags)
                per_rec_wire += sum(len(f) for f in r_frags)
                if r.signature is None and unsigned_record_bytes == 0:
                    unsigned_record_bytes = len(
                        json.dumps(r.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
                    )

            cbor_est_bytes = _estimate_cbor_binary_batch_bytes(
                record_count=chain_length, signed_checkpoints=signed_count, alg=alg
            )
            f_cnt = frag_stats["fragment_count"]
            selective_arq_5pct = round(f_cnt / (1.0 - 0.05), 3)
            # In streaming mode, a single dropped packet in a K-window voids up to K unverified records
            streaming_window_loss_yield_5pct = round(((1.0 - 0.05) ** (per_rec_frags / signed_count)) * 100.0, 2)

            amortization_rows.append(
                {
                    "algorithm": alg,
                    "chain_length": chain_length,
                    "checkpoint_interval_k": k,
                    "repetitions": repetitions,
                    "signed_checkpoints": signed_count,
                    "build_total_ms": round(build_stats["mean_ms"], 3),
                    "build_total_stdev_ms": round(build_stats["stdev_ms"], 3),
                    "build_us_per_record": round((build_stats["mean_ms"] * 1000.0) / chain_length, 2),
                    "verify_total_ms": round(verify_stats["mean_ms"], 3),
                    "verify_total_stdev_ms": round(verify_stats["stdev_ms"], 3),
                    "verify_us_per_record": round((verify_stats["mean_ms"] * 1000.0) / chain_length, 2),
                    "max_auth_delay_intervals": k - 1,
                    "unverified_buffer_bytes": (k - 1) * (unsigned_record_bytes or 360),
                    "batch_levis_mtu1200": frag_stats,
                    "selective_arq_expected_tx_5pct": selective_arq_5pct,
                    "streaming_window_delivery_5pct": streaming_window_loss_yield_5pct,
                    "cbor_binary_estimated_bytes": cbor_est_bytes,
                    "json_base64_vs_cbor_ratio": round(
                        frag_stats["total_wire_bytes"] / cbor_est_bytes, 2
                    ),
                    "streaming_total_fragments": per_rec_frags,
                    "streaming_fragments_per_record": round(
                        per_rec_frags / chain_length, 3
                    ),
                    "streaming_total_wire_bytes": per_rec_wire,
                    "streaming_wire_bytes_per_record": round(
                        per_rec_wire / chain_length, 2
                    ),
                }
            )

    return {
        "chain_length": chain_length,
        "default_mtu": mtu,
        "repetitions": repetitions,
        "single_record_cliff": single_record_cliff,
        "amortization_sweep": amortization_rows,
    }


def run_pqc_enrollment_and_lineage_eval(*, mtu: int = 1200) -> dict[str, Any]:
    """Experiment 3: Secret-free PQC public-key enrollment bundles & ordered delta lineage over Levis."""
    authority_results: list[dict[str, Any]] = []
    for alg in (
        ALGORITHM_ED25519,
        ALGORITHM_ML_DSA_44,
        ALGORITHM_ML_DSA_65,
        ALGORITHM_ML_DSA_87,
        ALGORITHM_HYBRID_ED25519_ML_DSA_44,
    ):
        ca_kp = generate_keypair(alg)
        bundle_scaling: list[dict[str, Any]] = []
        for fleet_size in (1, 10, 25):
            reg = {}
            for i in range(fleet_size):
                dev_kp = generate_keypair(alg)
                dev_id = f"sensor-{i + 1:03d}"
                reg[dev_id] = enroll_device(
                    dev_id,
                    key_id=f"{dev_id}-{alg}-v1",
                    public_key=dev_kp.public_key,
                    algorithm=alg,
                    trust_anchor="pqc-ca-2026",
                    not_before="2026-01-01T00:00:00Z",
                    not_after="2027-01-01T00:00:00Z",
                )
            bundle = export_enrollment_bundle(
                reg,
                bundle_private_key=ca_kp.private_key,
                bundle_key_id=f"ca-{alg}-2026",
                signature_alg=alg,
                generated_at="2026-12-19T08:00:00Z",
                bundle_epoch=1,
            )
            assert bundle["schema"] == "iot-enrollment-bundle/v2"
            assert bundle["contains_secret_material"] is False
            assert "signing_key" not in json.dumps(bundle)

            _, frags = pack_enrollment_bundle_response(bundle, mtu=mtu)
            _, decoded_bundle = unpack_enrollment_bundle_fragments(frags)
            reloaded = load_enrollment_bundle(
                decoded_bundle,
                bundle_public_key=ca_kp.public_key,
                require_signature=True,
                expected_algorithm=alg,
                min_bundle_epoch=1,
            )
            assert len(reloaded) == fleet_size
            bundle_scaling.append(
                {
                    "fleet_size": fleet_size,
                    "bundle_json_bytes": len(
                        json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ),
                    "levis_fragments_mtu1200": len(frags),
                    "levis_wire_bytes": sum(len(f) for f in frags),
                    "contains_secret_material": bundle["contains_secret_material"],
                    "verified_after_levis_reassembly": True,
                }
            )

        # Ordered 2-delta lineage + negative controls over Levis
        dev1_kp = generate_keypair(alg)
        dev2_kp = generate_keypair(alg)
        base_reg = {
            "sensor-01": enroll_device(
                "sensor-01",
                key_id="s1-k1",
                public_key=dev1_kp.public_key,
                algorithm=alg,
                trust_anchor="pqc-ca-2026",
            )
        }
        reg_after_d1 = dict(base_reg)
        reg_after_d1["sensor-02"] = enroll_device(
            "sensor-02",
            key_id="s2-k1",
            public_key=dev2_kp.public_key,
            algorithm=alg,
            trust_anchor="pqc-ca-2026",
        )
        d1 = export_enrollment_delta(
            base_reg,
            reg_after_d1,
            delta_private_key=ca_kp.private_key,
            delta_key_id=f"ca-{alg}-2026",
            signature_alg=alg,
            sequence_number=1,
            generated_at="2026-12-19T08:05:00Z",
        )
        reg_after_d2 = dict(reg_after_d1)
        reg_after_d2["sensor-01"] = enroll_device(
            "sensor-01",
            key_id="s1-k1",
            public_key=dev1_kp.public_key,
            algorithm=alg,
            trust_anchor="pqc-ca-2026",
            status="revoked",
        )
        d2 = export_enrollment_delta(
            reg_after_d1,
            reg_after_d2,
            delta_private_key=ca_kp.private_key,
            delta_key_id=f"ca-{alg}-2026",
            signature_alg=alg,
            sequence_number=2,
            previous_delta_hash=enrollment_delta_hash(d1),
            generated_at="2026-12-19T08:10:00Z",
        )
        _, d1_frags = pack_enrollment_delta_response(d1, mtu=mtu)
        _, d2_frags = pack_enrollment_delta_response(d2, mtu=mtu)
        _, d1_dec = unpack_enrollment_delta_fragments(d1_frags)
        _, d2_dec = unpack_enrollment_delta_fragments(d2_frags)

        final_reg = apply_enrollment_delta_chain(
            base_reg,
            [d1_dec, d2_dec],
            delta_public_key=ca_kp.public_key,
            expected_algorithm=alg,
        )
        assert final_reg["sensor-01"].status == "revoked"
        assert final_reg["sensor-02"].status == "active"

        swapped_rejected = False
        try:
            apply_enrollment_delta_chain(
                base_reg, [d2_dec, d1_dec], delta_public_key=ca_kp.public_key
            )
        except ValueError:
            swapped_rejected = True

        detached = dict(d2_dec, previous_delta_hash="0" * 64)
        detached_rejected = not verify_enrollment_delta(
            detached, delta_public_key=ca_kp.public_key
        )

        tampered = dict(d1_dec, delta_signature="AAAA" + str(d1_dec["delta_signature"])[4:])
        tampered_sig_rejected = not verify_enrollment_delta(
            tampered, delta_public_key=ca_kp.public_key
        )

        authority_results.append(
            {
                "algorithm": alg,
                "bundle_scaling": bundle_scaling,
                "delta_one_levis_fragments": len(d1_frags),
                "delta_one_wire_bytes": sum(len(f) for f in d1_frags),
                "delta_two_levis_fragments": len(d2_frags),
                "delta_two_wire_bytes": sum(len(f) for f in d2_frags),
                "ordered_lineage_ok": True,
                "swapped_order_rejected": swapped_rejected,
                "detached_lineage_rejected": detached_rejected,
                "tampered_signature_rejected": tampered_sig_rejected,
                "contains_secret_material": False,
            }
        )
    return {"mtu_bytes": mtu, "authorities": authority_results}


def run_live_levis_tcp_benchmarks(
    *,
    chain_length: int = 20,
    iterations: int = 100,
    warmup: int = 20,
    live_sign_iterations: int = 30,
    mtu: int = 1200,
) -> dict[str, Any]:
    """Experiment 4: Interleaved localhost Levis TCP Request -> Fragmented Response -> Verify -> Ack."""
    samples = _make_samples(chain_length)
    configs = [
        ("hmac-sha256", 1, HOP_SECURITY_NONE),
        ("ed25519", 1, HOP_SECURITY_NONE),
        ("ed25519", 10, HOP_SECURITY_NONE),
        ("ed25519", 10, HOP_SECURITY_AEAD),
        ("ml-dsa-44", 1, HOP_SECURITY_NONE),
        ("ml-dsa-44", 10, HOP_SECURITY_NONE),
        ("ed25519+ml-dsa-44", 1, HOP_SECURITY_NONE),
        ("ed25519+ml-dsa-44", 10, HOP_SECURITY_NONE),
        ("ml-dsa-44", 10, HOP_SECURITY_HMAC_JSON),
        ("ml-dsa-44", 10, HOP_SECURITY_AEAD),
        ("ed25519+ml-dsa-44", 10, HOP_SECURITY_HMAC_JSON),
        ("ed25519+ml-dsa-44", 10, HOP_SECURITY_AEAD),
    ]

    # Spin up 3 persistent servers (none, hmac-json, aead) so all 12 configs interleave cleanly
    servers: dict[str, LevisIntegrityServer] = {}
    chan_secrets: dict[str, str | None] = {
        HOP_SECURITY_NONE: None,
        HOP_SECURITY_HMAC_JSON: "levis-hop-channel-secret-2026",
        HOP_SECURITY_AEAD: "levis-hop-channel-secret-2026",
    }
    prepared: list[dict[str, Any]] = []
    for idx, (alg, k, hop_mode) in enumerate(configs):
        kp = generate_keypair(alg)
        dev_id = f"sensor-{idx:02d}"
        enrollment = enroll_device(
            dev_id,
            key_id=f"live-{alg}-k{k}",
            signing_key=kp.private_key if not is_asymmetric_algorithm(alg) else None,
            public_key=kp.public_key if is_asymmetric_algorithm(alg) else None,
            algorithm=alg,
            trust_anchor="pqc-ca-2026",
        )
        chain = build_checkpointed_chain(
            dev_id,
            samples,
            checkpoint_interval=k,
            key_id=enrollment.key_id,
            signing_key=kp.private_key if not is_asymmetric_algorithm(alg) else None,
            private_key=kp.private_key if is_asymmetric_algorithm(alg) else None,
            signature_alg=alg,
        )
        prepared.append(
            {
                "idx": idx,
                "alg": alg,
                "k": k,
                "hop_mode": hop_mode,
                "kp": kp,
                "dev_id": dev_id,
                "enrollment": enrollment,
                "registry": {dev_id: enrollment},
                "chain": chain,
                "rtts_ms": [],
                "ver_ms": [],
                "frag_count": 0,
                "wire_bytes": 0,
                "max_wire_frame_bytes": 0,
            }
        )

    try:
        for mode, secret in chan_secrets.items():
            srv = LevisIntegrityServer(mtu=mtu, channel_secret=secret, hop_security=mode)
            srv.start()
            servers[mode] = srv
        for item in prepared:
            servers[item["hop_mode"]].register_chain(
                item["dev_id"],
                item["chain"],
                batch_id="live",
                checkpoint_interval=item["k"],
                signature_alg=item["alg"],
            )

        # Warmup all configs in randomized order
        rng = random.Random(20261219)
        for w in range(warmup):
            order = list(range(len(prepared)))
            rng.shuffle(order)
            for ci in order:
                item = prepared[ci]
                srv = servers[item["hop_mode"]]
                res, rep = fetch_and_verify_over_levis(
                    srv.host,
                    srv.port,
                    device_id=item["dev_id"],
                    batch_id="live",
                    device_registry=item["registry"],
                    trusted_anchors={"pqc-ca-2026"},
                    max_checkpoint_interval=item["k"],
                    allowed_algorithms={item["alg"]},
                    channel_secret=chan_secrets[item["hop_mode"]],
                    hop_security=item["hop_mode"],
                    seq=w + 1,
                )
                assert res.ok and rep.ok and res.flow_status == "completed" and res.ack_sent

        # Measured interleaved rounds
        for it in range(iterations):
            order = list(range(len(prepared)))
            rng.shuffle(order)
            for ci in order:
                item = prepared[ci]
                srv = servers[item["hop_mode"]]
                res, rep = fetch_and_verify_over_levis(
                    srv.host,
                    srv.port,
                    device_id=item["dev_id"],
                    batch_id="live",
                    device_registry=item["registry"],
                    trusted_anchors={"pqc-ca-2026"},
                    max_checkpoint_interval=item["k"],
                    allowed_algorithms={item["alg"]},
                    channel_secret=chan_secrets[item["hop_mode"]],
                    hop_security=item["hop_mode"],
                    seq=warmup + it + 1,
                )
                assert res.ok and rep.ok and res.flow_status == "completed"
                if item["hop_mode"] in (HOP_SECURITY_NONE, HOP_SECURITY_AEAD):
                    assert res.max_wire_frame_bytes <= mtu, (
                        f"MTU violated for {item['alg']} {item['hop_mode']}: {res.max_wire_frame_bytes}"
                    )
                item["rtts_ms"].append(res.rtt_ms)
                item["ver_ms"].append(res.verify_ms)
                item["frag_count"] = res.fragment_count
                item["wire_bytes"] = res.wire_bytes
                item["max_wire_frame_bytes"] = res.max_wire_frame_bytes

        # Interleaved live sign + register + fetch + verify end-to-end latency for AEAD K=10 profiles
        live_cis = [3, 9, 11]  # ed25519 K=10 AEAD, ml-dsa-44 K=10 AEAD, hybrid K=10 AEAD
        e2e_by_ci: dict[int, list[float]] = {ci: [] for ci in live_cis}
        sign_by_ci: dict[int, list[float]] = {ci: [] for ci in live_cis}
        for round_idx in range(-5, live_sign_iterations):
            order = list(live_cis)
            rng.shuffle(order)
            for ci in order:
                item = prepared[ci]
                srv = servers[item["hop_mode"]]
                t0 = time.perf_counter_ns()
                fresh_chain = build_checkpointed_chain(
                    item["dev_id"],
                    samples,
                    checkpoint_interval=item["k"],
                    key_id=item["enrollment"].key_id,
                    private_key=item["kp"].private_key,
                    signature_alg=item["alg"],
                    batch_id=f"fresh-{round_idx}",
                )
                t_signed = time.perf_counter_ns()
                srv.register_chain(
                    item["dev_id"],
                    fresh_chain,
                    batch_id=f"fresh-{round_idx}",
                    checkpoint_interval=item["k"],
                    signature_alg=item["alg"],
                )
                res, rep = fetch_and_verify_over_levis(
                    srv.host,
                    srv.port,
                    device_id=item["dev_id"],
                    batch_id=f"fresh-{round_idx}",
                    device_registry=item["registry"],
                    trusted_anchors={"pqc-ca-2026"},
                    max_checkpoint_interval=item["k"],
                    allowed_algorithms={item["alg"]},
                    channel_secret=chan_secrets[item["hop_mode"]],
                    hop_security=item["hop_mode"],
                    seq=max(1, round_idx + 10),
                )
                t1 = time.perf_counter_ns()
                assert res.ok and rep.ok
                if round_idx >= 0:
                    sign_by_ci[ci].append((t_signed - t0) / 1_000_000.0)
                    e2e_by_ci[ci].append((t1 - t0) / 1_000_000.0)
        live_sign_rows: list[dict[str, Any]] = []
        for ci in live_cis:
            item = prepared[ci]
            live_sign_rows.append(
                {
                    "algorithm": item["alg"],
                    "checkpoint_interval_k": item["k"],
                    "hop_security": item["hop_mode"],
                    "iterations": live_sign_iterations,
                    "producer_sign_chain": _stats_ms(sign_by_ci[ci]),
                    "end_to_end_sign_send_verify": _stats_ms(e2e_by_ci[ci]),
                }
            )
    finally:
        for srv in servers.values():
            srv.stop()

    cached_rows: list[dict[str, Any]] = []
    for item in prepared:
        rtt_stats = _stats_ms(item["rtts_ms"])
        ver_stats = _stats_ms(item["ver_ms"])
        cached_rows.append(
            {
                "algorithm": item["alg"],
                "chain_length": chain_length,
                "checkpoint_interval_k": item["k"],
                "hop_security": item["hop_mode"],
                "authenticated_channel": item["hop_mode"] != HOP_SECURITY_NONE,
                "iterations": iterations,
                "warmup_iterations": warmup,
                "response_fragments": item["frag_count"],
                "max_wire_frame_bytes": item["max_wire_frame_bytes"],
                "total_exchange_wire_bytes": item["wire_bytes"],
                "mean_rtt_ms": rtt_stats["mean_ms"],
                "stdev_rtt_ms": rtt_stats["stdev_ms"],
                "p50_rtt_ms": rtt_stats["p50_ms"],
                "p95_rtt_ms": rtt_stats["p95_ms"],
                "mean_verify_ms": ver_stats["mean_ms"],
                "stdev_verify_ms": ver_stats["stdev_ms"],
                "flow_completed_rate_pct": 100.0,
            }
        )
    return {
        "interleaved": True,
        "tcp_nodelay": True,
        "mtu_bytes": mtu,
        "cached_fetch_rows": cached_rows,
        "live_sign_send_verify_rows": live_sign_rows,
    }


def run_pool_gateway_eval() -> list[dict[str, Any]]:
    """Experiment 4B: Real-socket multi-item Zipf PoolGateway caching + naive & adaptive PQC poisoning."""
    out: list[dict[str, Any]] = []
    for alg in (ALGORITHM_ML_DSA_44, ALGORITHM_HYBRID_ED25519_ML_DSA_44):
        kp = generate_keypair(alg)
        enrollment = enroll_device(
            "sensor-gw-01",
            key_id=f"gw-{alg}-v1",
            public_key=kp.public_key,
            algorithm=alg,
            trust_anchor="pqc-ca-2026",
        )
        chains_by_batch = {}
        for b_idx in range(32):
            samples = _make_samples(
                20, start=f"2026-12-19T08:{b_idx:02d}:00Z", step_seconds=2
            )
            chains_by_batch[f"batch-{b_idx:02d}"] = build_checkpointed_chain(
                "sensor-gw-01",
                samples,
                checkpoint_interval=10,
                key_id=enrollment.key_id,
                private_key=kp.private_key,
                signature_alg=alg,
            )
        out.append(
            evaluate_pool_gateway_zipf_and_poisoning(
                device_id="sensor-gw-01",
                chains_by_batch=chains_by_batch,
                device_registry={"sensor-gw-01": enrollment},
                trusted_anchors={"pqc-ca-2026"},
                checkpoint_interval=10,
                signature_alg=alg,
                cs_capacities=(0, 8, 16, 32),
                queries=200,
                zipf_alpha=1.0,
            )
        )
    return out


def run_adversarial_policy_matrix() -> list[dict[str, Any]]:
    """Experiment 5: 16-scenario adversarial integrity + PQC + checkpointing + security-hardening matrix."""
    ml_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    ed_kp = generate_keypair(ALGORITHM_ED25519)
    evil_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    ml_enroll = enroll_device(
        "sensor-pqc",
        key_id="s-pqc-v1",
        public_key=ml_kp.public_key,
        algorithm=ALGORITHM_ML_DSA_44,
        trust_anchor="pqc-ca-2026",
        not_before="2026-12-19T07:00:00Z",
        not_after="2026-12-19T09:00:00Z",
    )
    ed_enroll = enroll_device(
        "sensor-ed",
        key_id="s-ed-v1",
        public_key=ed_kp.public_key,
        algorithm=ALGORITHM_ED25519,
        trust_anchor="pqc-ca-2026",
    )
    evil_enroll = enroll_device(
        "sensor-evil",
        key_id="s-evil-v1",
        public_key=evil_kp.public_key,
        algorithm=ALGORITHM_ML_DSA_44,
        trust_anchor="pqc-ca-2026",
    )
    revoked_enroll = enroll_device(
        "sensor-revoked",
        key_id="s-rev-v1",
        public_key=ml_kp.public_key,
        algorithm=ALGORITHM_ML_DSA_44,
        trust_anchor="pqc-ca-2026",
        status="revoked",
    )
    untrusted_enroll = enroll_device(
        "sensor-rogue",
        key_id="s-rogue-v1",
        public_key=ml_kp.public_key,
        algorithm=ALGORITHM_ML_DSA_44,
        trust_anchor="rogue-ca-2026",
    )
    reg = {
        "sensor-pqc": ml_enroll,
        "sensor-ed": ed_enroll,
        "sensor-evil": evil_enroll,
        "sensor-revoked": revoked_enroll,
        "sensor-rogue": untrusted_enroll,
    }
    samples10 = _make_samples(10, start="2026-12-19T08:00:00Z", step_seconds=5)
    base_chain = build_checkpointed_chain(
        "sensor-pqc",
        samples10,
        checkpoint_interval=5,
        key_id="s-pqc-v1",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )

    scenarios: list[tuple[str, str, Any]] = []

    # 1. Valid K=5 ML-DSA-44 checkpointed chain
    scenarios.append(
        (
            "valid_ml_dsa_44_k5_chain",
            "ok",
            verify_chain_report(
                base_chain,
                require_signatures=True,
                device_registry=reg,
                require_registered_devices=True,
                trusted_anchors={"pqc-ca-2026"},
                require_monotonic_timestamps=True,
                reference_time="2026-12-19T08:01:00Z",
                max_record_age_seconds=120,
                max_future_skew_seconds=5,
                max_checkpoint_interval=5,
                allowed_algorithms={ALGORITHM_ML_DSA_44},
                expected_device_id="sensor-pqc",
            ),
        )
    )

    # 2. Tampered unsigned intermediate record inside K=5 chain
    tampered_mid = build_checkpointed_chain(
        "sensor-pqc",
        samples10,
        checkpoint_interval=5,
        key_id="s-pqc-v1",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    tampered_mid[2].payload["temperature_c"] = 999.9
    scenarios.append(
        (
            "tampered_unsigned_intermediate_record",
            "record_hash_mismatch",
            verify_chain_report(
                tampered_mid,
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=5,
                allowed_algorithms={ALGORITHM_ML_DSA_44},
            ),
        )
    )

    # 3. Forged intermediate record + recomputed hash breaks linkage
    forged_mid = build_checkpointed_chain(
        "sensor-pqc",
        samples10,
        checkpoint_interval=5,
        key_id="s-pqc-v1",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    forged_mid[2].payload["temperature_c"] = 999.9
    forged_mid[2].finalize()
    scenarios.append(
        (
            "rehashed_intermediate_breaks_linkage",
            "broken_linkage",
            verify_chain_report(
                forged_mid,
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=5,
                allowed_algorithms={ALGORITHM_ML_DSA_44},
            ),
        )
    )

    # 4. Attacker recomputes entire chain hashes up to checkpoint 4 (breaks ML-DSA-44 sig!)
    rehashed_all = build_checkpointed_chain(
        "sensor-pqc",
        samples10,
        checkpoint_interval=5,
        key_id="s-pqc-v1",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    rehashed_all[2].payload["temperature_c"] = 999.9
    prev = rehashed_all[1].record_hash
    for idx in range(2, 5):
        rehashed_all[idx].prev_record_hash = prev
        rehashed_all[idx].finalize()
        prev = rehashed_all[idx].record_hash
    scenarios.append(
        (
            "rehashed_subchain_caught_at_ml_dsa_checkpoint",
            "signature_mismatch",
            verify_chain_report(
                rehashed_all,
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=5,
                allowed_algorithms={ALGORITHM_ML_DSA_44},
            ),
        )
    )

    # 5. Checkpoint gap exceeded
    wide_chain = build_checkpointed_chain(
        "sensor-pqc",
        samples10,
        checkpoint_interval=10,
        key_id="s-pqc-v1",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    scenarios.append(
        (
            "checkpoint_gap_exceeded",
            "checkpoint_gap_exceeded",
            verify_chain_report(
                wide_chain,
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=5,
                allowed_algorithms={ALGORITHM_ML_DSA_44},
            ),
        )
    )

    # 6. Unanchored chain tail truncation
    scenarios.append(
        (
            "unanchored_chain_tail_truncation",
            "unanchored_chain_tail",
            verify_chain_report(
                base_chain[:8],
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=5,
                allowed_algorithms={ALGORITHM_ML_DSA_44},
            ),
        )
    )

    # 7. Algorithm downgrade attack (Ed25519 rejected under PQC-only policy)
    ed_chain = build_checkpointed_chain(
        "sensor-ed",
        samples10[:3],
        checkpoint_interval=3,
        key_id="s-ed-v1",
        private_key=ed_kp.private_key,
        signature_alg=ALGORITHM_ED25519,
    )
    scenarios.append(
        (
            "algorithm_downgrade_ed25519_rejected_by_pqc_policy",
            "disallowed_signature_algorithm",
            verify_chain_report(
                ed_chain,
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=3,
                allowed_algorithms={ALGORITHM_ML_DSA_44, ALGORITHM_HYBRID_ED25519_ML_DSA_44},
            ),
        )
    )

    # 8. Revoked device rejected
    rev_chain = build_checkpointed_chain(
        "sensor-revoked",
        samples10[:2],
        checkpoint_interval=2,
        key_id="s-rev-v1",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    scenarios.append(
        (
            "revoked_device_rejected",
            "inactive_device",
            verify_chain_report(
                rev_chain,
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=2,
            ),
        )
    )

    # 9. Untrusted anchor rejected
    rogue_chain = build_checkpointed_chain(
        "sensor-rogue",
        samples10[:2],
        checkpoint_interval=2,
        key_id="s-rogue-v1",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    scenarios.append(
        (
            "untrusted_anchor_rejected",
            "untrusted_anchor",
            verify_chain_report(
                rogue_chain,
                require_signatures=True,
                device_registry=reg,
                trusted_anchors={"pqc-ca-2026"},
                max_checkpoint_interval=2,
            ),
        )
    )

    # 10. Stale telemetry rejected
    scenarios.append(
        (
            "stale_telemetry_rejected",
            "stale_timestamp",
            verify_chain_report(
                base_chain,
                require_signatures=True,
                device_registry=reg,
                reference_time="2026-12-19T08:30:00Z",
                max_record_age_seconds=60,
                max_checkpoint_interval=5,
            ),
        )
    )

    # 11. Enrollment window expired
    late_samples = _make_samples(2, start="2026-12-19T09:05:00Z", step_seconds=5)
    expired_chain = build_checkpointed_chain(
        "sensor-pqc",
        late_samples,
        checkpoint_interval=2,
        key_id="s-pqc-v1",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    scenarios.append(
        (
            "enrollment_window_expired_rejected",
            "device_enrollment_expired",
            verify_chain_report(
                expired_chain,
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=2,
            ),
        )
    )

    # 12. Key-ID mismatch rejected
    wrong_kid_chain = build_checkpointed_chain(
        "sensor-pqc",
        samples10[:2],
        checkpoint_interval=2,
        key_id="s-pqc-v999",
        private_key=ml_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    scenarios.append(
        (
            "key_id_mismatch_rejected",
            "key_id_mismatch",
            verify_chain_report(
                wrong_kid_chain,
                require_signatures=True,
                device_registry=reg,
                max_checkpoint_interval=2,
            ),
        )
    )

    # 13. Key confusion attack (signing record with HMAC-SHA256 using enrolled public_key)
    forged_hmac = build_record(
        "sensor-pqc",
        "2026-12-19T08:00:00Z",
        {"temperature_c": 88.8},
        key_id="s-pqc-v1",
        signing_key=ml_kp.public_key,
        signature_alg=ALGORITHM_HMAC_SHA256,
    )
    scenarios.append(
        (
            "key_confusion_public_key_as_hmac_rejected",
            "signature_algorithm_mismatch",
            verify_chain_report(
                [forged_hmac],
                require_signatures=True,
                device_registry=reg,
                trusted_anchors={"pqc-ca-2026"},
            ),
        )
    )

    # 14. Cross-device checkpoint attribution hijacking
    spoof_r0 = build_record(
        "sensor-pqc",
        "2026-12-19T08:00:00Z",
        {"temperature_c": 120.0},
        key_id="s-pqc-v1",
    )
    evil_r1 = build_record(
        "sensor-evil",
        "2026-12-19T08:00:05Z",
        {"temperature_c": 22.0},
        prev_record_hash=spoof_r0.record_hash,
        key_id="s-evil-v1",
        private_key=evil_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    scenarios.append(
        (
            "cross_device_checkpoint_hijacking_rejected",
            "cross_device_checkpoint_attribution",
            verify_chain_report(
                [spoof_r0, evil_r1],
                require_signatures=True,
                device_registry=reg,
                trusted_anchors={"pqc-ca-2026"},
                max_checkpoint_interval=5,
                allowed_algorithms={ALGORITHM_ML_DSA_44},
            ),
        )
    )

    # 15. Empty chain rejected by default
    scenarios.append(
        (
            "empty_chain_rejected",
            "empty_chain",
            verify_chain_report(
                [],
                require_signatures=True,
                device_registry=reg,
                trusted_anchors={"pqc-ca-2026"},
            ),
        )
    )

    # 16. Wrong device_id substitution rejected
    scenarios.append(
        (
            "wrong_device_id_substitution_rejected",
            "unexpected_device_id",
            verify_chain_report(
                base_chain,
                require_signatures=True,
                device_registry=reg,
                trusted_anchors={"pqc-ca-2026"},
                max_checkpoint_interval=5,
                expected_device_id="sensor-ed",
            ),
        )
    )

    out: list[dict[str, Any]] = []
    for name, expected, report in scenarios:
        observed = "ok" if report.ok else report.issues[0].code
        assert observed == expected, f"scenario {name}: expected {expected}, got {observed}"
        out.append(
            {
                "scenario": name,
                "expected": expected,
                "observed": observed,
                "passed": observed == expected,
                "verified_records": report.verified_records,
            }
        )
    return out


def run_full_pqc_evaluation(
    *,
    primitive_iterations: int = 300,
    live_iterations: int = 100,
    amortization_reps: int = 30,
) -> dict[str, Any]:
    return {
        "schema": "iot-pqc-levis-evaluation/v2",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "openssl_version": openssl_version_string(),
        "experiment_1_primitives": run_primitive_microbenchmarks(
            iterations=primitive_iterations
        ),
        "experiment_2_fragmentation_and_amortization": run_fragmentation_and_amortization_sweep(
            repetitions=amortization_reps
        ),
        "experiment_3_pqc_enrollment_and_lineage": run_pqc_enrollment_and_lineage_eval(),
        "experiment_4_live_levis_tcp": run_live_levis_tcp_benchmarks(
            iterations=live_iterations
        ),
        "experiment_4b_pool_gateway_cs_and_poisoning": run_pool_gateway_eval(),
        "experiment_5_adversarial_policy_matrix": run_adversarial_policy_matrix(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run reproducible PQC + Levis IoT data integrity evaluation suite."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("results/pqc-levis-evaluation.json"),
        help="Destination JSON path for evaluation artifact.",
    )
    parser.add_argument("--primitive-iterations", type=int, default=300)
    parser.add_argument("--live-iterations", type=int, default=100)
    parser.add_argument("--amortization-reps", type=int, default=30)
    args = parser.parse_args(argv)

    payload = run_full_pqc_evaluation(
        primitive_iterations=args.primitive_iterations,
        live_iterations=args.live_iterations,
        amortization_reps=args.amortization_reps,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote PQC + Levis evaluation artifact to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
