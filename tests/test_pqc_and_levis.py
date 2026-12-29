from __future__ import annotations

import json

import pytest

from iot_data_integrity_protocol import (
    ALGORITHM_ED25519,
    ALGORITHM_HMAC_SHA256,
    ALGORITHM_HYBRID_ED25519_ML_DSA_44,
    ALGORITHM_ML_DSA_44,
    ALGORITHM_SLH_DSA_SHA2_128S,
    LevisIntegrityServer,
    analyze_levis_fragmentation,
    apply_enrollment_delta_chain,
    build_checkpointed_chain,
    build_record,
    enroll_device,
    enrollment_delta_hash,
    export_enrollment_bundle,
    export_enrollment_delta,
    fetch_and_verify_over_levis,
    generate_keypair,
    load_enrollment_bundle,
    pack_enrollment_bundle_response,
    pack_telemetry_chain_response,
    raw_signature_size,
    sign_bytes,
    unpack_enrollment_bundle_fragments,
    unpack_telemetry_chain_fragments,
    verify_bytes,
    verify_chain_report,
    verify_enrollment_bundle,
)


@pytest.mark.parametrize(
    "alg",
    [
        ALGORITHM_HMAC_SHA256,
        ALGORITHM_ED25519,
        ALGORITHM_ML_DSA_44,
        ALGORITHM_HYBRID_ED25519_ML_DSA_44,
        ALGORITHM_SLH_DSA_SHA2_128S,
    ],
)
def test_crypto_agile_round_trip_and_tamper_rejection(alg: str) -> None:
    kp = generate_keypair(alg)
    msg = b"canonical-iot-telemetry-record"
    sig = sign_bytes(alg, kp.private_key, msg)
    assert verify_bytes(alg, kp.public_key, msg, sig) is True
    assert verify_bytes(alg, kp.public_key, msg + b"!", sig) is False
    other = generate_keypair(alg)
    assert verify_bytes(alg, other.public_key, msg, sig) is False
    assert raw_signature_size(alg) > 0


def test_hybrid_signature_rejects_partial_forgery() -> None:
    kp = generate_keypair(ALGORITHM_HYBRID_ED25519_ML_DSA_44)
    msg = b"hybrid-record"
    sig_str = sign_bytes(ALGORITHM_HYBRID_ED25519_ML_DSA_44, kp.private_key, msg)
    sig_obj = json.loads(sig_str)

    # Corrupt only the ML-DSA-44 half
    bad_ml = dict(sig_obj)
    bad_ml["ml-dsa-44"] = "AAAA" + bad_ml["ml-dsa-44"][4:]
    assert (
        verify_bytes(
            ALGORITHM_HYBRID_ED25519_ML_DSA_44,
            kp.public_key,
            msg,
            json.dumps(bad_ml, sort_keys=True, separators=(",", ":")),
        )
        is False
    )

    # Corrupt only the Ed25519 half
    bad_ed = dict(sig_obj)
    bad_ed["ed25519"] = "AAAA" + bad_ed["ed25519"][4:]
    assert (
        verify_bytes(
            ALGORITHM_HYBRID_ED25519_ML_DSA_44,
            kp.public_key,
            msg,
            json.dumps(bad_ed, sort_keys=True, separators=(",", ":")),
        )
        is False
    )


def test_amortized_ml_dsa_44_checkpointing_and_tamper_detection() -> None:
    kp = generate_keypair(ALGORITHM_ML_DSA_44)
    reg = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="s1-mldsa-v1",
            public_key=kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        )
    }
    samples = [
        (f"2026-12-19T08:00:{i * 5:02d}Z", {"temp": 20.0 + i * 0.1}) for i in range(10)
    ]
    chain = build_checkpointed_chain(
        "sensor-01",
        samples,
        checkpoint_interval=5,
        key_id="s1-mldsa-v1",
        private_key=kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    # Only records index 4 and 9 should be signed
    signed_indices = [i for i, r in enumerate(chain) if r.signature is not None]
    assert signed_indices == [4, 9]

    ok_report = verify_chain_report(
        chain,
        require_signatures=True,
        device_registry=reg,
        require_registered_devices=True,
        trusted_anchors={"pqc-ca-2026"},
        require_monotonic_timestamps=True,
        max_checkpoint_interval=5,
        allowed_algorithms={ALGORITHM_ML_DSA_44},
    )
    assert ok_report.ok is True
    assert ok_report.verified_records == 10

    # Stricter policy K=3 rejects K=5 chain
    gap_report = verify_chain_report(
        chain,
        require_signatures=True,
        device_registry=reg,
        max_checkpoint_interval=3,
    )
    assert gap_report.ok is False
    assert gap_report.issues[0].code == "checkpoint_gap_exceeded"

    # Truncating final signed tip fails with unanchored_chain_tail
    tail_report = verify_chain_report(
        chain[:8],
        require_signatures=True,
        device_registry=reg,
        max_checkpoint_interval=5,
    )
    assert tail_report.ok is False
    assert tail_report.issues[0].code == "unanchored_chain_tail"


def test_pqc_policy_blocks_ed25519_downgrade_attack() -> None:
    ed_kp = generate_keypair(ALGORITHM_ED25519)
    reg = {
        "sensor-legacy": enroll_device(
            "sensor-legacy",
            key_id="s-ed-v1",
            public_key=ed_kp.public_key,
            algorithm=ALGORITHM_ED25519,
            trust_anchor="pqc-ca-2026",
        )
    }
    rec = build_record(
        "sensor-legacy",
        "2026-12-19T08:00:00Z",
        {"temp": 24.0},
        key_id="s-ed-v1",
        private_key=ed_kp.private_key,
        signature_alg=ALGORITHM_ED25519,
    )
    report = verify_chain_report(
        [rec],
        require_signatures=True,
        device_registry=reg,
        allowed_algorithms={ALGORITHM_ML_DSA_44, ALGORITHM_HYBRID_ED25519_ML_DSA_44},
    )
    assert report.ok is False
    assert report.issues[0].code == "disallowed_signature_algorithm"


def test_public_key_pqc_enrollment_bundle_and_delta_lineage_have_no_secrets() -> None:
    ca_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    dev1_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    dev2_kp = generate_keypair(ALGORITHM_ML_DSA_44)

    reg0 = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="s1-v1",
            public_key=dev1_kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        )
    }
    bundle = export_enrollment_bundle(
        reg0,
        bundle_private_key=ca_kp.private_key,
        bundle_key_id="ca-mldsa-2026",
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    assert bundle["schema"] == "iot-enrollment-bundle/v2"
    assert bundle["contains_secret_material"] is False
    assert "signing_key" not in json.dumps(bundle)
    assert verify_enrollment_bundle(bundle, bundle_public_key=ca_kp.public_key) is True

    # Round-trip bundle over Levis wire fragmentation
    _, bundle_frags = pack_enrollment_bundle_response(bundle, mtu=1200)
    assert len(bundle_frags) >= 4  # ML-DSA-44 bundle triggers Levis fragmentation!
    _, unpacked_bundle = unpack_enrollment_bundle_fragments(bundle_frags)
    reloaded = load_enrollment_bundle(
        unpacked_bundle, bundle_public_key=ca_kp.public_key
    )
    assert reloaded["sensor-01"].public_key == dev1_kp.public_key

    # Ordered two-delta lineage (add sensor-02, then revoke sensor-01)
    reg1 = dict(reg0)
    reg1["sensor-02"] = enroll_device(
        "sensor-02",
        key_id="s2-v1",
        public_key=dev2_kp.public_key,
        algorithm=ALGORITHM_ML_DSA_44,
        trust_anchor="pqc-ca-2026",
    )
    d1 = export_enrollment_delta(
        reg0,
        reg1,
        delta_private_key=ca_kp.private_key,
        delta_key_id="ca-mldsa-2026",
        signature_alg=ALGORITHM_ML_DSA_44,
        sequence_number=1,
    )
    reg2 = dict(reg1)
    reg2["sensor-01"] = enroll_device(
        "sensor-01",
        key_id="s1-v1",
        public_key=dev1_kp.public_key,
        algorithm=ALGORITHM_ML_DSA_44,
        trust_anchor="pqc-ca-2026",
        status="revoked",
    )
    d2 = export_enrollment_delta(
        reg1,
        reg2,
        delta_private_key=ca_kp.private_key,
        delta_key_id="ca-mldsa-2026",
        signature_alg=ALGORITHM_ML_DSA_44,
        sequence_number=2,
        previous_delta_hash=enrollment_delta_hash(d1),
    )
    final_reg = apply_enrollment_delta_chain(
        reloaded, [d1, d2], delta_public_key=ca_kp.public_key
    )
    assert final_reg["sensor-01"].status == "revoked"
    assert final_reg["sensor-02"].status == "active"


def test_levis_fragmentation_and_live_tcp_pqc_exchange() -> None:
    kp = generate_keypair(ALGORITHM_HYBRID_ED25519_ML_DSA_44)
    reg = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="s1-hybrid-v1",
            public_key=kp.public_key,
            algorithm=ALGORITHM_HYBRID_ED25519_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        )
    }
    samples = [
        (f"2026-12-19T08:00:{i * 5:02d}Z", {"temp": 23.0 + i * 0.2}) for i in range(10)
    ]
    chain = build_checkpointed_chain(
        "sensor-01",
        samples,
        checkpoint_interval=5,
        key_id="s1-hybrid-v1",
        private_key=kp.private_key,
        signature_alg=ALGORITHM_HYBRID_ED25519_ML_DSA_44,
    )
    _, frags = pack_telemetry_chain_response(
        "sensor-01",
        chain,
        checkpoint_interval=5,
        signature_alg=ALGORITHM_HYBRID_ED25519_ML_DSA_44,
        mtu=1200,
    )
    stats = analyze_levis_fragmentation(frags, record_count=10, mtu=1200)
    assert stats["fragment_count"] > 1
    _, unpacked_records, _ = unpack_telemetry_chain_fragments(frags)
    assert len(unpacked_records) == 10

    with LevisIntegrityServer(
        mtu=1200, channel_secret="hop-secret-2026"
    ) as server:
        server.register_chain(
            "sensor-01",
            chain,
            batch_id="batch-1",
            checkpoint_interval=5,
            signature_alg=ALGORITHM_HYBRID_ED25519_ML_DSA_44,
        )
        res, report = fetch_and_verify_over_levis(
            server.host,
            server.port,
            device_id="sensor-01",
            batch_id="batch-1",
            device_registry=reg,
            trusted_anchors={"pqc-ca-2026"},
            max_checkpoint_interval=5,
            allowed_algorithms={ALGORITHM_HYBRID_ED25519_ML_DSA_44},
            channel_secret="hop-secret-2026",
        )
        assert res.ok is True
        assert report.ok is True
        assert res.flow_status == "completed"
        assert res.ack_sent is True
        assert res.authenticated_channel is True
        assert res.verified_records == 10


def test_levis_binary_secure_channel_aead_and_pool_gateway_poisoning() -> None:
    from iot_data_integrity_protocol import (
        HOP_SECURITY_AEAD,
        evaluate_pool_gateway_cs_and_poisoning,
    )

    kp = generate_keypair(ALGORITHM_ML_DSA_44)
    reg = {
        "sensor-aead": enroll_device(
            "sensor-aead",
            key_id="s-aead-v1",
            public_key=kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        )
    }
    samples = [
        (f"2026-12-19T08:00:{i * 5:02d}Z", {"temperature_c": 22.5 + i * 0.1})
        for i in range(10)
    ]
    chain = build_checkpointed_chain(
        "sensor-aead",
        samples,
        checkpoint_interval=5,
        key_id="s-aead-v1",
        private_key=kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )

    with LevisIntegrityServer(
        mtu=1200,
        channel_secret="aead-hop-secret-2026",
        hop_security=HOP_SECURITY_AEAD,
    ) as server:
        server.register_chain(
            "sensor-aead",
            chain,
            batch_id="aead-1",
            checkpoint_interval=5,
            signature_alg=ALGORITHM_ML_DSA_44,
        )
        res, report = fetch_and_verify_over_levis(
            server.host,
            server.port,
            device_id="sensor-aead",
            batch_id="aead-1",
            device_registry=reg,
            trusted_anchors={"pqc-ca-2026"},
            max_checkpoint_interval=5,
            allowed_algorithms={ALGORITHM_ML_DSA_44},
            channel_secret="aead-hop-secret-2026",
            hop_security=HOP_SECURITY_AEAD,
        )
        assert res.ok is True
        assert report.ok is True
        assert res.hop_security == HOP_SECURITY_AEAD
        assert res.flow_status == "completed"
        assert res.ack_sent is True

    gw = evaluate_pool_gateway_cs_and_poisoning(
        device_id="sensor-aead",
        batch_id="aead-1",
        records=chain,
        device_registry=reg,
        trusted_anchors={"pqc-ca-2026"},
        checkpoint_interval=5,
        signature_alg=ALGORITHM_ML_DSA_44,
        queries=10,
    )
    assert gw["upstream_fetches"] == 1
    assert gw["legit_hit_ratio_pct"] == 90.0
    assert gw["poisoning_attack"]["layer1_binary_aead_accepted"] is True
    assert gw["poisoning_attack"]["layer2_integrity_ok"] is False
    assert gw["poisoning_attack"]["layer2_issue_code"] == "record_hash_mismatch"
    assert gw["adaptive_rehashed_poisoning_attack"]["layer1_binary_aead_accepted"] is True
    assert gw["adaptive_rehashed_poisoning_attack"]["layer2_integrity_ok"] is False
    assert (
        gw["adaptive_rehashed_poisoning_attack"]["layer2_issue_code"]
        == "signature_mismatch"
    )
    assert res.max_wire_frame_bytes <= 1200


def test_critical_1_key_confusion_rs256_to_hs256_blocked() -> None:
    """CRITICAL-1: Forging records, bundles, or deltas using public_key as HMAC key must fail."""
    from iot_data_integrity_protocol import verify_enrollment_delta

    ca_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    dev_kp = generate_keypair(ALGORITHM_ED25519)
    reg = {
        "sensor-01": enroll_device(
            "sensor-01",
            key_id="s1-ed25519",
            public_key=dev_kp.public_key,
            algorithm=ALGORITHM_ED25519,
            trust_anchor="pqc-ca-2026",
        )
    }
    # 1. Forged IntegrityRecord signed with HMAC-SHA256 using the public key string as secret
    forged_rec = build_record(
        "sensor-01",
        "2026-12-19T08:00:00Z",
        {"temp": 99.9},
        key_id="s1-ed25519",
        signing_key=dev_kp.public_key,
        signature_alg=ALGORITHM_HMAC_SHA256,
    )
    assert forged_rec.verify(public_key=dev_kp.public_key, require_signature=True) is False
    rep = verify_chain_report([forged_rec], device_registry=reg, require_signatures=True)
    assert rep.ok is False

    # 2. Forged enrollment bundle v1/v2 signed with HMAC-SHA256 using CA public key as secret
    forged_bundle = export_enrollment_bundle(
        reg,
        bundle_signing_key=ca_kp.public_key,
        bundle_key_id="ca-mldsa-2026",
        signature_alg=ALGORITHM_HMAC_SHA256,
    )
    assert (
        verify_enrollment_bundle(
            forged_bundle, bundle_public_key=ca_kp.public_key
        )
        is False
    )

    # 3. Forged enrollment delta signed with HMAC-SHA256 using CA public key as secret
    forged_delta = export_enrollment_delta(
        {},
        reg,
        delta_signing_key=ca_kp.public_key,
        delta_key_id="ca-mldsa-2026",
        signature_alg=ALGORITHM_HMAC_SHA256,
        sequence_number=1,
    )
    assert (
        verify_enrollment_delta(forged_delta, delta_public_key=ca_kp.public_key)
        is False
    )


def test_critical_2_cross_device_checkpoint_hijacking_blocked() -> None:
    """CRITICAL-2: Another enrolled device cannot sign a checkpoint over victim's unsigned records."""
    victim_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    evil_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    reg = {
        "sensor-victim": enroll_device(
            "sensor-victim",
            key_id="victim-v1",
            public_key=victim_kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        ),
        "sensor-evil": enroll_device(
            "sensor-evil",
            key_id="evil-v1",
            public_key=evil_kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        ),
    }
    r0 = build_record(
        "sensor-victim",
        "2026-12-19T08:00:00Z",
        {"temp": 100.0},
        key_id="victim-v1",
    )
    r1 = build_record(
        "sensor-evil",
        "2026-12-19T08:00:05Z",
        {"temp": 22.0},
        prev_record_hash=r0.record_hash,
        key_id="evil-v1",
        private_key=evil_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    rep = verify_chain_report(
        [r0, r1],
        device_registry=reg,
        trusted_anchors={"pqc-ca-2026"},
        max_checkpoint_interval=5,
        allowed_algorithms={ALGORITHM_ML_DSA_44},
    )
    assert rep.ok is False
    codes = {i.code for i in rep.issues}
    assert "cross_device_checkpoint_attribution" in codes

    # Also verify expected_device_id rejects wrong-device chains directly
    evil_chain = build_checkpointed_chain(
        "sensor-evil",
        [("2026-12-19T08:00:00Z", {"temp": 20.0})],
        checkpoint_interval=1,
        key_id="evil-v1",
        private_key=evil_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    rep2 = verify_chain_report(
        evil_chain,
        device_registry=reg,
        trusted_anchors={"pqc-ca-2026"},
        expected_device_id="sensor-victim",
    )
    assert rep2.ok is False
    assert any(i.code == "unexpected_device_id" for i in rep2.issues)


def test_critical_3_empty_chain_rejected_by_default() -> None:
    """CRITICAL-3: Empty chains must fail closed unless allow_empty=True."""
    rep = verify_chain_report([], require_signatures=True)
    assert rep.ok is False
    assert rep.issues[0].code == "empty_chain"
    rep_ok = verify_chain_report([], require_signatures=True, allow_empty=True)
    assert rep_ok.ok is True


def test_critical_4_spki_algorithm_substitution_and_hybrid_canonicality() -> None:
    """CRITICAL-4 & MAJOR-3: Wrong-type SPKI keys and malformed hybrids must be rejected."""
    import json
    import pytest
    from iot_data_integrity_protocol import (
        ALGORITHM_ML_DSA_65,
        ALGORITHM_ML_DSA_87,
        PreloadedKeyContext,
        validate_public_key,
    )

    ed_kp = generate_keypair(ALGORITHM_ED25519)
    pq_kp = generate_keypair(ALGORITHM_ML_DSA_44)

    # Ed25519 SPKI cannot be enrolled or used as ml-dsa-44
    with pytest.raises(ValueError):
        validate_public_key(ALGORITHM_ML_DSA_44, ed_kp.public_key)
    with pytest.raises(ValueError):
        enroll_device(
            "sensor-fake",
            key_id="fake-v1",
            public_key=ed_kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        )
    msg = b"test-message"
    ed_sig = sign_bytes(ALGORITHM_ED25519, ed_kp.private_key, msg)
    assert verify_bytes(ALGORITHM_ML_DSA_44, ed_kp.public_key, msg, ed_sig) is False

    # Fake hybrid putting Ed25519 in both slots must fail
    fake_hybrid_pk = json.dumps(
        {"ed25519": ed_kp.public_key, "ml-dsa-44": ed_kp.public_key},
        sort_keys=True,
        separators=(",", ":"),
    )
    with pytest.raises(ValueError):
        validate_public_key(ALGORITHM_HYBRID_ED25519_ML_DSA_44, fake_hybrid_pk)

    # Extra key in hybrid JSON must fail
    bad_hybrid_pk = json.dumps(
        {"ed25519": ed_kp.public_key, "ml-dsa-44": pq_kp.public_key, "extra": "x"},
        sort_keys=True,
        separators=(",", ":"),
    )
    with pytest.raises(ValueError):
        validate_public_key(ALGORITHM_HYBRID_ED25519_ML_DSA_44, bad_hybrid_pk)

    # ML-DSA-65, ML-DSA-87, and PreloadedKeyContext round-trips
    for alg in (ALGORITHM_ML_DSA_44, ALGORITHM_ML_DSA_65, ALGORITHM_ML_DSA_87):
        kp = generate_keypair(alg)
        validate_public_key(alg, kp.public_key)
        with PreloadedKeyContext(
            alg, private_key=kp.private_key, public_key=kp.public_key
        ) as ctx:
            sig = ctx.sign(msg)
            assert ctx.verify(msg, sig) is True
            assert verify_bytes(alg, kp.public_key, msg, sig) is True


def test_major_security_controls_epoch_expiry_cross_batch_and_zipf() -> None:
    """MAJOR-1/4/6 & Zipf PoolGateway: rollback protection, cross-batch linking, and multi-item CS."""
    from iot_data_integrity_protocol import (
        ALGORITHM_ML_DSA_65,
        evaluate_pool_gateway_zipf_and_poisoning,
    )

    ca_kp = generate_keypair(ALGORITHM_ML_DSA_65)
    dev_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    reg = {
        "sensor-z": enroll_device(
            "sensor-z",
            key_id="sz-v1",
            public_key=dev_kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-65",
        )
    }
    bundle = export_enrollment_bundle(
        reg,
        bundle_private_key=ca_kp.private_key,
        bundle_key_id="ca-mldsa65",
        signature_alg=ALGORITHM_ML_DSA_65,
        bundle_epoch=5,
        expires_at="2026-12-31T00:00:00Z",
    )
    assert verify_enrollment_bundle(
        bundle,
        bundle_public_key=ca_kp.public_key,
        min_bundle_epoch=5,
        reference_time="2026-12-20T00:00:00Z",
    )
    # Rollback to older epoch must fail
    assert not verify_enrollment_bundle(
        bundle,
        bundle_public_key=ca_kp.public_key,
        min_bundle_epoch=6,
    )
    # Expired bundle must fail
    assert not verify_enrollment_bundle(
        bundle,
        bundle_public_key=ca_kp.public_key,
        reference_time="2027-01-02T00:00:00Z",
    )

    # Cross-batch prev_record_hash chaining
    b1 = build_checkpointed_chain(
        "sensor-z",
        [(f"2026-12-19T08:00:{i * 5:02d}Z", {"temperature_c": 20.0 + i}) for i in range(5)],
        checkpoint_interval=5,
        key_id="sz-v1",
        private_key=dev_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    b2 = build_checkpointed_chain(
        "sensor-z",
        [(f"2026-12-19T08:01:{i * 5:02d}Z", {"temperature_c": 25.0 + i}) for i in range(5)],
        checkpoint_interval=5,
        key_id="sz-v1",
        private_key=dev_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
        prev_record_hash=b1[-1].record_hash,
    )
    assert verify_chain_report(
        b2,
        device_registry=reg,
        trusted_anchors={"pqc-ca-65"},
        max_checkpoint_interval=5,
        expected_prev_record_hash=b1[-1].record_hash,
    ).ok
    rep_bad_link = verify_chain_report(
        b2,
        device_registry=reg,
        trusted_anchors={"pqc-ca-65"},
        max_checkpoint_interval=5,
        expected_prev_record_hash="0" * 64,
    )
    assert rep_bad_link.ok is False
    assert any(i.code == "broken_linkage" for i in rep_bad_link.issues)

    # Multi-item Zipf PoolGateway test (small 4-batch smoke run)
    chains_by_batch = {
        f"batch-{idx:02d}": build_checkpointed_chain(
            "sensor-z",
            [
                (f"2026-12-19T08:{idx:02d}:{i * 5:02d}Z", {"temperature_c": 21.0 + i * 0.1})
                for i in range(10)
            ],
            checkpoint_interval=5,
            key_id="sz-v1",
            private_key=dev_kp.private_key,
            signature_alg=ALGORITHM_ML_DSA_44,
        )
        for idx in range(4)
    }
    zipf_res = evaluate_pool_gateway_zipf_and_poisoning(
        device_id="sensor-z",
        chains_by_batch=chains_by_batch,
        device_registry=reg,
        trusted_anchors={"pqc-ca-65"},
        checkpoint_interval=5,
        signature_alg=ALGORITHM_ML_DSA_44,
        cs_capacities=(0, 2, 4),
        queries=24,
    )
    assert len(zipf_res["cs_capacity_sweep"]) == 3
    assert zipf_res["cs_capacity_sweep"][0]["hit_ratio_pct"] == 0.0
    assert zipf_res["cs_capacity_sweep"][-1]["hit_ratio_pct"] > 50.0
    assert zipf_res["adaptive_rehashed_poisoning_attack"]["layer2_issue_code"] == "signature_mismatch"


def test_levis_server_survives_malformed_and_invalid_aead_client() -> None:
    """Server must isolate malformed/unauthenticated frames and keep serving valid clients."""
    import socket
    import struct
    from iot_data_integrity_protocol import HOP_SECURITY_AEAD

    kp = generate_keypair(ALGORITHM_ML_DSA_44)
    reg = {
        "sensor-resilient": enroll_device(
            "sensor-resilient",
            key_id="sr-v1",
            public_key=kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        )
    }
    chain = build_checkpointed_chain(
        "sensor-resilient",
        [("2026-12-19T08:00:00Z", {"temperature_c": 22.0})],
        checkpoint_interval=1,
        key_id="sr-v1",
        private_key=kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
    )
    with LevisIntegrityServer(
        mtu=1200,
        channel_secret="aead-secret-2026",
        hop_security=HOP_SECURITY_AEAD,
    ) as server:
        server.register_chain(
            "sensor-resilient",
            chain,
            batch_id="ok-1",
            checkpoint_interval=1,
            signature_alg=ALGORITHM_ML_DSA_44,
        )
        # Send malformed AEAD frame from an attacker socket
        with socket.create_connection((server.host, server.port), timeout=2.0) as bad_sock:
            garbage = b"\x01" + b"\x00" * 90
            bad_sock.sendall(struct.pack("!II", 1, len(garbage)) + garbage)
        # Subsequent legitimate client must still succeed
        res, rep = fetch_and_verify_over_levis(
            server.host,
            server.port,
            device_id="sensor-resilient",
            batch_id="ok-1",
            device_registry=reg,
            trusted_anchors={"pqc-ca-2026"},
            max_checkpoint_interval=1,
            allowed_algorithms={ALGORITHM_ML_DSA_44},
            channel_secret="aead-secret-2026",
            hop_security=HOP_SECURITY_AEAD,
        )
        assert res.ok is True and rep.ok is True


def test_r1_m1_m4_m7_signed_batch_id_nested_injection_and_finalize_guard() -> None:
    """R1 M1/M4/M7: signed batch_id replay defense, nested bundle injection, and finalize() key guard."""
    import pytest

    ca_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    dev_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    reg = {
        "sensor-b": enroll_device(
            "sensor-b",
            key_id="sb-v1",
            public_key=dev_kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="pqc-ca-2026",
        )
    }
    # M1: Signed batch_id prevents cross-batch replay
    chain_b1 = build_checkpointed_chain(
        "sensor-b",
        [("2026-12-19T08:00:00Z", {"temp": 21.0})],
        checkpoint_interval=1,
        key_id="sb-v1",
        private_key=dev_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
        batch_id="batch-001",
    )
    assert verify_chain_report(
        chain_b1, device_registry=reg, require_signatures=True, expected_batch_id="batch-001"
    ).ok
    rep_wrong_batch = verify_chain_report(
        chain_b1, device_registry=reg, require_signatures=True, expected_batch_id="batch-002"
    )
    assert rep_wrong_batch.ok is False
    assert rep_wrong_batch.issues[0].code == "batch_id_mismatch"

    # M4: Nested extra key injection & malformed expires_at & require_signature=False epoch guard
    bundle = export_enrollment_bundle(
        reg,
        bundle_private_key=ca_kp.private_key,
        bundle_key_id="ca-v1",
        signature_alg=ALGORITHM_ML_DSA_44,
        bundle_epoch=2,
        expires_at="2026-12-31T00:00:00Z",
    )
    injected = dict(bundle)
    injected["devices"] = [dict(bundle["devices"][0], signing_key="injected-secret")]
    assert verify_enrollment_bundle(injected, bundle_public_key=ca_kp.public_key) is False

    bad_exp = dict(bundle, expires_at="not-a-timestamp")
    assert verify_enrollment_bundle(
        bad_exp, bundle_public_key=ca_kp.public_key, reference_time="2026-12-20T00:00:00Z"
    ) is False

    with pytest.raises(ValueError):
        load_enrollment_bundle(bundle, require_signature=False, min_bundle_epoch=5)

    # M7: IntegrityRecord.finalize() rejects private_key with symmetric hmac-sha256
    with pytest.raises(ValueError):
        build_record(
            "sensor-b",
            "2026-12-19T08:00:00Z",
            {"temp": 21.0},
            key_id="sb-v1",
            private_key=dev_kp.private_key,
            signature_alg=ALGORITHM_HMAC_SHA256,
        )


def test_round1_batch_completeness_and_anchor_only_verified_records() -> None:
    """Regression tests for R1-M8(b) checkpoint-boundary truncation and R1-M8(c) verified_records."""
    dev_kp = generate_keypair(ALGORITHM_ML_DSA_44)
    reg = {
        "sensor-r1": enroll_device(
            "sensor-r1",
            key_id="r1-v1",
            public_key=dev_kp.public_key,
            algorithm=ALGORITHM_ML_DSA_44,
            trust_anchor="ca-r1",
        )
    }
    samples = [
        (f"2026-12-19T09:00:{i * 2:02d}Z", {"seq": i + 1, "v": 20.0 + i * 0.5})
        for i in range(10)
    ]
    chain = build_checkpointed_chain(
        "sensor-r1",
        samples,
        checkpoint_interval=5,
        key_id="r1-v1",
        private_key=dev_kp.private_key,
        signature_alg=ALGORITHM_ML_DSA_44,
        batch_id="batch-r1-10",
        include_batch_completeness=True,
    )
    ok_rep = verify_chain_report(
        chain,
        device_registry=reg,
        require_signatures=True,
        max_checkpoint_interval=5,
        expected_batch_id="batch-r1-10",
        require_batch_completeness=True,
    )
    assert ok_rep.ok and ok_rep.verified_records == 10

    # R1-M8(b): Truncating exactly on checkpoint boundary (first 5 records, record 4 is signed!)
    # must fail closed with incomplete_batch_truncation when require_batch_completeness=True.
    boundary_truncated = chain[:5]
    trunc_rep = verify_chain_report(
        boundary_truncated,
        device_registry=reg,
        require_signatures=True,
        max_checkpoint_interval=5,
        expected_batch_id="batch-r1-10",
        require_batch_completeness=True,
    )
    assert trunc_rep.ok is False
    assert trunc_rep.issues[0].code == "incomplete_batch_truncation"
    # Record 4 had not yet completed signature verification when completeness failed, so 0 anchored
    assert trunc_rep.verified_records == 0

    # R1-M8(c): Intra-window truncation at record 7 (records 0..4 anchored by checkpoint 4;
    # records 5..7 unsigned) must report verified_records == 5, NOT 7.
    intra_truncated = chain[:8]
    intra_rep = verify_chain_report(
        intra_truncated,
        device_registry=reg,
        require_signatures=True,
        max_checkpoint_interval=5,
        expected_batch_id="batch-r1-10",
    )
    assert intra_rep.ok is False
    assert intra_rep.issues[0].code == "unanchored_chain_tail"
    assert intra_rep.verified_records == 5

    # R1-M8(c): Forged checkpoint at index 4 (before any checkpoint verified) must report 0 verified_records.
    bad_cp = list(chain)
    bad_cp[4] = type(chain[0])(**{**bad_cp[4].to_dict(), "signature": "AAAA" * 800})
    bad_rep = verify_chain_report(
        bad_cp,
        device_registry=reg,
        require_signatures=True,
        max_checkpoint_interval=5,
        expected_batch_id="batch-r1-10",
    )
    assert bad_rep.ok is False
    assert bad_rep.issues[0].code == "signature_mismatch"
    assert bad_rep.verified_records == 0
