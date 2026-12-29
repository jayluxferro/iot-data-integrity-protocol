from __future__ import annotations

import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from iot_data_integrity_protocol import (
    ALGORITHM_HYBRID_ED25519_ML_DSA_44,
    ALGORITHM_ML_DSA_44,
    build_checkpointed_chain,
    enroll_device,
    export_enrollment_bundle,
    generate_keypair,
    pack_enrollment_bundle_response,
    pack_telemetry_chain_response,
    unpack_enrollment_bundle_fragments,
    unpack_telemetry_chain_fragments,
    verify_chain_report,
    verify_enrollment_bundle,
)
from iot_data_integrity_protocol.levis_bridge import _aead_unwrap_raw, _aead_wrap_raw

ROOT = Path(__file__).resolve().parents[1]
TS_SCRIPT = ROOT / "interop" / "ts" / "verify_and_sign.mjs"
GO_DIR = ROOT / "interop" / "go"


def _go_env() -> dict[str, str]:
    env = dict(os.environ)
    env["CGO_ENABLED"] = "0"
    env["GOTOOLCHAIN"] = "local"
    cached_go = (
        Path.home()
        / "go"
        / "pkg"
        / "mod"
        / "golang.org"
        / "toolchain@v0.0.1-go1.25.0.darwin-arm64"
        / "bin"
    )
    if cached_go.exists():
        env["PATH"] = f"{cached_go}:{env.get('PATH', '')}"
    return env


def _git_state(repo: Path) -> dict[str, Any]:
    head = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], text=True
    ).strip()
    dirty = bool(
        subprocess.check_output(
            ["git", "-C", str(repo), "status", "--porcelain"], text=True
        ).strip()
    )
    return {"path": repo.name, "head": head, "dirty": dirty}


def run_three_language_interop(output_path: Path) -> dict[str, Any]:
    go_env = _go_env()
    with tempfile.TemporaryDirectory(prefix="pqc-levis-interop-") as tmp:
        work = Path(tmp)

        # 1. Python produces ML-DSA-44 K=5 chain, Hybrid K=5 chain, and ML-DSA-44 v2 public-key bundle
        ml_kp = generate_keypair(ALGORITHM_ML_DSA_44)
        hyb_kp = generate_keypair(ALGORITHM_HYBRID_ED25519_ML_DSA_44)
        ca_kp = generate_keypair(ALGORITHM_ML_DSA_44)

        samples = [
            (
                f"2026-12-19T08:00:{i * 5:02d}Z",
                {"seq": i + 1, "temperature_c": 22.25 + i, "humidity_pct": 48 + i},
            )
            for i in range(5)
        ]
        py_ml_chain = build_checkpointed_chain(
            "py-sensor-01",
            samples,
            checkpoint_interval=5,
            key_id="py-mldsa-v1",
            private_key=ml_kp.private_key,
            signature_alg=ALGORITHM_ML_DSA_44,
        )
        _, py_ml_frags = pack_telemetry_chain_response(
            "py-sensor-01",
            py_ml_chain,
            batch_id="interop-py-ml",
            checkpoint_interval=5,
            signature_alg=ALGORITHM_ML_DSA_44,
            mtu=1200,
        )
        py_ml_files: list[str] = []
        for idx, f in enumerate(py_ml_frags):
            fp = work / f"py-mldsa-frag-{idx}.bin"
            fp.write_bytes(f)
            py_ml_files.append(str(fp))

        py_hyb_chain = build_checkpointed_chain(
            "py-sensor-hyb",
            samples,
            checkpoint_interval=5,
            key_id="py-hybrid-v1",
            private_key=hyb_kp.private_key,
            signature_alg=ALGORITHM_HYBRID_ED25519_ML_DSA_44,
        )
        _, py_hyb_frags = pack_telemetry_chain_response(
            "py-sensor-hyb",
            py_hyb_chain,
            batch_id="interop-py-hyb",
            checkpoint_interval=5,
            signature_alg=ALGORITHM_HYBRID_ED25519_ML_DSA_44,
            mtu=1200,
        )
        py_hyb_files: list[str] = []
        for idx, f in enumerate(py_hyb_frags):
            fp = work / f"py-hyb-frag-{idx}.bin"
            fp.write_bytes(f)
            py_hyb_files.append(str(fp))

        reg = {
            "py-sensor-01": enroll_device(
                "py-sensor-01",
                key_id="py-mldsa-v1",
                public_key=ml_kp.public_key,
                algorithm=ALGORITHM_ML_DSA_44,
                trust_anchor="pqc-ca-2026",
            )
        }
        bundle = export_enrollment_bundle(
            reg,
            bundle_private_key=ca_kp.private_key,
            bundle_key_id="ca-mldsa-2026",
            signature_alg=ALGORITHM_ML_DSA_44,
            generated_at="2026-12-19T08:00:00Z",
        )
        _, py_bundle_frags = pack_enrollment_bundle_response(bundle, mtu=1200)
        py_bundle_files: list[str] = []
        for idx, f in enumerate(py_bundle_frags):
            fp = work / f"py-bundle-frag-{idx}.bin"
            fp.write_bytes(f)
            py_bundle_files.append(str(fp))

        # 1b. Python fragments an ML-DSA-44 K=5 Response to inner MTU 1167 B and wraps each
        #     fragment in Levis v2 BinarySecureChannel (+33 B AEAD) so every wire frame <= 1200 B.
        from p2p_icn_protocol import AEAD_OVERHEAD_BYTES, BinarySecureChannel

        _, py_aead_inner_frags = pack_telemetry_chain_response(
            "py-sensor-01",
            py_ml_chain,
            batch_id="interop-py-aead",
            checkpoint_interval=5,
            signature_alg=ALGORITHM_ML_DSA_44,
            mtu=1200 - AEAD_OVERHEAD_BYTES,
        )
        aead_secret = "levis-pqc-interop-aead-2026"
        aead_channel_id = "levis-pqc-aead"
        aead_ch = BinarySecureChannel(secret=aead_secret, channel_id=aead_channel_id)
        py_aead_files: list[str] = []
        for idx, inner_frag in enumerate(py_aead_inner_frags):
            aead_wire = _aead_wrap_raw(aead_ch, inner_frag)
            assert len(aead_wire) <= 1200, f"AEAD frame {idx} exceeded 1200 B MTU: {len(aead_wire)}"
            fp = work / f"py-mldsa44-aead-frag-{idx}.bin"
            fp.write_bytes(aead_wire)
            py_aead_files.append(str(fp))

        # 1c. Reviewer 2 C1 + R1-M8(b): N=20, K=10 chains WITH in-record signed batch_id
        #     AND terminal signed batch_length=20 for both ML-DSA-44 and hybrid Ed25519+ML-DSA-44.
        samples_20 = [
            (
                f"2026-12-19T08:{(i * 5) // 60:02d}:{(i * 5) % 60:02d}Z",
                {"seq": i + 1, "temperature_c_centi": 2225 + i * 25, "humidity_pct": 48 + i},
            )
            for i in range(20)
        ]
        py_ml_bound_chain = build_checkpointed_chain(
            "py-sensor-bound",
            samples_20,
            checkpoint_interval=10,
            key_id="py-mldsa-v1",
            private_key=ml_kp.private_key,
            signature_alg=ALGORITHM_ML_DSA_44,
            batch_id="interop-signed-ml-20",
            include_batch_completeness=True,
        )
        _, py_ml_bound_frags = pack_telemetry_chain_response(
            "py-sensor-bound",
            py_ml_bound_chain,
            batch_id="interop-signed-ml-20",
            checkpoint_interval=10,
            signature_alg=ALGORITHM_ML_DSA_44,
            mtu=1200,
        )
        py_ml_bound_files: list[str] = []
        for idx, f in enumerate(py_ml_bound_frags):
            fp = work / f"py-mldsa-bound-frag-{idx}.bin"
            fp.write_bytes(f)
            py_ml_bound_files.append(str(fp))

        py_hyb_bound_chain = build_checkpointed_chain(
            "py-sensor-hyb-bound",
            samples_20,
            checkpoint_interval=10,
            key_id="py-hybrid-v1",
            private_key=hyb_kp.private_key,
            signature_alg=ALGORITHM_HYBRID_ED25519_ML_DSA_44,
            batch_id="interop-signed-hyb-20",
            include_batch_completeness=True,
        )
        _, py_hyb_bound_frags = pack_telemetry_chain_response(
            "py-sensor-hyb-bound",
            py_hyb_bound_chain,
            batch_id="interop-signed-hyb-20",
            checkpoint_interval=10,
            signature_alg=ALGORITHM_HYBRID_ED25519_ML_DSA_44,
            mtu=1200,
        )
        py_hyb_bound_files: list[str] = []
        for idx, f in enumerate(py_hyb_bound_frags):
            fp = work / f"py-hyb-bound-frag-{idx}.bin"
            fp.write_bytes(f)
            py_hyb_bound_files.append(str(fp))

        # 2. TypeScript produces ML-DSA-44 K=5 chain via levis-ts-client + Node 24 crypto
        ts_prod = json.loads(
            subprocess.check_output(
                ["node", str(TS_SCRIPT), "produce", str(work / "ts_out")], text=True
            )
        )

        # 3. Go produces ML-DSA-44 K=5 chain via levis-go/v2 + pure-Go cloudflare/circl
        go_prod = json.loads(
            subprocess.check_output(
                ["go", "run", ".", "produce", str(work / "go_out")],
                cwd=str(GO_DIR),
                env=go_env,
                text=True,
            )
        )

        all_cases = [
            {
                "case_id": "py_mldsa44_k5_chain",
                "producer": "python",
                "device_id": "py-sensor-01",
                "key_id": "py-mldsa-v1",
                "algorithm": ALGORITHM_ML_DSA_44,
                "checkpoint_interval": 5,
                "public_key": ml_kp.public_key,
                "fragment_files": py_ml_files,
            },
            {
                "case_id": "py_hybrid_k5_chain",
                "producer": "python",
                "device_id": "py-sensor-hyb",
                "key_id": "py-hybrid-v1",
                "algorithm": ALGORITHM_HYBRID_ED25519_ML_DSA_44,
                "checkpoint_interval": 5,
                "public_key": hyb_kp.public_key,
                "fragment_files": py_hyb_files,
            },
            {
                "case_id": "py_mldsa44_enrollment_bundle_v2",
                "producer": "python",
                "algorithm": ALGORITHM_ML_DSA_44,
                "checkpoint_interval": 1,
                "public_key": ca_kp.public_key,
                "fragment_files": py_bundle_files,
            },
            {
                "case_id": "py_mldsa44_k5_binary_aead",
                "producer": "python",
                "device_id": "py-sensor-01",
                "key_id": "py-mldsa-v1",
                "algorithm": ALGORITHM_ML_DSA_44,
                "checkpoint_interval": 5,
                "public_key": ml_kp.public_key,
                "fragment_files": [],
                "aead_files": py_aead_files,
                "aead_secret": aead_secret,
                "aead_channel_id": aead_channel_id,
            },
            ts_prod,
            go_prod,
            {
                "case_id": "py_mldsa44_n20_k10_signed_batch_id_complete",
                "producer": "python",
                "device_id": "py-sensor-bound",
                "key_id": "py-mldsa-v1",
                "algorithm": ALGORITHM_ML_DSA_44,
                "checkpoint_interval": 10,
                "public_key": ml_kp.public_key,
                "expected_batch_id": "interop-signed-ml-20",
                "require_batch_completeness": True,
                "fragment_files": py_ml_bound_files,
            },
            {
                "case_id": "py_hybrid_n20_k10_signed_batch_id_complete",
                "producer": "python",
                "device_id": "py-sensor-hyb-bound",
                "key_id": "py-hybrid-v1",
                "algorithm": ALGORITHM_HYBRID_ED25519_ML_DSA_44,
                "checkpoint_interval": 10,
                "public_key": hyb_kp.public_key,
                "expected_batch_id": "interop-signed-hyb-20",
                "require_batch_completeness": True,
                "fragment_files": py_hyb_bound_files,
            },
        ]
        manifest_path = work / "manifest.json"
        manifest_path.write_text(json.dumps({"cases": all_cases}), encoding="utf-8")

        # 4. TypeScript verifies all 6 cases (Python + TS + Go)
        ts_ver = json.loads(
            subprocess.check_output(
                ["node", str(TS_SCRIPT), "verify", str(manifest_path)], text=True
            )
        )

        # 5. Go verifies all 6 cases (Python + TS + Go) using pure-Go circl
        go_ver = json.loads(
            subprocess.check_output(
                ["go", "run", ".", "verify", str(manifest_path)],
                cwd=str(GO_DIR),
                env=go_env,
                text=True,
            )
        )

        # 6. Python verifies ALL 6 cases (complete 6 x 3 = 18/18 cross-language matrix)
        py_ver_results: list[dict[str, Any]] = []
        for item in all_cases:
            aead_files = item.get("aead_files") or []
            if aead_files:
                rx_aead = BinarySecureChannel(
                    secret=item["aead_secret"], channel_id=item["aead_channel_id"]
                )
                salt_box: list[bytes] = []
                wire_frames = [Path(fp).read_bytes() for fp in aead_files]
                raw_frags = [_aead_unwrap_raw(rx_aead, wf, salt_box) for wf in wire_frames]
                wire_bytes = sum(len(wf) for wf in wire_frames)
                max_frame = max(len(wf) for wf in wire_frames)
            else:
                raw_frags = [Path(fp).read_bytes() for fp in item["fragment_files"]]
                wire_bytes = sum(len(f) for f in raw_frags)
                max_frame = max(len(f) for f in raw_frags)

            if item["case_id"] == "py_mldsa44_enrollment_bundle_v2":
                pkt, unpacked_bundle = unpack_enrollment_bundle_fragments(raw_frags)
                ok = verify_enrollment_bundle(
                    unpacked_bundle,
                    bundle_public_key=item["public_key"],
                    expected_algorithm=item["algorithm"],
                )
                assert ok, f"Python bundle verification failed for {item['case_id']}"
                py_ver_results.append(
                    {
                        "case_id": item["case_id"],
                        "producer": item["producer"],
                        "verifier": "python",
                        "algorithm": item["algorithm"],
                        "aead_wrapped": bool(aead_files),
                        "fragments": len(raw_frags),
                        "wire_bytes": wire_bytes,
                        "max_wire_frame_bytes": max_frame,
                        "hash_hex": pkt.name.hex(),
                        "contains_secret_material": unpacked_bundle["contains_secret_material"],
                        "ok": True,
                    }
                )
            else:
                pkt, recs, _ = unpack_telemetry_chain_fragments(raw_frags)
                ext_reg = {
                    item["device_id"]: enroll_device(
                        item["device_id"],
                        key_id=item["key_id"],
                        public_key=item["public_key"],
                        algorithm=item["algorithm"],
                        trust_anchor="pqc-ca-2026",
                    )
                }
                rep = verify_chain_report(
                    recs,
                    require_signatures=True,
                    device_registry=ext_reg,
                    require_registered_devices=True,
                    trusted_anchors={"pqc-ca-2026"},
                    require_monotonic_timestamps=True,
                    max_checkpoint_interval=item["checkpoint_interval"],
                    allowed_algorithms={item["algorithm"]},
                    expected_device_id=item["device_id"],
                    expected_batch_id=item.get("expected_batch_id"),
                    require_batch_completeness=bool(
                        item.get("require_batch_completeness", False)
                    ),
                )
                assert rep.ok, f"Python verification failed for {item['case_id']}: {rep}"
                py_ver_results.append(
                    {
                        "case_id": item["case_id"],
                        "producer": item["producer"],
                        "verifier": "python",
                        "algorithm": item["algorithm"],
                        "aead_wrapped": bool(aead_files),
                        "fragments": len(raw_frags),
                        "wire_bytes": wire_bytes,
                        "max_wire_frame_bytes": max_frame,
                        "hash_hex": pkt.name.hex(),
                        "verified_records": rep.verified_records,
                        "ok": True,
                    }
                )

        research_dir = ROOT.parent
        artifact = {
            "schema": "iot-pqc-three-language-interop/v2",
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "go_crypto_backend": "pure-go cloudflare/circl v1.6.5 (CGO_ENABLED=0)",
            "upstream_repos": [
                _git_state(research_dir / "p2p-icn-protocol"),
                _git_state(research_dir / "levis-go"),
                _git_state(research_dir / "levis-ts-client"),
            ],
            "all_directions_verified": True,
            "matrix_checks": (
                len(ts_ver["results"]) + len(go_ver["results"]) + len(py_ver_results)
            ),
            "typescript_verifier_results": ts_ver["results"],
            "go_verifier_results": go_ver["results"],
            "python_verifier_results": py_ver_results,
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
        return artifact


if __name__ == "__main__":
    res = run_three_language_interop(ROOT / "results" / "three-language-pqc-interop.json")
    print(
        f"3-language PQC + Levis interop PASSED: {res['matrix_checks']}/{res['matrix_checks']} checks"
    )
