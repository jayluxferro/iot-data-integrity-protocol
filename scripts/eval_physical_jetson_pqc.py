#!/usr/bin/env python3
"""Physical NVIDIA Jetson Nano B01 (ARM Cortex-A57) + Parallels Linux VM PQC/Levis evaluator.

Cross-compiles a static linux/arm64 pure-Go binary (`cloudflare/circl` FIPS 204 ML-DSA + `levis-go/v2`),
deploys it to the physical Jetson Nano (`jetson@192.168.55.1`) and Parallels Linux VM (`root@10.211.55.18`),
and executes:
  1. On-device ARM Cortex-A57 PQC keygen/sign/verify + peak RSS + N=50 K-amortization sweep.
  2. Real cross-host TCP Levis v2 PQC exchanges (Jetson Nano Producer -> Parallels VM Verifier).
  3. Real cross-host UDP fragmented delivery under Linux kernel `tc netem` loss (0%, 1%, 5%, 10%),
     with on-device Cortex-A57 ML-DSA-44 verification and selective-ARQ vs. zero-ARQ measurement.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
GO_DIR = ROOT / "interop" / "go"


def _go_env() -> dict[str, str]:
    env = dict(os.environ)
    env["CGO_ENABLED"] = "0"
    env["GOOS"] = "linux"
    env["GOARCH"] = "arm64"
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


def _ssh(target: str, cmd: str) -> str:
    return subprocess.check_output(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", target, cmd],
        text=True,
    )


def _clear_netem(vm_target: str) -> None:
    subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            vm_target,
            "tc qdisc del dev eth0 root 2>/dev/null || true",
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _apply_udp_netem(vm_target: str, jetson_ip: str, loss_pct: float) -> None:
    _clear_netem(vm_target)
    if loss_pct <= 0.0:
        return
    cmd = (
        "tc qdisc add dev eth0 root handle 1: prio && "
        f"tc qdisc add dev eth0 parent 1:3 handle 30: netem loss {loss_pct}% && "
        f"tc filter add dev eth0 protocol ip parent 1:0 prio 3 u32 "
        f"match ip dst {jetson_ip}/32 match ip protocol 17 0xff flowid 1:3"
    )
    _ssh(vm_target, cmd)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Run physical Jetson Nano B01 + Parallels VM PQC/Levis benchmarks."
    )
    ap.add_argument("--jetson", default="jetson@192.168.55.1")
    ap.add_argument("--jetson-ip", default="192.168.55.1")
    ap.add_argument("--vm", default="root@10.211.55.18")
    ap.add_argument("--micro-iters", type=int, default=200)
    ap.add_argument("--tcp-iters", type=int, default=50)
    ap.add_argument("--udp-trials", type=int, default=100)
    ap.add_argument(
        "--output",
        type=Path,
        default=ROOT / "results" / "physical-jetson-pqc-evaluation.json",
    )
    args = ap.parse_args()

    # 1. Cross-compile static ARM64 binary
    bin_dir = ROOT / "tmp" / "arm64-bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    bin_path = bin_dir / "jetson-pqc-bench"
    print("Cross-compiling static linux/arm64 jetson-pqc-bench (CGO_ENABLED=0)...")
    subprocess.check_call(
        ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(bin_path), "./cmd/jetson-pqc-bench"],
        cwd=str(GO_DIR),
        env=_go_env(),
    )
    bin_size = bin_path.stat().st_size
    print(f"Built static ARM64 binary: {bin_size / (1024 * 1024):.2f} MiB")

    # 2. Deploy binary to Jetson Nano and Parallels Linux VM
    _ssh(args.jetson, "mkdir -p /tmp/pqc-levis && pkill -9 -x jetson-pqc-bench 2>/dev/null || true; rm -f /tmp/pqc-levis/jetson-pqc-bench")
    _ssh(args.vm, "mkdir -p /tmp/pqc-levis && pkill -9 -x jetson-pqc-bench 2>/dev/null || true; rm -f /tmp/pqc-levis/jetson-pqc-bench")
    subprocess.check_call(["scp", "-q", str(bin_path), f"{args.jetson}:/tmp/pqc-levis/jetson-pqc-bench"])
    subprocess.check_call(["scp", "-q", str(bin_path), f"{args.vm}:/tmp/pqc-levis/jetson-pqc-bench"])
    _ssh(args.jetson, "chmod +x /tmp/pqc-levis/jetson-pqc-bench")
    _ssh(args.vm, "chmod +x /tmp/pqc-levis/jetson-pqc-bench")

    # Collect hardware metadata
    jetson_uname = _ssh(args.jetson, "uname -a").strip()
    jetson_model = _ssh(args.jetson, "tr -d '\\0' < /proc/device-tree/model 2>/dev/null || echo 'Jetson Nano'").strip()
    vm_uname = _ssh(args.vm, "uname -a").strip()

    # 3. On-device Cortex-A57 PQC microbench + N=50 K-amortization sweep
    print("Running on-device ARM Cortex-A57 PQC microbenchmark on Jetson Nano B01...")
    micro = json.loads(
        _ssh(
            args.jetson,
            f"/tmp/pqc-levis/jetson-pqc-bench -mode microbench -iters {args.micro_iters} -chain-reps 15",
        )
    )

    # 4. Cross-host TCP Levis v2 PQC exchanges (Jetson Producer -> Parallels VM Verifier)
    print("Running cross-host TCP Levis v2 PQC benchmark (Jetson Nano -> Parallels VM)...")
    _clear_netem(args.vm)
    tcp_srv = subprocess.Popen(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            args.jetson,
            "/tmp/pqc-levis/jetson-pqc-bench -mode tcp-server -addr 0.0.0.0:5691",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.5)
    try:
        tcp_res = json.loads(
            _ssh(
                args.vm,
                f"/tmp/pqc-levis/jetson-pqc-bench -mode tcp-client -addr {args.jetson_ip}:5691 -iters {args.tcp_iters} -warmup 10",
            )
        )
    finally:
        tcp_srv.terminate()
        _ssh(args.jetson, "pkill -x jetson-pqc-bench 2>/dev/null || true")
        time.sleep(0.5)

    # 5. Real tc netem UDP lossy-link evaluation (0%, 1%, 5%, 10%)
    print("Running real kernel tc netem UDP lossy-link benchmark (0%, 1%, 5%, 10%)...")
    udp_srv = subprocess.Popen(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            args.jetson,
            "/tmp/pqc-levis/jetson-pqc-bench -mode udp-verifier -addr 0.0.0.0:5692",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.2)
    netem_sweep: list[dict[str, Any]] = []
    try:
        for loss_pct in (0.0, 1.0, 5.0, 10.0):
            print(f"  tc netem UDP loss = {loss_pct:.0f}% ({args.udp_trials} trials/profile)...")
            _apply_udp_netem(args.vm, args.jetson_ip, loss_pct)
            time.sleep(0.3)
            run_out = json.loads(
                _ssh(
                    args.vm,
                    f"/tmp/pqc-levis/jetson-pqc-bench -mode udp-sender -addr {args.jetson_ip}:5692 -trials {args.udp_trials} -loss-pct {loss_pct}",
                )
            )
            netem_sweep.append(run_out)
    finally:
        _clear_netem(args.vm)
        udp_srv.terminate()
        _ssh(args.jetson, "pkill -x jetson-pqc-bench 2>/dev/null || true")

    artifact = {
        "schema": "iot-pqc-physical-jetson-evaluation/v1",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "hardware": {
            "embedded_device": {
                "model": jetson_model,
                "cpu": "4x ARM Cortex-A57 @ 1.479 GHz",
                "ram_mib": 3963,
                "kernel": jetson_uname,
                "ip": args.jetson_ip,
            },
            "peer_gateway_vm": {
                "kernel": vm_uname,
                "ip": "10.211.55.18",
                "netem_interface": "eth0",
            },
            "binary_size_bytes": bin_size,
            "crypto_backend": "pure-go cloudflare/circl v1.6.5 (CGO_ENABLED=0) + levis-go/v2",
        },
        "jetson_cortex_a57_microbench": micro,
        "cross_host_tcp_levis_pqc": tcp_res["tcp_cross_host"],
        "cross_host_udp_tc_netem_loss_sweep": netem_sweep,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote physical Jetson Nano PQC evaluation artifact to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
