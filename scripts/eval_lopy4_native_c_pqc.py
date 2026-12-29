#!/usr/bin/env python3
"""Compile, flash, collect, and OpenSSL-verify native C FIPS 204 ML-DSA-44 on Pycom LoPy4 (ESP32).

Uses Pycom Pysense PIC16F1459 5-bit serial command mode (RC0=GPIO0, RC5=RESET, RA5=HIGH)
to enter ESP32 ROM download mode without jumper wires, optionally backs up the full 8 MiB
Pycom flash first, flashes firmware/esp32_pqc_bench compiled with pq-crystals FIPS 204 ML-DSA-44
+ Monocypher RFC 8032 Ed25519 + Espressif hardware-accelerated libsodium SHA-256/HMAC,
verifies the ESP32-generated ML-DSA-44 signature directly with host OpenSSL 3.5+, and merges
the verified native-C MCU metrics into results/lopy4-esp32-evaluation.json.
"""

from __future__ import annotations

import argparse
import base64
import json
import shutil
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import serial

from iot_data_integrity_protocol.crypto import ALGORITHM_ML_DSA_44, verify_bytes

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE_SRC = ROOT / "firmware" / "esp32_pqc_bench"
DEFAULT_OUTPUT = ROOT / "results" / "lopy4-esp32-evaluation.json"
DEFAULT_PORT = "/dev/cu.usbmodemPy110bc01"

# Exact RFC / FIPS 204 ASN.1 SPKI DER prefix for ML-DSA-44 (OID 2.16.840.1.101.3.4.3.17)
ML_DSA_44_SPKI_PREFIX = bytes.fromhex("30820532300b06096086480165030403110382052100")

# Pycom Pysense PIC16F1459 registers (accessed over 5-bit serial command mode)
CMD_PEEK = 0x00
CMD_POKE = 0x01
TRISA, TRISC = 0x08C, 0x08E
LATA, LATC = 0x10C, 0x10E


def enter_esp32_bootloader_pysense(port: str) -> None:
    """Drop LoPy4 seated on Pycom Pysense into ESP32 ROM download mode via PIC 5-bit serial."""
    s = serial.Serial(port, baudrate=115200, bytesize=serial.FIVEBITS, timeout=0.25)
    try:
        def peek(addr: int) -> int:
            s.write(struct.pack("<BH", CMD_PEEK, addr))
            time.sleep(0.015)
            b = s.read(4)
            return b[0] if b else 0

        def poke(addr: int, val: int) -> None:
            s.write(struct.pack("<BHB", CMD_POKE, addr, val & 0xFF))
            time.sleep(0.015)
            s.read(4)

        ta, la = peek(TRISA), peek(LATA)
        tc0, lc0 = peek(TRISC), peek(LATC)
        # Strap BOTH RA5 (GPIO2=0) and RC0 (GPIO0=0) LOW, drop RC5 (RESET=0), then release RC5.
        # Never touch RA4 (PIC USB clock/pullup).
        poke(TRISA, ta & ~0x20)
        poke(LATA, la & ~0x20)
        poke(TRISC, tc0 & ~0x21)
        poke(LATC, lc0 & ~0x21)
        time.sleep(0.15)
        # Release RESET (RC5 HIGH) while holding GPIO0 (RC0) and GPIO2 (RA5) LOW.
        poke(LATC, (lc0 & ~0x01) | 0x20)
        time.sleep(0.25)
        # Release strapping pins after ROM bootloader latches download mode.
        poke(TRISC, (tc0 & ~0x20) | 0x01)
        poke(LATA, la | 0x20)
    finally:
        s.close()


def reset_esp32_normal_pysense(port: str) -> None:
    """Perform a normal run-mode reset of the LoPy4 via Pysense PIC RC5."""
    s = serial.Serial(port, baudrate=115200, bytesize=serial.FIVEBITS, timeout=0.25)
    try:
        def peek(addr: int) -> int:
            s.write(struct.pack("<BH", CMD_PEEK, addr))
            time.sleep(0.015)
            b = s.read(4)
            return b[0] if b else 0

        def poke(addr: int, val: int) -> None:
            s.write(struct.pack("<BHB", CMD_POKE, addr, val & 0xFF))
            time.sleep(0.015)
            s.read(4)

        tc0 = peek(TRISC)
        lc0 = peek(LATC)
        poke(TRISA, 0x1B)                  # RA5=output HIGH
        poke(LATA, 0x30)
        poke(TRISC, (tc0 | 0x01) & ~0x20)  # RC0=input (GPIO0 HIGH), RC5=output
        poke(LATC, lc0 & ~0x20)            # RESET/PWR_EN LOW (full discharge)
        time.sleep(0.50)
        poke(LATC, lc0 | 0x20)             # RESET/PWR_EN HIGH
    finally:
        s.close()


def compile_firmware(build_dir: Path) -> Path:
    """Assemble and compile firmware/esp32_pqc_bench with official pq-crystals ML-DSA-44 + Monocypher."""
    sketch_dir = build_dir / "esp32_pqc_bench"
    out_dir = build_dir / "out"
    sketch_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    local_tmp = ROOT / "tmp"
    local_tmp.mkdir(parents=True, exist_ok=True)
    dilithium_ref = local_tmp / "dilithium-ref" / "ref"
    monocypher_src = local_tmp / "monocypher" / "src"
    if not dilithium_ref.exists():
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/pq-crystals/dilithium.git", str(local_tmp / "dilithium-ref")],
            check=True,
        )
    if not monocypher_src.exists():
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/LoupVaillant/Monocypher.git", str(local_tmp / "monocypher")],
            check=True,
        )

    for fname in [
        "api.h", "config.h", "fips202.c", "fips202.h", "ntt.c", "ntt.h",
        "packing.c", "packing.h", "params.h", "poly.c", "poly.h",
        "polyvec.c", "polyvec.h", "randombytes.h", "reduce.c", "reduce.h",
        "rounding.c", "rounding.h", "sign.c", "sign.h", "symmetric-shake.c", "symmetric.h",
    ]:
        shutil.copy2(dilithium_ref / fname, sketch_dir / fname)

    for fname in ["monocypher.c", "monocypher.h"]:
        shutil.copy2(monocypher_src / fname, sketch_dir / fname)
    for fname in ["monocypher-ed25519.c", "monocypher-ed25519.h"]:
        txt = (monocypher_src / "optional" / fname).read_text(encoding="utf-8")
        (sketch_dir / fname).write_text(txt.replace('"../monocypher.h"', '"monocypher.h"'), encoding="utf-8")

    shutil.copy2(FIRMWARE_SRC / "bench_types.h", sketch_dir / "bench_types.h")
    shutil.copy2(FIRMWARE_SRC / "pqc_randombytes.c", sketch_dir / "pqc_randombytes.c")
    shutil.copy2(FIRMWARE_SRC / "esp32_pqc_bench.ino", sketch_dir / "esp32_pqc_bench.ino")

    subprocess.run(
        [
            "arduino-cli", "compile",
            "--fqbn", "esp32:esp32:esp32:FlashMode=dio,FlashFreq=40,FlashSize=8M",
            "--build-property", "compiler.c.extra_flags=-DDILITHIUM_MODE=2 -Drandombytes=pqc_randombytes -O2",
            "--build-property", "compiler.cpp.extra_flags=-DDILITHIUM_MODE=2 -O2",
            "--output-dir", str(out_dir),
            str(sketch_dir),
        ],
        check=True,
    )
    return out_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Flash & benchmark native C FIPS 204 ML-DSA-44 on Pycom LoPy4 (ESP32)")
    parser.add_argument("--port", default=DEFAULT_PORT)
    parser.add_argument("--backup-path", default="", help="Optional path to back up full 8 MiB Pycom flash before flashing")
    parser.add_argument("--restore-backup", action="store_true", help="Restore --backup-path after capturing metrics")
    parser.add_argument("--skip-flash", action="store_true", help="Skip flashing and capture from already-flashed ESP32")
    parser.add_argument("--prebuilt-dir", default="tmp/esp32_pqc_build/out", help="Use precompiled build dir if present")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    args = parser.parse_args()

    out_dir = Path(args.prebuilt_dir)
    if not args.skip_flash:
        if not (out_dir / "esp32_pqc_bench.ino.bin").exists():
            build_root = ROOT / "tmp" / "esp32_pqc_build"
            if build_root.exists():
                shutil.rmtree(build_root)
            out_dir = compile_firmware(build_root)

        print(f"[1/4] Entering ESP32 ROM bootloader on {args.port} via Pysense PIC 5-bit serial...")
        enter_esp32_bootloader_pysense(args.port)

        if args.backup_path:
            print(f"[1b/4] Backing up 8 MiB flash to {args.backup_path} (this takes ~5-6 min at 230400 baud)...")
            subprocess.run(
                [
                    "esptool", "--chip", "esp32", "--port", args.port, "--baud", "230400",
                    "--before", "no-reset", "--after", "no-reset",
                    "read-flash", "0x0", "0x800000", args.backup_path,
                ],
                check=True,
            )

        boot_app0 = Path("/Users/jay/Library/Arduino15/packages/esp32/hardware/esp32/4.0.0/tools/partitions/boot_app0.bin")
        flash_cmd = [
            "esptool", "--chip", "esp32", "--port", args.port, "--baud", "230400",
            "--before", "no-reset", "--after", "no-reset",
            "write-flash", "-z",
            "--flash-mode", "dio", "--flash-freq", "40m", "--flash-size", "detect",
            "0x1000", str(out_dir / "esp32_pqc_bench.ino.bootloader.bin"),
            "0x8000", str(out_dir / "esp32_pqc_bench.ino.partitions.bin"),
        ]
        if boot_app0.exists():
            flash_cmd.extend(["0xe000", str(boot_app0)])
        flash_cmd.extend(["0x10000", str(out_dir / "esp32_pqc_bench.ino.bin")])
        print(f"[2/4] Flashing native C FIPS 204 ML-DSA-44 firmware from {out_dir}...")
        subprocess.run(flash_cmd, check=True)

    print("[3/4] Booting ESP32 into normal mode and capturing native C ML-DSA-44 telemetry...")
    reset_esp32_normal_pysense(args.port)
    raw_lines: list[str] = []
    collecting = False
    deadline = time.monotonic() + 180.0
    with serial.Serial(args.port, 115200, timeout=0.5) as ser:
        while time.monotonic() < deadline:
            line = ser.readline().decode("utf-8", errors="replace").strip()
            if not line:
                continue
            if line == "ESP32_PQC_JSON_START":
                collecting = True
                raw_lines = []
                continue
            if line == "ESP32_PQC_JSON_END":
                break
            if collecting:
                raw_lines.append(line)
            else:
                print("  [ESP32]", line, flush=True)

    if not raw_lines:
        raise RuntimeError("No ESP32_PQC_JSON payload received from LoPy4 over serial")

    native = json.loads("\n".join(raw_lines))

    # [4/4] Cross-verify the ESP32-produced FIPS 204 ML-DSA-44 signature directly in host OpenSSL 3.5!
    pk_raw = bytes.fromhex(native["interop_mldsa44_pk_hex"])
    sig_raw = bytes.fromhex(native["interop_mldsa44_sig_hex"])
    msg_raw = bytes.fromhex(native["interop_msg_hex"])
    spki_b64 = base64.b64encode(ML_DSA_44_SPKI_PREFIX + pk_raw).decode("ascii")
    sig_b64 = base64.b64encode(sig_raw).decode("ascii")
    openssl_ok = verify_bytes(
        ALGORITHM_ML_DSA_44,
        spki_b64,
        msg_raw,
        sig_b64,
    )
    if not openssl_ok:
        raise RuntimeError("Host OpenSSL 3.5 failed to verify ESP32-generated ML-DSA-44 signature!")
    print("  -> Host OpenSSL 3.5 verified live ESP32 ML-DSA-44 signature: PASS!")

    # Compute estimated active CPU energy (165 mW ESP32 dual-core active @ 240 MHz datasheet)
    power_mw = 165.0
    energy_mj = {
        "mldsa44_keygen_mj": round(native["mldsa44_keygen"]["mean_us"] * power_mw / 1e6, 4),
        "mldsa44_sign_mj": round(native["mldsa44_sign"]["mean_us"] * power_mw / 1e6, 4),
        "mldsa44_verify_mj": round(native["mldsa44_verify"]["mean_us"] * power_mw / 1e6, 4),
        "ed25519_sign_mj": round(native["ed25519_sign"]["mean_us"] * power_mw / 1e6, 4),
        "ed25519_verify_mj": round(native["ed25519_verify"]["mean_us"] * power_mw / 1e6, 4),
        "chain_n50_mldsa44_k1_mj": round(native["chain_n50_mldsa44_k1"]["mean_us"] * power_mw / 1e6, 4),
        "chain_n50_mldsa44_k10_mj": round(native["chain_n50_mldsa44_k10"]["mean_us"] * power_mw / 1e6, 4),
        "chain_n50_mldsa44_k50_mj": round(native["chain_n50_mldsa44_k50"]["mean_us"] * power_mw / 1e6, 4),
    }

    bin_size = (out_dir / "esp32_pqc_bench.ino.bin").stat().st_size
    out_path = Path(args.output)
    doc = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else {}
    doc["native_c_esp32_measurements"] = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "toolchain": "arduino-cli esp32:esp32 4.0.0 (xtensa-esp32-elf-gcc -O2 -DDILITHIUM_MODE=2)",
        "libraries": "pq-crystals FIPS 204 ML-DSA-44 ref C + Monocypher RFC 8032 Ed25519 + Espressif hardware SHA-256/HMAC (libsodium)",
        "firmware_bin_bytes": bin_size,
        "host_openssl35_verified_esp32_mldsa44_sig": openssl_ok,
        "raw_device_report": {
            k: v for k, v in native.items()
            if not k.startswith("interop_mldsa44_") and k != "interop_msg_hex"
        },
        "estimated_active_cpu_energy_mj": energy_mj,
    }
    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"Merged verified native-C ESP32 ML-DSA-44 metrics into {out_path}")

    if args.restore_backup and args.backup_path:
        print(f"Restoring Pycom backup {args.backup_path}...")
        enter_esp32_bootloader_pysense(args.port)
        subprocess.run(
            [
                "esptool", "--chip", "esp32", "--port", args.port, "--baud", "230400",
                "--before", "no-reset", "--after", "no-reset",
                "write-flash", "-z", "0x0", args.backup_path,
            ],
            check=True,
        )
        reset_esp32_normal_pysense(args.port)
        print("Pycom firmware restored.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
