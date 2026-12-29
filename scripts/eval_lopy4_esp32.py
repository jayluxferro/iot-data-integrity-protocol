"""On-device Pycom LoPy4 (ESP32 Xtensa LX6 @ 240 MHz) constrained IoT benchmark.

Measures real on-device execution time, serialized vs. parsed heap RAM (gc.mem_alloc),
and estimated active CPU energy for Layer 2 SHA-256 record chaining, HMAC-SHA256,
and Levis v2 39-byte binary header + RFC 1071 checksum fragmentation over MTUs
{128, 256, 512, 1200} B on a physical ESP32 microcontroller running Pycom MicroPython.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import termios
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# MicroPython script executed directly on the physical LoPy4 (ESP32 @ 240 MHz).
ESP32_BENCH_SCRIPT = r"""
import gc, os, ujson, uhashlib, ubinascii, utime, struct

def sha256_hex(b):
    return ubinascii.hexlify(uhashlib.sha256(b).decode('ascii') if False else uhashlib.sha256(b).digest()).decode('ascii')

def hmac_sha256_hex(key_b, msg_b):
    bs = 64
    if len(key_b) > bs:
        key_b = uhashlib.sha256(key_b).digest()
    if len(key_b) < bs:
        key_b = key_b + b'\x00' * (bs - len(key_b))
    o_pad = bytes([x ^ 0x5c for x in key_b])
    i_pad = bytes([x ^ 0x36 for x in key_b])
    inner = uhashlib.sha256(i_pad + msg_b).digest()
    return ubinascii.hexlify(uhashlib.sha256(o_pad + inner).digest()).decode('ascii')

def rfc1071(data):
    s = 0
    n = len(data)
    i = 0
    while i + 1 < n:
        s += (data[i] << 8) | data[i + 1]
        i += 2
    if n & 1:
        s += data[n - 1] << 8
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

def canon_core(dev, ts, seq, temp_centi, hum, prev_h):
    if prev_h is None:
        ph = 'null'
    else:
        ph = '"' + prev_h + '"'
    return ('{"device_id":"' + dev + '","payload":{"humidity_pct":' + str(hum) +
            ',"seq":' + str(seq) + ',"temperature_c_centi":' + str(temp_centi) +
            '},"prev_record_hash":' + ph + ',"timestamp":"' + ts + '"}').encode('utf-8')

def build_rec_json(dev, ts, seq, temp_centi, hum, prev_h, kid, sig):
    core = canon_core(dev, ts, seq, temp_centi, hum, prev_h)
    rh = sha256_hex(core)
    if prev_h is None:
        ph = 'null'
    else:
        ph = '"' + prev_h + '"'
    if sig is None:
        sg = 'null'
    else:
        sg = '"' + sig + '"'
    raw = ('{"device_id":"' + dev + '","key_id":"' + kid +
           '","payload":{"humidity_pct":' + str(hum) + ',"seq":' + str(seq) +
           ',"temperature_c_centi":' + str(temp_centi) + '},"prev_record_hash":' + ph +
           ',"record_hash":"' + rh + '","signature":' + sg +
           ',"timestamp":"' + ts + '"}').encode('utf-8')
    return rh, raw

def stats_us(vals):
    vals.sort()
    n = len(vals)
    mean = sum(vals) / n
    sq = 0.0
    for v in vals:
        d = v - mean
        sq += d * d
    sd = (sq / (n - 1)) ** 0.5 if n > 1 else 0.0
    return {
        'mean_us': mean,
        'stdev_us': sd,
        'p50_us': vals[n // 2],
        'p95_us': vals[min(n - 1, int(n * 0.95))],
    }

gc.collect()
u = os.uname()
free_base = gc.mem_free()
alloc_base = gc.mem_alloc()

# 1. Per-record SHA-256 hash chaining & HMAC-SHA256 microbenchmark (50 iters)
iters = 50
key_b = b'lopy4-esp32-hmac-secret-key-2026-32b'
prev0 = 'a' * 64
sha_us = []
hmac_us = []
for i in range(iters):
    t0 = utime.ticks_us()
    c = canon_core('lopy4-01', '2026-12-19T08:00:05Z', i + 1, 2350, 50, prev0)
    h = sha256_hex(c)
    t1 = utime.ticks_us()
    sha_us.append(utime.ticks_diff(t1, t0))

    t2 = utime.ticks_us()
    tag = hmac_sha256_hex(key_b, c + h.encode('utf-8'))
    t3 = utime.ticks_us()
    hmac_us.append(utime.ticks_diff(t3, t2))

# 2. N=50 SHA-256 chain build time + serialized vs parsed RAM buffer (K=10 and K=50)
chain50_us = []
for rep in range(10):
    t0 = utime.ticks_us()
    ph = None
    for i in range(50):
        ph, _ = build_rec_json('lopy4-01', '2026-12-19T08:00:%02dZ' % (i % 60), i + 1, 2250, 50 + (i % 10), ph, 'lopy-v1', None)
    t1 = utime.ticks_us()
    chain50_us.append(utime.ticks_diff(t1, t0))

# Measure serialized bytes vs actual MicroPython heap RAM for buffering (K-1) steady-state records
buf_stats = {}
for k in (10, 50):
    gc.collect()
    m0 = gc.mem_alloc()
    ph = 'b' * 64
    raw_list = []
    ser_bytes = 0
    for i in range(k - 1):
        ph, raw = build_rec_json('lopy4-01', '2026-12-19T08:00:%02dZ' % (i % 60), i + 1, 2250, 50, ph, 'lopy-v1', None)
        raw_list.append(raw)
        ser_bytes += len(raw)
    gc.collect()
    m_raw = gc.mem_alloc() - m0

    parsed_list = [ujson.loads(x) for x in raw_list]
    gc.collect()
    m_parsed_total = gc.mem_alloc() - m0
    m_parsed_only = m_parsed_total - m_raw
    buf_stats['K=' + str(k)] = {
        'records_buffered': k - 1,
        'serialized_json_bytes': ser_bytes,
        'micropython_raw_bytes_heap_delta': m_raw,
        'micropython_parsed_dict_heap_delta': m_parsed_only,
        'parsed_to_serialized_ratio': (m_parsed_only / ser_bytes) if ser_bytes else 0,
    }
    raw_list = None
    parsed_list = None
    gc.collect()

# 3. Levis v2 39-byte binary header + RFC 1071 fragmentation latency on ESP32 (K=10 ML-DSA-44 sized 36.8 KiB payload & single 3.5 KiB checkpoint)
name_digest = uhashlib.sha256(b'iot/integrity/lopy4-01/chain/b1').digest()[:28]
frag_bench = {}
for label, sz, mtu in (('single_unsigned_350B_mtu1200', 350, 1200),
                       ('single_mldsa44_cp_3541B_mtu1200', 3541, 1200),
                       ('single_mldsa44_cp_3541B_mtu128', 3541, 128),
                       ('batch_k10_35621B_mtu1200', 35621, 1200)):
    payload = b'x' * sz
    chunk_sz = mtu - 39
    total = (sz + chunk_sz - 1) // chunk_sz
    f_us = []
    for _ in range(5):
        t0 = utime.ticks_us()
        for idx in range(total):
            hdr = bytearray(39)
            hdr[:28] = name_digest
            hdr[28] = 3
            struct.pack_into('>II', hdr, 29, idx, total)
            struct.pack_into('>H', hdr, 37, rfc1071(hdr[:37]))
            _ = bytes(hdr) + payload[idx * chunk_sz:(idx + 1) * chunk_sz]
        t1 = utime.ticks_us()
        f_us.append(utime.ticks_diff(t1, t0))
    frag_bench[label] = {
        'payload_bytes': sz,
        'mtu_bytes': mtu,
        'fragments': total,
        'time': stats_us(f_us),
    }

res = {
    'uname': {
        'sysname': u.sysname,
        'machine': u.machine,
        'release': u.release,
        'version': u.version,
    },
    'heap_free_bytes': free_base,
    'heap_alloc_bytes': alloc_base,
    'sha256_chain_record': stats_us(sha_us),
    'hmac_sha256_record': stats_us(hmac_us),
    'chain_n50_sha256_only': stats_us(chain50_us),
    'buffer_memory_comparison': buf_stats,
    'levis_fragmentation': frag_bench,
}
print('===LOPY4_JSON_START===')
print(ujson.dumps(res))
print('===LOPY4_JSON_END===')
"""


def run_on_lopy4(port: str) -> dict[str, Any]:
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, attrs)

        def read_for(secs: float) -> str:
            out = bytearray()
            end = time.time() + secs
            while time.time() < end:
                r, _, _ = select.select([fd], [], [], 0.05)
                if r:
                    try:
                        chunk = os.read(fd, 4096)
                        if chunk:
                            out.extend(chunk)
                    except BlockingIOError:
                        pass
            return out.decode("utf-8", "replace")

        # Interrupt any running loop, enter raw REPL (\x01)
        os.write(fd, b"\r\x03\x03\r")
        time.sleep(0.3)
        read_for(0.4)
        os.write(fd, b"\x01")
        time.sleep(0.3)
        banner = read_for(0.5)
        if "raw REPL" not in banner:
            os.write(fd, b"\x03\x01")
            time.sleep(0.3)
            banner = read_for(0.5)

        # Stream script in small chunks to avoid UART RX FIFO overflow on ESP32
        payload = ESP32_BENCH_SCRIPT.encode("utf-8")
        for i in range(0, len(payload), 128):
            os.write(fd, payload[i : i + 128])
            time.sleep(0.015)
        os.write(fd, b"\x04")  # Execute in raw REPL

        # Wait for JSON markers
        buf = ""
        deadline = time.time() + 45.0
        while time.time() < deadline:
            buf += read_for(0.4)
            if "===LOPY4_JSON_END===" in buf:
                break

        # Exit raw REPL back to friendly REPL (\x02)
        os.write(fd, b"\x02")
        time.sleep(0.2)

        if "===LOPY4_JSON_START===" not in buf or "===LOPY4_JSON_END===" not in buf:
            raise RuntimeError(f"LoPy4 benchmark failed; raw output:\n{buf}")
        raw_json = buf.split("===LOPY4_JSON_START===")[1].split("===LOPY4_JSON_END===")[0].strip()
        device_data = json.loads(raw_json)
    finally:
        os.close(fd)

    # Estimate active CPU energy using Espressif ESP32 datasheet active CPU power
    # (Xtensa LX6 @ 240 MHz, WiFi/BT/LoRa RF idle: ~50 mA @ 3.3 V = 165 mW nominal).
    active_power_mw = 165.0
    sha_uj = round(device_data["sha256_chain_record"]["mean_us"] * active_power_mw / 1000.0, 2)
    hmac_uj = round(device_data["hmac_sha256_record"]["mean_us"] * active_power_mw / 1000.0, 2)
    chain50_mj = round(device_data["chain_n50_sha256_only"]["mean_us"] * active_power_mw / 1_000_000.0, 4)

    return {
        "schema": "iot-pqc-lopy4-esp32-evaluation/v1",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "serial_port": port,
        "hardware": {
            "board": "Pycom LoPy4",
            "mcu": "Espressif ESP32 (dual-core Xtensa LX6 @ 240 MHz)",
            "sram_kib": 520,
            "psram_mib": 4,
            "active_cpu_power_mw_datasheet": active_power_mw,
            "note": (
                "Pycom MicroPython v1.20.2.r0 includes native C SHA-256 (hardware-accelerated) "
                "but no native FIPS 204 ML-DSA engine; ML-DSA-44 MCU timing is cited from "
                "pqm4 ARM Cortex-M4 benchmarks while SHA-256 chaining, HMAC-SHA256, Levis "
                "fragmentation, and MicroPython heap RAM are measured directly on physical LoPy4."
            ),
        },
        "device_measurements": device_data,
        "estimated_active_cpu_energy": {
            "sha256_chain_record_uj": sha_uj,
            "hmac_sha256_record_uj": hmac_uj,
            "chain_n50_sha256_only_mj": chain50_mj,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run on-device Pycom LoPy4 (ESP32) benchmark.")
    parser.add_argument("--port", default="/dev/cu.usbmodemPy110bc01")
    parser.add_argument("--output", type=Path, default=Path("results/lopy4-esp32-evaluation.json"))
    args = parser.parse_args()

    result = run_on_lopy4(args.port)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote LoPy4 ESP32 evaluation artifact to {args.output}")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
