from __future__ import annotations

import hashlib
import hmac
import json
import math
import random
import socket
import struct
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .integrity import (
    ChainVerificationReport,
    DeviceEnrollment,
    IntegrityRecord,
    _integrity_record_from_dict,
    verify_chain_report,
)

# Resolve read-only companion Levis Python implementation (../p2p-icn-protocol/src)
_COMPANION_SRC = (
    Path(__file__).resolve().parents[3] / "p2p-icn-protocol" / "src"
)
if _COMPANION_SRC.exists() and str(_COMPANION_SRC) not in sys.path:
    sys.path.insert(0, str(_COMPANION_SRC))

from p2p_icn_protocol import (  # noqa: E402
    AEAD_OVERHEAD_BYTES,
    DEFAULT_MTU,
    LEVIS_HEADER_SIZE,
    AuthenticatedChannel,
    BinarySecureChannel,
    ContentStore,
    FIBTable,
    FlowState,
    Packet,
    PoolGateway,
    build_ack,
    build_discovery,
    build_discovery_response,
    build_request,
    build_response,
    content_hash,
    fragment_packet,
    new_flow_id,
    reassemble_fragments,
)
from p2p_icn_protocol.secure_channel import (  # noqa: E402
    AEAD_HEADER_SIZE,
    AEAD_VERSION,
)

HOP_SECURITY_NONE = "none"
HOP_SECURITY_HMAC_JSON = "hmac-json"
HOP_SECURITY_AEAD = "aead"

MAX_BATCH_FRAMES = 512
MAX_FRAME_BYTES = 16_384


def telemetry_chain_name(device_id: str, batch_id: str = "latest") -> str:
    return f"iot/integrity/{device_id}/chain/{batch_id}"


def enrollment_bundle_name(bundle_key_id: str) -> str:
    return f"iot/integrity/registry/bundle/{bundle_key_id}"


def enrollment_delta_name(sequence_number: int) -> str:
    return f"iot/integrity/registry/delta/{sequence_number}"


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def pack_telemetry_chain_response(
    device_id: str,
    records: list[IntegrityRecord],
    *,
    batch_id: str = "latest",
    flow_id: str | None = None,
    seq: int = 1,
    checkpoint_interval: int = 1,
    signature_alg: str = "hmac-sha256",
    mtu: int = DEFAULT_MTU,
) -> tuple[Packet, list[bytes]]:
    """Wrap chained IntegrityRecords in a Levis Response packet and fragment to MTU."""
    fid = flow_id or new_flow_id()
    name = telemetry_chain_name(device_id, batch_id)
    envelope = {
        "kind": "telemetry_chain",
        "device_id": device_id,
        "batch_id": batch_id,
        "checkpoint_interval": checkpoint_interval,
        "signature_alg": signature_alg,
        "records": [record.to_dict() for record in records],
    }
    pkt = build_response(name, seq=seq, data=_canonical_json(envelope), flow_id=fid)
    fragments = fragment_packet(pkt, mtu=mtu)
    return pkt, fragments


def unpack_telemetry_chain_fragments(
    fragments: list[bytes], *, seq: int = 0
) -> tuple[Packet, list[IntegrityRecord], dict[str, Any]]:
    """Reassemble Levis wire fragments using finalized Levis v2 reassemble_fragments(seq=...)."""
    pkt = reassemble_fragments(fragments, seq=seq)
    raw_data = pkt.payload.get("data")
    if not isinstance(raw_data, str):
        raise ValueError("Levis Response packet missing string 'data' field")
    envelope = json.loads(raw_data)
    if envelope.get("kind") != "telemetry_chain":
        raise ValueError(f"unexpected integrity envelope kind: {envelope.get('kind')!r}")
    records = [_integrity_record_from_dict(dict(r)) for r in envelope["records"]]
    return pkt, records, envelope


def pack_enrollment_bundle_response(
    bundle: dict[str, Any],
    *,
    flow_id: str | None = None,
    seq: int = 1,
    mtu: int = DEFAULT_MTU,
) -> tuple[Packet, list[bytes]]:
    fid = flow_id or new_flow_id()
    name = enrollment_bundle_name(str(bundle["bundle_key_id"]))
    envelope = {"kind": "enrollment_bundle", "bundle": bundle}
    pkt = build_response(name, seq=seq, data=_canonical_json(envelope), flow_id=fid)
    return pkt, fragment_packet(pkt, mtu=mtu)


def unpack_enrollment_bundle_fragments(
    fragments: list[bytes], *, seq: int = 0
) -> tuple[Packet, dict[str, Any]]:
    pkt = reassemble_fragments(fragments, seq=seq)
    envelope = json.loads(pkt.payload["data"])
    if envelope.get("kind") != "enrollment_bundle":
        raise ValueError(f"unexpected envelope kind: {envelope.get('kind')!r}")
    return pkt, dict(envelope["bundle"])


def pack_enrollment_delta_response(
    delta: dict[str, Any],
    *,
    flow_id: str | None = None,
    seq: int = 1,
    mtu: int = DEFAULT_MTU,
) -> tuple[Packet, list[bytes]]:
    fid = flow_id or new_flow_id()
    seq_no = int(delta.get("sequence_number") or 0)
    name = enrollment_delta_name(seq_no)
    envelope = {"kind": "enrollment_delta", "delta": delta}
    pkt = build_response(name, seq=seq, data=_canonical_json(envelope), flow_id=fid)
    return pkt, fragment_packet(pkt, mtu=mtu)


def unpack_enrollment_delta_fragments(
    fragments: list[bytes], *, seq: int = 0
) -> tuple[Packet, dict[str, Any]]:
    pkt = reassemble_fragments(fragments, seq=seq)
    envelope = json.loads(pkt.payload["data"])
    if envelope.get("kind") != "enrollment_delta":
        raise ValueError(f"unexpected envelope kind: {envelope.get('kind')!r}")
    return pkt, dict(envelope["delta"])


def analyze_levis_fragmentation(
    fragments: list[bytes],
    *,
    record_count: int,
    mtu: int = DEFAULT_MTU,
    loss_rates: tuple[float, ...] = (0.01, 0.05, 0.10),
) -> dict[str, Any]:
    """Compute exact Levis wire-byte, header-overhead, and packet-loss amplification metrics."""
    frag_count = len(fragments)
    total_wire_bytes = sum(len(f) for f in fragments)
    header_bytes = frag_count * LEVIS_HEADER_SIZE
    payload_bytes = total_wire_bytes - header_bytes
    max_fragment_bytes = max((len(f) for f in fragments), default=0)

    delivery_success_single_shot: dict[str, float] = {}
    expected_transmissions_per_batch: dict[str, float] = {}
    for p in loss_rates:
        label = f"{int(round(p * 100))}pct"
        p_ok = (1.0 - p) ** frag_count
        delivery_success_single_shot[label] = round(p_ok * 100.0, 4)
        expected_transmissions_per_batch[label] = (
            round(frag_count / p_ok, 3) if p_ok > 1e-12 else math.inf
        )

    return {
        "mtu_bytes": mtu,
        "levis_header_bytes_per_fragment": LEVIS_HEADER_SIZE,
        "fragment_count": frag_count,
        "total_wire_bytes": total_wire_bytes,
        "total_header_bytes": header_bytes,
        "total_payload_bytes": payload_bytes,
        "header_overhead_pct": round(
            (header_bytes / total_wire_bytes) * 100.0, 3
        )
        if total_wire_bytes
        else 0.0,
        "max_fragment_bytes": max_fragment_bytes,
        "fits_single_levis_packet": frag_count == 1,
        "record_count": record_count,
        "wire_bytes_per_record": round(total_wire_bytes / record_count, 2)
        if record_count
        else 0.0,
        "fragments_per_record": round(frag_count / record_count, 3)
        if record_count
        else 0.0,
        "batch_delivery_success_pct": delivery_success_single_shot,
        "expected_whole_batch_tx_fragments": expected_transmissions_per_batch,
    }


def _auth_wrap_raw(channel: AuthenticatedChannel, raw_levis_frame: bytes) -> bytes:
    """Wrap raw Levis fragment wire bytes in the §1.7 JSON AuthenticatedChannel envelope."""
    nonce = uuid.uuid4().hex
    packet_hex = raw_levis_frame.hex()
    mac = channel._mac(nonce=nonce, packet_hex=packet_hex)
    return _canonical_json(
        {
            "channel_id": channel.channel_id,
            "nonce": nonce,
            "packet_hex": packet_hex,
            "mac": mac,
        }
    ).encode("utf-8")


def _auth_unwrap_raw(channel: AuthenticatedChannel, wire: bytes) -> bytes:
    """Verify §1.7 JSON AuthenticatedChannel envelope and return inner raw Levis fragment bytes."""
    env = json.loads(wire.decode("utf-8"))
    if env.get("channel_id") != channel.channel_id:
        raise ValueError("Authenticated envelope channel_id mismatch")
    nonce = env.get("nonce")
    packet_hex = env.get("packet_hex")
    mac = env.get("mac")
    if not (isinstance(nonce, str) and isinstance(packet_hex, str) and isinstance(mac, str)):
        raise ValueError("Malformed authenticated envelope")
    expected_mac = channel._mac(nonce=nonce, packet_hex=packet_hex)
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("Authenticated envelope MAC verification failed")
    if nonce in channel.seen_nonces:
        raise ValueError("Authenticated envelope nonce replay detected")
    channel.seen_nonces.append(nonce)
    overflow = len(channel.seen_nonces) - channel.replay_window_size
    if overflow > 0:
        del channel.seen_nonces[:overflow]
    return bytes.fromhex(packet_hex)


def _aead_wrap_raw(channel: BinarySecureChannel, raw_levis_frame: bytes) -> bytes:
    """Encrypt & authenticate raw Levis fragment bytes in exact 33-byte BinarySecureChannel AEAD framing."""
    channel._send_counter += 1
    ctr = channel._send_counter
    assert channel.salt is not None
    header = struct.pack(">B4s4sQ", AEAD_VERSION, channel._ch_hash, channel.salt, ctr)
    nonce = header[5:17]
    ct_and_tag = channel._aead.encrypt(nonce, raw_levis_frame, header)
    return header + ct_and_tag


def _aead_unwrap_raw(
    channel: BinarySecureChannel,
    wire: bytes,
    peer_salt_holder: list[bytes] | None = None,
) -> bytes:
    """Verify RFC 6479 replay window, pinned peer salt, and Poly1305 tag on a raw Levis fragment."""
    if len(wire) < AEAD_OVERHEAD_BYTES + LEVIS_HEADER_SIZE:
        raise ValueError(f"AEAD fragment frame too short: {len(wire)} bytes")
    version, ch_hash, peer_salt, counter = struct.unpack(">B4s4sQ", wire[:AEAD_HEADER_SIZE])
    if version != AEAD_VERSION:
        raise ValueError(f"Unsupported AEAD frame version: {version}")
    if not hmac.compare_digest(ch_hash, channel._ch_hash):
        raise ValueError("AEAD frame channel_id mismatch")
    if (
        peer_salt_holder is not None
        and peer_salt_holder
        and not hmac.compare_digest(peer_salt, peer_salt_holder[0])
    ):
        raise ValueError("AEAD frame peer salt changed mid-session")
    channel._check_replay(counter)
    header = wire[:AEAD_HEADER_SIZE]
    nonce = wire[5:17]
    plaintext = channel._aead.decrypt(nonce, wire[AEAD_HEADER_SIZE:], header)
    if peer_salt_holder is not None and not peer_salt_holder:
        peer_salt_holder.append(peer_salt)
    channel._accept_counter(counter)
    return plaintext


def _resolve_hop_mode(hop_security: str | None, channel_secret: str | None) -> str:
    if hop_security is not None:
        if hop_security not in (HOP_SECURITY_NONE, HOP_SECURITY_HMAC_JSON, HOP_SECURITY_AEAD):
            raise ValueError(f"unsupported hop_security mode: {hop_security!r}")
        if hop_security != HOP_SECURITY_NONE and not channel_secret:
            raise ValueError(f"channel_secret is required for hop_security={hop_security!r}")
        return hop_security
    return HOP_SECURITY_HMAC_JSON if channel_secret is not None else HOP_SECURITY_NONE


def _send_framed_batch(sock: socket.socket, frames: list[bytes]) -> None:
    """Length-prefixed multi-fragment framing over TCP: [u32 count][u32 len][bytes]..."""
    if len(frames) > MAX_BATCH_FRAMES:
        raise ValueError(f"batch frame count {len(frames)} exceeds limit {MAX_BATCH_FRAMES}")
    buf = bytearray(struct.pack("!I", len(frames)))
    for frame in frames:
        if len(frame) > MAX_FRAME_BYTES:
            raise ValueError(f"frame length {len(frame)} exceeds limit {MAX_FRAME_BYTES}")
        buf.extend(struct.pack("!I", len(frame)))
        buf.extend(frame)
    sock.sendall(bytes(buf))


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("socket closed before frame completed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _recv_framed_batch(sock: socket.socket) -> list[bytes]:
    count = struct.unpack("!I", _recv_exact(sock, 4))[0]
    if count > MAX_BATCH_FRAMES:
        raise ValueError(f"peer sent {count} frames exceeding MAX_BATCH_FRAMES={MAX_BATCH_FRAMES}")
    frames: list[bytes] = []
    for _ in range(count):
        length = struct.unpack("!I", _recv_exact(sock, 4))[0]
        if length > MAX_FRAME_BYTES:
            raise ValueError(f"peer sent frame of {length} B exceeding MAX_FRAME_BYTES={MAX_FRAME_BYTES}")
        frames.append(_recv_exact(sock, length))
    return frames


@dataclass
class LiveExchangeResult:
    ok: bool
    flow_status: str
    content_name: str
    content_hash_hex: str
    fragment_count: int
    wire_bytes: int
    rtt_ms: float
    verify_ms: float
    verified_records: int
    issue_codes: list[str]
    authenticated_channel: bool
    ack_sent: bool
    hop_security: str = HOP_SECURITY_NONE
    max_wire_frame_bytes: int = 0


class LevisIntegrityServer:
    """Loopback TCP Levis producer serving integrity chains keyed by Blake2b-224 content hash."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        mtu: int = DEFAULT_MTU,
        channel_secret: str | None = None,
        channel_id: str = "levis-integrity-v2",
        hop_security: str | None = None,
    ) -> None:
        self.host = host
        self.mtu = mtu
        self.channel_secret = channel_secret
        self.channel_id = channel_id
        self.hop_security = _resolve_hop_mode(hop_security, channel_secret)
        self._chains: dict[bytes, tuple[str, list[IntegrityRecord], int, str]] = {}
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)

    def register_chain(
        self,
        device_id: str,
        records: list[IntegrityRecord],
        *,
        batch_id: str = "latest",
        checkpoint_interval: int = 1,
        signature_alg: str = "hmac-sha256",
    ) -> str:
        name = telemetry_chain_name(device_id, batch_id)
        digest = content_hash(name)
        self._chains[digest] = (device_id, list(records), checkpoint_interval, signature_alg)
        return name

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()

    def __enter__(self) -> LevisIntegrityServer:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()

    def _make_channel(self) -> AuthenticatedChannel | BinarySecureChannel | None:
        if self.hop_security == HOP_SECURITY_NONE:
            return None
        assert self.channel_secret is not None
        if self.hop_security == HOP_SECURITY_AEAD:
            return BinarySecureChannel(
                secret=self.channel_secret, channel_id=self.channel_id
            )
        return AuthenticatedChannel(
            secret=self.channel_secret, channel_id=self.channel_id
        )

    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle_conn(conn)
            except Exception:
                # Isolate malformed or unauthenticated peer frames to a single connection.
                pass
            finally:
                conn.close()

    def _handle_conn(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        channel = self._make_channel()
        peer_salt_holder: list[bytes] = []
        flow = FlowState()
        while True:
            try:
                raw_frames = _recv_framed_batch(conn)
            except (ConnectionError, OSError, ValueError):
                break
            if not raw_frames:
                break
            if isinstance(channel, BinarySecureChannel):
                req_pkt = Packet.decode_levis(
                    _aead_unwrap_raw(channel, raw_frames[0], peer_salt_holder)
                )
            elif channel is not None:
                req_pkt = channel.decode(raw_frames[0])
            else:
                req_pkt = Packet.decode_levis(raw_frames[0])

            if req_pkt.kind == "discovery":
                found = req_pkt.name in self._chains
                services = (
                    [telemetry_chain_name(self._chains[req_pkt.name][0])]
                    if found
                    else []
                )
                disc_resp = build_discovery_response(
                    services[0] if services else "unknown", services, seq=req_pkt.seq
                )
                frame = (
                    channel.encode(disc_resp)
                    if channel is not None
                    else disc_resp.encode_levis()
                )
                _send_framed_batch(conn, [frame])
                continue

            if req_pkt.kind == "request":
                flow.observe(req_pkt, tick=1)
                entry = self._chains.get(req_pkt.name)
                if entry is None:
                    break
                device_id, records, k_int, alg = entry
                flow_id = req_pkt.payload["flow_id"]
                interest = req_pkt.payload["interest"]
                batch_id = interest.rsplit("/", 1)[-1]
                # Enforce strict wire MTU: under BinarySecureChannel AEAD, reserve 33 bytes
                # for the AEAD header + Poly1305 tag so every emitted wire frame <= self.mtu.
                effective_mtu = (
                    max(LEVIS_HEADER_SIZE + 64, self.mtu - AEAD_OVERHEAD_BYTES)
                    if isinstance(channel, BinarySecureChannel)
                    else self.mtu
                )
                resp_pkt, frags = pack_telemetry_chain_response(
                    device_id,
                    records,
                    batch_id=batch_id,
                    flow_id=flow_id,
                    seq=req_pkt.seq,
                    checkpoint_interval=k_int,
                    signature_alg=alg,
                    mtu=effective_mtu,
                )
                flow.observe(resp_pkt, tick=2)
                if isinstance(channel, BinarySecureChannel):
                    out_frames = [_aead_wrap_raw(channel, f) for f in frags]
                elif isinstance(channel, AuthenticatedChannel):
                    out_frames = [_auth_wrap_raw(channel, f) for f in frags]
                else:
                    out_frames = frags
                _send_framed_batch(conn, out_frames)
                try:
                    ack_frames = _recv_framed_batch(conn)
                except (ConnectionError, OSError, ValueError):
                    break
                if ack_frames:
                    if isinstance(channel, BinarySecureChannel):
                        ack_pkt = Packet.decode_levis(
                            _aead_unwrap_raw(channel, ack_frames[0], peer_salt_holder)
                        )
                    elif channel is not None:
                        ack_pkt = channel.decode(ack_frames[0])
                    else:
                        ack_pkt = Packet.decode_levis(ack_frames[0])
                    if ack_pkt.kind == "ack":
                        flow.observe(ack_pkt, tick=3)
                break


def fetch_and_verify_over_levis(
    host: str,
    port: int,
    *,
    device_id: str,
    batch_id: str = "latest",
    device_registry: dict[str, DeviceEnrollment],
    require_signatures: bool = True,
    require_registered_devices: bool = True,
    trusted_anchors: set[str] | None = None,
    require_monotonic_timestamps: bool = True,
    max_checkpoint_interval: int | None = None,
    allowed_algorithms: set[str] | None = None,
    reference_time: str | None = None,
    max_record_age_seconds: int | None = None,
    max_future_skew_seconds: int | None = None,
    channel_secret: str | None = None,
    channel_id: str = "levis-integrity-v2",
    hop_security: str | None = None,
    seq: int = 0,
    expected_prev_record_hash: str | None = None,
    require_signed_batch_id: bool = False,
    require_batch_completeness: bool = False,
) -> tuple[LiveExchangeResult, ChainVerificationReport]:
    """Execute a live Levis TCP Request -> Fragmented Response -> Verify -> Ack exchange."""
    name = telemetry_chain_name(device_id, batch_id)
    flow_id = new_flow_id()
    flow = FlowState()
    mode = _resolve_hop_mode(hop_security, channel_secret)
    channel: AuthenticatedChannel | BinarySecureChannel | None = None
    if mode == HOP_SECURITY_AEAD:
        assert channel_secret is not None
        channel = BinarySecureChannel(secret=channel_secret, channel_id=channel_id)
    elif mode == HOP_SECURITY_HMAC_JSON:
        assert channel_secret is not None
        channel = AuthenticatedChannel(secret=channel_secret, channel_id=channel_id)

    t0 = time.perf_counter_ns()
    with socket.create_connection((host, port), timeout=5.0) as sock:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        req = build_request(name, seq=seq, interest=name, flow_id=flow_id)
        flow.observe(req, tick=1)
        req_frame = channel.encode(req) if channel is not None else req.encode_levis()
        _send_framed_batch(sock, [req_frame])

        resp_frames = _recv_framed_batch(sock)
        wire_bytes = len(req_frame) + sum(len(f) for f in resp_frames)
        max_wire_frame_bytes = max(
            [len(req_frame), *(len(f) for f in resp_frames)], default=0
        )
        if isinstance(channel, BinarySecureChannel):
            peer_salt_holder: list[bytes] = []
            raw_levis_frags = [
                _aead_unwrap_raw(channel, f, peer_salt_holder) for f in resp_frames
            ]
        elif isinstance(channel, AuthenticatedChannel):
            raw_levis_frags = [_auth_unwrap_raw(channel, f) for f in resp_frames]
        else:
            raw_levis_frags = resp_frames

        resp_pkt, records, env = unpack_telemetry_chain_fragments(
            raw_levis_frags, seq=seq
        )
        if resp_pkt.name != content_hash(name):
            raise ValueError("Levis Response content hash does not match requested name")
        if env.get("device_id") != device_id:
            raise ValueError(
                f"Levis Response device_id mismatch: expected {device_id!r}, got {env.get('device_id')!r}"
            )
        if env.get("batch_id") != batch_id:
            raise ValueError(
                f"Levis Response batch_id mismatch: expected {batch_id!r}, got {env.get('batch_id')!r}"
            )
        flow.observe(resp_pkt, tick=2)

        enforce_batch_id = (
            batch_id
            if (require_signed_batch_id or any(r.batch_id is not None for r in records))
            else None
        )
        t_ver0 = time.perf_counter_ns()
        report = verify_chain_report(
            records,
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
            expected_device_id=device_id,
            expected_prev_record_hash=expected_prev_record_hash,
            expected_batch_id=enforce_batch_id,
            require_batch_completeness=require_batch_completeness,
        )
        t_ver1 = time.perf_counter_ns()

        ack_sent = False
        if report.ok:
            ack = build_ack(name, seq=seq, flow_id=flow_id)
            flow.observe(ack, tick=3)
            ack_frame = (
                channel.encode(ack) if channel is not None else ack.encode_levis()
            )
            wire_bytes += len(ack_frame)
            max_wire_frame_bytes = max(max_wire_frame_bytes, len(ack_frame))
            _send_framed_batch(sock, [ack_frame])
            ack_sent = True

    t1 = time.perf_counter_ns()
    return (
        LiveExchangeResult(
            ok=report.ok,
            flow_status=flow.status(),
            content_name=name,
            content_hash_hex=content_hash(name).hex(),
            fragment_count=len(resp_frames),
            wire_bytes=wire_bytes,
            rtt_ms=round((t1 - t0) / 1_000_000.0, 4),
            verify_ms=round((t_ver1 - t_ver0) / 1_000_000.0, 4),
            verified_records=report.verified_records,
            issue_codes=[issue.code for issue in report.issues],
            authenticated_channel=(mode != HOP_SECURITY_NONE),
            ack_sent=ack_sent,
            hop_security=mode,
            max_wire_frame_bytes=max_wire_frame_bytes,
        ),
        report,
    )


def _rehash_chain_dicts_from_index(
    record_dicts: list[dict[str, Any]], start_idx: int
) -> list[dict[str, Any]]:
    """Recompute SHA-256 record_hash and prev_record_hash from start_idx onward without re-signing."""
    rehashed = [json.loads(_canonical_json(r)) for r in record_dicts]
    prev_h: str | None = rehashed[start_idx - 1]["record_hash"] if start_idx > 0 else None
    for idx in range(start_idx, len(rehashed)):
        rec = rehashed[idx]
        rec["prev_record_hash"] = prev_h
        core = {
            "device_id": rec["device_id"],
            "timestamp": rec["timestamp"],
            "payload": rec["payload"],
            "prev_record_hash": rec["prev_record_hash"],
        }
        rec["record_hash"] = hashlib.sha256(_canonical_json(core).encode("utf-8")).hexdigest()
        prev_h = rec["record_hash"]
    return rehashed


def _fetch_raw_envelope_over_tcp(
    host: str,
    port: int,
    *,
    name: str,
    channel_secret: str | None = None,
    hop_security: str = HOP_SECURITY_NONE,
    channel_id: str = "levis-integrity-v2",
) -> dict[str, Any]:
    """Fetch a telemetry chain envelope over a real loopback Levis TCP socket."""
    mode = _resolve_hop_mode(hop_security, channel_secret)
    channel: AuthenticatedChannel | BinarySecureChannel | None = None
    if mode == HOP_SECURITY_AEAD and channel_secret is not None:
        channel = BinarySecureChannel(secret=channel_secret, channel_id=channel_id)
    elif mode == HOP_SECURITY_HMAC_JSON and channel_secret is not None:
        channel = AuthenticatedChannel(secret=channel_secret, channel_id=channel_id)

    flow_id = new_flow_id()
    with socket.create_connection((host, port), timeout=5.0) as sock:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        req = build_request(name, seq=0, interest=name, flow_id=flow_id)
        req_frame = channel.encode(req) if channel is not None else req.encode_levis()
        _send_framed_batch(sock, [req_frame])
        resp_frames = _recv_framed_batch(sock)
        if isinstance(channel, BinarySecureChannel):
            peer_salt_holder: list[bytes] = []
            raw_levis_frags = [
                _aead_unwrap_raw(channel, f, peer_salt_holder) for f in resp_frames
            ]
        elif isinstance(channel, AuthenticatedChannel):
            raw_levis_frags = [_auth_unwrap_raw(channel, f) for f in resp_frames]
        else:
            raw_levis_frags = resp_frames
        _resp_pkt, _records, env = unpack_telemetry_chain_fragments(raw_levis_frags, seq=0)
        ack = build_ack(name, seq=0, flow_id=flow_id)
        ack_frame = channel.encode(ack) if channel is not None else ack.encode_levis()
        _send_framed_batch(sock, [ack_frame])
    return env


def _probe_compromised_gateway_aead(
    *,
    name: str,
    poisoned_env: dict[str, Any],
    device_id: str,
    device_registry: dict[str, DeviceEnrollment],
    trusted_anchors: set[str],
    checkpoint_interval: int,
    signature_alg: str,
    channel_secret: str,
) -> dict[str, Any]:
    """Wrap poisoned envelope in valid Layer-1 BinarySecureChannel AEAD and verify with Layer 2."""
    tx_aead = BinarySecureChannel(secret=channel_secret, channel_id="gw-consumer")
    rx_aead = BinarySecureChannel(secret=channel_secret, channel_id="gw-consumer")
    poison_pkt = build_response(
        name, seq=1, data=_canonical_json(poisoned_env), flow_id="flow-poison"
    )
    aead_wire = tx_aead.encode(poison_pkt)
    decoded_pkt = rx_aead.decode(aead_wire)
    layer1_aead_accepted = decoded_pkt.verify()
    poison_recs = [
        _integrity_record_from_dict(dict(r))
        for r in json.loads(decoded_pkt.payload["data"])["records"]
    ]
    poison_report = verify_chain_report(
        poison_recs,
        require_signatures=True,
        device_registry=device_registry,
        require_registered_devices=True,
        trusted_anchors=trusted_anchors,
        require_monotonic_timestamps=True,
        max_checkpoint_interval=checkpoint_interval,
        allowed_algorithms={signature_alg},
        expected_device_id=device_id,
    )
    return {
        "served_from_compromised_cs": True,
        "layer1_binary_aead_accepted": layer1_aead_accepted,
        "layer2_integrity_ok": poison_report.ok,
        "layer2_issue_code": poison_report.issues[0].code if poison_report.issues else None,
        "layer2_all_issue_codes": [i.code for i in poison_report.issues],
    }


def evaluate_pool_gateway_cs_and_poisoning(
    *,
    device_id: str,
    batch_id: str,
    records: list[IntegrityRecord],
    device_registry: dict[str, DeviceEnrollment],
    trusted_anchors: set[str],
    checkpoint_interval: int,
    signature_alg: str,
    queries: int = 20,
    channel_secret: str = "gateway-consumer-aead-secret",
    mtu: int = DEFAULT_MTU,
) -> dict[str, Any]:
    """Evaluate real-socket Levis PoolGateway FIB/CS caching + naive & adaptive cache-poisoning defense."""
    name = telemetry_chain_name(device_id, batch_id)
    digest = content_hash(name)
    gateway = PoolGateway(fib=FIBTable(max_entries=64), cs=ContentStore(max_entries=32))

    with LevisIntegrityServer(
        mtu=mtu,
        channel_secret=channel_secret,
        hop_security=HOP_SECURITY_AEAD,
    ) as producer:
        producer.register_chain(
            device_id,
            records,
            batch_id=batch_id,
            checkpoint_interval=checkpoint_interval,
            signature_alg=signature_alg,
        )
        gateway.fib.register(digest, (producer.host, producer.port), rtt_ms=0.5)

        def _upstream_fetch(endpoint: tuple[str, int], _digest: bytes) -> dict[str, Any]:
            return _fetch_raw_envelope_over_tcp(
                endpoint[0],
                endpoint[1],
                name=name,
                channel_secret=channel_secret,
                hop_security=HOP_SECURITY_AEAD,
            )

        miss_ms: list[float] = []
        hit_ms: list[float] = []
        last_valid_env: dict[str, Any] = {}
        for _ in range(queries):
            t0 = time.perf_counter_ns()
            cached_env, from_cache = gateway.resolve_or_fetch(digest, _upstream_fetch)
            last_valid_env = cached_env
            recs = [_integrity_record_from_dict(dict(r)) for r in cached_env["records"]]
            rep = verify_chain_report(
                recs,
                require_signatures=True,
                device_registry=device_registry,
                require_registered_devices=True,
                trusted_anchors=trusted_anchors,
                require_monotonic_timestamps=True,
                max_checkpoint_interval=checkpoint_interval,
                allowed_algorithms={signature_alg},
                expected_device_id=device_id,
            )
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            assert rep.ok, f"Legitimate PoolGateway verify failed: {rep}"
            if from_cache:
                hit_ms.append(elapsed_ms)
            else:
                miss_ms.append(elapsed_ms)

        legit_upstream = gateway.upstream_fetches
        legit_cache_hits = gateway.served_from_cache

        # Attack 1 (Naive): Compromised gateway mutates cached record #2 payload without re-hashing.
        naive_env = json.loads(_canonical_json(last_valid_env))
        naive_env["records"][2]["payload"]["temperature_c"] = 999.9
        gateway.cs.put(digest, naive_env)
        served_naive, from_cache_naive = gateway.resolve_or_fetch(digest, _upstream_fetch)
        assert from_cache_naive is True
        naive_attack = _probe_compromised_gateway_aead(
            name=name,
            poisoned_env=served_naive,
            device_id=device_id,
            device_registry=device_registry,
            trusted_anchors=trusted_anchors,
            checkpoint_interval=checkpoint_interval,
            signature_alg=signature_alg,
            channel_secret=channel_secret,
        )

        # Attack 2 (Adaptive Re-hashing): Compromised gateway mutates record #2 AND recomputes
        # every SHA-256 record_hash and prev_record_hash up through the PQC checkpoint, leaving
        # the checkpoint's PQC signature intact (no sensor private key).
        adaptive_env = json.loads(_canonical_json(last_valid_env))
        adaptive_env["records"][2]["payload"]["temperature_c"] = 999.9
        adaptive_env["records"] = _rehash_chain_dicts_from_index(adaptive_env["records"], 2)
        gateway.cs.put(digest, adaptive_env)
        served_adaptive, from_cache_adaptive = gateway.resolve_or_fetch(digest, _upstream_fetch)
        assert from_cache_adaptive is True
        adaptive_attack = _probe_compromised_gateway_aead(
            name=name,
            poisoned_env=served_adaptive,
            device_id=device_id,
            device_registry=device_registry,
            trusted_anchors=trusted_anchors,
            checkpoint_interval=checkpoint_interval,
            signature_alg=signature_alg,
            channel_secret=channel_secret,
        )

    return {
        "algorithm": signature_alg,
        "checkpoint_interval_k": checkpoint_interval,
        "queries": queries,
        "upstream_fetches": legit_upstream,
        "served_from_cache": legit_cache_hits,
        "cs_hit_ratio_pct": round((legit_cache_hits / queries) * 100.0, 2),
        "legit_hit_ratio_pct": round((len(hit_ms) / queries) * 100.0, 2),
        "upstream_reduction_pct": round(((queries - legit_upstream) / queries) * 100.0, 2),
        "cache_miss_mean_ms": round(sum(miss_ms) / len(miss_ms), 4),
        "cache_hit_mean_ms": round(sum(hit_ms) / len(hit_ms), 4),
        "aead_overhead_bytes": AEAD_OVERHEAD_BYTES,
        "poisoning_attack": naive_attack,
        "adaptive_rehashed_poisoning_attack": adaptive_attack,
    }


class _PoolGatewayTCPServer:
    """Real two-hop networked TCP PoolGateway proxy (Consumer <--AEAD--> Gateway <--AEAD--> Producer)."""

    def __init__(
        self,
        *,
        gateway: PoolGateway | None,
        producer_addr: tuple[str, int],
        digest_to_name: dict[bytes, str],
        consumer_secret: str,
        upstream_secret: str,
        mtu: int = DEFAULT_MTU,
    ) -> None:
        self.gateway = gateway
        self.producer_addr = producer_addr
        self.digest_to_name = digest_to_name
        self.consumer_secret = consumer_secret
        self.upstream_secret = upstream_secret
        self.mtu = mtu
        self.upstream_fetches = 0
        self.cache_hits = 0
        self.last_from_cache = False
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.host, self.port = self._sock.getsockname()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()

    def __enter__(self) -> _PoolGatewayTCPServer:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()

    def _upstream_fetch(self, endpoint: tuple[str, int], digest: bytes) -> dict[str, Any]:
        return _fetch_raw_envelope_over_tcp(
            endpoint[0],
            endpoint[1],
            name=self.digest_to_name[digest],
            channel_secret=self.upstream_secret,
            hop_security=HOP_SECURITY_AEAD,
        )

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle(conn)
            except Exception:
                pass
            finally:
                conn.close()

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        ch = BinarySecureChannel(secret=self.consumer_secret, channel_id="levis-integrity-v2")
        salt_box: list[bytes] = []
        raw_frames = _recv_framed_batch(conn)
        if not raw_frames:
            return
        req_pkt = Packet.decode_levis(_aead_unwrap_raw(ch, raw_frames[0], salt_box))
        if req_pkt.kind != "request":
            return
        digest = req_pkt.name
        if self.gateway is None:
            env = self._upstream_fetch(self.producer_addr, digest)
            from_cache = False
            self.upstream_fetches += 1
        else:
            env, from_cache = self.gateway.resolve_or_fetch(digest, self._upstream_fetch)
            if from_cache:
                self.cache_hits += 1
            else:
                self.upstream_fetches += 1
        self.last_from_cache = from_cache
        name = self.digest_to_name[digest]
        resp_pkt = build_response(
            name,
            seq=req_pkt.seq,
            data=_canonical_json(env),
            flow_id=req_pkt.payload["flow_id"],
        )
        eff_mtu = max(LEVIS_HEADER_SIZE + 64, self.mtu - AEAD_OVERHEAD_BYTES)
        frags = fragment_packet(resp_pkt, mtu=eff_mtu)
        out_frames = [_aead_wrap_raw(ch, f) for f in frags]
        _send_framed_batch(conn, out_frames)
        try:
            ack_frames = _recv_framed_batch(conn)
            if ack_frames:
                _aead_unwrap_raw(ch, ack_frames[0], salt_box)
        except (ConnectionError, OSError, ValueError):
            pass


def evaluate_pool_gateway_zipf_and_poisoning(
    *,
    device_id: str,
    chains_by_batch: dict[str, list[IntegrityRecord]],
    device_registry: dict[str, DeviceEnrollment],
    trusted_anchors: set[str],
    checkpoint_interval: int,
    signature_alg: str,
    cs_capacities: tuple[int, ...] = (0, 8, 16, 32),
    queries: int = 200,
    zipf_alpha: float = 1.0,
    seed: int = 42,
    channel_secret: str = "gateway-zipf-aead-secret",
    mtu: int = DEFAULT_MTU,
) -> dict[str, Any]:
    """Real two-hop TCP PoolGateway Zipf caching sweep + fragmented-AEAD adaptive PQC poisoning."""
    batch_ids = sorted(chains_by_batch.keys())
    catalog_size = len(batch_ids)
    weights = [1.0 / ((rank + 1) ** zipf_alpha) for rank in range(catalog_size)]
    rng = random.Random(seed)
    query_schedule = rng.choices(batch_ids, weights=weights, k=queries)
    consumer_secret = f"{channel_secret}-consumer"

    sweep_results: list[dict[str, Any]] = []
    naive_attack: dict[str, Any] = {}
    adaptive_attack: dict[str, Any] = {}

    with LevisIntegrityServer(
        mtu=mtu,
        channel_secret=channel_secret,
        hop_security=HOP_SECURITY_AEAD,
    ) as producer:
        digest_to_name: dict[bytes, str] = {}
        for bid in batch_ids:
            name = producer.register_chain(
                device_id,
                chains_by_batch[bid],
                batch_id=bid,
                checkpoint_interval=checkpoint_interval,
                signature_alg=signature_alg,
            )
            digest_to_name[content_hash(name)] = name

        for cap in cs_capacities:
            fib = FIBTable(max_entries=max(64, catalog_size * 2))
            for d in digest_to_name:
                fib.register(d, (producer.host, producer.port), rtt_ms=0.5)
            gateway = (
                PoolGateway(fib=fib, cs=ContentStore(max_entries=cap))
                if cap > 0
                else None
            )

            miss_ms: list[float] = []
            hit_ms: list[float] = []
            all_ms: list[float] = []
            with _PoolGatewayTCPServer(
                gateway=gateway,
                producer_addr=(producer.host, producer.port),
                digest_to_name=digest_to_name,
                consumer_secret=consumer_secret,
                upstream_secret=channel_secret,
                mtu=mtu,
            ) as gw_srv:
                for q_idx, bid in enumerate(query_schedule):
                    res, rep = fetch_and_verify_over_levis(
                        gw_srv.host,
                        gw_srv.port,
                        device_id=device_id,
                        batch_id=bid,
                        device_registry=device_registry,
                        trusted_anchors=trusted_anchors,
                        max_checkpoint_interval=checkpoint_interval,
                        allowed_algorithms={signature_alg},
                        channel_secret=consumer_secret,
                        hop_security=HOP_SECURITY_AEAD,
                        seq=q_idx + 1,
                    )
                    assert res.ok and rep.ok, f"Zipf PoolGateway verify failed on {bid}: {rep}"
                    assert res.max_wire_frame_bytes <= mtu
                    all_ms.append(res.rtt_ms)
                    if gw_srv.last_from_cache:
                        hit_ms.append(res.rtt_ms)
                    else:
                        miss_ms.append(res.rtt_ms)

                upstream_fetches = gw_srv.upstream_fetches
                cache_hits = gw_srv.cache_hits

                # On the full-capacity gateway, run both naive and adaptive re-hashed poisoning
                # over the REAL fragmented (<= 1200 B) consumer<->gateway BinarySecureChannel TCP socket!
                if cap == max(cs_capacities) and gateway is not None:
                    hot_bid = batch_ids[0]
                    hot_name = telemetry_chain_name(device_id, hot_bid)
                    hot_digest = content_hash(hot_name)
                    clean_env = gateway.cs.get(hot_digest)
                    assert clean_env is not None

                    # 1. Naive payload mutation in compromised gateway CS
                    naive_env = json.loads(_canonical_json(clean_env))
                    naive_env["records"][2]["payload"]["temperature_c"] = 999.9
                    gateway.cs.put(hot_digest, naive_env)
                    n_res, n_rep = fetch_and_verify_over_levis(
                        gw_srv.host,
                        gw_srv.port,
                        device_id=device_id,
                        batch_id=hot_bid,
                        device_registry=device_registry,
                        trusted_anchors=trusted_anchors,
                        max_checkpoint_interval=checkpoint_interval,
                        allowed_algorithms={signature_alg},
                        channel_secret=consumer_secret,
                        hop_security=HOP_SECURITY_AEAD,
                        seq=queries + 1,
                    )
                    naive_attack = {
                        "served_from_compromised_cs": True,
                        "over_real_fragmented_aead_tcp": True,
                        "max_wire_frame_bytes": n_res.max_wire_frame_bytes,
                        "layer1_binary_aead_accepted": True,
                        "layer2_integrity_ok": n_rep.ok,
                        "layer2_issue_code": n_rep.issues[0].code if n_rep.issues else None,
                    }

                    # 2. Adaptive SHA-256 subchain re-hashing up through the PQC checkpoint
                    adaptive_env = json.loads(_canonical_json(clean_env))
                    adaptive_env["records"][2]["payload"]["temperature_c"] = 999.9
                    adaptive_env["records"] = _rehash_chain_dicts_from_index(
                        adaptive_env["records"], 2
                    )
                    gateway.cs.put(hot_digest, adaptive_env)
                    a_res, a_rep = fetch_and_verify_over_levis(
                        gw_srv.host,
                        gw_srv.port,
                        device_id=device_id,
                        batch_id=hot_bid,
                        device_registry=device_registry,
                        trusted_anchors=trusted_anchors,
                        max_checkpoint_interval=checkpoint_interval,
                        allowed_algorithms={signature_alg},
                        channel_secret=consumer_secret,
                        hop_security=HOP_SECURITY_AEAD,
                        seq=queries + 2,
                    )
                    adaptive_attack = {
                        "served_from_compromised_cs": True,
                        "over_real_fragmented_aead_tcp": True,
                        "max_wire_frame_bytes": a_res.max_wire_frame_bytes,
                        "layer1_binary_aead_accepted": True,
                        "layer2_integrity_ok": a_rep.ok,
                        "layer2_issue_code": a_rep.issues[0].code if a_rep.issues else None,
                    }

            sweep_results.append(
                {
                    "cs_capacity": cap,
                    "queries": queries,
                    "upstream_fetches": upstream_fetches,
                    "cache_hits": cache_hits,
                    "hit_ratio_pct": round((cache_hits / queries) * 100.0, 2),
                    "upstream_reduction_pct": round(((queries - upstream_fetches) / queries) * 100.0, 2),
                    "overall_mean_ms": round(sum(all_ms) / len(all_ms), 4),
                    "miss_mean_ms": round(sum(miss_ms) / len(miss_ms), 4) if miss_ms else 0.0,
                    "hit_mean_ms": round(sum(hit_ms) / len(hit_ms), 4) if hit_ms else 0.0,
                }
            )

    return {
        "algorithm": signature_alg,
        "checkpoint_interval_k": checkpoint_interval,
        "catalog_size": catalog_size,
        "zipf_alpha": zipf_alpha,
        "queries_per_capacity": queries,
        "two_hop_real_aead_tcp": True,
        "aead_overhead_bytes": AEAD_OVERHEAD_BYTES,
        "cs_capacity_sweep": sweep_results,
        "naive_poisoning_attack": naive_attack,
        "adaptive_rehashed_poisoning_attack": adaptive_attack,
    }
