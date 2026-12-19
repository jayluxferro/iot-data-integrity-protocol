from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

ALGORITHM_HMAC_SHA256 = "hmac-sha256"
ALGORITHM_ED25519 = "ed25519"
ALGORITHM_ML_DSA_44 = "ml-dsa-44"
ALGORITHM_ML_DSA_65 = "ml-dsa-65"
ALGORITHM_ML_DSA_87 = "ml-dsa-87"
ALGORITHM_HYBRID_ED25519_ML_DSA_44 = "ed25519+ml-dsa-44"
ALGORITHM_SLH_DSA_SHA2_128S = "slh-dsa-sha2-128s"

SUPPORTED_ALGORITHMS: tuple[str, ...] = (
    ALGORITHM_HMAC_SHA256,
    ALGORITHM_ED25519,
    ALGORITHM_ML_DSA_44,
    ALGORITHM_ML_DSA_65,
    ALGORITHM_ML_DSA_87,
    ALGORITHM_HYBRID_ED25519_ML_DSA_44,
    ALGORITHM_SLH_DSA_SHA2_128S,
)

_OPENSSL_ALG_NAMES: dict[str, bytes] = {
    ALGORITHM_ED25519: b"ED25519",
    ALGORITHM_ML_DSA_44: b"ML-DSA-44",
    ALGORITHM_ML_DSA_65: b"ML-DSA-65",
    ALGORITHM_ML_DSA_87: b"ML-DSA-87",
    ALGORITHM_SLH_DSA_SHA2_128S: b"SLH-DSA-SHA2-128s",
}

_RAW_SIGNATURE_SIZES: dict[str, int] = {
    ALGORITHM_HMAC_SHA256: 32,
    ALGORITHM_ED25519: 64,
    ALGORITHM_ML_DSA_44: 2420,
    ALGORITHM_ML_DSA_65: 3309,
    ALGORITHM_ML_DSA_87: 4627,
    ALGORITHM_HYBRID_ED25519_ML_DSA_44: 64 + 2420,
    ALGORITHM_SLH_DSA_SHA2_128S: 7856,
}

_RAW_PUBLIC_KEY_SIZES: dict[str, int] = {
    ALGORITHM_HMAC_SHA256: 0,
    ALGORITHM_ED25519: 32,
    ALGORITHM_ML_DSA_44: 1312,
    ALGORITHM_ML_DSA_65: 1952,
    ALGORITHM_ML_DSA_87: 2592,
    ALGORITHM_HYBRID_ED25519_ML_DSA_44: 32 + 1312,
    ALGORITHM_SLH_DSA_SHA2_128S: 32,
}

_POST_QUANTUM_ALGORITHMS: frozenset[str] = frozenset(
    {
        ALGORITHM_HMAC_SHA256,
        ALGORITHM_ML_DSA_44,
        ALGORITHM_ML_DSA_65,
        ALGORITHM_ML_DSA_87,
        ALGORITHM_HYBRID_ED25519_ML_DSA_44,
        ALGORITHM_SLH_DSA_SHA2_128S,
    }
)

_ASYMMETRIC_ALGORITHMS: frozenset[str] = frozenset(
    {
        ALGORITHM_ED25519,
        ALGORITHM_ML_DSA_44,
        ALGORITHM_ML_DSA_65,
        ALGORITHM_ML_DSA_87,
        ALGORITHM_HYBRID_ED25519_ML_DSA_44,
        ALGORITHM_SLH_DSA_SHA2_128S,
    }
)

HYBRID_DOMAIN_PREFIX = b"iot-integrity-hybrid-v2|ed25519+ml-dsa-44|"


@dataclass(frozen=True, slots=True)
class KeyPair:
    algorithm: str
    public_key: str
    private_key: str


def normalize_algorithm(algorithm: str | None) -> str:
    if algorithm is None:
        return ALGORITHM_HMAC_SHA256
    normalized = algorithm.strip().lower()
    if normalized not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"unsupported signature algorithm: {algorithm!r}; "
            f"expected one of {SUPPORTED_ALGORITHMS}"
        )
    return normalized


def is_asymmetric_algorithm(algorithm: str | None) -> bool:
    return normalize_algorithm(algorithm) in _ASYMMETRIC_ALGORITHMS


def is_post_quantum_algorithm(algorithm: str | None) -> bool:
    return normalize_algorithm(algorithm) in _POST_QUANTUM_ALGORITHMS


def raw_signature_size(algorithm: str) -> int:
    return _RAW_SIGNATURE_SIZES[normalize_algorithm(algorithm)]


def raw_public_key_size(algorithm: str) -> int:
    return _RAW_PUBLIC_KEY_SIZES[normalize_algorithm(algorithm)]


def _candidate_libcrypto_paths() -> list[str]:
    candidates: list[str] = []
    env_path = os.environ.get("IOT_INTEGRITY_LIBCRYPTO")
    if env_path:
        candidates.append(env_path)
    candidates.extend(
        [
            "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
            "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
            "/opt/homebrew/lib/libcrypto.3.dylib",
            "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            "/lib/libcrypto.so.3",
        ]
    )
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)
    return candidates


@lru_cache(maxsize=1)
def _load_libcrypto() -> ctypes.CDLL:
    c_void_p = ctypes.c_void_p
    c_char_p = ctypes.c_char_p
    c_size_t = ctypes.c_size_t
    c_int = ctypes.c_int
    c_long = ctypes.c_long
    c_ubyte_p = ctypes.POINTER(ctypes.c_ubyte)

    last_error: Exception | None = None
    for candidate in _candidate_libcrypto_paths():
        if os.path.isabs(candidate) and not Path(candidate).exists():
            continue
        try:
            lib = ctypes.CDLL(candidate)
            lib.EVP_PKEY_CTX_new_from_name.argtypes = [c_void_p, c_char_p, c_char_p]
            lib.EVP_PKEY_CTX_new_from_name.restype = c_void_p
            lib.EVP_PKEY_CTX_free.argtypes = [c_void_p]
            lib.EVP_PKEY_CTX_free.restype = None

            probe = lib.EVP_PKEY_CTX_new_from_name(None, b"ML-DSA-44", None)
            if not probe:
                continue
            lib.EVP_PKEY_CTX_free(probe)

            lib.EVP_PKEY_keygen_init.argtypes = [c_void_p]
            lib.EVP_PKEY_keygen_init.restype = c_int
            lib.EVP_PKEY_generate.argtypes = [c_void_p, ctypes.POINTER(c_void_p)]
            lib.EVP_PKEY_generate.restype = c_int
            lib.EVP_PKEY_free.argtypes = [c_void_p]
            lib.EVP_PKEY_free.restype = None
            lib.EVP_PKEY_is_a.argtypes = [c_void_p, c_char_p]
            lib.EVP_PKEY_is_a.restype = c_int

            lib.i2d_PUBKEY.argtypes = [c_void_p, ctypes.POINTER(c_ubyte_p)]
            lib.i2d_PUBKEY.restype = c_int
            lib.d2i_PUBKEY.argtypes = [
                ctypes.POINTER(c_void_p),
                ctypes.POINTER(c_ubyte_p),
                c_long,
            ]
            lib.d2i_PUBKEY.restype = c_void_p

            lib.EVP_PKEY2PKCS8.argtypes = [c_void_p]
            lib.EVP_PKEY2PKCS8.restype = c_void_p
            lib.PKCS8_PRIV_KEY_INFO_free.argtypes = [c_void_p]
            lib.PKCS8_PRIV_KEY_INFO_free.restype = None
            lib.i2d_PKCS8_PRIV_KEY_INFO.argtypes = [
                c_void_p,
                ctypes.POINTER(c_ubyte_p),
            ]
            lib.i2d_PKCS8_PRIV_KEY_INFO.restype = c_int
            lib.d2i_PKCS8_PRIV_KEY_INFO.argtypes = [
                ctypes.POINTER(c_void_p),
                ctypes.POINTER(c_ubyte_p),
                c_long,
            ]
            lib.d2i_PKCS8_PRIV_KEY_INFO.restype = c_void_p
            lib.EVP_PKCS82PKEY.argtypes = [c_void_p]
            lib.EVP_PKCS82PKEY.restype = c_void_p

            lib.EVP_MD_CTX_new.argtypes = []
            lib.EVP_MD_CTX_new.restype = c_void_p
            lib.EVP_MD_CTX_free.argtypes = [c_void_p]
            lib.EVP_MD_CTX_free.restype = None

            lib.EVP_DigestSignInit_ex.argtypes = [
                c_void_p,
                ctypes.POINTER(c_void_p),
                c_char_p,
                c_void_p,
                c_char_p,
                c_void_p,
                c_void_p,
            ]
            lib.EVP_DigestSignInit_ex.restype = c_int
            lib.EVP_DigestSign.argtypes = [
                c_void_p,
                c_ubyte_p,
                ctypes.POINTER(c_size_t),
                c_ubyte_p,
                c_size_t,
            ]
            lib.EVP_DigestSign.restype = c_int

            lib.EVP_DigestVerifyInit_ex.argtypes = [
                c_void_p,
                ctypes.POINTER(c_void_p),
                c_char_p,
                c_void_p,
                c_char_p,
                c_void_p,
                c_void_p,
            ]
            lib.EVP_DigestVerifyInit_ex.restype = c_int
            lib.EVP_DigestVerify.argtypes = [
                c_void_p,
                c_ubyte_p,
                c_size_t,
                c_ubyte_p,
                c_size_t,
            ]
            lib.EVP_DigestVerify.restype = c_int

            lib.OpenSSL_version.argtypes = [c_int]
            lib.OpenSSL_version.restype = c_char_p
            return lib
        except OSError as exc:
            last_error = exc
            continue

    raise RuntimeError(
        "OpenSSL 3.5+ libcrypto with ML-DSA support not found; "
        "set IOT_INTEGRITY_LIBCRYPTO to a compatible libcrypto shared library"
    ) from last_error


def openssl_version_string() -> str:
    lib = _load_libcrypto()
    raw = lib.OpenSSL_version(0)
    return raw.decode("utf-8", errors="replace") if raw else "unknown"


def _canonical_json_str(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _export_spki_b64(lib: ctypes.CDLL, pkey: ctypes.c_void_p, algorithm: str) -> str:
    c_ubyte_p = ctypes.POINTER(ctypes.c_ubyte)
    pub_len = lib.i2d_PUBKEY(pkey, None)
    if pub_len <= 0:
        raise RuntimeError(f"OpenSSL i2d_PUBKEY failed for {algorithm}")
    pub_buf = (ctypes.c_ubyte * pub_len)()
    pub_ptr = ctypes.cast(pub_buf, c_ubyte_p)
    if lib.i2d_PUBKEY(pkey, ctypes.byref(pub_ptr)) != pub_len:
        raise RuntimeError(f"OpenSSL i2d_PUBKEY serialization failed for {algorithm}")
    return base64.b64encode(bytes(pub_buf)).decode("ascii")


def _decode_spki_pkey(
    lib: ctypes.CDLL, expected_alg: str, public_key_b64: str
) -> ctypes.c_void_p | None:
    """Decode SPKI DER, enforce exact byte consumption and EVP_PKEY_is_a(expected_alg)."""
    c_ubyte_p = ctypes.POINTER(ctypes.c_ubyte)
    try:
        pub_der = base64.b64decode(public_key_b64, validate=True)
    except Exception:
        return None
    if not pub_der:
        return None
    der_buf = (ctypes.c_ubyte * len(pub_der)).from_buffer_copy(pub_der)
    start_addr = ctypes.addressof(der_buf)
    ptr = ctypes.cast(der_buf, c_ubyte_p)
    pkey = lib.d2i_PUBKEY(None, ctypes.byref(ptr), len(pub_der))
    if not pkey:
        return None
    consumed = ctypes.cast(ptr, ctypes.c_void_p).value - start_addr
    if consumed != len(pub_der):
        lib.EVP_PKEY_free(pkey)
        return None
    if lib.EVP_PKEY_is_a(pkey, _OPENSSL_ALG_NAMES[expected_alg]) != 1:
        lib.EVP_PKEY_free(pkey)
        return None
    return pkey


def _decode_pkcs8_pkey(
    lib: ctypes.CDLL, expected_alg: str, private_key_b64: str
) -> ctypes.c_void_p:
    """Decode PKCS#8 DER private key and enforce exact byte consumption + EVP_PKEY_is_a."""
    c_ubyte_p = ctypes.POINTER(ctypes.c_ubyte)
    priv_der = base64.b64decode(private_key_b64, validate=True)
    if not priv_der:
        raise ValueError("empty PKCS#8 DER private key")
    der_buf = (ctypes.c_ubyte * len(priv_der)).from_buffer_copy(priv_der)
    start_addr = ctypes.addressof(der_buf)
    ptr = ctypes.cast(der_buf, c_ubyte_p)
    p8 = lib.d2i_PKCS8_PRIV_KEY_INFO(None, ctypes.byref(ptr), len(priv_der))
    if not p8:
        raise ValueError("invalid PKCS#8 DER private key")
    try:
        consumed = ctypes.cast(ptr, ctypes.c_void_p).value - start_addr
        if consumed != len(priv_der):
            raise ValueError("trailing bytes in PKCS#8 DER private key")
        pkey = lib.EVP_PKCS82PKEY(p8)
        if not pkey:
            raise ValueError("failed to decode EVP_PKEY from PKCS#8 private key")
        if lib.EVP_PKEY_is_a(pkey, _OPENSSL_ALG_NAMES[expected_alg]) != 1:
            lib.EVP_PKEY_free(pkey)
            raise ValueError(
                f"PKCS#8 private key algorithm does not match expected {expected_alg!r}"
            )
        return pkey
    finally:
        lib.PKCS8_PRIV_KEY_INFO_free(p8)


def _sign_with_pkey(lib: ctypes.CDLL, pkey: ctypes.c_void_p, data: bytes) -> str:
    mctx = lib.EVP_MD_CTX_new()
    if not mctx:
        raise RuntimeError("OpenSSL EVP_MD_CTX_new failed")
    try:
        if lib.EVP_DigestSignInit_ex(mctx, None, None, None, None, pkey, None) != 1:
            raise RuntimeError("OpenSSL EVP_DigestSignInit_ex failed")
        msg_buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        sig_len = ctypes.c_size_t(0)
        if (
            lib.EVP_DigestSign(mctx, None, ctypes.byref(sig_len), msg_buf, len(data))
            != 1
        ):
            raise RuntimeError("OpenSSL EVP_DigestSign length query failed")
        sig_buf = (ctypes.c_ubyte * sig_len.value)()
        if (
            lib.EVP_DigestSign(mctx, sig_buf, ctypes.byref(sig_len), msg_buf, len(data))
            != 1
        ):
            raise RuntimeError("OpenSSL EVP_DigestSign signing failed")
        return base64.b64encode(bytes(sig_buf[: sig_len.value])).decode("ascii")
    finally:
        lib.EVP_MD_CTX_free(mctx)


def _verify_with_pkey(
    lib: ctypes.CDLL,
    expected_alg: str,
    pkey: ctypes.c_void_p,
    data: bytes,
    signature_b64: str,
) -> bool:
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except Exception:
        return False
    if len(sig_bytes) != _RAW_SIGNATURE_SIZES[expected_alg]:
        return False
    mctx = lib.EVP_MD_CTX_new()
    if not mctx:
        return False
    try:
        if lib.EVP_DigestVerifyInit_ex(mctx, None, None, None, None, pkey, None) != 1:
            return False
        msg_buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        sig_buf = (ctypes.c_ubyte * len(sig_bytes)).from_buffer_copy(sig_bytes)
        return lib.EVP_DigestVerify(mctx, sig_buf, len(sig_bytes), msg_buf, len(data)) == 1
    finally:
        lib.EVP_MD_CTX_free(mctx)


def hybrid_signing_input(canonical_public_key: str, data: bytes) -> bytes:
    """Domain-separated, public-key-bound message combiner for ed25519+ml-dsa-44.

    Prevents cross-protocol signature stripping (Strong Non-Separability) and
    duplicate-signature key-substitution (DSKS/CEO) attacks if either component breaks.
    """
    pk_hash = hashlib.sha256(canonical_public_key.encode("utf-8")).digest()
    msg_hash = hashlib.sha256(data).digest()
    return HYBRID_DOMAIN_PREFIX + pk_hash + msg_hash


def validate_public_key(algorithm: str, public_key: str) -> None:
    """Validate that public_key is well-formed and matches the exact expected algorithm."""
    alg = normalize_algorithm(algorithm)
    if not is_asymmetric_algorithm(alg):
        raise ValueError(f"validate_public_key expects an asymmetric algorithm, got {alg!r}")
    lib = _load_libcrypto()
    if alg == ALGORITHM_HYBRID_ED25519_ML_DSA_44:
        try:
            pub_obj = json.loads(public_key)
        except Exception as exc:
            raise ValueError("hybrid public_key must be canonical JSON") from exc
        if (
            not isinstance(pub_obj, dict)
            or set(pub_obj.keys()) != {ALGORITHM_ED25519, ALGORITHM_ML_DSA_44}
            or public_key != _canonical_json_str(pub_obj)
        ):
            raise ValueError(
                "hybrid public_key must be canonical JSON with exact keys ed25519 and ml-dsa-44"
            )
        for comp in (ALGORITHM_ED25519, ALGORITHM_ML_DSA_44):
            val = pub_obj.get(comp)
            if not isinstance(val, str):
                raise ValueError(f"hybrid public_key[{comp!r}] must be a string")
            pkey = _decode_spki_pkey(lib, comp, val)
            if not pkey:
                raise ValueError(
                    f"hybrid public_key[{comp!r}] is not a valid {comp} SPKI DER key"
                )
            lib.EVP_PKEY_free(pkey)
        return
    pkey = _decode_spki_pkey(lib, alg, public_key)
    if not pkey:
        raise ValueError(f"public_key is not a valid {alg} SPKI DER key")
    lib.EVP_PKEY_free(pkey)


def _openssl_keygen(algorithm: str) -> KeyPair:
    lib = _load_libcrypto()
    c_ubyte_p = ctypes.POINTER(ctypes.c_ubyte)
    alg_name = _OPENSSL_ALG_NAMES[algorithm]
    ctx = lib.EVP_PKEY_CTX_new_from_name(None, alg_name, None)
    if not ctx:
        raise RuntimeError(f"OpenSSL EVP_PKEY_CTX_new_from_name failed for {algorithm}")
    pkey = ctypes.c_void_p()
    try:
        if lib.EVP_PKEY_keygen_init(ctx) != 1:
            raise RuntimeError(f"OpenSSL EVP_PKEY_keygen_init failed for {algorithm}")
        if lib.EVP_PKEY_generate(ctx, ctypes.byref(pkey)) != 1 or not pkey.value:
            raise RuntimeError(f"OpenSSL EVP_PKEY_generate failed for {algorithm}")

        pub_b64 = _export_spki_b64(lib, pkey, algorithm)

        p8 = lib.EVP_PKEY2PKCS8(pkey)
        if not p8:
            raise RuntimeError(f"OpenSSL EVP_PKEY2PKCS8 failed for {algorithm}")
        try:
            priv_len = lib.i2d_PKCS8_PRIV_KEY_INFO(p8, None)
            if priv_len <= 0:
                raise RuntimeError(
                    f"OpenSSL i2d_PKCS8_PRIV_KEY_INFO failed for {algorithm}"
                )
            priv_buf = (ctypes.c_ubyte * priv_len)()
            priv_ptr = ctypes.cast(priv_buf, c_ubyte_p)
            if lib.i2d_PKCS8_PRIV_KEY_INFO(p8, ctypes.byref(priv_ptr)) != priv_len:
                raise RuntimeError(
                    f"OpenSSL PKCS#8 DER serialization failed for {algorithm}"
                )
            priv_b64 = base64.b64encode(bytes(priv_buf)).decode("ascii")
        finally:
            lib.PKCS8_PRIV_KEY_INFO_free(p8)

        return KeyPair(algorithm=algorithm, public_key=pub_b64, private_key=priv_b64)
    finally:
        lib.EVP_PKEY_CTX_free(ctx)
        if pkey.value:
            lib.EVP_PKEY_free(pkey)


def _openssl_sign(expected_alg: str, private_key_b64: str, data: bytes) -> str:
    lib = _load_libcrypto()
    pkey = _decode_pkcs8_pkey(lib, expected_alg, private_key_b64)
    try:
        return _sign_with_pkey(lib, pkey, data)
    finally:
        lib.EVP_PKEY_free(pkey)


def _openssl_verify(
    expected_alg: str, public_key_b64: str, data: bytes, signature_b64: str
) -> bool:
    lib = _load_libcrypto()
    pkey = _decode_spki_pkey(lib, expected_alg, public_key_b64)
    if not pkey:
        return False
    try:
        return _verify_with_pkey(lib, expected_alg, pkey, data, signature_b64)
    finally:
        lib.EVP_PKEY_free(pkey)


class PreloadedKeyContext:
    """Context manager holding parsed OpenSSL EVP_PKEY handle(s) for zero-reparse C-speed ops."""

    def __init__(self, algorithm: str, *, private_key: str | None = None, public_key: str | None = None) -> None:
        self.algorithm = normalize_algorithm(algorithm)
        self._private_key = private_key
        self._public_key = public_key
        self._handles: dict[str, ctypes.c_void_p] = {}
        self._hybrid_pub: str | None = None

    def __enter__(self) -> PreloadedKeyContext:
        if self.algorithm == ALGORITHM_HMAC_SHA256:
            return self
        lib = _load_libcrypto()
        try:
            if self.algorithm == ALGORITHM_HYBRID_ED25519_ML_DSA_44:
                if self._private_key is not None:
                    parsed = json.loads(self._private_key)
                    ed_pk = _decode_pkcs8_pkey(lib, ALGORITHM_ED25519, parsed[ALGORITHM_ED25519])
                    self._handles["priv_ed"] = ed_pk
                    ml_pk = _decode_pkcs8_pkey(lib, ALGORITHM_ML_DSA_44, parsed[ALGORITHM_ML_DSA_44])
                    self._handles["priv_ml"] = ml_pk
                    self._hybrid_pub = _canonical_json_str(
                        {
                            ALGORITHM_ED25519: _export_spki_b64(lib, ed_pk, ALGORITHM_ED25519),
                            ALGORITHM_ML_DSA_44: _export_spki_b64(lib, ml_pk, ALGORITHM_ML_DSA_44),
                        }
                    )
                if self._public_key is not None:
                    validate_public_key(self.algorithm, self._public_key)
                    pub_obj = json.loads(self._public_key)
                    self._handles["pub_ed"] = _decode_spki_pkey(lib, ALGORITHM_ED25519, pub_obj[ALGORITHM_ED25519])
                    self._handles["pub_ml"] = _decode_spki_pkey(lib, ALGORITHM_ML_DSA_44, pub_obj[ALGORITHM_ML_DSA_44])
                    self._hybrid_pub = self._public_key
                return self

            if self._private_key is not None:
                self._handles["priv"] = _decode_pkcs8_pkey(lib, self.algorithm, self._private_key)
            if self._public_key is not None:
                pkey = _decode_spki_pkey(lib, self.algorithm, self._public_key)
                if not pkey:
                    raise ValueError(f"invalid {self.algorithm} SPKI public key")
                self._handles["pub"] = pkey
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *args: object) -> None:
        if self._handles:
            lib = _load_libcrypto()
            for handle in self._handles.values():
                if handle:
                    lib.EVP_PKEY_free(handle)
            self._handles.clear()

    def sign(self, data: bytes) -> str:
        if self.algorithm == ALGORITHM_HMAC_SHA256:
            assert self._private_key is not None
            return hmac.new(self._private_key.encode("utf-8"), data, hashlib.sha256).hexdigest()
        lib = _load_libcrypto()
        if self.algorithm == ALGORITHM_HYBRID_ED25519_ML_DSA_44:
            assert self._hybrid_pub is not None
            bound = hybrid_signing_input(self._hybrid_pub, data)
            ed_sig = _sign_with_pkey(lib, self._handles["priv_ed"], bound)
            ml_sig = _sign_with_pkey(lib, self._handles["priv_ml"], bound)
            return _canonical_json_str({ALGORITHM_ED25519: ed_sig, ALGORITHM_ML_DSA_44: ml_sig})
        return _sign_with_pkey(lib, self._handles["priv"], data)

    def verify(self, data: bytes, signature: str) -> bool:
        if self.algorithm == ALGORITHM_HMAC_SHA256:
            assert self._public_key is not None
            expected = hmac.new(self._public_key.encode("utf-8"), data, hashlib.sha256).hexdigest()
            return hmac.compare_digest(signature, expected)
        lib = _load_libcrypto()
        if self.algorithm == ALGORITHM_HYBRID_ED25519_ML_DSA_44:
            assert self._hybrid_pub is not None
            try:
                sig_obj = json.loads(signature)
            except Exception:
                return False
            if (
                not isinstance(sig_obj, dict)
                or set(sig_obj.keys()) != {ALGORITHM_ED25519, ALGORITHM_ML_DSA_44}
                or not isinstance(sig_obj.get(ALGORITHM_ED25519), str)
                or not isinstance(sig_obj.get(ALGORITHM_ML_DSA_44), str)
                or signature != _canonical_json_str(sig_obj)
            ):
                return False
            bound = hybrid_signing_input(self._hybrid_pub, data)
            return _verify_with_pkey(
                lib, ALGORITHM_ED25519, self._handles["pub_ed"], bound, sig_obj[ALGORITHM_ED25519]
            ) and _verify_with_pkey(
                lib, ALGORITHM_ML_DSA_44, self._handles["pub_ml"], bound, sig_obj[ALGORITHM_ML_DSA_44]
            )
        return _verify_with_pkey(lib, self.algorithm, self._handles["pub"], data, signature)


def generate_keypair(algorithm: str) -> KeyPair:
    alg = normalize_algorithm(algorithm)
    if alg == ALGORITHM_HMAC_SHA256:
        secret = secrets.token_hex(32)
        return KeyPair(algorithm=alg, public_key=secret, private_key=secret)
    if alg == ALGORITHM_HYBRID_ED25519_ML_DSA_44:
        ed = _openssl_keygen(ALGORITHM_ED25519)
        ml = _openssl_keygen(ALGORITHM_ML_DSA_44)
        pub = _canonical_json_str(
            {ALGORITHM_ED25519: ed.public_key, ALGORITHM_ML_DSA_44: ml.public_key}
        )
        priv = _canonical_json_str(
            {ALGORITHM_ED25519: ed.private_key, ALGORITHM_ML_DSA_44: ml.private_key}
        )
        return KeyPair(algorithm=alg, public_key=pub, private_key=priv)
    return _openssl_keygen(alg)


def sign_bytes(algorithm: str, private_key: str, data: bytes) -> str:
    alg = normalize_algorithm(algorithm)
    if alg == ALGORITHM_HMAC_SHA256:
        return hmac.new(
            private_key.encode("utf-8"), data, hashlib.sha256
        ).hexdigest()
    if alg == ALGORITHM_HYBRID_ED25519_ML_DSA_44:
        parsed = json.loads(private_key)
        lib = _load_libcrypto()
        ed_pkey = _decode_pkcs8_pkey(lib, ALGORITHM_ED25519, parsed[ALGORITHM_ED25519])
        ml_pkey = None
        try:
            ml_pkey = _decode_pkcs8_pkey(lib, ALGORITHM_ML_DSA_44, parsed[ALGORITHM_ML_DSA_44])
            canonical_pub = _canonical_json_str(
                {
                    ALGORITHM_ED25519: _export_spki_b64(lib, ed_pkey, ALGORITHM_ED25519),
                    ALGORITHM_ML_DSA_44: _export_spki_b64(lib, ml_pkey, ALGORITHM_ML_DSA_44),
                }
            )
            bound = hybrid_signing_input(canonical_pub, data)
            ed_sig = _sign_with_pkey(lib, ed_pkey, bound)
            ml_sig = _sign_with_pkey(lib, ml_pkey, bound)
            return _canonical_json_str(
                {ALGORITHM_ED25519: ed_sig, ALGORITHM_ML_DSA_44: ml_sig}
            )
        finally:
            lib.EVP_PKEY_free(ed_pkey)
            if ml_pkey:
                lib.EVP_PKEY_free(ml_pkey)
    return _openssl_sign(alg, private_key, data)


def verify_bytes(
    algorithm: str, public_key: str, data: bytes, signature: str
) -> bool:
    alg = normalize_algorithm(algorithm)
    if alg == ALGORITHM_HMAC_SHA256:
        expected = hmac.new(
            public_key.encode("utf-8"), data, hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(signature, expected)
    if alg == ALGORITHM_HYBRID_ED25519_ML_DSA_44:
        try:
            pub_obj = json.loads(public_key)
            sig_obj = json.loads(signature)
        except Exception:
            return False
        if (
            not isinstance(pub_obj, dict)
            or not isinstance(sig_obj, dict)
            or set(pub_obj.keys()) != {ALGORITHM_ED25519, ALGORITHM_ML_DSA_44}
            or set(sig_obj.keys()) != {ALGORITHM_ED25519, ALGORITHM_ML_DSA_44}
            or public_key != _canonical_json_str(pub_obj)
            or signature != _canonical_json_str(sig_obj)
        ):
            return False
        ed_pub = pub_obj.get(ALGORITHM_ED25519)
        ml_pub = pub_obj.get(ALGORITHM_ML_DSA_44)
        ed_sig = sig_obj.get(ALGORITHM_ED25519)
        ml_sig = sig_obj.get(ALGORITHM_ML_DSA_44)
        if not (
            isinstance(ed_pub, str)
            and isinstance(ml_pub, str)
            and isinstance(ed_sig, str)
            and isinstance(ml_sig, str)
        ):
            return False
        bound = hybrid_signing_input(public_key, data)
        return _openssl_verify(ALGORITHM_ED25519, ed_pub, bound, ed_sig) and _openssl_verify(
            ALGORITHM_ML_DSA_44, ml_pub, bound, ml_sig
        )
    return _openssl_verify(alg, public_key, data, signature)
