from __future__ import annotations

import hashlib
import hmac
import random
import secrets
import struct

_POLY = 0x11B
_GENERATOR = 0x03
_TAG_LEN = 8
_HEADER_LEN = 3
_LEN_PREFIX = 4
_TRAILER_OVERHEAD = _LEN_PREFIX + _TAG_LEN


def _build_gf256_tables() -> tuple[list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    val = 1
    for i in range(255):
        exp[i] = val
        exp[i + 255] = val
        log[val] = i
        # Multiply val by generator 0x03 in GF(2^8) / 0x11B
        dbl = val << 1
        if dbl & 0x100:
            dbl ^= _POLY
        val = dbl ^ val
    return exp, log


_EXP, _LOG = _build_gf256_tables()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    if a == 0:
        return 0
    return _EXP[_LOG[a] + 255 - _LOG[b]]


def _eval_poly(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = _gf_mul(acc, x) ^ c
    return acc


def _lagrange_at_zero(points: list[tuple[int, int]]) -> int:
    secret = 0
    m = len(points)
    for i in range(m):
        xi, yi = points[i]
        num = 1
        den = 1
        for j in range(m):
            if i == j:
                continue
            xj = points[j][0]
            num = _gf_mul(num, xj)
            den = _gf_mul(den, xi ^ xj)
        secret ^= _gf_mul(yi, _gf_div(num, den))
    return secret


class ShamirGF256Codec:
    """
    Byte-wise Shamir's Secret Sharing over GF(256) (poly 0x11B, generator 0x03).
    Shard format: [idx:1B][k:1B][n:1B] + shamir(x=idx+1, len:4B + sha256[:8] + data).
    """

    codec_mode: str = "real"

    def __init__(self, seed: int | None = None) -> None:
        self._seed = seed
        self._rng: random.Random | None = random.Random(seed) if seed is not None else None

    def _random_nonzero_coeffs(self, count: int) -> list[int]:
        if count <= 0:
            return []
        if self._rng is not None:
            return [self._rng.randrange(0, 256) for _ in range(count)]
        return list(secrets.token_bytes(count))

    @staticmethod
    def _pack_secret(data: bytes) -> bytes:
        tag = hashlib.sha256(data).digest()[:_TAG_LEN]
        return struct.pack(">I", len(data)) + tag + data

    @staticmethod
    def _unpack_and_verify(blob: bytes) -> bytes:
        if len(blob) < _TRAILER_OVERHEAD:
            raise ValueError("Reconstructed secret is truncated")
        expected_len = struct.unpack(">I", blob[:_LEN_PREFIX])[0]
        tag = blob[_LEN_PREFIX:_TRAILER_OVERHEAD]
        payload = blob[_TRAILER_OVERHEAD:]
        if expected_len != len(payload):
            raise ValueError("Shard integrity verification failed (length mismatch)")
        actual_tag = hashlib.sha256(payload).digest()[:_TAG_LEN]
        if not hmac.compare_digest(tag, actual_tag):
            raise ValueError("Shard integrity verification failed (digest mismatch)")
        return payload

    def split(self, data: bytes, k: int, n: int) -> list[bytes]:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data must be bytes")
        if not (1 <= k <= n <= 255):
            raise ValueError(f"Invalid k-of-n parameters: k={k}, n={n}")

        secret = self._pack_secret(bytes(data))
        secret_len = len(secret)
        buffers = [bytearray(_HEADER_LEN + secret_len) for _ in range(n)]
        for idx in range(n):
            buffers[idx][0] = idx
            buffers[idx][1] = k
            buffers[idx][2] = n

        xs = [idx + 1 for idx in range(n)]
        for pos, byte_val in enumerate(secret):
            coeffs = [byte_val] + self._random_nonzero_coeffs(k - 1)
            out_pos = _HEADER_LEN + pos
            for idx, x in enumerate(xs):
                buffers[idx][out_pos] = _eval_poly(coeffs, x)

        return [bytes(b) for b in buffers]

    def reconstruct(self, shards: dict[int, bytes], k: int) -> bytes:
        if not (1 <= k <= 255):
            raise ValueError(f"Invalid threshold k={k}")
        if not isinstance(shards, dict) or len(shards) < k:
            raise ValueError(f"Need at least {k} shards to reconstruct, got {len(shards)}")

        validated: list[tuple[int, bytes]] = []
        seen_indices: set[int] = set()
        expected_n: int | None = None
        expected_body_len: int | None = None

        for idx in sorted(shards.keys()):
            if not isinstance(idx, int) or not (0 <= idx < 255):
                raise ValueError(f"Shard index out of range: {idx}")
            if idx in seen_indices:
                raise ValueError(f"Duplicate shard index: {idx}")
            raw = shards[idx]
            if not isinstance(raw, (bytes, bytearray)) or len(raw) < _HEADER_LEN + _TRAILER_OVERHEAD:
                raise ValueError(f"Malformed shard at index {idx}")
            s_idx, s_k, s_n = raw[0], raw[1], raw[2]
            if s_idx != idx or s_k != k or not (k <= s_n <= 255) or idx >= s_n:
                raise ValueError(f"Shard header mismatch at index {idx}")
            if expected_n is None:
                expected_n = s_n
            elif s_n != expected_n:
                raise ValueError(f"Inconsistent total shard count at index {idx}")
            body = bytes(raw[_HEADER_LEN:])
            if expected_body_len is None:
                expected_body_len = len(body)
            elif len(body) != expected_body_len:
                raise ValueError(f"Unequal shard length at index {idx}")
            seen_indices.add(idx)
            validated.append((idx + 1, body))

        chosen = validated[:k]
        assert expected_body_len is not None
        out = bytearray(expected_body_len)
        for pos in range(expected_body_len):
            pts = [(x, body[pos]) for x, body in chosen]
            out[pos] = _lagrange_at_zero(pts)

        return self._unpack_and_verify(bytes(out))

    def verify_integrity(self, shards: dict[int, bytes], k: int) -> bool:
        try:
            self.reconstruct(shards, k)
            return True
        except (ValueError, TypeError, ZeroDivisionError):
            return False


ShamirShardCodec = ShamirGF256Codec


def create_shard_codec(seed: int | None = None) -> ShamirGF256Codec:
    return ShamirGF256Codec(seed=seed)
