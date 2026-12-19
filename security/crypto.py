from __future__ import annotations

import hashlib
import hmac
import secrets
from collections import OrderedDict

from models import Packet

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore[import-not-found]
        Ed25519PrivateKey as _Ed25519PrivateKey,
    )

    HAS_ED25519 = True
except ImportError:
    _Ed25519PrivateKey = None
    HAS_ED25519 = False


class HmacSecurityAdapter:
    """Stdlib HMAC-SHA256 authentication, key lifecycle, and bounded replay guard."""

    def __init__(self, seed: int | None = 42, max_nonces_per_sender: int = 4096) -> None:
        if max_nonces_per_sender < 1:
            raise ValueError("max_nonces_per_sender must be >= 1")
        self._seed: int | None = seed
        self._max_nonces: int = max_nonces_per_sender
        self._keys: dict[str, bytes] = {}
        self._revoked: set[str] = set()
        self._key_versions: dict[str, int] = {}
        self._seen_nonces: dict[str, OrderedDict[str, None]] = {}

    def _node_key(self, node_id: str) -> bytes:
        key = self._keys.get(node_id)
        if key is None:
            if self._seed is not None:
                material = f"mobius-hmac-key:{self._seed}:{node_id}:0".encode("utf-8")
                key = hashlib.sha256(material).digest()
            else:
                key = secrets.token_bytes(32)
            self._keys[node_id] = key
            self._key_versions.setdefault(node_id, 0)
        return key

    @staticmethod
    def _canonical_fields(
        src: str,
        msg_id: str,
        payload_hex: str,
        nonce: str,
        group_id: str | None,
        shard_index: int | None,
        threshold: int | None,
        total_shards: int | None,
    ) -> bytes:
        parts = [
            src,
            msg_id,
            payload_hex,
            nonce,
            group_id or "",
            "" if shard_index is None else str(shard_index),
            "" if threshold is None else str(threshold),
            "" if total_shards is None else str(total_shards),
        ]
        return "|".join(parts).encode("utf-8")

    def sign(
        self,
        src: str,
        msg_id: str,
        payload_hex: str,
        nonce: str,
        group_id: str | None,
        shard_index: int | None,
        threshold: int | None,
        total_shards: int | None,
    ) -> str:
        if src in self._revoked:
            raise ValueError(f"Node key revoked: {src}")
        msg = self._canonical_fields(
            src, msg_id, payload_hex, nonce, group_id, shard_index, threshold, total_shards
        )
        return hmac.new(self._node_key(src), msg, hashlib.sha256).hexdigest()

    def verify(self, packet: Packet) -> bool:
        if packet.src in self._revoked or not packet.signature:
            return False
        msg = self._canonical_fields(
            packet.src,
            packet.msg_id,
            packet.payload_hex,
            packet.nonce,
            packet.group_id,
            packet.shard_index,
            packet.threshold,
            packet.total_shards,
        )
        expected = hmac.new(self._node_key(packet.src), msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, packet.signature)

    def check_and_record_nonce(self, src: str, nonce: str) -> bool:
        seen = self._seen_nonces.setdefault(src, OrderedDict())
        if nonce in seen:
            return False
        seen[nonce] = None
        while len(seen) > self._max_nonces:
            seen.popitem(last=False)
        return True

    def rotate_key(self, node_id: str) -> int:
        version = self._key_versions.get(node_id, 0) + 1
        self._key_versions[node_id] = version
        self._keys[node_id] = secrets.token_bytes(32)
        self._revoked.discard(node_id)
        return version

    def revoke_node(self, node_id: str) -> None:
        self._revoked.add(node_id)

    def is_revoked(self, node_id: str) -> bool:
        return node_id in self._revoked

    def key_version(self, node_id: str) -> int:
        return self._key_versions.get(node_id, 0)

    def reset(self, seed: int | None = None) -> None:
        if seed is not None:
            self._seed = seed
            self._keys.clear()
            self._key_versions.clear()
            self._revoked.clear()
        self._seen_nonces.clear()
