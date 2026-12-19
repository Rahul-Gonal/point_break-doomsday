from __future__ import annotations

from typing import Protocol, runtime_checkable

from models import Node, Packet


@runtime_checkable
class CryptoAdapter(Protocol):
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
    ) -> str: ...

    def verify(self, packet: Packet) -> bool: ...

    def check_and_record_nonce(self, src: str, nonce: str) -> bool: ...

    def reset(self) -> None: ...


@runtime_checkable
class ShardCodec(Protocol):
    codec_mode: str

    def split(self, data: bytes, k: int, n: int) -> list[bytes]: ...

    def reconstruct(self, shards: dict[int, bytes], k: int) -> bytes: ...


@runtime_checkable
class DetectorAdapter(Protocol):
    def record_outcome(self, node_id: str, outcome: str) -> None: ...

    def update_tick(self, nodes: dict[str, Node], tick: int) -> None: ...

    def reset(self) -> None: ...
