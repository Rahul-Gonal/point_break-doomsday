from __future__ import annotations

import itertools
import unittest

from models import Packet, PacketStatus, Priority
from network.interfaces import CryptoAdapter, ShardCodec
from security import HmacSecurityAdapter, ShamirGF256Codec


class TestSecurity(unittest.TestCase):
    def test_protocol_compliance_and_codec_mode(self) -> None:
        crypto = HmacSecurityAdapter(seed=42)
        codec = ShamirGF256Codec(seed=42)
        self.assertIsInstance(crypto, CryptoAdapter)
        self.assertIsInstance(codec, ShardCodec)
        self.assertEqual(codec.codec_mode, "real")

    def test_shamir_all_k_combinations(self) -> None:
        cases = [
            (b"MOBIUS-3-OF-5", 3, 5),
            (b"WAKANDA-2-OF-4", 2, 4),
            (b"QUORUM-4-OF-5", 4, 5),
            (b"SINGLE-1-OF-1", 1, 1),
            (b"", 3, 5),
            ("🛡️ Wakanda Forever ⚡🌍".encode("utf-8"), 3, 5),
            (bytes((i * 37) % 256 for i in range(4096)), 3, 5),
        ]
        codec = ShamirGF256Codec(seed=123)
        for payload, k, n in cases:
            shards = codec.split(payload, k, n)
            self.assertEqual(len(shards), n)
            # Check equal lengths
            self.assertEqual(len({len(s) for s in shards}), 1)
            # All k-subsets must reconstruct identically
            for combo in itertools.combinations(range(n), k):
                subset = {idx: shards[idx] for idx in combo}
                self.assertEqual(codec.reconstruct(subset, k), payload)

    def test_shamir_threshold_secrecy_and_errors(self) -> None:
        secret = b"TOP-SECRET-VIBRANIUM-COORDS-9941"
        codec = ShamirGF256Codec(seed=7)
        shards = codec.split(secret, 3, 5)

        # < k shards must not contain plaintext and must fail reconstruct
        for i in range(5):
            self.assertNotIn(secret, shards[i])
        with self.assertRaises(ValueError):
            codec.reconstruct({0: shards[0], 1: shards[1]}, 3)

        # Invalid k, n parameters
        for k, n in ((0, 3), (4, 3), (1, 256), (-1, 5)):
            with self.assertRaises(ValueError):
                codec.split(b"abc", k, n)

        # Out-of-range index and mismatched header index
        with self.assertRaises(ValueError):
            codec.reconstruct({0: shards[0], 1: shards[1], 255: shards[2]}, 3)
        with self.assertRaises(ValueError):
            codec.reconstruct({0: shards[0], 1: shards[1], 4: shards[2]}, 3)

        # Corrupted shard must fail integrity check cleanly
        bad = bytearray(shards[2])
        bad[-1] ^= 0x5A
        subset = {0: shards[0], 1: shards[1], 2: bytes(bad)}
        self.assertFalse(codec.verify_integrity(subset, 3))
        with self.assertRaises(ValueError):
            codec.reconstruct(subset, 3)

    def test_hmac_sign_verify_tamper_replay_and_lifecycle(self) -> None:
        crypto = HmacSecurityAdapter(seed=42, max_nonces_per_sender=4)
        payload_hex = b"hello-mesh".hex()
        sig = crypto.sign("R_A", "msg-1", payload_hex, "n-001", None, None, None, None)

        pkt = Packet(
            packet_id="pkt-1",
            msg_id="msg-1",
            src="R_A",
            dst="R_CORE",
            priority=Priority.STATUS.value,
            payload_hex=payload_hex,
            created_tick=0,
            delivered_tick=None,
            expires_tick=10,
            ttl=10,
            nonce="n-001",
            signature=sig,
            route_history=["R_A"],
            status=PacketStatus.QUEUED.value,
            is_tampered=False,
            group_id=None,
            shard_index=None,
            threshold=None,
            total_shards=None,
        )
        self.assertTrue(crypto.verify(pkt))

        # 1-byte tamper must fail even if is_tampered stays False
        raw = bytearray.fromhex(pkt.payload_hex)
        raw[0] ^= 0x01
        pkt.payload_hex = raw.hex()
        self.assertFalse(crypto.verify(pkt))
        pkt.payload_hex = payload_hex

        # Replay nonce cache
        self.assertTrue(crypto.check_and_record_nonce("R_A", "n-001"))
        self.assertFalse(crypto.check_and_record_nonce("R_A", "n-001"))
        crypto.reset()
        self.assertTrue(crypto.check_and_record_nonce("R_A", "n-001"))

        # Bounded cache evicts oldest nonce once capacity exceeded
        for idx in range(5):
            self.assertTrue(crypto.check_and_record_nonce("R_A", f"b-{idx}"))
        self.assertTrue(crypto.check_and_record_nonce("R_A", "n-001"))

        # Key rotation invalidates old signature
        self.assertEqual(crypto.rotate_key("R_A"), 1)
        self.assertFalse(crypto.verify(pkt))
        new_sig = crypto.sign("R_A", "msg-1", payload_hex, "n-002", None, None, None, None)
        pkt.nonce = "n-002"
        pkt.signature = new_sig
        self.assertTrue(crypto.verify(pkt))

        # Revocation blocks verify and sign
        crypto.revoke_node("R_A")
        self.assertTrue(crypto.is_revoked("R_A"))
        self.assertFalse(crypto.verify(pkt))
        with self.assertRaises(ValueError):
            crypto.sign("R_A", "msg-2", payload_hex, "n-003", None, None, None, None)


if __name__ == "__main__":
    unittest.main()
