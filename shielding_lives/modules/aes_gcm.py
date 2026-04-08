"""
Module 1: AES-256-GCM Encryption
=================================
Shielding Lives – Hierarchical Quantum-Hybrid Framework
Data Layer: Encrypts EHR / Medical Image payloads at the source device.

AES-256-GCM provides:
  • 256-bit symmetric confidentiality
  • Built-in authentication tag (128-bit) — detects tampering
  • Nonce-based (96-bit IV) to prevent replay attacks

Usage flow:
    key        = AESLayer.generate_key()
    ciphertext, nonce, tag = AESLayer.encrypt(key, plaintext, aad)
    plaintext  = AESLayer.decrypt(key, ciphertext, nonce, tag, aad)
"""

import os
import time
import json
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESLayer:
    """
    AES-256-GCM Data Layer for EHR / Medical Image encryption.
    The AES key itself is later wrapped by the Kyber/RSA hybrid layer.
    """

    KEY_SIZE_BYTES = 32   # 256-bit key
    NONCE_SIZE_BYTES = 12  # 96-bit nonce (GCM standard)

    # ------------------------------------------------------------------ #
    #  Key Management                                                      #
    # ------------------------------------------------------------------ #

    @staticmethod
    def generate_key() -> bytes:
        """Generate a cryptographically random 256-bit AES session key."""
        return os.urandom(AESLayer.KEY_SIZE_BYTES)

    # ------------------------------------------------------------------ #
    #  Encryption                                                          #
    # ------------------------------------------------------------------ #

    @staticmethod
    def encrypt(key: bytes, plaintext: bytes,
                aad: bytes = b"") -> tuple[bytes, bytes, bytes]:
        """
        Encrypt plaintext with AES-256-GCM.

        Args:
            key       : 32-byte AES key
            plaintext : raw EHR data or medical image bytes
            aad       : Additional Authenticated Data (e.g. patient ID header)
                        — authenticated but NOT encrypted

        Returns:
            (ciphertext, nonce, tag)  – all as bytes objects
        """
        if len(key) != AESLayer.KEY_SIZE_BYTES:
            raise ValueError(f"Key must be {AESLayer.KEY_SIZE_BYTES} bytes "
                             f"(got {len(key)})")

        nonce = os.urandom(AESLayer.NONCE_SIZE_BYTES)
        aesgcm = AESGCM(key)

        # cryptography library appends the 16-byte tag to ciphertext
        ct_with_tag = aesgcm.encrypt(nonce, plaintext, aad or None)

        # Split ciphertext and authentication tag
        ciphertext = ct_with_tag[:-16]
        tag = ct_with_tag[-16:]

        return ciphertext, nonce, tag

    # ------------------------------------------------------------------ #
    #  Decryption                                                          #
    # ------------------------------------------------------------------ #

    @staticmethod
    def decrypt(key: bytes, ciphertext: bytes,
                nonce: bytes, tag: bytes,
                aad: bytes = b"") -> bytes:
        """
        Decrypt and authenticate an AES-256-GCM ciphertext.

        Raises cryptography.exceptions.InvalidTag if authentication fails
        (tampered ciphertext or wrong key).
        """
        aesgcm = AESGCM(key)
        ct_with_tag = ciphertext + tag
        return aesgcm.decrypt(nonce, ct_with_tag, aad or None)

    # ------------------------------------------------------------------ #
    #  Serialization helpers (for transmission / logging)                 #
    # ------------------------------------------------------------------ #

    @staticmethod
    def serialize_packet(ciphertext: bytes, nonce: bytes,
                         tag: bytes, aad: bytes = b"") -> dict:
        """Pack encrypted components into a JSON-serializable dict."""
        return {
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "nonce":      base64.b64encode(nonce).decode(),
            "tag":        base64.b64encode(tag).decode(),
            "aad":        base64.b64encode(aad).decode(),
        }

    @staticmethod
    def deserialize_packet(packet: dict) -> tuple[bytes, bytes, bytes, bytes]:
        """Unpack a serialized encrypted packet back to raw bytes."""
        return (
            base64.b64decode(packet["ciphertext"]),
            base64.b64decode(packet["nonce"]),
            base64.b64decode(packet["tag"]),
            base64.b64decode(packet["aad"]),
        )

    # ------------------------------------------------------------------ #
    #  Benchmarking helper                                                 #
    # ------------------------------------------------------------------ #

    @staticmethod
    def benchmark(payload_size_kb: int = 512) -> dict:
        """
        Measure encryption and decryption throughput for a given payload size.
        Returns a dict with timing metrics (useful for capstone report tables).
        """
        key = AESLayer.generate_key()
        plaintext = os.urandom(payload_size_kb * 1024)
        aad = b"patient_id=P-00123|device=IoMT-Pacemaker"

        # Encrypt
        t0 = time.perf_counter()
        ciphertext, nonce, tag = AESLayer.encrypt(key, plaintext, aad)
        enc_time = (time.perf_counter() - t0) * 1000  # ms

        # Decrypt
        t0 = time.perf_counter()
        recovered = AESLayer.decrypt(key, ciphertext, nonce, tag, aad)
        dec_time = (time.perf_counter() - t0) * 1000  # ms

        assert recovered == plaintext, "Integrity check failed!"

        return {
            "payload_size_kb": payload_size_kb,
            "encrypt_ms":      round(enc_time, 3),
            "decrypt_ms":      round(dec_time, 3),
            "throughput_mbps": round((payload_size_kb / 1024) / (enc_time / 1000) * 8, 2),
            "tag_verified":    True,
        }


# ------------------------------------------------------------------ #
#  Quick self-test                                                     #
# ------------------------------------------------------------------ #

if __name__ == "__main__":
    print("=" * 60)
    print("  MODULE 1 — AES-256-GCM Data Layer")
    print("=" * 60)

    key = AESLayer.generate_key()
    print(f"\n[+] Generated AES-256 key : {key.hex()[:32]}...  ({len(key)*8}-bit)")

    ehr_data = b'{"patient":"Alice","bp":"120/80","ecg":"normal","timestamp":"2026-02-28T10:00:00Z"}'
    aad = b"patient_id=P-00123|hospital=Apollo"

    print(f"\n[+] Plaintext EHR payload : {ehr_data.decode()}")
    print(f"[+] AAD (not encrypted)   : {aad.decode()}")

    ciphertext, nonce, tag = AESLayer.encrypt(key, ehr_data, aad)
    print(f"\n[+] Ciphertext            : {ciphertext.hex()[:48]}...")
    print(f"[+] Nonce (96-bit)        : {nonce.hex()}")
    print(f"[+] Auth Tag (128-bit)    : {tag.hex()}")

    recovered = AESLayer.decrypt(key, ciphertext, nonce, tag, aad)
    print(f"\n[+] Decrypted             : {recovered.decode()}")
    print(f"[+] Integrity verified    : {recovered == ehr_data}")

    print("\n[+] Benchmark (512 KB medical image):")
    bm = AESLayer.benchmark(512)
    for k, v in bm.items():
        print(f"    {k:<25}: {v}")
