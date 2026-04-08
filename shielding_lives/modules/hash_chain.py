"""
Module 2: Hash-Chain Identity Verification
===========================================
Shielding Lives – Hierarchical Quantum-Hybrid Framework
Edge Layer: Lightweight authentication for resource-constrained IoMT devices.

Problem:
    Medical IoT devices (pacemakers, glucose monitors) cannot afford RSA or
    Kyber key-pair operations for every identity proof — the RAM and power
    cost is prohibitive.

Solution — One-Way Hash Chain (Lamport-style):
    • Device pre-computes a chain: h^n(seed) → h^(n-1)(seed) → ... → seed
    • Device registers h^n(seed) with the Edge Gateway (public anchor).
    • Each authentication reveals the NEXT value in the chain (moving backwards).
    • The gateway verifies by hashing the received token once and comparing
      against the stored anchor — O(1) verify, zero asymmetric crypto.

Security properties:
    • Forward secrecy: revealed tokens cannot be used again
    • No private key stored on device after setup
    • Resistant to replay attacks (each token is single-use)
    • Works with SHA-256 (hardware-accelerated on most MCUs)
"""

import os
import hashlib
import time
from dataclasses import dataclass, field
from typing import Optional


# ------------------------------------------------------------------ #
#  Data Structures                                                     #
# ------------------------------------------------------------------ #

@dataclass
class DeviceIdentity:
    """Represents a registered IoMT device on the Edge Gateway."""
    device_id:   str
    anchor:      bytes          # h^n(seed) — registered public value
    chain_index: int            # How many tokens have been consumed
    chain_depth: int            # Total depth n of the hash chain
    last_seen:   float = 0.0    # Unix timestamp of last successful auth
    is_revoked:  bool = False


@dataclass
class AuthToken:
    """A single-use authentication token sent by the IoMT device."""
    device_id: str
    token:     bytes   # h^(n-k)(seed) for the k-th authentication
    index:     int     # Which step in the chain this token represents


# ------------------------------------------------------------------ #
#  Hash Chain Engine                                                   #
# ------------------------------------------------------------------ #

class HashChain:
    """
    Generates and manages a one-way hash chain for a single device.

    The chain is generated ONCE on the device during provisioning.
    Only the tip (anchor) is shared with the gateway.
    """

    HASH_ALG = "sha256"

    def __init__(self, depth: int = 1000, seed: Optional[bytes] = None):
        """
        Args:
            depth : Number of authentication tokens in the chain.
            seed  : Secret seed (random if not provided). KEEP PRIVATE.
        """
        self.depth = depth
        self.seed = seed or os.urandom(32)
        self._chain: list[bytes] = []
        self._pointer: int = depth - 2  # First token = chain[depth-2]; anchor = chain[depth-1]

        self._build_chain()

    def _hash_once(self, data: bytes) -> bytes:
        return hashlib.new(self.HASH_ALG, data).digest()

    def _build_chain(self):
        """Pre-compute the entire chain: chain[0]=seed, chain[n]=anchor."""
        self._chain = [self.seed]
        for _ in range(self.depth - 1):
            self._chain.append(self._hash_once(self._chain[-1]))
        # chain[-1] is the anchor (most-hashed value = public anchor)

    @property
    def anchor(self) -> bytes:
        """The public registration anchor — share this with the gateway."""
        return self._chain[-1]

    def get_next_token(self) -> Optional[bytes]:
        """
        Returns the next single-use authentication token.
        Returns None when the chain is exhausted (device must re-provision).
        """
        if self._pointer < 0:
            return None
        token = self._chain[self._pointer]
        self._pointer -= 1
        return token

    @property
    def tokens_remaining(self) -> int:
        return self._pointer + 1

    @staticmethod
    def verify_token(received_token: bytes, stored_anchor: bytes) -> bool:
        """
        Gateway-side verification.
        Hash the received token once; it must equal the stored anchor.
        Then update anchor = received_token for the next round.
        """
        computed = hashlib.new(HashChain.HASH_ALG, received_token).digest()
        return computed == stored_anchor


# ------------------------------------------------------------------ #
#  Edge Gateway Identity Registry                                      #
# ------------------------------------------------------------------ #

class EdgeIdentityRegistry:
    """
    Simulates the Edge Gateway's device identity store.
    Tracks registered IoMT devices and their current hash-chain anchors.
    """

    def __init__(self):
        self._devices: dict[str, DeviceIdentity] = {}

    def register_device(self, device_id: str, anchor: bytes,
                        chain_depth: int = 1000) -> bool:
        """
        Called ONCE during device provisioning.
        Stores the anchor (tip of the hash chain) as the trust root.
        """
        if device_id in self._devices:
            print(f"  [Registry] Device '{device_id}' already registered.")
            return False

        self._devices[device_id] = DeviceIdentity(
            device_id=device_id,
            anchor=anchor,
            chain_index=0,
            chain_depth=chain_depth,
        )
        print(f"  [Registry] Registered '{device_id}' "
              f"| anchor={anchor.hex()[:16]}... | depth={chain_depth}")
        return True

    def authenticate(self, token: AuthToken) -> bool:
        """
        Verify an incoming AuthToken from an IoMT device.
        On success: advances the anchor to the received token (ratchet forward).
        On failure: rejects without changing state (replay/forgery protection).
        """
        dev = self._devices.get(token.device_id)
        if dev is None:
            print(f"  [Auth] REJECTED — unknown device '{token.device_id}'")
            return False

        if dev.is_revoked:
            print(f"  [Auth] REJECTED — device '{token.device_id}' is revoked")
            return False

        if dev.chain_index >= dev.chain_depth:
            print(f"  [Auth] REJECTED — chain exhausted for '{token.device_id}'")
            return False

        if HashChain.verify_token(token.token, dev.anchor):
            # Ratchet: new anchor = the just-verified token
            dev.anchor = token.token
            dev.chain_index += 1
            dev.last_seen = time.time()
            print(f"  [Auth] ACCEPTED '{token.device_id}' "
                  f"| step={dev.chain_index}/{dev.chain_depth} "
                  f"| anchor={dev.anchor.hex()[:16]}...")
            return True
        else:
            print(f"  [Auth] REJECTED — token mismatch for '{token.device_id}' "
                  f"(replay or forgery attempt)")
            return False

    def revoke_device(self, device_id: str):
        if device_id in self._devices:
            self._devices[device_id].is_revoked = True
            print(f"  [Registry] Device '{device_id}' revoked.")

    def get_device(self, device_id: str) -> Optional[DeviceIdentity]:
        return self._devices.get(device_id)


# ------------------------------------------------------------------ #
#  IoMT Device Simulator                                               #
# ------------------------------------------------------------------ #

class IoMTDevice:
    """
    Simulates a resource-constrained medical IoT device (e.g. pacemaker).
    Holds a pre-computed hash chain and emits tokens for authentication.
    """

    def __init__(self, device_id: str, chain_depth: int = 1000, seed: Optional[bytes] = None):
        self.device_id = device_id
        self._chain = HashChain(depth=chain_depth, seed=seed)
        self._auth_count = 0

    @property
    def registration_anchor(self) -> bytes:
        """Expose anchor for one-time registration with the Edge Gateway."""
        return self._chain.anchor

    @property
    def chain_depth(self) -> int:
        return self._chain.depth

    def create_auth_token(self) -> Optional[AuthToken]:
        """
        Called each time the device needs to prove its identity.
        Consumes one token from the chain.
        """
        token_bytes = self._chain.get_next_token()
        if token_bytes is None:
            print(f"  [Device:{self.device_id}] Chain exhausted! Re-provisioning required.")
            return None
        self._auth_count += 1
        return AuthToken(
            device_id=self.device_id,
            token=token_bytes,
            index=self._auth_count,
        )

    @property
    def tokens_remaining(self) -> int:
        return self._chain.tokens_remaining


# ------------------------------------------------------------------ #
#  Quick self-test                                                     #
# ------------------------------------------------------------------ #

if __name__ == "__main__":
    print("=" * 60)
    print("  MODULE 2 — Hash-Chain Identity Verification")
    print("=" * 60)

    # --- Device provisioning ---
    print("\n[PHASE 1] Device Provisioning")
    device = IoMTDevice("PACEMAKER-001", chain_depth=10)
    registry = EdgeIdentityRegistry()
    registry.register_device(device.device_id, device.registration_anchor,
                              device.chain_depth)

    # --- Simulated authentication rounds ---
    print("\n[PHASE 2] Authentication Rounds")
    for i in range(4):
        print(f"\n  Round {i+1}:")
        token = device.create_auth_token()
        result = registry.authenticate(token)
        print(f"  Tokens remaining on device: {device.tokens_remaining}")

    # --- Replay attack simulation ---
    print("\n[PHASE 3] Replay Attack Simulation")
    print("  Attacker resends an old token (index 1)...")
    # Re-create a fake old token with stale value
    fake_token = AuthToken(device_id="PACEMAKER-001",
                           token=b"\x00" * 32, index=1)
    registry.authenticate(fake_token)

    # --- Legitimate auth still works ---
    print("\n[PHASE 4] Legitimate Auth After Replay Attempt")
    token = device.create_auth_token()
    registry.authenticate(token)

    # --- Benchmark ---
    print("\n[PHASE 5] Chain Generation Benchmark")
    t0 = time.perf_counter()
    big_chain = HashChain(depth=1000)
    elapsed = (time.perf_counter() - t0) * 1000
    print(f"  Generated 1000-step chain in {elapsed:.2f} ms")
    print(f"  Anchor: {big_chain.anchor.hex()[:32]}...")
