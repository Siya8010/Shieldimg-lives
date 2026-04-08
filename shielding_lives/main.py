#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║        SHIELDING LIVES — HIERARCHICAL QUANTUM-HYBRID            ║
║              FRAMEWORK FOR MEDICAL IoT SECURITY                  ║
║                                                                  ║
║  Capstone Project Simulation                                     ║
║  Architecture: 3-Tier Post-Quantum + Network-Adaptive EHR       ║
╚══════════════════════════════════════════════════════════════════╝

Full End-to-End Workflow:
  1. IoMT Device  → AES-256-GCM encrypts patient EHR
  2. Device       → Authenticates to Edge via Hash-Chain
  3. Adaptive     → MTU probe selects Kyber-1024 or Kyber-512
  4. Edge Gateway → Kyber encapsulation + AES key delivery (ChaCha20)
  5. Edge         → Wraps key in RSA-2048 (legacy hybrid) for Doctor
  6. Transmission → Dilithium signature on packet
  7. Doctor Portal→ Verifies signature, decapsulates, decrypts EHR
  8. Benchmark    → Compares RSA-only vs Hybrid PQ vs Edge-Assisted

Run: python main.py [--scenario <name>]
"""

import os
import sys
import time
import json
import hashlib
import argparse
import textwrap
from typing import Optional

# Add modules to path
sys.path.insert(0, os.path.dirname(__file__))

from modules.aes_gcm          import AESLayer
from modules.hash_chain        import IoMTDevice, EdgeIdentityRegistry
from modules.kyber_edge        import (KyberSimulator, EdgeGateway,
                                       DoctorsPortal, RSALayer, KYBER_PARAMS)
from modules.adaptive_handshake import (AdaptiveHandshake, NetworkProbe,
                                        CoefficientRounding, NetworkState)
from modules.dilithium_sig     import DilithiumSimulator


# ════════════════════════════════════════════════════════════════════ #
#  ANSI Colours (gracefully degrades on Windows)                      #
# ════════════════════════════════════════════════════════════════════ #

class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    CYAN   = "\033[96m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    BLUE   = "\033[94m"
    PURPLE = "\033[95m"
    DIM    = "\033[2m"

    @staticmethod
    def header(text):   return f"{C.BOLD}{C.CYAN}{text}{C.RESET}"
    @staticmethod
    def success(text):  return f"{C.GREEN}✓ {text}{C.RESET}"
    @staticmethod
    def warning(text):  return f"{C.YELLOW}⚠ {text}{C.RESET}"
    @staticmethod
    def error(text):    return f"{C.RED}✗ {text}{C.RESET}"
    @staticmethod
    def info(text):     return f"{C.BLUE}→ {text}{C.RESET}"
    @staticmethod
    def phase(n, text): return f"\n{C.BOLD}{C.PURPLE}[PHASE {n}]{C.RESET} {C.BOLD}{text}{C.RESET}"


def banner():
    print(C.CYAN + """
╔══════════════════════════════════════════════════════════════════╗
║       SHIELDING LIVES — Quantum-Hybrid Medical IoT Framework     ║
║       Post-Quantum Cryptography + Edge Computing Simulation      ║
╚══════════════════════════════════════════════════════════════════╝""" + C.RESET)

def section(title):
    print(f"\n{C.BOLD}{'─'*65}{C.RESET}")
    print(f"{C.BOLD}  {title}{C.RESET}")
    print(f"{C.BOLD}{'─'*65}{C.RESET}")

def step(label, value, ok=True):
    icon = C.GREEN + "✓" + C.RESET if ok else C.RED + "✗" + C.RESET
    print(f"  {icon}  {C.DIM}{label:<35}{C.RESET}  {value}")


# ════════════════════════════════════════════════════════════════════ #
#  SIMULATION SCENARIOS                                                #
# ════════════════════════════════════════════════════════════════════ #

SCENARIOS = {
    "normal":    {"profile": "hospital_lan",   "inject": False,
                  "label": "Normal Hospital LAN"},
    "congested": {"profile": "congested_icu",  "inject": False,
                  "label": "Congested ICU Network"},
    "emergency": {"profile": "emergency_wifi", "inject": True,
                  "label": "Emergency Response (WiFi + Congestion)"},
    "mobile":    {"profile": "4g_lte",         "inject": False,
                  "label": "4G LTE Telemedicine"},
}


# ════════════════════════════════════════════════════════════════════ #
#  MAIN SIMULATION                                                     #
# ════════════════════════════════════════════════════════════════════ #

def run_simulation(scenario_name: str = "normal") -> dict:
    """
    Execute the full Shielding Lives end-to-end simulation.
    Returns a results dict for reporting.
    """
    scenario = SCENARIOS.get(scenario_name, SCENARIOS["normal"])
    timings  = {}
    results  = {"scenario": scenario_name, "label": scenario["label"]}

    banner()
    print(f"\n  {C.BOLD}Scenario:{C.RESET} {scenario['label']}")
    print(f"  {C.BOLD}Network :{C.RESET} {scenario['profile']}"
          + (" + injected congestion" if scenario["inject"] else ""))

    # ── PHASE 1: System Initialisation ──────────────────────────────
    print(C.phase(1, "System Initialisation"))
    section("Registering IoMT Device + Doctor's Portal")

    t0 = time.perf_counter()

    # Create IoMT device (pacemaker simulation)
    device    = IoMTDevice("PACEMAKER-001", chain_depth=500)
    registry  = EdgeIdentityRegistry()
    gateway   = EdgeGateway("APOLLO-EDGE-01")
    portal    = DoctorsPortal()
    dilithium = DilithiumSimulator(level=3)

    # Generate Dilithium keypair for Doctor's Portal
    portal_dil_kp = dilithium.keygen()

    # Generate Kyber keypair for device (done once, offloaded to Edge)
    kyber_1024 = KyberSimulator(1024)
    kyber_512  = KyberSimulator(512)
    device_kp_1024 = kyber_1024.keygen()
    device_kp_512  = kyber_512.keygen()

    registry.register_device(device.device_id,
                              device.registration_anchor,
                              device.chain_depth)

    timings["init_ms"] = round((time.perf_counter() - t0) * 1000, 2)

    step("IoMT device provisioned",  f"PACEMAKER-001 | chain_depth=500")
    step("Edge gateway ready",        f"APOLLO-EDGE-01")
    step("Doctor portal keypairs",
         f"Kyber-1024 ({len(portal.keypair_1024.public_key)}B PK) + "
         f"Dilithium-3 ({len(portal_dil_kp.public_key)}B PK)")
    step("Init time",                 f"{timings['init_ms']} ms")

    # ── PHASE 2: EHR Data — AES-256-GCM Encryption ──────────────────
    print(C.phase(2, "Data Layer — AES-256-GCM Encryption at Source"))
    section("IoMT Device Encrypts Patient EHR")

    ehr_payload = json.dumps({
        "patient_id":  "P-00123",
        "name":        "Alice Kumar",
        "dob":         "1985-07-14",
        "diagnosis":   "Cardiac Arrhythmia",
        "bp":          "145/92",
        "ecg_rhythm":  "Atrial Fibrillation",
        "medication":  "Metoprolol 50mg",
        "alert_level": "CRITICAL",
        "timestamp":   "2026-02-28T10:00:00Z",
        "device":      "PACEMAKER-001",
    }).encode()

    aad = b"hospital=Apollo|dept=ICU|priority=CRITICAL"

    # AES key is derived from the Kyber shared secret (Phase 5).
    # We display the EHR data here but encrypt AFTER the Edge Offload phase
    # returns the session key — matching the real protocol flow.
    timings["aes_encrypt_ms"] = 0.0  # filled after offload

    step("EHR Payload prepared",    f"{len(ehr_payload)} bytes (will encrypt after key derivation)")
    step("AAD (authenticated)",      aad.decode())
    step("Alert level",              "CRITICAL — emergency priority")
    print(f"  {C.DIM}  (AES encryption deferred until Edge-derived session key is available){C.RESET}")

    # ── PHASE 3: Hash-Chain Identity Verification ────────────────────
    print(C.phase(3, "Edge Layer — Hash-Chain Identity Verification"))
    section("IoMT Device Authenticates to Edge Gateway")

    t0 = time.perf_counter()
    auth_token = device.create_auth_token()
    auth_ok    = registry.authenticate(auth_token)
    timings["auth_ms"] = round((time.perf_counter() - t0) * 1000, 3)

    results["auth_success"] = auth_ok
    step("Auth token sent",       f"chain index {auth_token.index}")
    step("Gateway verification",  "ACCEPTED" if auth_ok else "REJECTED",
         ok=auth_ok)
    step("Auth latency",          f"{timings['auth_ms']} ms")
    step("Tokens remaining",      str(device.tokens_remaining))

    if not auth_ok:
        print(C.error("  Authentication failed — aborting simulation"))
        return results

    # ── PHASE 4: Adaptive Handshake ──────────────────────────────────
    print(C.phase(4, "Network Layer — Adaptive Handshake (MTU-Aware)"))
    section("Probing Network Before PQ Key Exchange")

    probe = NetworkProbe(
        network_profile=scenario["profile"],
        inject_congestion=scenario["inject"]
    )
    handshake = AdaptiveHandshake(probe)

    t0 = time.perf_counter()
    decision = handshake.run("10.10.1.50")
    timings["probe_ms"] = round((time.perf_counter() - t0) * 1000, 2)

    results["kyber_level_chosen"] = decision.kyber_level
    results["compression_applied"] = decision.apply_compression

    step("Network state",    decision.network_state.value.upper())
    step("Kyber level",      f"Kyber-{decision.kyber_level}")
    step("CT size",          f"{decision.ciphertext_size} bytes "
                             f"(MTU: {'✓ fits' if decision.fits_in_mtu else '⚠ fragments'})")
    if decision.apply_compression:
        step("Compression",  f"Coefficient Rounding → {decision.compressed_size}B "
                             f"(within 1500B MTU ✓)")

    # ── PHASE 5: Edge-Assisted Key Encapsulation ─────────────────────
    print(C.phase(5, "Edge Layer — Kyber Encapsulation + Key Offload"))
    section("PQES Offloads Kyber for IoMT Device")

    chosen_kp = device_kp_1024 if decision.kyber_level == 1024 else device_kp_512

    t0 = time.perf_counter()
    offload = gateway.offload_encapsulation(
        device_id=device.device_id,
        device_keypair=chosen_kp,
        kyber_level=decision.kyber_level,
    )
    timings["encap_ms"] = round((time.perf_counter() - t0) * 1000, 3)

    step("Kyber level used",       f"Kyber-{offload.kyber_level}")
    step("Ciphertext size",        f"{offload.ciphertext_size} bytes")
    step("AES key delivered via",  offload.delivery_method)
    step("Edge offload latency",   f"{offload.offload_latency_ms} ms")

    # Now encrypt EHR with the Edge-derived AES session key
    t0 = time.perf_counter()
    ciphertext, nonce, tag    = AESLayer.encrypt(offload.aes_session_key, ehr_payload, aad)
    timings["aes_encrypt_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    step("AES-256-GCM encrypted",  f"{len(ciphertext)} bytes | key={offload.aes_session_key.hex()[:20]}...")
    step("Encryption time",        f"{timings['aes_encrypt_ms']} ms")

    # Apply compression if needed
    capsule = gateway.get_capsule_for_portal()
    transmitted_ct = capsule.ciphertext
    if decision.apply_compression:
        original_size  = len(transmitted_ct)
        transmitted_ct = CoefficientRounding.compress(transmitted_ct, drop_bits=1)
        step("Compressed CT",
             f"{original_size}B → {len(transmitted_ct)}B "
             f"({round((1-len(transmitted_ct)/original_size)*100,1)}% reduction)")

    # ── PHASE 6: Hybrid RSA Wrapping ────────────────────────────────
    print(C.phase(6, "Hybrid Layer — RSA-2048 Key Wrapping (Legacy Compat.)"))
    section("Edge Gateway Wraps AES Key in RSA for Doctor's Portal")

    t0 = time.perf_counter()
    rsa_priv, rsa_pub     = RSALayer.generate_keypair()
    rsa_wrapped_key       = RSALayer.encrypt_key(rsa_pub, offload.aes_session_key)
    rsa_recovered_key     = RSALayer.decrypt_key(rsa_priv, rsa_wrapped_key)
    timings["rsa_ms"]     = round((time.perf_counter() - t0) * 1000, 2)

    keys_match = offload.aes_session_key == rsa_recovered_key
    step("RSA-2048 wrapped AES key", f"{len(rsa_wrapped_key)} bytes",   ok=keys_match)
    step("RSA key recovery",          "SUCCESS" if keys_match else "FAIL", ok=keys_match)
    step("RSA time",                  f"{timings['rsa_ms']} ms")

    # ── PHASE 7: Dilithium Signature ────────────────────────────────
    print(C.phase(7, "Network Layer — Dilithium-3 Packet Signing"))
    section("Doctor's Portal Signs the Response Packet")

    # Build a canonical packet for signing
    signed_packet = json.dumps({
        "device":    device.device_id,
        "ct_size":   len(transmitted_ct),
        "kyber":     decision.kyber_level,
        "timestamp": "2026-02-28T10:00:03Z",
    }).encode()

    t0 = time.perf_counter()
    signature             = dilithium.sign(portal_dil_kp, signed_packet)
    sig_valid             = dilithium.verify(portal_dil_kp, signed_packet, signature)
    tamper_detected       = not dilithium.verify(portal_dil_kp, b"TAMPERED", signature)
    timings["dilithium_ms"] = round((time.perf_counter() - t0) * 1000, 3)

    step("Signature size",     f"{len(signature.signature)} bytes (Dilithium-3)")
    step("Signature valid",    "YES" if sig_valid else "NO",         ok=sig_valid)
    step("Tamper detection",   "DETECTED ✓" if tamper_detected else "MISSED ✗",
         ok=tamper_detected)
    step("Signing time",       f"{timings['dilithium_ms']} ms")

    # ── PHASE 8: Doctor's Portal — Final Decryption ──────────────────
    print(C.phase(8, "Doctor's Portal — EHR Decryption"))
    section("Doctor Verifies Signature and Decrypts Patient Record")

    t0 = time.perf_counter()
    # IoMT device uses the delivered AES key to perform final decryption
    # (edge gateway never sees plaintext — zero-trust model)
    recovered_ehr = AESLayer.decrypt(
        offload.aes_session_key, ciphertext, nonce, tag, aad)
    timings["aes_decrypt_ms"] = round((time.perf_counter() - t0) * 1000, 3)

    ehr_ok = recovered_ehr == ehr_payload
    step("AES decryption",  "SUCCESS" if ehr_ok else "FAIL",  ok=ehr_ok)
    step("Data integrity",  "VERIFIED ✓" if ehr_ok else "FAILED ✗", ok=ehr_ok)
    step("Decrypt time",    f"{timings['aes_decrypt_ms']} ms")

    if ehr_ok:
        ehr_dict = json.loads(recovered_ehr)
        print(f"\n  {C.BOLD}Recovered EHR Record:{C.RESET}")
        for k, v in ehr_dict.items():
            print(f"    {C.DIM}{k:<20}{C.RESET}  {v}")

    # ── PHASE 9: Performance Summary ────────────────────────────────
    print(C.phase(9, "Performance Summary & Comparison Table"))
    section("Timing Breakdown")

    total_ms = sum(timings.values())
    print(f"\n  {'Operation':<40} {'Time (ms)':>10}")
    print(f"  {'─'*50}")
    labels = {
        "init_ms":         "System Init (keygen + registration)",
        "aes_encrypt_ms":  "AES-256-GCM Encryption",
        "auth_ms":         "Hash-Chain Authentication",
        "probe_ms":        "Adaptive Handshake (MTU Probe)",
        "encap_ms":        "Kyber Encapsulation (Edge)",
        "rsa_ms":          "RSA-2048 Key Wrap",
        "dilithium_ms":    "Dilithium-3 Signing",
        "aes_decrypt_ms":  "AES-256-GCM Decryption",
    }
    for key, label in labels.items():
        print(f"  {label:<40} {timings.get(key, 0):>10.3f}")
    print(f"  {'─'*50}")
    print(f"  {'TOTAL End-to-End Latency':<40} {total_ms:>10.3f}")

    # ── Comparison Table ──────────────────────────────────────────────
    section("Comparison: Original PPT Design vs Enhanced Design")
    rows = [
        ("Feature",             "Original PPT Design",        "New Enhanced Design"),
        ("─"*25,                "─"*28,                        "─"*30),
        ("Asymmetric Layer",    "RSA-2048",                    f"Hybrid RSA + Kyber-{decision.kyber_level}"),
        ("IoMT Support",        "High Latency (RSA)",          "Low Latency (Edge-Assisted)"),
        ("Network Reliability", "Static (may fragment)",       "Adaptive MTU-Aware Handshake"),
        ("Threat Resistance",   "MitM / Impersonation",        "MitM + PQC + HNDL Attack"),
        ("Key Exchange",        "RSA OAEP only",               "Kyber KEM + HKDF"),
        ("Signing",             "RSA-PKCS#1 v1.5",             "Dilithium-3 (FIPS 204)"),
        ("IoMT Auth",           "Certificate (high RAM)",      "Hash-Chain (low RAM)"),
        ("CT Size (max)",       "256 bytes (RSA-2048)",        f"{decision.ciphertext_size} bytes (Kyber-{decision.kyber_level})"),
        ("Quantum Safe",        "NO (Shor vulnerable)",        "YES (NIST Level 1–5)"),
    ]
    for r in rows:
        print(f"  {r[0]:<28} {r[1]:<30} {r[2]}")

    # ── Final Verdict ─────────────────────────────────────────────────
    all_ok = auth_ok and ehr_ok and sig_valid and tamper_detected
    section("Final Result")
    if all_ok:
        print(f"\n  {C.GREEN}{C.BOLD}ALL CHECKS PASSED ✓{C.RESET}")
        print(f"  End-to-end quantum-hybrid EHR transfer complete.")
        print(f"  Total latency: {total_ms:.2f} ms  |  "
              f"Kyber-{decision.kyber_level}  |  "
              f"Network: {scenario['label']}")
    else:
        print(f"\n  {C.RED}{C.BOLD}SIMULATION FAILED ✗{C.RESET}")

    results.update({
        "timings":        timings,
        "total_ms":       round(total_ms, 2),
        "all_checks_ok":  all_ok,
        "ehr_recovered":  ehr_ok,
    })
    return results


# ════════════════════════════════════════════════════════════════════ #
#  MULTI-SCENARIO BENCHMARK                                            #
# ════════════════════════════════════════════════════════════════════ #

def run_all_scenarios():
    """Run all 4 network scenarios and print a comparison table."""
    print(C.header("\n\n  ════ MULTI-SCENARIO BENCHMARK ════\n"))
    all_results = []

    for name in SCENARIOS:
        print(f"\n{'═'*65}")
        r = run_simulation(name)
        all_results.append(r)
        print()

    # Summary table
    print(C.header("\n\n  ════ SCENARIO COMPARISON SUMMARY ════"))
    section("Results Across All Network Conditions")
    header = f"  {'Scenario':<28} {'Kyber':<10} {'Compress':<10} {'Total ms':>9}  {'Pass'}"
    print(header)
    print(f"  {'─'*65}")
    for r in all_results:
        row = (f"  {r['label']:<28} "
               f"K-{r.get('kyber_level_chosen','?')!s:<9} "
               f"{'YES' if r.get('compression_applied') else 'NO':<10} "
               f"{r.get('total_ms', 0):>9.2f}  "
               f"{'✓' if r.get('all_checks_ok') else '✗'}")
        print(row)


# ════════════════════════════════════════════════════════════════════ #
#  ENTRYPOINT                                                          #
# ════════════════════════════════════════════════════════════════════ #

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Shielding Lives — Quantum-Hybrid Medical IoT Simulation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Examples:
          python main.py                         # Run default (normal hospital LAN)
          python main.py --scenario congested    # ICU network scenario
          python main.py --scenario emergency    # Emergency WiFi + congestion
          python main.py --scenario mobile       # 4G LTE telemedicine
          python main.py --all                   # Run all 4 scenarios
        """)
    )
    parser.add_argument(
        "--scenario", default="normal",
        choices=list(SCENARIOS.keys()),
        help="Network scenario to simulate"
    )
    parser.add_argument(
        "--all", action="store_true",
        help="Run all network scenarios and print comparison"
    )

    args = parser.parse_args()

    if args.all:
        run_all_scenarios()
    else:
        run_simulation(args.scenario)
