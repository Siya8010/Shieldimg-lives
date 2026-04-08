#!/usr/bin/env python3
"""
Terminal A: IoMT Device (Client)
================================
Low-power medical device simulation using existing Shielding Lives modules
Demonstrates lightweight operations and edge offloading benefits
"""

import socket
import json
import time
import argparse
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(__file__))

from modules.aes_gcm import AESLayer
from modules.hash_chain import IoMTDevice
from modules.kyber_edge import KyberSimulator
from modules.adaptive_handshake import NetworkProbe, AdaptiveHandshake
from main import C, banner, section, step

class IoMTClient:
    def __init__(self, device_id: str = "HEART-MONITOR-001"):
        self.device_id = device_id
        # Use fixed seed for demo so edge can recreate the same chain
        demo_seed = b"shielding_lives_demo_seed_2026"
        self.device = IoMTDevice(device_id, chain_depth=500, seed=demo_seed)
        self.edge_host = "localhost"
        self.edge_port = 9001
        
    def send_emergency_record(self, scenario: str = "normal") -> dict:
        """Send patient EHR with scenario-specific behavior"""
        
        banner()
        print(f"\n🏥 {C.BOLD}{self.device_id}{C.RESET} - IoMT Device Terminal")
        print(f"📡 Network Scenario: {C.BOLD}{scenario.upper()}{C.RESET}")
        print(f"🔋 Battery Level: {C.GREEN}87%{C.RESET} (Edge-Assisted Mode Active)")
        
        # Phase 1: EHR Data Preparation
        section("Phase 1: EHR Data Preparation")
        
        ehr_payload = {
            "patient_id": "P-00123",
            "name": "Alice Kumar",
            "diagnosis": "Cardiac Arrhythmia",
            "bp": "145/92",
            "ecg_rhythm": "Atrial Fibrillation",
            "medication": "Metoprolol 50mg",
            "alert_level": "CRITICAL",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "device": self.device_id,
        }
        
        ehr_json = json.dumps(ehr_payload).encode()
        aad = b"hospital=Apollo|dept=ICU|priority=CRITICAL"
        
        step("EHR Payload prepared", f"{len(ehr_json)} bytes")
        step("Alert level", "CRITICAL — emergency priority")
        step("Device battery", "87% - Edge offload enabled")
        
        # Phase 2: Hash-Chain Authentication
        section("Phase 2: Hash-Chain Authentication")
        
        t0 = time.perf_counter()
        auth_token = self.device.create_auth_token()
        auth_time = round((time.perf_counter() - t0) * 1000, 3)
        
        step("Auth token generated", f"chain index {auth_token.index}")
        step("Auth computation time", f"{auth_time} ms (lightweight)")
        step("Tokens remaining", str(self.device.tokens_remaining))
        
        # Phase 3: Adaptive Handshake
        section("Phase 3: Adaptive Handshake (MTU Probe)")
        
        profile_map = {
            "normal": "hospital_lan",
            "congested": "congested_icu", 
            "emergency": "emergency_wifi",
            "mobile": "4g_lte"
        }
        
        probe = NetworkProbe(
            network_profile=profile_map.get(scenario, "hospital_lan"),
            inject_congestion=(scenario == "congested")
        )
        handshake = AdaptiveHandshake(probe)
        
        t0 = time.perf_counter()
        decision = handshake.run("10.10.1.50")
        probe_time = round((time.perf_counter() - t0) * 1000, 2)
        
        step("Network state", decision.network_state.value.upper())
        step("Kyber level selected", f"Kyber-{decision.kyber_level}")
        step("Ciphertext size", f"{decision.ciphertext_size} bytes")
        step("MTU compatibility", "✓ FITS" if decision.fits_in_mtu else "⚠ FRAGMENTS")
        if decision.apply_compression:
            step("Compression applied", f"Coefficient Rounding → {decision.compressed_size}B")
        
        # Phase 4: Request Edge Gateway
        section("Phase 4: Edge Gateway Request")
        
        request = {
            "type": "ehr_transfer",
            "device_id": self.device_id,
            "auth_token": {
                "index": auth_token.index,
                "token": auth_token.token.hex(),
                "anchor": self.device.registration_anchor.hex()
            },
            "ehr_data": json.dumps(ehr_payload),
            "aad": aad.decode(),
            "network_decision": {
                "kyber_level": decision.kyber_level,
                "mtu": 1500,  # Standard MTU, decision handles adaptation
                "compression": decision.apply_compression,
                "ciphertext_size": decision.ciphertext_size
            },
            "scenario": scenario,
            "client_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ")
        }
        
        print(f"\n{C.info('Sending request to Edge Gateway...')}")
        
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(10)
                s.connect((self.edge_host, self.edge_port))
                s.send(json.dumps(request).encode())
                response = json.loads(s.recv(8192).decode())
            
            if response.get("status") == "success":
                step("Edge response", "✓ SUCCESS")
                step("Processing time", f"{response.get('edge_processing_time_ms', 0):.3f} ms")
                step("Battery impact", "MINIMAL - Edge handled heavy crypto")
                return response
            else:
                step("Edge response", "✗ FAILED", ok=False)
                return {"status": "error", "message": response.get("message", "Unknown error")}
                
        except Exception as e:
            step("Connection", "✗ FAILED", ok=False)
            return {"status": "error", "message": str(e)}

def main():
    parser = argparse.ArgumentParser(description="IoMT Client - Terminal A")
    parser.add_argument("--scenario", default="normal", 
                       choices=["normal", "congested", "emergency", "mobile"],
                       help="Network scenario to simulate")
    args = parser.parse_args()
    
    client = IoMTClient()
    result = client.send_emergency_record(args.scenario)
    
    print(f"\n{section('Transfer Summary')}")
    if result.get("status") == "success":
        print(f"{C.success('EHR transferred successfully')}")
        print(f"{C.info('Edge-assisted processing preserved device battery')}")
    else:
        print(f"{C.error('Transfer failed: ' + result.get('message', 'Unknown'))}")

if __name__ == "__main__":
    main()
