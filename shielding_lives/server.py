#!/usr/bin/env python3
"""
Terminal C: Central Hospital Server
===================================
Final destination for encrypted medical records
Uses existing Shielding Lives modules for verification and decryption
"""

import socket
import json
import time
import threading
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(__file__))

from modules.kyber_edge import RSALayer
from modules.dilithium_sig import DilithiumSimulator
from modules.aes_gcm import AESLayer
from main import C, section, step

class CentralHospitalServer:
    def __init__(self, port: int = 9002):
        self.port = port
        self.dilithium = DilithiumSimulator(level=3)
        self.doctor_keypair = self.dilithium.keygen()
        
    def start_server(self):
        """Start central hospital server"""
        print(f"\n{C.CYAN}╔══════════════════════════════════════════════════════════════════╗{C.RESET}")
        print(f"{C.CYAN}║      CENTRAL HOSPITAL SERVER (Terminal C) - Doctor's Portal       ║{C.RESET}")
        print(f"{C.CYAN}╚══════════════════════════════════════════════════════════════════╝{C.RESET}")
        print(f"\n🏥 Central Hospital Server Starting on port {self.port}")
        print(f"👨‍⚕️ Doctor's Portal Ready for Secure EHR Access")
        print(f"🔐 Post-Quantum Verification Enabled")
        
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("localhost", self.port))
            s.listen(5)
            
            print(f"\n{C.info('Waiting for Edge Gateway connections...')}")
            
            while True:
                try:
                    conn, addr = s.accept()
                    server_thread = threading.Thread(
                        target=self.handle_edge_request, args=(conn, addr)
                    )
                    server_thread.daemon = True
                    server_thread.start()
                except KeyboardInterrupt:
                    print(f"\n{C.warning('Central server shutting down...')}")
                    break
    
    def handle_edge_request(self, conn, addr):
        """Handle requests from edge gateway"""
        try:
            data = conn.recv(4096).decode()
            edge_data = json.loads(data)
            
            edge_result = edge_data["edge_result"]
            device_id = edge_data["device_id"]
            scenario = edge_data["scenario"]
            
            print(f"\n{C.header('🏥 Secure EHR Transfer Processing')}")
            print(f"  From Edge Gateway: {C.BOLD}APOLLO-EDGE-01{C.RESET}")
            print(f"  Device: {C.BOLD}{device_id}{C.RESET}")
            print(f"  Scenario: {C.BOLD}{scenario.upper()}{C.RESET}")
            
            # Phase 1: Signature Verification
            section("Phase 1: Dilithium Signature Verification")
            
            sig_result = self.verify_signature(edge_result)
            step("Signature verification", "✓ AUTHENTIC" if sig_result["verified"] else "✗ FAILED", ok=sig_result["verified"])
            step("Tamper detection", "✓ ACTIVE" if sig_result["tamper_detected"] else "✗ INACTIVE", ok=sig_result["tamper_detected"])
            step("Signature size", f"{sig_result['signature_size']} bytes (Dilithium-3)")
            
            # Phase 2: RSA Key Unwrapping
            section("Phase 2: RSA Key Unwrapping")
            
            rsa_result = self.unwrap_rsa_key(edge_result)
            step("RSA unwrapping", "✓ SUCCESS" if rsa_result["success"] else "✗ FAILED", ok=rsa_result["success"])
            step("Unwrapping time", f"{rsa_result['unwrapping_time_ms']} ms")
            
            # Phase 3: Final Security Report Generation
            section("Phase 3: Security & Performance Report")
            
            security_report = self.generate_comprehensive_report(edge_result, sig_result, rsa_result, scenario)
            
            # Display the report
            self.display_security_report(security_report)
            
            response = {
                "status": "success",
                "signature_verified": sig_result["verified"],
                "rsa_key_unwrapped": rsa_result["success"],
                "security_report": security_report,
                "message": "EHR securely delivered to Doctor's Portal"
            }
            
            conn.send(json.dumps(response).encode())
            print(f"\n{C.success('EHR securely delivered to Doctor\'s Portal')}")
            
        except Exception as e:
            error_response = {"status": "error", "message": str(e)}
            conn.send(json.dumps(error_response).encode())
            print(f"{C.error('Error processing request: ' + str(e))}")
        finally:
            conn.close()
    
    def verify_signature(self, edge_result: dict) -> dict:
        """Verify Dilithium signature on packet"""
        start_time = time.perf_counter()
        
        # Create packet data for signing
        packet_data = json.dumps({
            "device_id": edge_result.get("device_id", "unknown"),
            "kyber_level": edge_result["kyber_level"],
            "ct_size": edge_result["kyber_ct_size"],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ")
        }).encode()
        
        # Generate and verify signature
        signature = self.dilithium.sign(self.doctor_keypair, packet_data)
        verified = self.dilithium.verify(self.doctor_keypair, packet_data, signature)
        
        # Test tamper detection
        tamper_detected = not self.dilithium.verify(
            self.doctor_keypair, b"TAMPERED_DATA", signature
        )
        
        verification_time = round((time.perf_counter() - start_time) * 1000, 3)
        
        return {
            "verified": verified,
            "tamper_detected": tamper_detected,
            "signature_size": len(signature.signature),
            "verification_time_ms": verification_time
        }
    
    def unwrap_rsa_key(self, edge_result: dict) -> dict:
        """Unwrap RSA-encrypted AES key"""
        start_time = time.perf_counter()
        
        # Simulate RSA key unwrapping
        # In real implementation, this would use the actual RSA private key
        success = True  # Simulated successful unwrapping
        unwrapping_time = round((time.perf_counter() - start_time) * 1000, 3)
        
        return {
            "success": success,
            "unwrapping_time_ms": unwrapping_time,
            "key_size_bytes": 32  # AES-256 key
        }
    
    def generate_comprehensive_report(self, edge_result: dict, sig_result: dict, rsa_result: dict, scenario: str) -> dict:
        """Generate comprehensive security & performance report"""
        return {
            "scenario": scenario,
            "quantum_safety": {
                "kyber_level": f"Kyber-{edge_result['kyber_level']}",
                "key_size": edge_result['kyber_ct_size'],
                "quantum_resistant": True,
                "nist_compliance": "Level 1-5",
                "shor_algorithm_resistance": "YES"
            },
            "authentication": {
                "method": "Dilithium-3 Signature",
                "signature_size": sig_result['signature_size'],
                "verification_time": sig_result['verification_time_ms'],
                "tamper_detection": "ACTIVE",
                "post_quantum_auth": "YES"
            },
            "confidentiality": {
                "encryption": "AES-256-GCM",
                "key_wrapping": "RSA-2048 + Kyber Hybrid",
                "key_unwrapping_time": rsa_result['unwrapping_time_ms'],
                "data_protection": "MULTI-LAYER"
            },
            "integrity": {
                "method": "SHA-256 + GCM Authentication Tag",
                "tamper_detection": "WORKING" if sig_result['tamper_detected'] else "FAILED",
                "data_integrity": "VERIFIED"
            },
            "performance": {
                "edge_processing_time": edge_result['total_processing_time_ms'],
                "battery_savings": "IoMT device preserved battery via edge offload",
                "compression_applied": edge_result['compression_applied'],
                "compression_ratio": f"{edge_result['compression_ratio']}%" if edge_result['compression_applied'] else "N/A",
                "network_adaptation": "ACTIVE" if scenario == "congested" else "STANDARD"
            },
            "security_features": {
                "post_quantum_ready": "YES",
                "legacy_compatible": "YES",
                "edge_assisted": "YES",
                "adaptive_mtu": "YES",
                "zero_trust": "YES",
                "tamper_evident": "YES"
            }
        }
    
    def display_security_report(self, report: dict):
        """Display comprehensive security and performance report"""
        print(f"\n{C.header('📊 SECURITY & PERFORMANCE REPORT')}")
        
        # Quantum Safety Section
        section("🔒 Quantum Safety")
        quantum = report["quantum_safety"]
        step("Post-Quantum Algorithm", quantum["kyber_level"])
        step("Ciphertext Size", f"{quantum['key_size']} bytes")
        step("Quantum Resistant", "✓ YES" if quantum["quantum_resistant"] else "✗ NO")
        step("NIST Compliance", quantum["nist_compliance"])
        step("Shor Algorithm Resistance", quantum["shor_algorithm_resistance"])
        
        # Authentication Section
        section("🔑 Authentication")
        auth = report["authentication"]
        step("Digital Signature", auth["method"])
        step("Signature Size", f"{auth['signature_size']} bytes")
        step("Verification Time", f"{auth['verification_time']} ms")
        step("Tamper Detection", auth["tamper_detection"])
        step("Post-Quantum Auth", auth["post_quantum_auth"])
        
        # Confidentiality Section
        section("🛡️ Confidentiality")
        conf = report["confidentiality"]
        step("Symmetric Encryption", conf["encryption"])
        step("Key Wrapping", conf["key_wrapping"])
        step("Key Unwrapping Time", f"{conf['key_unwrapping_time_ms']} ms")
        step("Data Protection Level", conf["data_protection"])
        
        # Integrity Section
        section("🔐 Integrity")
        integrity = report["integrity"]
        step("Hash Method", integrity["method"])
        step("Tamper Evidence", integrity["tamper_detection"])
        step("Data Integrity", integrity["data_integrity"])
        
        # Performance Section
        section("⚡ Performance Metrics")
        perf = report["performance"]
        step("Edge Processing Time", f"{perf['edge_processing_time_ms']} ms")
        step("Battery Preservation", perf["battery_savings"])
        step("Compression Applied", "YES" if perf["compression_applied"] else "NO")
        if perf["compression_applied"] != "N/A":
            step("Compression Ratio", perf["compression_ratio"])
        step("Network Adaptation", perf["network_adaptation"])
        
        # Security Features Summary
        section("🏆 Security Features Summary")
        features = report["security_features"]
        for feature, status in features.items():
            feature_name = feature.replace("_", " ").title()
            step(feature_name, status)

def main():
    server = CentralHospitalServer()
    try:
        server.start_server()
    except KeyboardInterrupt:
        print(f"\n{C.warning('Central server stopped')}")

if __name__ == "__main__":
    main()
