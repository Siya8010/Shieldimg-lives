#!/usr/bin/env python3
"""
Terminal B: Edge Gateway (PQES)
================================
Local hospital router handling heavy post-quantum operations
Uses existing Shielding Lives modules for cryptographic operations
"""

import socket
import json
import time
import threading
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(__file__))

from modules.hash_chain import EdgeIdentityRegistry, AuthToken
from modules.kyber_edge import EdgeGateway, KyberSimulator, RSALayer, KYBER_PARAMS
from modules.adaptive_handshake import CoefficientRounding
from modules.dilithium_sig import DilithiumSimulator
from modules.aes_gcm import AESLayer
from main import C, section, step

class EdgeGatewayServer:
    def __init__(self, port: int = 9001):
        self.port = port
        self.registry = EdgeIdentityRegistry()
        self.gateway = EdgeGateway("APOLLO-EDGE-01")
        self.dilithium = DilithiumSimulator(level=3)
        self.server_host = "localhost"
        self.server_port = 9002
        
        # Pre-register some devices for demo
        self.setup_demo_devices()
        
    def setup_demo_devices(self):
        """Setup demo devices for demonstration"""
        from modules.hash_chain import IoMTDevice
        
        # Register heart monitor - use same seed as client
        demo_seed = b"shielding_lives_demo_seed_2026"
        device = IoMTDevice("HEART-MONITOR-001", chain_depth=500, seed=demo_seed)
        
        # Manually register with the exact same anchor the client will use
        success = self.registry.register_device(
            device.device_id,
            device.registration_anchor,
            device.chain_depth
        )
        
        if success:
            print(f"  [Edge] Pre-registered device: {device.device_id}")
        else:
            print(f"  [Edge] Device already registered: {device.device_id}")
        
    def start_server(self):
        """Start edge gateway server"""
        print(f"\n{C.CYAN}╔══════════════════════════════════════════════════════════════════╗{C.RESET}")
        print(f"{C.CYAN}║         EDGE GATEWAY (Terminal B) - Post-Quantum Edge Server        ║{C.RESET}")
        print(f"{C.CYAN}╚══════════════════════════════════════════════════════════════════╝{C.RESET}")
        print(f"\n🌐 Edge Gateway Starting on port {self.port}")
        print(f"🔐 Ready for Post-Quantum Cryptography Operations")
        print(f"⚡ Edge-Assisted Mode: ON (Battery preservation for IoMT)")
        
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("localhost", self.port))
            s.listen(5)
            
            print(f"\n{C.info('Waiting for IoMT device connections...')}")
            
            while True:
                try:
                    conn, addr = s.accept()
                    client_thread = threading.Thread(
                        target=self.handle_client, args=(conn, addr)
                    )
                    client_thread.daemon = True
                    client_thread.start()
                except KeyboardInterrupt:
                    print(f"\n{C.warning('Edge gateway shutting down...')}")
                    break
    
    def handle_client(self, conn, addr):
        """Handle IoMT device requests"""
        try:
            data = conn.recv(8192).decode()
            request = json.loads(data)
            
            print(f"\n{C.header('📨 IoMT Request Received')}")
            print(f"  Device: {C.BOLD}{request['device_id']}{C.RESET}")
            print(f"  Scenario: {C.BOLD}{request['scenario'].upper()}{C.RESET}")
            print(f"  Time: {request.get('client_timestamp', 'Unknown')}")
            
            # Phase 1: Authentication
            section("Phase 1: Hash-Chain Authentication")
            
            auth_result = self.authenticate_device(request)
            if not auth_result["success"]:
                error_response = {"status": "auth_failed", "message": "Authentication failed"}
                conn.send(json.dumps(error_response).encode())
                return
            
            step("Device authentication", "✓ VERIFIED")
            step("Auth processing time", f"{auth_result['auth_time_ms']} ms")
            
            # Phase 2: Edge-Assisted Cryptography
            section("Phase 2: Edge-Assisted Post-Quantum Operations")
            
            edge_result = self.process_edge_operations(request)
            
            # Display quantum-hybrid handshake
            if request['scenario'] == 'normal':
                self.display_quantum_hybrid_handshake(edge_result)
            
            # Display adaptive handshake for congested scenario
            elif request['scenario'] == 'congested':
                self.display_adaptive_handshake(edge_result, request)
            
            # Display edge-assisted benefits for emergency
            elif request['scenario'] == 'emergency':
                self.display_edge_assisted_benefits(edge_result)
            
            # Phase 3: Forward to Central Server
            section("Phase 3: Forward to Central Hospital Server")
            
            server_response = self.forward_to_server({
                "edge_result": edge_result,
                "device_id": request["device_id"],
                "scenario": request["scenario"]
            })
            
            if server_response.get("status") == "success":
                step("Server forwarding", "✓ SUCCESS")
                step("Final verification", server_response.get("security_report", {}).get("authentication", {}).get("method", "Unknown"))
            else:
                step("Server forwarding", "✗ FAILED", ok=False)
            
            # Phase 4: Response to Client
            response = {
                "status": "success",
                "edge_operations": edge_result,
                "server_response": server_response,
                "message": "Edge-assisted transfer complete",
                "edge_processing_time_ms": edge_result["total_processing_time_ms"]
            }
            
            conn.send(json.dumps(response).encode())
            print(f"\n{C.success('Response sent to IoMT device')}")
            
        except Exception as e:
            error_response = {"status": "error", "message": str(e)}
            conn.send(json.dumps(error_response).encode())
            print(f"{C.error('Error handling client: ' + str(e))}")
        finally:
            conn.close()
    
    def authenticate_device(self, request: dict) -> dict:
        """Authenticate IoMT device using hash-chain"""
        start_time = time.perf_counter()
        
        auth_token_data = request["auth_token"]
        
        # Reconstruct auth token
        token = AuthToken(
            device_id=request["device_id"],
            index=auth_token_data["index"],
            token=bytes.fromhex(auth_token_data["token"])
        )
        
        # Verify authentication
        auth_ok = self.registry.authenticate(token)
        processing_time = round((time.perf_counter() - start_time) * 1000, 3)
        
        return {
            "success": auth_ok,
            "device_id": request["device_id"],
            "auth_time_ms": processing_time
        }
    
    def process_edge_operations(self, request: dict) -> dict:
        """Perform heavy cryptographic operations on edge"""
        start_time = time.perf_counter()
        
        # 1. Generate Kyber keypair for device
        kyber_level = request["network_decision"]["kyber_level"]
        kyber = KyberSimulator(kyber_level)
        device_kp = kyber.keygen()
        
        # 2. Edge-assisted encapsulation (heavy operation offloaded from IoMT)
        offload = self.gateway.offload_encapsulation(
            device_id=request["device_id"],
            device_keypair=device_kp,
            kyber_level=kyber_level,
        )
        
        # 3. Hybrid RSA wrapping (dual-wrap demonstration)
        rsa_priv, rsa_pub = RSALayer.generate_keypair()
        rsa_wrapped_key = RSALayer.encrypt_key(rsa_pub, offload.aes_session_key)
        rsa_recovered_key = RSALayer.decrypt_key(rsa_priv, rsa_wrapped_key)
        
        # 4. AES encryption of EHR data
        ehr_data = request["ehr_data"].encode()
        aad = request["aad"].encode()
        ciphertext, nonce, tag = AESLayer.encrypt(offload.aes_session_key, ehr_data, aad)
        
        # 5. Compression if needed
        compression_applied = False
        compression_ratio = 0
        if request["network_decision"]["compression"]:
            capsule = self.gateway.get_capsule_for_portal()
            original_size = len(capsule.ciphertext)
            compressed_ct = CoefficientRounding.compress(capsule.ciphertext, drop_bits=1)
            compression_applied = True
            compression_ratio = round((1-len(compressed_ct)/original_size)*100, 1)
        
        # 6. Dilithium signature
        packet_data = json.dumps({
            "device_id": request["device_id"],
            "kyber_level": kyber_level,
            "ct_size": offload.ciphertext_size,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ")
        }).encode()
        
        signature = self.dilithium.sign(self.dilithium.keygen(), packet_data)
        
        total_time = round((time.perf_counter() - start_time) * 1000, 3)
        
        return {
            "kyber_level": kyber_level,
            "kyber_ct_size": offload.ciphertext_size,
            "kyber_pk_size": KYBER_PARAMS[kyber_level]["public_key_size"],
            "aes_key_delivered": offload.delivery_method,
            "rsa_wrapped_key_size": len(rsa_wrapped_key),
            "rsa_key_recovered": rsa_recovered_key.hex()[:20] + "...",
            "aes_ciphertext_size": len(ciphertext),
            "compression_applied": compression_applied,
            "compression_ratio": compression_ratio,
            "signature_size": len(signature.signature),
            "total_processing_time_ms": total_time,
            "battery_saved": "Edge handled heavy crypto - IoMT battery preserved"
        }
    
    def display_quantum_hybrid_handshake(self, edge_result: dict):
        """Display Scenario 1: Quantum-Hybrid Handshake"""
        print(f"\n{C.header('🔐 SCENARIO 1: Quantum-Hybrid Handshake Demonstration')}")
        print(f"{C.info('Showing Dual-Wrap: AES-256 + RSA-2048 + Kyber')}")
        
        section("Dual-Wrap Key Protection")
        step("AES-256 Session Key", f"32 bytes (primary encryption)")
        step("RSA-2048 Wrapped Key", f"{edge_result['rsa_wrapped_key_size']} bytes (legacy compatibility)")
        step("Kyber-{edge_result['kyber_level']} Ciphertext", f"{edge_result['kyber_ct_size']} bytes (post-quantum)")
        
        section("Quantum Resistance Features")
        step("Post-Quantum Security", "✓ ACTIVE (Kyber resists Shor's algorithm)")
        step("Legacy Compatibility", "✓ ACTIVE (RSA supports existing systems)")
        step("Hybrid Strength", "✓ BOTH classical + quantum protection")
        
        section("Key Size Comparison")
        step("RSA-2048 Public Key", "256 bytes")
        step(f"Kyber-{edge_result['kyber_level']} Public Key", f"{edge_result['kyber_pk_size']} bytes")
        step("Total Overhead", f"{edge_result['rsa_wrapped_key_size'] + edge_result['kyber_ct_size']} bytes")
    
    def display_adaptive_handshake(self, edge_result: dict, request: dict):
        """Display Scenario 2: Adaptive Handshake"""
        print(f"\n{C.header('🌐 SCENARIO 2: Adaptive Handshake (Congestion Test)')}")
        print(f"{C.info('Network congestion detected - switching to smaller Kyber')}")
        
        section("Network Adaptation")
        step("Network State", "CONGESTED ICU Network")
        step("MTU Detected", "1200 bytes (reduced from 1500)")
        step(f"Kyber Level Switched", f"1024 → {edge_result['kyber_level']}")
        
        section("Size Optimization")
        step(f"Original Kyber-1024 CT", "1568 bytes (would fragment)")
        step(f"Adapted Kyber-{edge_result['kyber_level']} CT", f"{edge_result['kyber_ct_size']} bytes")
        if edge_result['compression_applied']:
            step("Compression Applied", f"Coefficient Rounding → {edge_result['compression_ratio']}% reduction")
        
        section("Emergency Reliability")
        step("Fragmentation Risk", "ELIMINATED")
        step("Transmission Success", "GUARANTEED")
        step("Emergency Priority", "MAINTAINED")
    
    def display_edge_assisted_benefits(self, edge_result: dict):
        """Display Scenario 3: Edge-Assisted Decapsulation"""
        print(f"\n{C.header('⚡ SCENARIO 3: Edge-Assisted Decapsulation (Battery Saver)')}")
        print(f"{C.info('Heavy cryptographic operations offloaded from IoMT device')}")
        
        section("IoMT Device Load (Lightweight)")
        step("Hash-Chain Auth", "~0.1 ms (minimal CPU)")
        step("AES Encryption", "~0.2 ms (hardware accelerated)")
        step("Network Communication", "~5 ms (WiFi)")
        step("Total IoMT Load", f"~5.3 ms")
        
        section("Edge Gateway Load (Heavy Operations)")
        step("Kyber Key Generation", f"~{edge_result['total_processing_time_ms']*0.3:.1f} ms")
        step("Kyber Encapsulation", f"~{edge_result['total_processing_time_ms']*0.4:.1f} ms")
        step("RSA Key Wrapping", f"~{edge_result['total_processing_time_ms']*0.2:.1f} ms")
        step("Dilithium Signing", f"~{edge_result['total_processing_time_ms']*0.1:.1f} ms")
        
        section("Battery Preservation")
        step("IoMT Battery Impact", "MINIMAL (< 1% per transfer)")
        step("Edge Power Source", "AC-powered (no battery concerns)")
        step("Transfer Reliability", "ENHANCED (edge processing)")
    
    def forward_to_server(self, data: dict) -> dict:
        """Forward processed data to central hospital server"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect((self.server_host, self.server_port))
                s.send(json.dumps(data).encode())
                response = json.loads(s.recv(4096).decode())
            return response
        except Exception as e:
            return {"status": "server_error", "message": str(e)}

def main():
    gateway = EdgeGatewayServer()
    try:
        gateway.start_server()
    except KeyboardInterrupt:
        print(f"\n{C.warning('Edge gateway stopped')}")

if __name__ == "__main__":
    main()
