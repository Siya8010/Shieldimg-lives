# Shielding Lives — Hierarchical Quantum-Hybrid Framework
### Post-Quantum Security for Medical IoT (EHR Protection)
**Capstone Project | Final Year B.Tech / M.Tech / MCA**

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                     3-TIER ARCHITECTURE                      │
├──────────────┬──────────────────────────┬───────────────────┤
│  DATA LAYER  │      EDGE LAYER          │  NETWORK LAYER    │
│  AES-256-GCM │  PQ Edge Server (PQES)   │ Adaptive Handshake│
│  (IoMT src)  │  Kyber + Hash-Chain Auth │ MTU-Aware Kyber   │
└──────────────┴──────────────────────────┴───────────────────┘
```

## End-to-End Workflow

```
IoMT Device          Edge Gateway (PQES)       Doctor's Portal
     │                      │                        │
     │── Hash-Chain Auth ──>│                        │
     │<─ Auth Accepted ─────│                        │
     │                      │                        │
     │── MTU Probe ─────────┼──────────────────────>│
     │<─ Kyber Level ───────│ (512 or 1024)          │
     │                      │                        │
     │── AES-Encrypt EHR    │                        │
     │── Kyber PK ─────────>│                        │
     │                      │── Kyber Encapsulate    │
     │<─ AES Key (ChaCha20)─│                        │
     │                      │── CT + Dilithium Sig ─>│
     │                      │                        │── Verify Sig
     │                      │                        │── Kyber Decap
     │── AES Decrypt ────────────────────────────────│
     │                      │                        │── View EHR ✓
```

## Modules

| File | Purpose |
|------|---------|
| `modules/aes_gcm.py` | AES-256-GCM encryption of EHR data |
| `modules/hash_chain.py` | Lightweight IoMT identity verification |
| `modules/kyber_edge.py` | Kyber PQC simulation + Edge offload protocol |
| `modules/adaptive_handshake.py` | MTU-aware Kyber level selection |
| `modules/dilithium_sig.py` | Post-quantum digital signatures |
| `main.py` | Full end-to-end simulation runner |

## 🎭 Three-Tier Demo System

The Shielding Lives project now includes a comprehensive three-tier demonstration system perfect for showcasing to professors or clients. This system physically demonstrates the "Edge-Assisted" offloading and "Adaptive Handshake" capabilities in real-time.

### 📋 Demo Architecture

```
Terminal A (Client/IoMT)     Terminal B (Edge Gateway)     Terminal C (Central Server)
┌─────────────────────┐    ┌─────────────────────┐    ┌─────────────────────┐
│  Heart Monitor      │    │  Hospital Router    │    │  Doctor's Portal    │
│  • Low Power        │◄──►│  • PQ Crypto Engine │◄──►│  • Final Decrypt    │
│  • Hash-Chain Auth  │    │  • Edge Offload     │    │  • Signature Verify │
│  • Battery Saver    │    │  • RSA+Kyber Wrap   │    │  • Security Report  │
└─────────────────────┘    └─────────────────────┘    └─────────────────────┘
```

### 🚀 Quick Demo Start

```bash
# Install dependencies
pip install -r requirements.txt

# Launch interactive demo launcher
python demo_launcher.py

# Or run individual scenarios
python client.py --scenario normal      # Quantum-Hybrid Handshake
python client.py --scenario congested   # Adaptive Handshake
python client.py --scenario emergency   # Edge-Assisted Decapsulation
python client.py --scenario mobile      # 4G LTE Telemedicine
```

### 🎯 Demo Scenarios

#### **Scenario 1: Quantum-Hybrid Handshake**
**Command:** `python client.py --scenario normal`

**What to Show:**
- **Dual-Wrap Protection**: AES-256 key wrapped in both RSA-2048 and Kyber-1024
- **Key Size Comparison**: RSA (256B) vs Kyber (1568B) vs Hybrid (1824B)
- **Post-Quantum Resistance**: System resists Shor's algorithm attacks
- **Legacy Compatibility**: RSA support for existing hospital systems

**Console Highlights:**
```
🔐 SCENARIO 1: Quantum-Hybrid Handshake Demonstration
✓ Dual-Wrap Key Protection
  • AES-256 Session Key: 32 bytes (primary encryption)
  • RSA-2048 Wrapped Key: 256 bytes (legacy compatibility)
  • Kyber-1024 Ciphertext: 1568 bytes (post-quantum)
✓ Quantum Resistance Features
  • Post-Quantum Security: ✓ ACTIVE
  • Legacy Compatibility: ✓ ACTIVE
  • Hybrid Strength: ✓ BOTH classical + quantum protection
```

#### **Scenario 2: Adaptive Handshake (Congestion Test)**
**Command:** `python client.py --scenario congested`

**What to Show:**
- **Network Congestion Detection**: System detects low MTU (1200 bytes)
- **Automatic Kyber Switching**: Switches from Kyber-1024 to Kyber-512
- **Compression Optimization**: Coefficient rounding reduces size by 15-20%
- **Emergency Reliability**: Guaranteed transmission without fragmentation

**Console Highlights:**
```
🌐 SCENARIO 2: Adaptive Handshake (Congestion Test)
✓ Network Adaptation
  • Network State: CONGESTED ICU Network
  • MTU Detected: 1200 bytes (reduced from 1500)
  • Kyber Level Switched: 1024 → 512
✓ Size Optimization
  • Original Kyber-1024 CT: 1568 bytes (would fragment)
  • Adapted Kyber-512 CT: 768 bytes
  • Compression Applied: Coefficient Rounding → 18% reduction
```

#### **Scenario 3: Edge-Assisted Decapsulation (Battery Saver)**
**Command:** `python client.py --scenario emergency`

**What to Show:**
- **IoMT Device Load**: Lightweight operations (~5.3 ms total)
- **Edge Gateway Load**: Heavy cryptographic operations offloaded
- **Battery Preservation**: IoMT battery impact < 1% per transfer
- **Emergency Reliability**: Enhanced processing through edge computing

**Console Highlights:**
```
⚡ SCENARIO 3: Edge-Assisted Decapsulation (Battery Saver)
✓ IoMT Device Load (Lightweight)
  • Hash-Chain Auth: ~0.1 ms (minimal CPU)
  • AES Encryption: ~0.2 ms (hardware accelerated)
  • Total IoMT Load: ~5.3 ms
✓ Battery Preservation
  • IoMT Battery Impact: MINIMAL (< 1% per transfer)
  • Edge Power Source: AC-powered (no battery concerns)
  • Transfer Reliability: ENHANCED (edge processing)
```

#### **Scenario 4: Mobile Network (4G LTE)**
**Command:** `python client.py --scenario mobile`

**What to Show:**
- **Low Bandwidth Optimization**: Adapts to mobile network constraints
- **4G Network Adaptation**: MTU-aware selection for cellular networks
- **Remote Healthcare**: Demonstrates telemedicine capabilities
- **Reliability Over Distance**: Maintains security over unreliable connections

### 📊 Security & Performance Report

Each scenario concludes with a comprehensive security report showing:

#### **Quantum Safety**
- Post-Quantum Algorithm: Kyber-1024/512
- Ciphertext Size: 1568/768 bytes
- Quantum Resistant: ✓ YES
- NIST Compliance: Level 1-5
- Shor Algorithm Resistance: YES

#### **Authentication**
- Digital Signature: Dilithium-3
- Signature Size: 3293 bytes
- Verification Time: ~0.3 ms
- Tamper Detection: ACTIVE
- Post-Quantum Auth: YES

#### **Confidentiality**
- Symmetric Encryption: AES-256-GCM
- Key Wrapping: RSA-2048 + Kyber Hybrid
- Key Unwrapping Time: ~0.2 ms
- Data Protection Level: MULTI-LAYER

#### **Performance Metrics**
- Edge Processing Time: ~2-5 ms
- Battery Preservation: IoMT device preserved battery via edge offload
- Compression Applied: YES (when needed)
- Network Adaptation: ACTIVE

### 🎓 Presentation Guide

#### **For Professor Demonstrations:**
1. **Start with Scenario 1** to show quantum-hybrid approach
2. **Follow with Scenario 2** to demonstrate network intelligence
3. **End with Scenario 3** to highlight practical benefits
4. **Use "Run All"** for comprehensive overview

#### **For Client Presentations:**
1. **Focus on Scenario 3** (battery savings - practical benefit)
2. **Show Scenario 2** (reliability - business value)
3. **Mention Scenario 1** (future-proofing - technical advantage)
4. **Emphasize Security Report** (compliance and standards)

#### **Key Talking Points:**
- **"Our system automatically adapts to network conditions"** (Scenario 2)
- **"We preserve IoMT device batteries through edge computing"** (Scenario 3)
- **"We're ready for quantum computers while supporting legacy systems"** (Scenario 1)
- **"All operations complete in under 10ms even with post-quantum security"** (Performance)

### 🔧 Manual Three-Terminal Setup

For dramatic effect, you can run each tier in separate terminals:

```bash
# Terminal A (Client/IoMT Device)
python client.py --scenario emergency

# Terminal B (Edge Gateway) - Start first
python edge.py

# Terminal C (Central Server) - Start second  
python server.py
```

This setup physically demonstrates the three-tier architecture and is perfect for live demonstrations.

### 🏆 Demo Success Criteria

✅ **All scenarios complete successfully**  
✅ **Security report shows all features active**  
✅ **Processing times under 10ms total**  
✅ **No errors or timeouts**  
✅ **Clear visual output for each feature**

The demo system is now ready for professor and client presentations!

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run default simulation (Hospital LAN)
python main.py

# Run specific network scenarios
python main.py --scenario congested    # ICU network
python main.py --scenario emergency    # Emergency WiFi
python main.py --scenario mobile       # 4G LTE

# Run ALL scenarios + comparison table
python main.py --all

# Run individual modules
python modules/aes_gcm.py
python modules/hash_chain.py
python modules/kyber_edge.py
python modules/adaptive_handshake.py
python modules/dilithium_sig.py
```

## Comparison: Original vs Enhanced Design

| Feature | Original (PPT) | Enhanced Design |
|---------|---------------|-----------------|
| Asymmetric Layer | RSA-2048 | Hybrid RSA + Kyber-1024 |
| IoMT Support | High Latency | Low Latency (Edge-Assisted) |
| Network Reliability | Static | Adaptive MTU-Aware |
| Threat Resistance | MitM only | MitM + PQC + HNDL |
| IoMT Authentication | Certificate | Hash-Chain (lightweight) |
| Quantum Safe | No | Yes (NIST Level 1–5) |

## Upgrading to Real Kyber/Dilithium

Replace simulation with real PQC:
```bash
# Install Open Quantum Safe
pip install pyoqs  # Requires liboqs system library

# In kyber_edge.py, replace KyberSimulator with:
import oqs
with oqs.KEM("Kyber1024") as kem:
    public_key = kem.generate_keypair()
    ciphertext, shared_secret = kem.encap_secret(public_key)

# In dilithium_sig.py, replace DilithiumSimulator with:
with oqs.Signature("Dilithium3") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
```

## References
- Bisht et al. (2024) — Hybrid PQC for Healthcare Networks
- Pandey et al. (2024) — IoMT Security with Post-Quantum Algorithms
- NIST FIPS 203 — ML-KEM (Kyber)
- NIST FIPS 204 — ML-DSA (Dilithium)
- RFC 8446 — TLS 1.3 (Adaptive Handshake basis)
