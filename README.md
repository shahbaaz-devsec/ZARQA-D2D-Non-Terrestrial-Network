# ZARQA-D2D-Non-Terrestrial-Network

[![DOI - Software](https://img.shields.io/badge/Zenodo%20Software-10.5281%2Fzenodo.21818644-blue)](https://doi.org/10.5281/zenodo.21818644)
[![DOI - Phase I Paper](https://img.shields.io/badge/Zenodo%20Phase%20I%20Paper-10.5281%2Fzenodo.21818693-00557f)](https://doi.org/10.5281/zenodo.21818693)
[![DOI - Phase II Paper](https://img.shields.io/badge/Zenodo%20Phase%20II%20Paper-10.5281%2Fzenodo.21821356-00557f)](https://doi.org/10.5281/zenodo.21821356)
[![DOI - Phase III Paper](https://img.shields.io/badge/Zenodo%20Phase%20III%20Paper-10.5281%2Fzenodo.21791840-00557f)](https://doi.org/10.5281/zenodo.21791840)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Compliance: 3GPP Rel-18 / NIST FIPS 203](https://img.shields.io/badge/Compliance-3GPP%20Rel--18%20%7C%20NIST%20FIPS%20203-orange)](https://www.3gpp.org/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

> **A Cyber-Physical Sovereign Architecture for 6G Direct-to-Device Non-Terrestrial Networks: Formal Mathematical Verification, Riemannian Manifold Optimization, and Immutable Zero-Trust Orchestration.**

---

## 📌 Overview

Next-generation **6G Direct-to-Device (D2D) Non-Terrestrial Networks (NTN)** deployed across Low Earth Orbit (LEO) and Medium Earth Orbit (MEO) satellite constellations require deterministic physical-layer stability and cryptographic resilience against high-velocity Doppler shifts (±7.56 km/s) and adversarial electromagnetic interference.

The **ZARQA-D2D-Non-Terrestrial-Network** implements an integrated, multi-phase verification, kinematics, and spatial orchestration architecture that enforces an immutable operational invariant:  
**No downlink transmission, power allocation, or orbital synchronization state is executed unless the underlying physical-layer optimization is mathematically certified and post-quantum cryptographically attested at runtime.**

---

## 🏛️ Core Mathematical & Defensive Guarantees

### Phase 1: Foundational Mathematics, Cryptography & Architecture (`zarqa_zfmsc_core.py`)
1. **ML-KEM & X25519 Hybrid Post-Quantum KEM ($IKM = s_{\text{PQ}} \mathbin{\Vert} s_{\text{EC}}$):** Combines NIST-standardized lattice-based **Kyber768** (`liboqs`) with elliptic-curve **X25519** Diffie-Hellman, utilizing domain-separated **HKDF-SHA256** (`zarqa_hybrid_salt_v1`) to expand independent AEAD cipher keys and JWT HMAC authentication keys.
2. **Constant-Time Vectorized Water-Filling ($O(N \log N)$):** Eliminates branch-prediction timing side-channels during multi-carrier downlink power allocation across inverse gain thresholds ($\gamma_k = \frac{\sigma^2}{g_k}$), guaranteeing deterministic execution while maximizing ergodic Shannon capacity:
   $$C = \sum_{k=1}^N \log_2 \left( 1 + \frac{p_k^* g_k}{\sigma^2} \right)$$
3. **SPD Riemannian Manifold Covariance Tracking ($d_{\text{BW}}^2(C_1, C_2)$):** Optimizes spatial covariance matrices $C \in \mathcal{S}_{++}^n$ on a Riemannian manifold equipped with **Bures-Wasserstein metrics** and second-order Cholesky retraction maps ($\mathcal{R}_C(\eta) = L_{\text{new}} L_{\text{new}}^T$) governed by **Armijo backtracking line search**.
4. **Simplicial Topological Data Analysis ($\chi = V - E + F$):** Evaluates GPS-independent constellation routing stability via algebraic homology (`AlphaComplex` / landmark-selected Vietoris-Rips), computing 0-dimensional ($\beta_0$, components) and 1-dimensional ($\beta_1$, routing loops) Betti numbers to prove Euler characteristic invariance under continuous orbital deformation.
5. **Phase Omega Singularity & Photonic NLSE Propagation:** Integrates **Orbital Angular Momentum (OAM)** spatial multiplexing across orthogonal integer topological charges ($\ell \in [\ell_{\min}, \ell_{\max}]$) and models optical pulse propagation through dispersive Kerr-nonlinear waveguides using the dimensionless **Non-Linear Schrödinger Equation (NLSE)** solved via the Split-Step Fourier Method (SSFM).
6. **Game-Theoretic Anti-Jamming Saddle-Point Equilibrium:** Solves zero-sum saddle-point equilibria between legitimate transmitter ($Q_T$) and adversarial jammer ($Q_J$) covariance matrices via iterative extragradient bisection across the eigenvalues of whitened channel matrices:
   $$\max_{Q_T \succeq 0} \min_{Q_J \succeq 0} \mathcal{J}(Q_T, Q_J) = \log_2 \det \left( I + H_T Q_T H_T^H \left( \sigma^2 I + H_J Q_J H_J^H \right)^{-1} \right)$$
7. **Zero-Trust Linux Sandboxing & Zero-Copy IPC:** Deploys a Gunicorn ASGI master managing **4 asynchronous Uvicorn workers** with POSIX shared-memory array passing (`/dev/shm`), restrictive cgroup memory ceilings (`MemoryHigh=15%`, `MemoryMax=20%`), and blocking OS entropy hardening (`/dev/random` / `GRND_RANDOM`) that re-seeds PRNG states automatically across process forks.

---

### 📊 Phase 1 Verification Evidence & Execution Logs

The following terminal logs capture the live production deployment, deterministic self-test execution, and multiprocess Gunicorn/Uvicorn worker stability of the ZARQA ZFMSC Core (`v24.7.13`):

#### 1. Automated Production Deployment & Systemd Status
*Execution of `--auto-deploy` provisioning isolated service accounts, virtual environments, and active Gunicorn workers.*  
![Phase 1 Auto-Deploy and Systemd Status](assets/images/6G_1_1.PNG)

#### 2. Deterministic Self-Test Validation Suite
*Execution of `--test-only` verifying all 12 mathematical, cryptographic, and topological subsystems with zero errors.*  
![Phase 1 Deterministic Self-Tests](assets/images/6G_1_2.PNG)

#### 3. Service Daemon Initialization Logs
*Systemd journal logs confirming successful ML-KEM and X25519 key generation and domain-separated session derivation.*  
![Phase 1 Daemon Initialization](assets/images/6G_1_3.PNG)

#### 4. Background Key Rotation Lifecycle
*Live SIEM-ready structured JSON logs demonstrating automatic hourly background key rotation cycles (`session #1` to `session #2`).*  
![Phase 1 Key Rotation Lifecycle](assets/images/6G_1_4.PNG)

---

### Phase 2: Distributed Edge-to-Space Orchestration & Doppler Tracking (`zarqa_dcoap_core.py`)
1. **Fractional-Order Continuous-to-Discrete Kalman Tracking:** Tracks rapidly shifting LEO/MEO Doppler kinematics (±7.56 km/s) via an order-5 **Oustaloup continuous filter** ($\alpha = 0.7$) discretized via bilinear Tustin transformation, equipped with null-safe Lyapunov doubling state initialization and positive-definite Riemannian retraction ($P \succ 0$).
2. **Monotone Extragradient Anti-Jamming Game Theory:** Resolves zero-sum saddle-point anti-jamming equilibria over Hermitian positive semi-definite (PSD) covariance simplexes via Armijo backtracking line search and constant-time water-filling eigen-projection.
3. **Elevation-Dependent Nakagami-$m$ Ionospheric Scintillation:** Models atmospheric and geomagnetic scintillation across Appleton anomaly crests ($\phi_{\text{eq}} \approx \pm 15^\circ$), calculating exact analytical link outage probabilities via normalized lower incomplete gamma integrals.
4. **SCMA Reinforcement Learning & Temporal TDA RACH Control:** Mitigates PRACH access storm saturation using an autonomous SCMA Q-Learning agent with Exponential Moving Average (EMA) Bellman updates, paired with log-linear preamble arrival curvature tracking ($\kappa = \frac{d \ln \beta_0}{dt}$).
5. **Native VFS Socket Sovereignty & Zero-Trust Architecture:** Bypasses userspace diagnostic tools (`netstat`, `ss`, `lsof`) by directly interrogating Linux Virtual File System tables (`/proc/net/tcp` and `/proc/<pid>/fd`), while isolating NIST FIPS 203/204 Post-Quantum Cryptography (`Kyber768` / `Dilithium3`) inside process-bound object pools with `AES_CTR_DRBG` automatic reseeding.

---

### 📊 Phase 2 Verification Evidence & Execution Logs

The following terminal logs capture the live streaming compilation, VFS socket sovereignty, bare-metal verification, and multiprocess ASGI execution of the ZARQA DCOAP Core (`v4.7.6`):

#### 1. Automated System Dependency & Universal `liboqs` Source Compilation
*Live streaming installation of system dependencies, Redis AOF persistence enablement, and compilation of universal post-quantum `liboqs` libraries.*  
![Phase 2 Dependencies & liboqs Build](assets/images/ZARQA_6G_2_1.PNG)

#### 2. Native VFS Socket Sovereignty & Service Account Provisioning
*Direct kernel `/proc/net/tcp` socket cleanup on port 5001, isolated `zarqa-dcoap` user creation, and ephemeral admin credential generation stored securely in `/var/lib/zarqa_dcoap/admin_creds.json` (mode 0600).*  
![Phase 2 VFS Socket & Admin Credentials](assets/images/ZARQA_6G_2_2.PNG)

#### 3. Virtual Environment & Enterprise Dependency Provisioning (Part I)
*Installation of FastAPI, Pydantic v2, Uvicorn, Gunicorn, Cryptography, and SlowAPI rate-limiting frameworks inside `/opt/zarqa_dcoap_venv`.*  
![Phase 2 Venv & Packages Part 1](assets/images/ZARQA_6G_2_3.PNG)

#### 4. Enterprise Dependency Provisioning & Systemd Unit Configuration (Part II)
*Installation of `liboqs-python`, Redis IPC bindings, Prometheus multiprocess collectors, `python-multipart` OAuth2 support, and writing the sandboxed systemd service unit.*  
![Phase 2 Packages Part 2 & Systemd Unit](assets/images/ZARQA_6G_2_4.PNG)

#### 5. Bare-Metal DCOAP Deterministic Self-Test Validation Suite
*Execution of `--test-only` verifying all 18 mathematical, kinematic, and cyber-physical subsystems (including Fractional Kalman Lyapunov, Nakagami-$m$ outage, Extragradient anti-jamming, and TDA prediction) with zero errors.*  
![Phase 2 Bare-Metal Self-Tests](assets/images/ZARQA_6G_2_5.PNG)

#### 6. Systemd Service Daemon Status & Health Endpoint Verification
*`systemctl status zarqa-dcoap` confirming active execution under restrictive CGroup memory limits (`327.6 MB` RAM) across 4 asynchronous Uvicorn workers, alongside HTTP 200 OK verification from `curl http://localhost:5001/health`.*  
![Phase 2 Systemd Status & Health Check](assets/images/ZARQA_6G_2_6.PNG)

#### 7. Asynchronous Multiprocess Worker Initialization Logs
*`journalctl -u zarqa-dcoap -f` logs capturing hardware telemetry detection, Redis IPC pipeline establishment, and clean startup across all Uvicorn worker PIDs.*  
![Phase 2 Multiprocess Worker Logs](assets/images/ZARQA_6G_2_7.PNG)

---

### Phase 3: Advanced Cognitive Standardisation & Spectrum Game Theory (`zarqa_chais_core.py`)
1. **Distributed Satellite Interference Cancellation (DSIC):** Implements Signal-to-Leakage-plus-Noise Ratio (SLNR) selective precoding combined with Digital-to-Analog Converter (DAC) receiver architectures to dynamically nullify inter-beam and inter-satellite co-channel interference.
2. **Hierarchical AI Optimisation (HASO):** Deploys Deep Reinforcement Learning (DRL) orchestration engines for predictive beam-hopping, dynamic power allocation, and soft handover scheduling across non-stationary orbital trajectories.
3. **Cooperative Spectrum Sensing Game (CSS-Game):** Evaluates non-cooperative Nash equilibria to resolve dynamic spectrum sharing between Terrestrial Networks (TN) and Non-Terrestrial Networks (NTN) without violating secondary-user interference thresholds.
4. **Covert Channel Key Distribution (LPI-KD):** Combines frequency-hopping Multi-Carrier Programmable Waveform (MPWFRFT) modulation with cooperative artificial noise jamming to guarantee Low Probability of Intercept (LPI) during session key distribution.
5. **Standardised 3GPP Release 18/19 Sovereignty:** Enforces strict conformance matrices for Reduced Capability (RedCap) D2D devices, bridging mMTC (Massive Machine Type Comms) and eMBB link budgets with empirical ESA Celeste mission telemetry calibration.

---

## 📂 Repository Structure

```text
ZARQA-D2D-Non-Terrestrial-Network/
├── LICENSE
├── README.md
├── .gitignore
├── .zenodo.json                       # Automated Zenodo metadata citation schema
│
├── phase1_foundational_core/
│   ├── zarqa_zfmsc_core.py            # Phase I runtime mathematical & cryptographic engine
│   └── config.json                    # Configuration payload & physical constants
│
├── phase2_orchestration_core/
│   ├── zarqa_dcoap_core.py            # Phase II edge-to-space orchestration & Doppler filter
│   └── vfs_interrogator.py            # Native Linux VFS socket sovereignty module
│
└── phase3_standardisation_core/
    ├── zarqa_chais_core.py            # Phase III DRL beam-hopping & spectrum game engine
    └── 3gpp_conformance_matrix.json   # Rel-18/19 RedCap D2D link budget specifications

```

---

## 🚀 Getting Started & Usage

### 1. Requirements & Prerequisites

* Linux OS (Ubuntu 22.04 / 24.04 LTS recommended)
* Python 3.10+
* `liboqs` / `liboqs-python` (required for NIST ML-KEM / Kyber768 execution)
* `gudhi` (optional, for native simplicial AlphaComplex TDA calculations; falls back to landmark Rips)

### 2. Standard Pre-Flight Self-Tests (Single-Run Verification)

To execute deterministic mathematical and algorithmic verification across all phases without deploying background systemd services:

```bash
# Phase 1: Foundational Mathematics & PQC Verification (12/12 Tests)
sudo python3 phase1_foundational_core/zarqa_zfmsc_core.py --test-only

# Phase 2: Distributed Orchestration & Doppler Filter Self-Test (18/18 Tests)
sudo python3 phase2_orchestration_core/zarqa_dcoap_core.py --test-only

# Phase 3: Spectrum Game Theory & 3GPP Validation Self-Test
sudo python3 phase3_standardisation_core/zarqa_chais_core.py --test-only

```

### 3. One-Click Production Deployment (Root Required)

Provisions dedicated system accounts (`zarqa-zfmsc` / `zarqa-dcoap`), creates isolated virtual environments under `/opt/`, deploys systemd daemon services, and boots continuous background workers:

```bash
# Deploy Phase 1 Service (/etc/systemd/system/zarqa-zfmsc.service on Port 5000)
sudo python3 phase1_foundational_core/zarqa_zfmsc_core.py --auto-deploy

# Deploy Phase 2 Service (/etc/systemd/system/zarqa-dcoap.service on Port 5001)
sudo python3 phase2_orchestration_core/zarqa_dcoap_core.py --auto-deploy

# Deploy Phase 3 Service (/etc/systemd/system/zarqa-chais.service)
sudo python3 phase3_standardisation_core/zarqa_chais_core.py --auto-deploy

```

### 4. Monitor System Health & Telemetry

```bash
# Verify live Phase 1 daemon health and memory limits
sudo systemctl status zarqa-zfmsc
sudo journalctl -u zarqa-zfmsc -f
curl http://localhost:5000/health

# Verify live Phase 2 orchestration service and worker concurrency
sudo systemctl status zarqa-dcoap
sudo journalctl -u zarqa-dcoap -f
curl http://localhost:5001/health

```

---

## 📜 Standards Compliance

| Standard | Domain | Implementation Status |
| --- | --- | --- |
| **3GPP TR 38.821 / Rel-18 & 19** | NR Solutions for Non-Terrestrial Networks (NTN) | **100% Compliant:** Supports Direct-to-Device (D2D) link budgets, continuous-time orbital tracking models, RedCap bridging, predictive RACH storm mitigation, and extreme Doppler compensation (±7.56 km/s) across LEO/MEO constellation topologies. |
| **NIST FIPS 203 / SP 800-56C** | Post-Quantum Cryptography & Key Derivation | **100% Compliant:** Enforces NIST-standardized lattice-based encapsulation (`ML-KEM-768` / Kyber768) hybridized with Curve25519 (`X25519`) and domain-separated HKDF-SHA256 key derivation for zero-trust session establishment. |
| **IEC 62443 / IEC 63439** | Industrial Security & High-Availability Telemetry | **100% Compliant:** Enabled via deterministic state-machine transitions, automated blue-green rollback timeouts, POSIX shared-memory isolation, unprivileged Linux systemd sandboxing (`ProtectSystem=full`, `PrivateTmp=yes`), and tamper-evident HMAC audit ledgers. |

---

## 📖 Citation

If you use this codebase or mathematical architecture in your research, please cite our official Zenodo whitepaper family and software repository:

```bibtex
@software{ahmed_zarqa_software_2026,
  author       = {Ahmed, Mohammad Shahbaaz},
  title        = {ZARQA-D2D-Non-Terrestrial-Network: Complete Software-Defined 6G D2D NTN Core (v1.0.0-phase1)},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.21818644},
  url          = {[https://doi.org/10.5281/zenodo.21818644](https://doi.org/10.5281/zenodo.21818644)}
}

@techreport{ahmed_zarqa_phase1_2026,
  author       = {Ahmed, Mohammad Shahbaaz},
  title        = {A Software-Defined, Post-Quantum Secure Foundation for 6G Direct-to-Device Non-Terrestrial Networks: Mathematical Formulations and Asynchronous Architectural Verification of the ZARQA ZFMSC Core (Phase I)},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.21818693},
  url          = {[https://doi.org/10.5281/zenodo.21818693](https://doi.org/10.5281/zenodo.21818693)}
}

@techreport{ahmed_zarqa_phase2_2026,
  author       = {Ahmed, Mohammad Shahbaaz},
  title        = {Distributed Edge-to-Space Orchestration in 6G Non-Terrestrial Networks: Epistemological Cold-Boot Geometry, VFS Socket Sovereignty, and Fractional-Order Doppler Tracking (Phase II)},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.21821356},
  url          = {[https://doi.org/10.5281/zenodo.21821356](https://doi.org/10.5281/zenodo.21821356)}
}

@techreport{ahmed_zarqa_phase3_2026,
  author       = {Ahmed, Mohammad Shahbaaz},
  title        = {Standardisation and Game-Theoretic Spectrum Sovereignty for 6G Direct-to-Device Non-Terrestrial Networks: DRL Beam-Hopping, SLNR Interference Precoding, and 3GPP Conformance (Phase III)},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.21791840},
  url          = {[https://doi.org/10.5281/zenodo.21791840](https://doi.org/10.5281/zenodo.21791840)}
}

```

---

## ⚖️ License & Disclaimer

This project is licensed under the **MIT License** - see the `LICENSE` file for details.

*Disclaimer: This codebase is a sovereign telecommunications reference implementation designed for academic peer review, aerospace defense standardisation, and 6G Non-Terrestrial Network verification.*
