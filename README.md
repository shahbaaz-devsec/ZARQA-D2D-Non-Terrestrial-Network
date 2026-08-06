# ZARQA Foundational Mathematics & Standardisation Core (ZFMSC) — Phase 1

---

## Executive Summary & Abstract

The **ZARQA Foundational Mathematics & Standardisation Core (ZFMSC) — Phase 1** is an enterprise-grade, software-defined telecommunications and cryptographic engine engineered for next-generation **6G Direct-to-Device (D2D) Non-Terrestrial Networks (NTN)**.

In Low Earth Orbit (LEO) and Medium Earth Orbit (MEO) satellite constellations, D2D links experience severe Doppler shift rates ($\pm 7.5\text{ km/s}$) and operate in hostile, jammer-heavy electromagnetic environments. Traditional ground-station architectures are hindered by userspace socket contention, side-channel timing vulnerabilities, and susceptibility to quantum cryptanalysis.

Phase 1 provides the mathematical, cryptographic, and architectural foundations to solve these constraints, unifying an autonomous DevOps provisioning engine, a hybrid Post-Quantum Cryptography (PQC) suite, a physical-layer mathematics core, and an asynchronous multiprocess ASGI API server into a single, hardened execution pipeline.

---

## Key Architectural Breakthroughs

### 1. Hybrid Post-Quantum Cryptographic Suite (`CryptoManager`)

* **Quantum-Safe Encapsulation:** Implements a domain-separated hybrid Key Encapsulation Mechanism (KEM) combining NIST-standardized lattice-based **ML-KEM (Kyber768)** via `liboqs` with elliptic-curve **X25519**.
* **Domain-Separated HKDF:** Shared secrets are combined into initial keying material ($IKM = s_{\text{PQ}} \mathbin{\Vert} s_{\text{EC}}$) and expanded via **HKDF-SHA256** using domain salts (`zarqa_hybrid_salt_v1`) to derive independent AEAD and JWT signing keys.
* **Stateless Lock-Free RCU Key Rotation:** A background daemon executes a lock-free Read-Copy-Update (RCU) key rotation cycle every 3,600 seconds, ensuring zero-downtime session migration without synchronization deadlocks.
* **Blocking Entropy Source:** Cryptographic nonces for **ChaCha20-Poly1305** ($192\text{-bit}$ nonces) are generated via blocking OS entropy (`/dev/random` and `GRND_RANDOM`), automatically re-seeding PRNG state after process forks.

### 2. Constant-Time Vectorized Water-Filling Power Allocation

* **Zero Timing Side-Channels:** Evaluates optimal downlink power allocation across $N$ subchannels without input-dependent conditional branching, preventing timing side-channel attacks from leaking channel-state information to adversarial observers.
* **Analytical Ergodic Capacity:** Directly computes Shannon capacity across sorted inverse channel gain thresholds $\gamma_k = \frac{\sigma^2}{g_k}$ in vectorized $O(N \log N)$ time:

$$C = \sum_{k=1}^N \log_2 \left( 1 + \frac{p_k^* g_k}{\sigma^2} \right)$$



### 3. Riemannian Optimization on SPD Manifolds

* **Covariance Tracking in Orbital Motion:** Spatial covariance matrices $C \in \mathcal{S}_{++}^n$ are optimized on a Riemannian manifold equipped with the **Bures-Wasserstein metric**:

$$d_{\text{BW}}^2(C_1, C_2) = \text{Tr}(C_1) + \text{Tr}(C_2) - 2 \text{Tr}\left( \left( C_1^{1/2} C_2 C_1^{1/2} \right)^{1/2} \right)$$


* **Cholesky Retraction Map:** Guarantees positive-definiteness after gradient descent updates via second-order Cholesky factorization retractions paired with **Armijo backtracking line search**.

### 4. Simplicial Topological Data Analysis (TDA)

* **GPS-Independent Mesh Verification:** Computes constellation routing topology via algebraic homology over simplicial complexes (`AlphaComplex` via `gudhi`, with a fallback to Vietoris-Rips complexes over landmark points).
* **Euler Characteristic Invariance:** Evaluates 0-dimensional ($\beta_0$, components) and 1-dimensional ($\beta_1$, routing loops) Betti numbers to verify that the Euler characteristic ($\chi = V - E + F$) remains stable under continuous orbital deformation.

### 5. Phase Omega Singularity (OAM, Photonic LTC, TRM)

* **Orbital Angular Momentum (OAM):** Implements spatial multiplexing across orthogonal integer topological charges $\ell \in [\ell_{\min}, \ell_{\max}]$, scaling link capacity linearly with mode count.
* **Photonic Liquid Time-Constant (LTC) Networks:** Simulates optical pulse propagation through dispersive Kerr-nonlinear media using the dimensionless **Non-Linear Schrödinger Equation (NLSE)** solved via the Split-Step Fourier Method (SSFM).
* **Time-Reversal Mirror (TRM):** Exploits spatial wave-equation reciprocity to focus transmit power exclusively onto target user coordinates while suppressing side-lobe leakage.

---

## Repository Structure

```
zarqa-zfmsc/
├── README.md                          # Phase 1 Documentation & Mathematical Reference
├── LICENSE                            # Apache-2.0 / MIT Open-Source License
├── .zenodo.json                       # Zenodo Metadata for Automated DOI Minting
└── src/
    └── zarqa_zfmsc_core.py            # Complete Phase 1 Standalone Executable & Server

```

---

## Automated Deployment (`--auto-deploy`)

The `zarqa_zfmsc_core.py` script functions as an autonomous DevOps provisioning agent. When executed with root privileges, it safely configures system users, virtual environments, kernel permissions, and a production-hardened `systemd` daemon.

### 1. One-Line Production Deployment

```bash
sudo /opt/zarqa/zarqa_zfmsc/zarqa_zfmsc_core.py --auto-deploy

```

**What the deployment agent executes automatically:**

* **Safe Service Cleanup:** Gracefully stops existing `systemd` services and releases target TCP ports (`5000`, `9101`) using `fuser` and `ss` without killing its own process ID.
* **Isolated Service Account:** Provisions a system user (`zarqa-zfmsc`) with a restrictive `/bin/false` shell and secure POSIX permissions (`0o750` for `/var/lib/zarqa_zfmsc/logs`).
* **Virtual Environment & Dependencies:** Creates `/opt/zarqa_zfmsc_venv` and installs all required mathematical, cryptographic, and ASGI dependencies (`numpy`, `scipy`, `fastapi`, `gunicorn`, `uvicorn`, `liboqs-python`, `cryptography`, `slowapi`).
* **Hardened Systemd Service:** Writes `/etc/systemd/system/zarqa-zfmsc.service` with strict resource sandboxing (`MemoryHigh=15%`, `MemoryMax=20%`, `LimitNOFILE=65536`, `ProtectSystem=full`, `PrivateTmp=yes`).
* **ASGI Gunicorn Worker Pool:** Configures a Gunicorn master process running **4 asynchronous Uvicorn workers** (`uvicorn.workers.UvicornWorker`) with zero-copy shared memory IPC (`multiprocess.shared_memory`).

### 2. Service Monitoring Commands

```bash
# Check live daemon status
sudo systemctl status zarqa-zfmsc

# Follow real-time SIEM-ready JSON logs
sudo journalctl -u zarqa-zfmsc -f

```

---

## Deterministic Verification Suite (`--test-only`)

To verify mathematical stability and cryptographic integrity on bare metal, run the deterministic self-test suite. This executes 12 distinct validation vectors across all Phase 1 sub-engines:

```bash
sudo /opt/zarqa/zarqa_zfmsc/zarqa_zfmsc_core.py --test-only

```

### Verified Self-Test Benchmarks (v24.7.13)

| Test Vector | Target Algorithm / Subsystem | Validation Condition | Status |
| --- | --- | --- | --- |
| **Water-filling** | Analytical Vectorized Power Allocation | $\sum p_k = P_{\text{total}} \pm 10^{-12}$ | `✔ PASSED` |
| **FFT fractional derivative** | z-domain Discrete Fractional Calculus | Spectral convergence $< 10^{-6}$ | `✔ PASSED` |
| **Cholesky retraction** | SPD Riemannian Manifold Map | $C_{\text{new}} \in \mathcal{S}_{++}^n, \; \lambda_{\min} > 0$ | `✔ PASSED` |
| **Spherical coverage** | Orbital Visibility Solid Angle | $P_{\text{cov}} \in [0, 1]$ | `✔ PASSED` |
| **Fractional capacity** | Hurst Exponent Ergodic Integral | $C_{\text{frac}} > 0\text{ bps/Hz}$ | `✔ PASSED` |
| **Riemannian optimisation** | Bures-Wasserstein Armijo Backtracking | $\Vert{}\nabla_{\text{Riem}} \mathcal{F}\Vert{}_C < 10^{-6}$ | `✔ PASSED` |
| **TDA (AlphaComplex)** | Simplicial Homology (`gudhi`) | Euler characteristic $\chi = V - E + F$ | `✔ PASSED` |
| **TDA (Rips fallback)** | Landmark-Selected Vietoris-Rips | $\beta_0$ connected component invariance | `✔ PASSED` |
| **Hybrid security** | ML-KEM Kyber768 + X25519 Key Derivation | Effective security $\ge 128\text{ bits}$ | `✔ PASSED` |
| **Fed convergence** | Non-IID Orbital Constellation Bound | $\mathcal{O}(1/\sqrt{K})$ asymptotic decay | `✔ PASSED` |
| **Game clustering** | Exact Potential Game Coalition Partition | Stable Nash equilibrium reached | `✔ PASSED` |
| **DP utility tradeoff** | Laplace Mechanism Differential Privacy | Utility loss bounded by MSE ($\epsilon=0.5$) | `✔ PASSED` |

---

## REST API Reference & Endpoints

The API server runs on port **5000** and enforces strict Pydantic V2/V3 input validation (exact Base64 byte-length checks for cryptographic primitives). All non-public endpoints require a valid JWT Bearer token signed via HMAC-SHA256 (`HS256`).

### Core Endpoints Overview

| HTTP Method | Endpoint Path | Description | Rate Limit |
| --- | --- | --- | --- |
| `GET` | `/health` | Service health, version check, and UTC timestamp. | Unlimited |
| `GET` | `/api/v1/kem/public_key` | Retrieve server ML-KEM (1184B) and X25519 (32B) public keys. | 100 / min |
| `POST` | `/api/v1/kem/encapsulate` | Perform hybrid KEM encapsulation and derive ephemeral session keys. | 20 / min |
| `POST` | `/api/v1/kem/decapsulate` | Decapsulate client ciphertext and establish symmetric AEAD keys. | 20 / min |
| `POST` | `/api/v1/secure_comms` | Encrypt payload using stateless ChaCha20-Poly1305 AEAD. | 20 / min |
| `POST` | `/api/v1/secure_decrypt` | Decrypt and authenticate AEAD ciphertext with AAD validation. | 20 / min |
| `POST` | `/api/v1/optimize_power` | Execute vectorized constant-time water-filling power allocation. | 50 / min |
| `POST` | `/api/v1/oam/encode` | Encode data vector into normalized Orbital Angular Momentum amplitudes. | 50 / min |
| `POST` | `/api/v1/oam/decode` | Decode received OAM state with optional Gaussian channel noise. | 50 / min |
| `POST` | `/api/v1/trm/focus` | Calculate phase-conjugated Green's function for spatial beam focusing. | 30 / min |

---

## Academic Citation & DOIs

If you use the ZARQA ZFMSC Phase 1 framework, mathematical models, or code in your research, please cite the official release archive on Zenodo:

```bibtex
@software{zarqa_zfmsc_2026,
  author       = {ZARQA Research Group},
  title        = {ZARQA Foundational Mathematics & Standardisation Core (ZFMSC) — Phase 1: Software-Defined, Post-Quantum Secure Foundation for 6G Direct-to-Device Non-Terrestrial Networks},
  year         = {2026},
  publisher    = {Zenodo},
  version      = {v1.0.0-phase1},
  doi          = {10.5281/zenodo.XXXXXXX},
  url          = {https://doi.org/10.5281/zenodo.XXXXXXX}
}

```

---

## License & Policy

This project is open-sourced under the **Apache License 2.0** (or MIT License). See the `LICENSE` file for full terms.

*Note: The underlying POSIX shared-memory architecture, zero-copy IPC structures, OS-level socket timeout configurations, and systemd integration logic utilized to execute the ZFMSC engine remain strictly optimized for enterprise security and operational stability.*
