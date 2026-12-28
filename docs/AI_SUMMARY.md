# KAIROS — Comprehensive AI-Readable Project Summary

> **Purpose:** This document is the master context file for KAIROS. It is intended for consumption by AI coding assistants, technical reviewers, and architects who need an accurate, high-density understanding of the system without repeatedly reading hundreds of pages of specification files.
>
> **Baseline & Source Hierarchy (synchronized 2026-12-28):**
> - **Authoritative specs (sources of truth):** `docs/Gateway.docx` (Module 2 — **Phase A Architecture Freeze, V1 Implementation Baseline**), `docs/Hardware Entropy.docx` (Module 1 — **Phase A C2/C3 Alignment, 2026-12-28**), `docs/ML and Engine.docx` (Module 3 — last modified 2026-09-05, pre-freeze with V1 §4.8 update), and `docs/Novelty Paper.docx` (research positioning — last modified 2026-09-22, pre-freeze).
> - **Supplementary (non-authoritative for core architecture):** `docs/Frontend.docx` (Module 4 — last modified 2026-09-05, pre-freeze). Used here solely to verify the existing frontend summary in Section H and clearly separated from the four authoritative documents.
> - **Baseline meaning:** *ARCHITECTURE FROZEN — V1 IMPLEMENTATION BASELINE* designates the approved V1 design for implementation. It does **not** imply that implementation, testing, or security certification is complete (**Phase B implementation of the frozen protocol has not yet started**).
> - **Where pre-freeze text conflicts with the 2026-12-28 Phase A freeze** (e.g., RSA-OAEP, `ffi-napi` shared library, Gateway plaintext decryption, or V1 `KAIROS-HYBRID-01`), **the 2026-12-28 Phase A freeze wins.** Known residual discrepancies across the source DOCX files are cataloged in Section N.

---

## A. Project Overview

### Identity

**KAIROS** (*Adaptive AI-Powered Cryptographic Gateway Platform*) is a modular, edge-deployable security platform combining hardware-harvested optical ("PseudoQuantum") entropy, end-to-end `KAIROS-CLASSIC-01` authenticated encryption, ML-based network anomaly detection (metadata-only at the Gateway), and a Dynamic Threat Response Engine (DTRE) into a unified architecture.

### Core Problem and Motivation

Conventional IoT and edge communication security often relies on software-only PRNGs for randomness and static, rule- or signature-based gateways that cannot adapt to novel behavior. KAIROS addresses three core problems simultaneously:

1. **Entropy quality:** Software CSPRNGs lack a physical randomness source. KAIROS harvests optical fluctuations (including photon shot noise alongside unavoidable classical noise) from dual reverse-biased photodiodes on an ESP32 and feeds them through a host-side C++ entropy pool (`EntropyModule`, HTTP `:8080`) with automatic `OpenSSL RAND_bytes()` software fallback.
2. **Threat detection:** Static signature-based systems miss unknown attacks. KAIROS uses unsupervised anomaly detection (**Isolation Forest** trained on benign traffic) — supplemented by rule-based labeling and a supervised **XGBoost** hybrid layer — to score behavioral deviations from network metadata.
3. **Adaptive response & explainability:** Detection alone is not a complete response, and raw logs overwhelm non-specialist admins. KAIROS's **Dynamic Threat Response Engine (DTRE)** converts ML assessments into tiered, proportionate network and cryptographic posture actions (including key rotation, shortened session lifetimes, rate limiting, blocking, and forced re-authentication), paired with human-readable reporting.

### Primary Objectives

- Supply hardware-assisted, statistically validated randomness through a unified `EntropyPool` HTTP service (`:8080`) for Gateway-owned random values (auth challenge nonces, rotation IDs, audit/session IDs, C5 WS upgrade tokens).
- Mediate and monitor IoT device communication through an authenticated **relay Gateway** where **endpoints own all session traffic keys** and the Gateway **never decrypts application payloads**.
- Continuously evaluate traffic using metadata-only ML inference with a `< 10 ms` latency target.
- Automatically enforce adaptive, proportionate security policies (including irrevocable D10 two-phase key rotation) based on threat score, level, attack label, and optional confidence gating.
- Operate headless-first via REST/WebSocket APIs on commodity edge hardware (ESP32 + laptop-class host), with an optional SOC dashboard (Module 4).

### Differentiating Characteristics

- **Honest "PseudoQuantum" characterization:** The ESP32 + dual-photodiode + LM358L optical front end produces physical randomness with photon shot-noise contribution alongside classical thermal, op-amp, flicker, supply, quantization, ambient-light, and EM noise. The project explicitly does **not** claim pure/provable/certified QRNG status, NIST SP 800-90B compliance, or FIPS 140-3 validation.
- **Zero-decryption Gateway relay (`KAIROS-CLASSIC-01`):** Under the 2026-12-28 Phase A freeze, endpoints perform Ed25519-authenticated ephemeral X25519 handshakes, derive directional keys via HKDF-SHA-256, and exchange AES-256-GCM ciphertext with AAD binding and replay protection. The Gateway relays original ciphertext, nonce/seq, and tag unchanged and extracts outer metadata only for ML/policy evaluation.
- **Decoupled detection vs. response:** Threat detection (Python/FastAPI ML Service, `:5000`) and policy execution (Node.js DTRE inside the Gateway, `:3000`) are strictly separated. ML never makes security decisions; DTRE never runs ML inference.
- **System-level integration novelty:** Novelty lies in combining ML-driven threat assessment, dynamic network **and cryptographic** session posture adaptation, hardware-assisted entropy, lightweight edge deployment, and human-readable reporting in one feedback loop — not in inventing a new cipher or ML algorithm.

---

## B. Overall System Architecture

KAIROS is organized into four numbered modules with explicit API contracts and ownership boundaries:

```
[Module 1 (HW): ESP32 DevKit V1 — Dual Photodiodes + LM358L — GPIO 34/35 (ADC1)]
        │  USB UART 921,600 baud (8N1) — see Section N for 66B vs legacy 2B spec note
        ▼
[Module 1 (SW): C++ Entropy Service — EntropyModule.exe — HTTP :8080]
        │  • Manages ESP32 hardware source + internal OpenSSL RAND_bytes() fallback
        │  • REST: GET /entropy?bytes=N, GET /health, GET /status (+ /keygen,/encrypt,/decrypt,/test,/settings,/reseed)
        │  • Subprocess pipe (stdin raw bytes / stdout JSON) ──► [Python NIST SP 800-22 Analyzer]
        │
        │  HTTP localhost (EntropyClient, allowFallback=false, 3000 ms timeout)
        │  Gateway nonces/IDs/C5 tokens ONLY (NOT exposed to IoT endpoints in V1)
        ▼
[Module 2: Node.js Cryptographic Gateway — :3000 (Express REST + ws WebSocket)]
        │  • Ed25519 device auth + C5 single-use WS upgrade tokens (Authorization: Bearer)
        │  • Relays E2E KAIROS-CLASSIC-01 handshake, D10 rotation & ciphertext UNCHANGED
        │  • NEVER holds endpoint traffic keys or decrypts application payloads
        │  • Extracts OUTER METADATA ONLY
        │
        ├──► HTTP POST http://127.0.0.1:5000/api/threat/analyze (timeout 1000 ms)
        │       [Module 3 (ML): Python FastAPI Service — :5000]
        │       ◄── { threat_score, level, confidence, attack_label, timestamp }
        │
        ├──► In-process library call: engine.evaluate(threatData, sessionContext)
        │       [Module 3 (DTRE): nodejs/src/policy/* + SHA-256 auditLedger.js]
        │       (Actions: rotate_key [D10], reduce_lifetime, rate_limit, block_ip,
        │        force_re_auth, verbose_logging, alert_admin, full_session_reset)
        │
        └──► REST / dashboard APIs (Supplementary; no browser WS in V1 per C5 freeze)
                [Optional: Module 4 — React/TS SOC Dashboard]
```

### Module Responsibilities, Status & Ownership

| Module | Name | Runtime / Port | Responsibility | V1 Status & Ownership (2026-12-28) |
|--------|------|----------------|----------------|------------------------------------|
| **Module 1 (HW)** | ESP32 Firmware (`hardware/PQHardware.ino`) | Arduino C++ on ESP32 / UART | Raw optical entropy sampling, XOR-nibble extraction, serial framing, status LEDs | Implemented & verified |
| **Module 1 (SW)** | Entropy Service (`EntropyModule.exe`) | C++17 / HTTP `:8080` | `EntropyPool` circular FIFO, `SerialEntropySource` + `OpenSSLEntropySource` fallback, REST API, NIST analyzer invocation | Implemented & verified (`HostDRBG.cpp` and `HybridKEM.cpp` compiled, **0 callers / unwired**) |
| **Module 2** | Cryptographic Gateway (`nodejs/`) | Node.js v18+ / Express + `ws` / `:3000` | Device registry, Ed25519 challenge-auth, C5 WS tokens, session metadata, E2E handshake & ciphertext relay, D10 coordination, metadata feature extraction, ML client, DTRE host | **Phase A Architecture Frozen**; core server/CLI/pipeline/DTRE implemented & tested (6/6 suites, 55/55 Jest tests, 2026-12-27); **Phase B protocol implementation NOT yet started** |
| **Module 3 (ML)** | ML Threat Detection Service (`python/`) | Python 3.9+ / FastAPI / `127.0.0.1:5000` | Stateless inference → `threat_score`, `level`, `confidence`, `attack_label` | **Owned by external ML team member**; Gateway-side contract tested with mocks; live E2E pending ML team completion |
| **Module 3 (DTRE)** | Dynamic Threat Response Engine (`nodejs/src/policy/`) | Node.js (in-process library) | Policy evaluation (`engine.js`), action execution (`actions.js`), blocklist, rate limiter, SHA-256 audit ledger | Unit-verified (`lock_account` = intentional no-op hook in Module 3) |
| **Module 4** | SOC Dashboard & Reporting | React 18 / TS / Vite (static) | Public SOC dashboard, button-driven admin terminal, template reports, rule-based chatbot | **Outside current implementation ownership** (`Frontend.docx` supplementary, pre-Phase-A) |

### Inter-Module Trust Boundaries

- **Physical boundary:** ESP32 + dual-photodiode + LM358L circuit over dedicated USB UART (921,600 baud, point-to-point).
- **Entropy boundary (`:8080`):** Gateway calls `http://127.0.0.1:8080` exclusively via `EntropyClient`. Direct IoT endpoint access to `:8080` is **excluded in V1**. Module 1 owns source selection (`hardware` vs `openssl`); Gateway does not choose.
- **ML loopback boundary (`127.0.0.1:5000`):** Accepts localhost only; no authentication. Trust boundary is process/loopback isolation.
- **Gateway boundary (`0.0.0.0:3000`):** Single entry point for IoT devices. Devices authenticate via Ed25519 challenge-response and present a single-use C5 Bearer token on WebSocket upgrade. No device can reach `:5000` or `:8080` directly.
- **Cryptographic trust boundary (End-to-End):** Endpoints own all session traffic keys; the Gateway is **untrusted for application payload confidentiality** and relays ciphertext unchanged.
- **Frontend boundary:** Communicates only with the Gateway API; never contacts ML or Entropy services directly. **No browser WebSocket clients exist in V1** (if added in Phase E, use `HttpOnly, Secure, SameSite=Strict` cookies over HTTPS).

---

## C. Hardware and Entropy Generation

### Physical Architecture & Frozen BOM (`Hardware Entropy.docx` §3)

Two physically separate optical transimpedance channels feed ESP32 ADC1:

| Component | Qty | Frozen Value / Type | Role |
|-----------|-----|---------------------|------|
| ESP32 DevKit V1 | 1 | Classic ESP32 | ADC1 sampling + UART streaming (dedicated; no Wi-Fi/BT/sleep/commands) |
| LM358L dual op-amp | 1 | DIP-8, single-supply 3.3 V | Transimpedance amplification (Channel A: pins 1–3; Channel B: pins 5–7) |
| Photodiodes | 2 | Two-terminal transparent, reverse-biased | Cathode to +3.3 V, anode → 390 kΩ → LM358 IN− (pins 2, 6) |
| Resistors (input + feedback) | 4 | 390 kΩ | 2 input + 2 feedback (chosen to avoid dim-signal loss or bright saturation) |
| Resistors (Vref divider) | 2 | 150 kΩ | Midpoint reference `Vref ≈ 1.65 V` to LM358 IN+ (pins 3, 5) |
| Ceramic capacitor | 1 | 0.1 µF | `Vref` stabilization to GND (**no** output capacitor — tested and removed because it slowed fast fluctuations) |

- **MCU Pins:** `GPIO 34` (`ADC1_CH6`) = Channel 1; `GPIO 35` (`ADC1_CH7`) = Channel 2 (input-only; ADC1 chosen because ADC2 conflicts with Wi-Fi); `GPIO 4` = green LED (active high); `GPIO 5` = red LED (active high, updated independently ~every 100 ms so LED activity never perturbs the serial stream).
- **Explicitly excluded:** No inductor, no output capacitor, no photodiode pull-down resistor, no external ADC.
- **Firmware file:** `hardware/PQHardware.ino` (Arduino C++). *(Note: prior summary listed `hardware/hardware.ino` and a GPIO 25 pause button — GPIO 25 is **not** in `Hardware Entropy.docx` §4.3; see Section N.)*
- **Design constraints (frozen):** No cryptographic hashing on ESP32, no Wi-Fi/BLE/network, no persistent storage, no host→ESP32 command channel, no statistical tests in firmware, no escaping of `0xAA` in payload.

### Sampling, Extraction & Serial Framing

- **Updated DMA / 4-bit XOR-nibble design (`Hardware Entropy.docx` §§2.1, 4.4, 4.6, 4.8, 5.1, 5.3, 10.1, 13.3):**
  - ESP32 ADC1 Continuous DMA Mode at 60 kHz (sampling CH6/CH7 sequentially via ADC1 multiplexer).
  - Differential extraction on matched DMA pairs: `noiseNibble = (val1 XOR val2) AND 0x0F`; two nibbles packed into one byte.
  - Serial link: USB UART **921,600 baud, 8-N-1, no flow control**, unidirectional ESP32 → host.
  - Frame format: **66-byte framed packets `[0xAA][0x55][64 bytes payload]`**.
- **Legacy text warning:** `Hardware Entropy.docx` still contains uncleaned older paragraphs describing **2-byte `[0xAA][DATA_BYTE]`** frames and **single-bit LSB equal-pair discard** (max ~5,760 B/s payload on 2-byte framing). See Section N for exact discrepancy locations.

### Host-Side Entropy Pipeline & `EntropyPool` (`Hardware Entropy.docx` §§6–7)

- **Interface & classes:** `IEntropySource` abstract contract implemented by:
  - `SerialEntropySource`: Boost.Asio cross-platform serial I/O, sliding-window sync recovery, mutex-serialized reads, source type `"hardware"`, name `"ESP32 Hardware TRNG (Dual Photodiode)"`. (Self-corrects on `0xAA` payload false sync; throws `EntropyException` prefixed `"Entropy Error: "` on timeout/I/O error.)
  - `OpenSSLEntropySource`: Software fallback via `OpenSSL RAND_bytes()`, source type `"openssl"`, name `"OpenSSL RAND_bytes"`.
  - `EntropyCollector`: Modes `"auto"` (default), `"hardware"`, `"openssl"`. Switches to OpenSSL on `initialize()` failure, `isAvailable()==false`, consecutive timeouts > `STARVATION_RETRY_LIMIT`, or `EntropyException`.
  - `EntropyPool`: Thread-safe circular buffer (`mutex`, `cv`, `refillCV`, background collection thread). In-memory only (not persisted). Refills when `count < refillThreshold`. Blocking `getEntropy(n)` / `getByte()` and non-blocking `tryGetEntropy()`.
- **Conditioning & whitening (host-side):** Runtime-selectable whitening (e.g., fast **Galois LFSR** poly `0x80200003` vs. **SHA-256 conditioning** — referenced in `Hardware Entropy.docx` §6.8 and §10.5 `EntropyCLI` description). Conditioning does **not** create entropy absent from the input.
- **Configuration (`config/backend_config.json`, `Hardware Entropy.docx` §7.2):**
  - `serial`: `port="COM3"`, `baud_rate=921600`, `timeout_ms=5000` *(note: §5.15 lists `READ_TIMEOUT_MS` 100–1000 ms)*.
  - `entropy`: `source="auto"`, `pool_buffer_size=4096`, `pool_refill_threshold=2048` *(see Section N: `Gateway.docx` §4.5 diagram shows 64 KB; prior `AI_SUMMARY` listed 8,192 / 4,096)*.
  - `http`: `port=8080`.
  - `analysis`: `test_mode="quick"`, `test_size=1024`.
- **Logging (`config/logging_config.json`):** `logs/backend.log`, JSON lines to file, human-readable to console.

### Phase A Freeze — C2 & C3 Alignment (`Hardware Entropy.docx` §6.8.1, 2026-12-28)

1. **Unified `EntropyPool` HTTP interface (C2):** `EntropyModule.exe` (`http://127.0.0.1:8080`) is the Gateway's **sole entropy provider**. Gateway calls `GET /entropy?bytes=N`, `GET /health`, `GET /status` via `nodejs/src/crypto/entropyClient.js`. **No `ffi-napi`, `.so`, or `.dll` binding is used.**
2. **Physical entropy ≠ software fallback:** ESP32 photodiode shot noise and `OpenSSL RAND_bytes()` are **distinct, non-equivalent** sources. Telemetry (`source_type`, `available_bytes`, `buffer_size`, `whitening_algorithm`) must report the active source accurately.
3. **Strict fail-closed client:** `entropyClient.js` defaults to `allowFallback: false` and `timeout_ms: 3000`. Unreachable service, timeout, HTTP error, invalid JSON, invalid base64, or byte-length mismatch **throws** rather than silently substituting randomness unless `allowFallback: true` is explicitly configured.
4. **Scope exclusion (C3):** Direct IoT endpoint access to `:8080` is excluded in V1. Gateway consumes entropy **only** for Gateway-owned random values (auth challenge nonces, rotation IDs, audit/session IDs, C5 WS tokens) — **never** for endpoint E2E session traffic keys.
5. **`HostDRBG` status:** `backend/src/crypto/HostDRBG.h` and `HostDRBG.cpp` are **compiled into `EntropyModule` with ZERO callers** (compiled, **NOT wired**). Per C2, no unnecessary new `HostDRBG` wiring is added. `Encryptor.cpp` calls `OpenSSL RAND_bytes()` for IVs; `KeyGenerator.cpp` draws from `EntropyPool` with `RAND_bytes()` fallback.
6. **`HybridKEM` status:** `backend/src/crypto/HybridKEM.h` and `HybridKEM.cpp` are **compiled with ZERO callers** in `backend/src/`. Only X25519 keygen/derive helpers and a non-standard unframed SHA-256 combiner exist; `isMlKem768Supported()` only probes OpenSSL via `EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr)`. ML-KEM-768 keygen/encap/decap are **NOT implemented** (deferred to Phase F).

### Statistical Validation & Claim Boundaries (`Hardware Entropy.docx` §§1.4, 8, 13.1)

- **Python analyzer (`analyzer/entropy_analyzer.py`, `analyzer/nist_tests.py`):** Invoked on demand by C++ backend as a subprocess (`--mode <quick|full> --size <N>`, raw binary on `stdin`, JSON on `stdout`, exit 0 on success). Never runs in the real-time path, never halts entropy generation, and never triggers OpenSSL fallback (fallback is driven strictly by serial availability).
- **Criteria (§8.8):** Individual test p-value `≥ 0.01`; passing proportion `≥ 96%`. *(Prior `AI_SUMMARY` also noted an exhaustive 100-run KS uniformity histogram in `EntropyCLI.exe` — referenced qualitatively in §10.5.)*
- **Mandatory claim boundaries (§13.1):**
  - **Use:** *"PseudoQuantum entropy source"*, *"optical fluctuations conditioned for entropy extraction"*, *"statistically validated / analyzer-passing entropy"*.
  - **Do NOT claim:** "true/provably quantum randomness", "certified QRNG", "NIST SP 800-90B compliant", "FIPS 140-3 validated", "information-theoretically secure", or "immune to optical injection". Passing NIST SP 800-22 tests is reported as **observed test results only** — not certification or proof of min-entropy rate.

---

## D. Cryptographic Architecture (V1 Frozen Baseline: `KAIROS-CLASSIC-01`)

> **Phase A Freeze (2026-12-28):** V1 uses classical end-to-end suite **`KAIROS-CLASSIC-01`** exclusively. Both legacy **RSA-OAEP** and post-quantum **`KAIROS-HYBRID-01`** (X25519 + ML-KEM-768) are **NOT** part of V1 (`KAIROS-HYBRID-01` is explicitly **deferred to Phase F**).

### Primitives Summary (`Gateway.docx` §§2.3, 5.1–5.8)

| Role | Primitive / Standard | Size / Detail | Executed On |
|------|---------------------|---------------|-------------|
| Identity Authentication | **Ed25519** (RFC 8032) | Raw 32-byte public keys in transcripts (never PEM) | Endpoints (sign) & Gateway (verify identity) |
| Ephemeral Key Agreement | **X25519** (RFC 7748) | Raw 32-byte ephemeral public keys; **reject all-zero shared secret** (`0x00*32`) in constant time (RFC 7748 §6.1) | **Endpoints only** |
| Key Derivation | **HKDF-SHA-256** (RFC 5869) | Full Extract-and-Expand with domain-separated labels | **Endpoints only** |
| Transcript & Audit Hashing | **SHA-256** | Handshake transcript `T`, HKDF salt, Module 1 conditioning, DTRE tamper-evident audit ledger (**never** for encryption) | Endpoints / Module 1 / Gateway ledger |
| Authenticated Encryption (E2E) | **AES-256-GCM** (NIST SP 800-38D) | 32-byte key, 12-byte nonce, **16-byte (128-bit) tag**, canonical AAD | **Endpoints only** (Gateway relays unchanged) |
| Key Confirmation | **HMAC-SHA-256** | `confirm_i` / `confirm_r` binding `T` | **Endpoints only** |

*(In Module 1 C++ backend, `Encryptor` provides AES-GCM via OpenSSL EVP, `KeyGenerator` provides random keys from `EntropyPool` + PBKDF2-HMAC-SHA256 at 100,000 iterations, and `Hasher` provides SHA-256. In Module 2 Node.js Gateway, `crypto` built-in provides Ed25519 verification and suite interface — **no payload decryption**.)*

### Exact HKDF-SHA-256 Derivation & `key_fp` (`Gateway.docx` §5.2.1)

- `IKM = ss_x25519` (32 B; constant-time reject if `0x00*32`).
- `salt = SHA-256(nonce_i_32 || nonce_r_32)` (32 B).
- `PRK = HMAC-SHA-256(salt, ss_x25519)` (32 B).
- `OKM = HKDF-Expand(PRK, lp(label) || T, L)` where `lp(x) = uint16be(len(x)) || x` and `T` is the 32-byte canonical handshake transcript hash:

| Output | Exact `label` | Length | Purpose |
|--------|---------------|--------|---------|
| `k_i2r` | `"kairos/v1/key/i2r"` | 32 B | Initiator → Responder AES-256-GCM key |
| `k_r2i` | `"kairos/v1/key/r2i"` | 32 B | Responder → Initiator AES-256-GCM key |
| `iv_i2r` | `"kairos/v1/iv/i2r"` | 12 B | Base IV for Initiator → Responder |
| `iv_r2i` | `"kairos/v1/iv/r2i"` | 12 B | Base IV for Responder → Initiator |
| `kc_i2r` | `"kairos/v1/confirm/i2r"` | 32 B | Key-confirmation MAC key (I → R) |
| `kc_r2i` | `"kairos/v1/confirm/r2i"` | 32 B | Key-confirmation MAC key (R → I) |
| `key_fp` | `"kairos/v1/fingerprint"` | 8 B (16 hex chars) | **Public equality check only** |

- **`key_fp` limitation:** Included in `handshake_confirm`, `handshake_ready`, and `key_rotate_prepare_ack` strictly so the Gateway can detect staging mismatches early. It does **NOT** verify or authenticate secret keys, does **NOT** replace endpoint HMAC `confirm_i`/`confirm_r`, and is **NOT** a security boundary.

### Four-Message Handshake & Canonical Transcript (`Gateway.docx` §5.5.1)

Precondition: Both endpoints completed REST Ed25519 challenge-response auth and hold authenticated WSS connections (C5 single-use token).

1. `handshake_init` (I → GW → R)
2. `handshake_response` (R → GW → I)
3. `handshake_confirm` (I → GW → R)
4. `handshake_ready` (R → GW → I)

- **Canonical binary encoding:** `lp(x) = uint16be(len(x)) || x`; `offered_suites = uint16be(count) || lp(suite_0) || ...` (deduplicated, sorted ASCII byte order, no CSV). Device IDs: ASCII `[A-Za-z0-9._:-]` only (no case-folding in transcripts). Keys: raw 32 B Ed25519 and raw 32 B X25519 (never PEM). Bounds: domain tags 1–64 B, suite 1–32 B, `offered_suites` 1–8 entries, IDs 1–64 B, keys/nonces exact 32 B, `epoch`/`seq` `uint64be` (8 B), `direction` `uint8` (1 B: `0=i2r`, `1=r2i`).
- **Transcript & signatures:**
  - `transcript_bytes = lp("KAIROS-CLASSIC-01-TRANSCRIPT-V1") || lp(suite) || encode_suites(offered_suites) || lp(session_id) || uint64be(epoch) || lp(initiator_id) || lp(responder_id) || lp(pk_ed_i_raw32) || lp(pk_ed_r_raw32) || lp(eph_pk_i_raw32) || lp(eph_pk_r_raw32) || lp(nonce_i_32) || lp(nonce_r_32) [|| lp(rotation_id) when epoch >= 2]`
  - `T = SHA-256(transcript_bytes)`
  - `sig_input_init = lp("KAIROS-HS-INIT-V1") || lp(suite) || encode_suites(offered_suites) || lp(session_id) || uint64be(epoch) || lp(initiator_id) || lp(responder_id) || lp(pk_ed_i_raw32) || lp(eph_pk_i_raw32) || lp(nonce_i_32) [|| lp(rotation_id)]`
  - `sig_input_resp = lp("KAIROS-HS-RESP-V1") || T`
- **Key confirmation & state transitions:**
  - `confirm_i = HMAC-SHA-256(kc_i2r, lp("KAIROS-KC-I2R-V1") || T)`
  - `confirm_r = HMAC-SHA-256(kc_r2i, lp("KAIROS-KC-R2I-V1") || T)`
  - Responder → `ACTIVE` after verifying `confirm_i` and sending `handshake_ready`.
  - Initiator → `ACTIVE` **only** after verifying `confirm_r`.
  - Gateway marks metadata `ACTIVE` when `key_fp_i == key_fp_r` (does not prove Initiator received `handshake_ready`).
  - Both endpoints zeroize `eph_sk`, `ss`, and `kc_*` immediately after confirmation.
- **Crossed / simultaneous handshakes (1 active session per pair in V1):** Gateway arbitrates atomically via `pairKey = min(A,B) || 0x00 || max(A,B)`. Lexicographically smaller `initiator_id` (ASCII byte order) wins. Loser is aborted (`handshake_superseded_by_peer`), keys zeroized, losing `session_id` tombstoned. Existing active sessions are never silently replaced.

### Nonce, Canonical AAD, GCM Usage Budget & Replay Window (`Gateway.docx` §5.6.1)

- **Nonce (RFC 8446 §5.3):** `nonce (12 B) = iv_base_dir XOR (0x00000000 || uint64be(seq))`. `seq` starts at `0` per directional key/epoch, strictly monotonic. Retransmission resends exact original ciphertext, `seq`, and tag (never re-encrypt with a reused `seq`).
- **Canonical AAD:** `lp("KAIROS-MSG-V1") || lp(suite) || lp(session_id) || uint64be(epoch) || uint8(direction) || lp(sender_id) || lp(recipient_id) || uint64be(seq)`.
- **AES-256-GCM usage budget (V1 project policy, informed by NIST SP 800-38D & RFC 8446):**
  - Tag `t = 128` bits; max plaintext `65,536 B` (64 KiB = 4,096 AES blocks); max AAD `512 B` (32 AES blocks).
  - Worst-case per-message: 4,097 AES-CTR block invocations / 4,129 GHASH blocks.
  - **Soft cap (triggers D10 rotation):** `2^20` (1,048,576) messages OR `2^32` relevant blocks (~64.0 GiB PT) per directional key.
  - **Hard stop (refuse encryption until rotation completes):** `2^22` (4,194,304) messages OR `2^34` relevant blocks (~256.0 GiB PT) per directional key.
  - *(Conservative KAIROS engineering policy limits, not literal NIST mandates. Time-based and DTRE-triggered rotation remain additional triggers.)*
- **Auth-failure handling:** Invalid tags discarded immediately, **never** advance replay state, telemetry rate-limited. Sustained anomalous failures may trigger alerts/DTRE/D10 rotation; **no small fixed count (e.g., 16) automatically kills a session**.
- **Concurrency-safe replay window (`W = 64`, RFC 6479 principles):** Per `(session_id, epoch, direction)` `{ initialized, highest_seq, bitmap, lock }`. Three phases: (1) read-only pre-check, (2) AES-256-GCM decrypt **outside** lock (discard on failure without mutating replay state), (3) acquire lock, re-check `active_epoch` & window bounds, atomically commit `highest_seq`/`bitmap`, release lock, then deliver plaintext.

### Session Key Lifetimes (Threat-Level-Dependent)

| Threat Level | Default Lifetime | Rotation Trigger |
|-------------|------------------|------------------|
| GREEN | 300 s (5 min; extended +5 min on active exchange up to max 3,600 s) | Time / GCM soft cap |
| YELLOW | 300 s (5 min) | Time / GCM soft cap |
| ORANGE | 60 s | Immediate D10 `rotate_key` |
| RED | 30 s | Immediate D10 `rotate_key` (+ `full_session_reset` if `score > 0.85`) |

---

## E. Gateway Architecture (`docs/Gateway.docx`)

### Runtime & Status

- **Runtime:** **Node.js v18+ LTS**, **Express.js v4.x** (REST) + **`ws` v8.x** (WebSocket) on single port **3000** (`0.0.0.0` in dev; TLS configurable in `config.json`).
- **Entropy bridge:** **`nodejs/src/crypto/entropyClient.js`** via native `fetch()` → `http://127.0.0.1:8080` (`timeout_ms: 3000`, `allowFallback: false`). **NO `ffi-napi`, `.so`, or `.dll` binding.**
- **Implementation status (2026-12-27 / 2026-12-28):** Core server, config, logger (with secret redaction), event bus (500-entry ring buffer + `__monitor__`), registry, challenge-auth session manager, REST/admin routes, WS routing (4009 enforcement, `MESSAGE_UNDELIVERABLE`), `entropyClient.js`, `cryptoEngine.js`, `featureExtractor.js`, `ml/client.js`, `gateway/pipeline.js`, DTRE (`engine.js`, `actions.js`, `blocklist.js`, `rateLimiter.js`, `auditLedger.js`), `scripts/gateway_cli.js`, and `scripts/virtual_iot_sim.js` are implemented (`6/6` Jest suites, `55/55` tests passing). **Phase B implementation of the frozen Phase A `KAIROS-CLASSIC-01` / C5 / D10 wire protocol has NOT yet started.**

### REST API Surface (Gateway `:3000` & Entropy Service `:8080`)

| Method | Path | Host | Auth | Function |
|--------|------|------|------|----------|
| `GET` | `/api/health` (and `/health`) | `:3000` | None | Gateway health incl. `entropy_pool` & `ml_service` status |
| `POST` | `/api/device/register` | `:3000` | None (first reg) | **V1 dev/demo TOFU** device registration; silent key replacement rejected |
| `POST` | `/api/device/challenge` | `:3000` | Registered ID | Issues single-use Ed25519 challenge nonce |
| `POST` | `/api/device/authenticate` | `:3000` | Ed25519 signature | Verifies challenge response; issues **C5 single-use WS upgrade token** |
| `POST` | `/api/session/request` | `:3000` | Signature | Creates session **metadata** (`suite: KAIROS-CLASSIC-01`, `epoch: 1`, no traffic keys); returns peer Ed25519 identity pubkey metadata |
| `POST` | `/api/session/key` | `:3000` | — | **RETIRED in V1** (endpoints derive session keys via E2E WS handshake) |
| `GET` | `/api/device/:device_id/status` | `:3000` | Signature | Device status & active sessions (optional) |
| `GET` | `/api/sessions` | `:3000` | Admin key / localhost | Active session metadata list (no traffic keys) |
| `GET` | `/entropy?bytes=N`, `/health`, `/status` | `:8080` | Localhost / Gateway | Entropy Service pool bytes (Base64), readiness, `source_type`, `whitening_algorithm` |
| `POST` | `/keygen`, `/encrypt`, `/decrypt`, `/test`, `/settings`, `/reseed` | `:8080` | — | Module 1 standalone crypto/test/config endpoints (used by `EntropyCLI` & legacy tools) |

- **Registration trust model (V1 Dev/Demo Only — TOFU):** Silent public-key replacement for an already-registered `device_id` is explicitly rejected; changing a device's Ed25519 key requires explicit authenticated admin revocation first. **Limitation:** TOFU does not protect against a malicious/compromised Gateway at initial enrollment; production requires authenticated provisioning (enrollment cert, bootstrap credential, or OOB fingerprint pinning).

### WebSocket Server & C5 Upgrade Authentication (`Gateway.docx` §8)

- **C5 WS Upgrade Token:** **32-byte opaque CSPRNG token** (from Module 1 `:8080`), **64-char hex**, **30-second TTL**, **single-use**, bound to authenticated `device_id`, stored in-memory only.
- **Transport:** Presented in **`Authorization: Bearer <token>`** HTTP Upgrade header — **MUST NOT** be sent in URL query parameters. Missing/invalid/expired/reused tokens are rejected *before* upgrade acceptance. Reconnect requires a fresh token.
- **Browser clients:** V1 has **no** browser WS clients. If added in Phase E, use `HttpOnly, Secure, SameSite=Strict` cookies over HTTPS.
- **Single-connection rule:** One active WS per non-special `deviceId`; duplicates rejected with close code **`4009` (`device_already_connected`)**. Internal channels: `__dashboard__`, `__monitor__`.
- **WS Message types:**
  - Session/data: `connect`, `ack`, `data` (`session_id`, `source`, `target`, `nonce`, `ciphertext`, `tag`, `timestamp`), `ping`/`pong`, `disconnect`.
  - Handshake relay (no Gateway secrets): `handshake_init`, `handshake_response`, `handshake_confirm`, `handshake_ready`, `handshake_superseded_by_peer`.
  - D10 two-phase rotation: `key_rotate_trigger`, `key_rotate_prepare_ack`, `key_rotate_commit`, `key_rotate_commit_ack`, `key_rotate_abort`, `session_sync`, `session_terminated_rotation_failed`.
- **Reserved V1+ (`C6`):** `targetDevice === 'gateway'` is reserved for future authorized control/telemetry messages (tampering alerts, health reports, admin requests) — does **not** make the Gateway an E2E encryption participant.

### Data Storage & Metadata-Only Pipeline

- **Persistent JSON:** `nodejs/data/devices.json` (device registry), `nodejs/data/blocklist.json` (IP blocklist, default 7,200 s / 2 h expiry, lazy expiry check on `isBlocked()`), `nodejs/config/config.json`, `nodejs/logs/gateway.log` (JSON lines, secret-redacted).
- **In-memory only (intentionally cleared on restart):** Session Table (`Map` — **metadata only**: `sessionId`, `suite`, participants, `keyEpoch`, `committed_epoch`, `status`, `rotationCount`, `threatHistory`, timestamps — **zero traffic keys**), Pending Handshake/Rotation Coordination State (`Map`), and **bounded terminated-session tombstone set** (retained through original expiry window).
- **Data-plane pipeline (`nodejs/src/gateway/pipeline.js`):** `Blocklist` → `RateLimiter` (default 100 pkt/s, 1 s rolling window) → `featureExtractor` (**outer metadata only — zero decryption**) → `MLClient` (`POST http://127.0.0.1:5000/api/threat/analyze`, timeout 1,000 ms, no retry) → `DTRE` (`evaluate()` + `ActionExecutor`) → relay original ciphertext/nonce/tag unchanged.
- **ML degradation & recovery (`nodejs/src/ml/client.js`):** Tracks `consecutiveFailures` across HTTP errors, timeouts, and malformed responses. After **3 consecutive failures** (`degradation_threshold: 3`), enters degraded mode and returns `fallback_score: 0.02` (`level: "green"`, `confidence: 0`, `fallback: true`, `degraded: true`). Auto-recovers on next valid response. *(Config also documents optional `shutdown_on_failure` / `failure_threshold_seconds: 600` in `ML and Engine.docx`.)*
- **Session cleanup:** Runs every 60 s; default idle/lifetime 300 s, max lifetime 3,600 s; WS idle ping timeout 60 s, max message size 1 MB.

---

## F. Machine Learning Architecture (`docs/ML and Engine.docx`)

> **Ownership & Spec Skew Note:** Module 3 ML internals belong to another team member. `ML and Engine.docx` (last modified 2026-09-05) predates the 2026-12-28 Phase A freeze: its older sections still mention **7 or 8 features**, **Gateway decryption + `plaintext` field forwarding**, and **XGBoost as v2.0 stretch**, while its newer **§4.8** (*V1 Feature Expansion, Centralized Architecture, and Evaluation*) specifies expanding to **~12–14 features**, retraining **both Isolation Forest and XGBoost in V1**, and keeping ML centralized (federated learning = V3 possibility only). Per the Phase A freeze, **Gateway sends outer metadata only (zero plaintext)**; ML schema alignment is coordinated in **Phase D**.

### Service Overview

- Stateless **FastAPI** microservice (`python/ml_service/app.py`, served by Uvicorn) bound strictly to **`127.0.0.1:5000`** (no TLS, no auth). Python **3.9+** per `ML and Engine.docx` spec.
- Pre-trained artifacts loaded at startup (`python/models/isolation_forest.pkl`, `scaler.pkl`, `metadata.json`; plus `xgboost_model.ubj` when hybrid V1 artifacts are deployed). No hot-reload; restart required.
- Endpoints: `GET /health` (200 healthy / 503 `model_loaded: false`) and `POST /api/threat/analyze`.

### Datasets & Feature Schema

- **Primary dataset:** **CIC-IDS2017** (benign-only for unsupervised Isolation Forest; full labeled set for supervised XGBoost). Secondary/evaluation candidates: **CSE-CIC-IDS2018**, **UNSW-NB15**, **TON_IoT**. Split: 80% train / 20% validation.
- **V1 Expanded Feature Schema (~12–14 features per `ML and Engine.docx` §4.8; 12 documented in prior repo-synced summary):**
  - Core 8 features (spec Table 13): `data_length` (outer frame/payload bytes under Phase A freeze — *not* decrypted plaintext), `protocol_encoded` (`0`=WebSocket, `1`=TCP, `2`=UDP, `3`=ICMP), `packet_rate` (pkt/s rolling 1 s), `avg_packet_size`, `destination_diversity` (unique targets), `failed_logins`, `session_duration`, `total_packets`.
  - Added 4 features (§4.8): `packet_size_entropy` (Shannon entropy, bits), `port_spread_count`, `bidirectional_byte_ratio`, `packet_iat_entropy` (packet inter-arrival-time Shannon entropy, bits).
  - Canonical order fixed in `constants.FEATURE_ORDER` and normalized on the ML side with benign-fitted `StandardScaler`. Features reset on key rotation (`session_duration` resets only on session creation).

### Models & Scoring Logic

1. **Isolation Forest (primary unsupervised detector, V1):** scikit-learn, `n_estimators=100`, `contamination=0.01`, `max_samples='auto'`, `bootstrap=False`, `random_state=42`. Trained **only on benign traffic** for zero-day anomaly capability.
   - Calibration formula (`ML and Engine.docx` §§4.7, 5.5):
     `threat_score = clip((score_median - raw_score) / (score_median - score_p01), 0.0, 1.0)`
   - Confidence formula (§5.5):
     `confidence = clip(abs(raw_score - score_median) / (score_median - score_p01), 0.0, 1.0)`
     *(Note: legacy §4.6 Table 17 showed an older `1.0 - abs(raw_score)/max_abs_raw_score` formula — superseded by §5.5 calibration spread.)*
2. **Threat-level mapping:** `config.json` upper bounds: `green: 0.25`, `yellow: 0.50`, `orange: 0.75`, `red: 1.00`. (Table 29 in `ML and Engine.docx` and Table 35 in `Gateway.docx` show `0.00–0.24` green, `0.25–0.49` yellow, `0.50–0.74` orange, `0.75–1.00` red.)
3. **Rule-based attack labeling (V1):** Evaluated in strict priority order **`DOS` → `BRUTE_FORCE` → `PORT_SCAN` → `null`**, gated by `threat_score > activation_threshold` (default `0.50`):
   - `DOS`: `packet_rate > 1000` pkt/s
   - `BRUTE_FORCE`: `failed_logins > 10`
   - `PORT_SCAN`: `destination_diversity > 50`
4. **XGBoost supervised hybrid (reconciling §4.7 vs §4.8):** `xgboost.XGBClassifier` (`n_estimators=100, max_depth=6, learning_rate=0.1, objective='multi:softprob'`), classes `BENIGN`, `DOS`, `BRUTE_FORCE`, `PORT_SCAN` (spec also mentions `BOTNET` on full CIC-IDS2017). Override rules: XGBoost label wins if `confidence > 0.5` (suppressed to `null` if `"BENIGN"` or `threat_score < 0.25`); `threat_score = max(threat_score, xgb_prob)` if `confidence > 0.8` on an attack; falls back to rule-based label if uncertain (`<= 0.5`). *(§4.8 directs V1 retraining on the expanded feature set; legacy §4.7/§15.3 still label it v2.0 stretch.)*
5. **Centralized V1 vs. Federated Learning (V3 possibility):** V1 is strictly centralized at `127.0.0.1:5000`. Federated learning is a **V3 possibility only**.

### API Contract (Metadata-Only under Phase A Freeze)

```json
POST http://127.0.0.1:5000/api/threat/analyze
Request:  { "session_id": "...", "source": "...", "target": "...", "features": { ... } }
          // Phase A freeze: NO decrypted plaintext sent by Gateway (ML schema alignment in Phase D)
Response: { "threat_score": 0.0-1.0, "level": "green|yellow|orange|red",
            "confidence": 0.0-1.0, "attack_label": "DOS|BRUTE_FORCE|PORT_SCAN|null", "timestamp": "ISO8601" }
```

### Two-Tier Evaluation & Performance Targets (`ML and Engine.docx` §§3.4, 4.8, 12.4)

- **Two-tier metrics approach (§4.8):** (1) **Within-KAIROS** measurements on held-out + simulated-network data; (2) **Qualified external anchors** (e.g., TRE, Elhajj SECRYPT 2026; CIC-IDS2017 literature) cited strictly with dataset/hardware/methodology caveats — no unsupported direct numerical comparisons.
- **Documented spec targets:** FPR `< 5%`, anomaly detection `> 90%`, precision targets `DOS > 0.90`, `BRUTE_FORCE > 0.85`, `PORT_SCAN > 0.80`; ML latency `< 10 ms`, throughput `> 100 req/s`, ML memory `< 200 MB`, model size `< 20 MB`; DTRE latency `< 1 ms`, DTRE memory `< 50 MB`.
- **Unverified repo-derived V2.0.0 figures (retained from prior `AI_SUMMARY.md` — NOT present in the four authoritative DOCX files):** The previous `AI_SUMMARY.md` recorded synthetic-dev results (`synthetic-dev-v2`, 40,000 benign / 9,600 attack train, 10,000 / 2,400 val, `score_median = -0.4325`, `score_p01 = -0.6302`, 12f IF FPR `3.85%` [vs 8f `4.49%`], detection `83.21%` [vs `60.08%`], ROC-AUC `0.9799`, PR-AUC `0.9143`, IF median `3.49 ms`, XGBoost `100.0%` / `0.06 ms` / `0.31 MB`, Hybrid `100.0%` / `3.85% FPR` / `3.66 ms` / `~1.78 MB`, `xgboost_model.ubj`). Treat these as **unverified against the four authoritative DOCX specs** until re-confirmed against `python/models/metadata.json` and real CIC-IDS2017 / TON_IoT datasets (synthetic dev classes are cleanly separated and must not be presented as external benchmarks).

---

## G. Dynamic Threat Response Engine (DTRE)

### Architecture Position & Audit Ledger

- In-process Node.js library at `nodejs/src/policy/` (`engine.js`, `actions.js`, `thresholds.js`, `blocklist.js`, `rateLimiter.js`, `auditLedger.js`, `index.js`). Makes no independent network calls; receives injected Gateway subsystem references.
- **Tamper-evident audit ledger (`auditLedger.js`):** Lightweight **SHA-256-chained** ledger recording DTRE actions (tamper-*evident*, not absolutely tamper-proof; suitable for commodity edge hardware).
- **Verified implementation status (2026-12-27):** Unit-verified. `ActionExecutor` guards `null` `sourceIP`/`targetIP` before blocklist writes. **`lock_account` is an intentional no-op hook in Module 3.**

### Four-Priority Decision Cascade (`ML and Engine.docx` §6.4)

1. **Priority 1 — Full Session Reset (override):** `threat_score > 0.85 AND level === "red"` → `full_session_reset` (terminates all sessions for both devices, blocks both IPs, clears device registry entries; overrides all other actions).
2. **Priority 2 — Level-Based Actions:**
   - `GREEN`: `[]` (normal operation)
   - `YELLOW`: `["verbose_logging"]`
   - `ORANGE`: `["rotate_key", "reduce_lifetime" (60 s), "alert_admin"]`
   - `RED`: `["rotate_key", "rate_limit" (100 pkt/s), "force_re_auth", "alert_admin_urgent"]`
3. **Priority 3 — Attack-Specific Actions** (defensively re-checks `attack_label !== null AND threat_score > 0.50`):
   - `DOS`: `["block_ip"]` (default 7,200 s / 2 h)
   - `BRUTE_FORCE`: `["lock_account", "block_ip"]`
   - `PORT_SCAN`: `["block_ip", "verbose_logging"]`
4. **Priority 4 — Confidence-Gated RED Override** (`confidence.enabled` defaults to `false` in `config.json`; `min_confidence_for_block: 0.20`):
   - When `level === "red" AND threat_score > 0.75`: `confidence < 0.20` omits `block_ip`; `confidence ≥ 0.20` includes `block_ip` (even without `attack_label`).

After merging, duplicate action types are deduplicated (preserving order).

### Irrevocable D10 Two-Phase Key Rotation (`Gateway.docx` §6.5.1)

> Replaces the outdated legacy RSA key-wrapping `rotateSessionKey()` flow. The Gateway **never** generates or wraps endpoint traffic keys.

- **Traffic barrier:** Application messages are blocked under `ROTATING` from `PREPARING` through `COMPLETED`.
- **State machine:**
  1. `PREPARING`: Gateway emits `key_rotate_trigger` (`rotation_id`, `target_epoch`, `suite`, `reason`); endpoints run the §5.5 handshake bound to `target_epoch` + `rotation_id`, stage new directional keys, and reply `key_rotate_prepare_ack` (with public `key_fp'`). **Abortable / rollback-safe.**
  2. `COMMIT_DECISION` (**IRREVOCABLE**): Entered only after both valid `prepare_ack` arrive with matching `key_fp'`. Gateway records `committed_epoch = target_epoch` in volatile in-memory state (intentionally cleared on restart) and emits `key_rotate_commit`. **Rollback prohibited.**
  3. `ENDPOINT_ACTIVATING`: Each endpoint atomically activates staged keys, resets `seq = 0` & replay state, immediately zeroizes old-epoch keys, and sends `key_rotate_commit_ack`.
  4. `COMPLETED`: Entered only after both `commit_ack` arrive; clears `pendingRotation`, restores `ACTIVE`.
  5. `COMMIT_INCOMPLETE`: Entered on post-commit timeout; barrier stays closed during bounded retry/reconciliation (idempotent `commit_ack` resend without resetting `seq`).
- **Permanent termination & tombstone:** If `COMMIT_INCOMPLETE` fails reconciliation after max timeout, Gateway emits `session_terminated_rotation_failed`, adds `session_id` to bounded in-memory **tombstone set** (retained through original expiry), and rejects any future messages for that `session_id` with `session_permanently_terminated`. Both endpoints zeroize active & staged keys and purge replay state. Revocation takes immediate precedence over pending or post-commit rotations. Communication resumes only via a new `session_id` and fresh handshake.
- **Instrumentation:** `rotateSessionKey()` is instrumented for median, P95, and P99 rotation latency and per-session overhead vs. static-policy baseline.

### Action Summary

| Action | Behavior |
|--------|----------|
| `rotate_key` | Triggers **D10 two-phase endpoint-owned rotation** (above); no Gateway key generation |
| `reduce_lifetime` | Sets session expiry to `now + 60 s` (ORANGE) or `30 s` (RED) |
| `rate_limit` | Per-device rolling 1 s token counter in `RateLimiter` (default 100 pkt/s) |
| `force_re_auth` | Terminates session & notifies devices to re-authenticate |
| `block_ip` | Adds IP to persistent `blocklist.json` (2 h default; null-IP guarded), terminates sessions from IP |
| `lock_account` | **Intentional no-op hook in Module 3** (policy placeholder) |
| `alert_admin` / `alert_admin_urgent` | Structured JSON alert + `__dashboard__` channel notification |
| `verbose_logging` | Elevates session log level to `debug` |
| `full_session_reset` | Terminates all sessions for both devices, blocks both IPs, clears registry entries |

---

## H. Frontend and Reporting Architecture *(Supplementary — `docs/Frontend.docx`)*

> **Source & Ownership Notice:** The four designated authoritative documents do not specify frontend internals. This section is retained and checked against **`docs/Frontend.docx`** (last modified **2026-09-05**, pre-Phase-A freeze). Under the 2026-12-28 Phase A freeze, **Module 4 is outside current implementation ownership** and **V1 has no browser WebSocket clients** (`Gateway.docx` §8.2.1; if added in Phase E, use `HttpOnly, Secure, SameSite=Strict` cookies over HTTPS).

- **Stack:** React 18, TypeScript, Vite, Tailwind CSS, Recharts, Framer Motion, Zustand, `xterm.js` (button-driven terminal), Axios, React Router; Three.js + ForceGraph3D (max 50 nodes / 100 edges, `< 20 fps` auto-fallback to 2D SVG). Legacy vanilla JS / Bootstrap 5 SPA exists in `frontend/js/`.
- **Public SOC Dashboard:** Live metric cards, threat gauge / posture badge, threat score time-series chart, attack-label distribution, event feed, security action queue, active session matrix, device health, network topology (SVG / 3D branch), with offline mock store fallback (`frontend/src/mockData.ts`).
- **Admin Terminal & Auth:** JWT login (`POST /api/admin/login`, 10,800 s / 3 h TTL, `localStorage` Bearer token, 5 attempts / 5 min / IP, V1 dev default `admin`/`changeme` — rotation deferred). Button-driven (no free-text shell) to prevent command injection. *(Note: `Frontend.docx` §4.4 names buttons `View Blocklist`, `Unblock IP`, `Rotate All Keys`, `View Devices`, `View Keys`, `Toggle Monitoring`, `Generate Report`, `Chatbot`, `Clear Terminal`; exact endpoint wiring must align with Phase A/E Gateway APIs — e.g., `rotate-keys` triggers D10 relay rather than Gateway key wrapping.)*
- **Rule-Based Chatbot (`POST /api/dashboard/chat`, JWT, `< 10 ms` target):** 14 intents (`THREAT_LEVEL`, `THREAT_HIGHEST`, `SHOW_SESSIONS`, `DEVICE_STATUS`, `BLOCKLIST_COUNT`, `BLOCKLIST_SHOW`, `SHOW_ACTIONS`, `LOGS_SESSION`, `LOGS_TIME`, `SYSTEM_STATUS`, `UNBLOCK_IP`, `ROTATE_KEY`, `HELP`, `FALLBACK`); state-changing intents require disclaimer + confirmation. V2 upgrade path: **Qwen2.5-3B via Ollama**.
- **Report Engine (`POST /api/dashboard/report`, JWT):** Template-based NLG producing Session Summary, Incident Report, and Daily Security Digest (`.txt` / `.json`) with rule-based recommendations (`dos_count > 10`, `brute_force_count > 5`, `avg_threat_score > 0.3`, `blocked_ip_count > 10`).
- **Dashboard REST & Events:** Mediated exclusively through Gateway `/api/dashboard/*` and `/api/admin/*`. *(WS event catalog in `Frontend.docx` §8.4 describes `summary_update`, `threat_update`, `session_created`, `session_terminated`, `action_executed`, `key_rotated`, `ip_blocked`, `health_check` — **deferred/Phase E** because V1 has no browser WS clients under C5.)*

---

## I. Technology Stack

| Layer | Technologies |
|-------|-------------|
| **Hardware** | ESP32 DevKit V1 (Arduino Core), 2× reverse-biased photodiodes, LM358L dual op-amp (DIP-8, 3.3 V), 4× 390 kΩ + 2× 150 kΩ resistors, 0.1 µF cap, USB UART 921,600 baud 8N1 |
| **Module 1 (C++ / Analyzer)** | C++17/20, CMake, vcpkg/Ninja, Boost.Asio, OpenSSL (`RAND_bytes`, EVP AES-GCM, PBKDF2, SHA-256), `cpp-httplib` (HTTP `:8080`), `nlohmann/json`, Python 3.8+ (`numpy`, `scipy`) NIST SP 800-22 analyzer |
| **Module 2 (Gateway)** | Node.js v18+ LTS, Express.js v4.x, `ws` v8.x, built-in `crypto` (Ed25519, X25519, HKDF-SHA-256, AES-256-GCM, SHA-256), native `fetch` (`EntropyClient` → `:8080` & `MLClient` → `:5000`). **No `ffi-napi`.** |
| **Module 3 (ML & DTRE)** | Python 3.9+ (FastAPI 0.100+, Uvicorn 0.23+, Pydantic v2, scikit-learn 1.3+, `xgboost`, pandas, numpy, joblib, loguru), Node.js ES6+ DTRE (`policy/*`, `auditLedger.js`) |
| **Module 4 (Frontend, supplementary)** | React 18, TypeScript, Vite, Tailwind CSS, Zustand, Recharts, Framer Motion, `xterm.js`, Axios, React Router, Three.js + ForceGraph3D, Bootstrap 5 (legacy SPA) |
| **Crypto (V1 Frozen)** | `KAIROS-CLASSIC-01`: Ed25519, ephemeral X25519, HKDF-SHA-256, HMAC-SHA-256, AES-256-GCM, SHA-256. Module 1 backend also supports PBKDF2-HMAC-SHA256 (100k iter), Galois LFSR (`0x80200003`), SHA-256 conditioning. **Phase F deferred:** `KAIROS-HYBRID-01` (X25519 + ML-KEM-768, FIPS 203). |
| **Storage** | JSON (`devices.json`, `blocklist.json`, `config.json`, `backend_config.json`, `logging_config.json`), JSON lines logs (`gateway.log`, `ml_service.log` [10 MB / 7 d], `policy_engine.log`, `backend.log`), `joblib` (`.pkl`) + `metadata.json` + `.ubj`, in-memory Maps / circular FIFO / tombstone set |
| **Testing & CLI** | Jest (`npm --prefix nodejs test`), pytest, k6 (planned load tests), Postman/`wscat`/Wireshark, `EntropyCLI.exe` (`runEntropy.bat`), `python/ml_menu.py` (`runML.bat`), `scripts/gateway_cli.js` (`runGateway.bat`/`.sh`), `scripts/virtual_iot_sim.js` (`VirtualIoTSim.bat`), Playwright (frontend) |

---

## J. Security Architecture and Design Principles

1. **End-to-end key ownership & zero-decryption Gateway:** Endpoints own all directional AES-256-GCM traffic keys via `KAIROS-CLASSIC-01`. The Gateway relays original ciphertext, nonce/seq, and 128-bit tag unchanged and **cannot** decrypt application payloads.
2. **Metadata-only ML inspection:** Under the Phase A freeze, the Gateway forwards outer metadata only (zero plaintext) to `127.0.0.1:5000`. *(Legacy `ML and Engine.docx` §11 rules also forbid ever logging or persisting plaintext.)*
3. **Fail-closed entropy access:** `EntropyClient` (`allowFallback: false`) rejects unreachable/malformed responses rather than silently fabricating randomness. Inside Module 1, physical entropy vs. `OpenSSL RAND_bytes()` fallback are distinguished explicitly in telemetry.
4. **Hardened auth & transport:** Ed25519 challenge-response REST auth → C5 single-use 32-byte Bearer token (30 s TTL, header-only, never URL query) → WSS (`4009` duplicate close). TLS is supported in `config.json` (disabled by default in local dev).
5. **Irrevocable rotation & replay safety:** D10 traffic barrier (`ROTATING`), irrevocable `COMMIT_DECISION`, tombstone set on failed reconciliation, `W = 64` 3-phase replay window, strict GCM usage budget (`2^20`/`2^32` soft, `2^22`/`2^34` hard), zeroization of ephemeral secrets.
6. **Tamper-evident auditability:** DTRE actions recorded in a lightweight SHA-256-chained audit ledger (`auditLedger.js`).
7. **Confidence-gated adaptive posture:** Priority 4 prevents blind IP blocking on low-confidence RED detections (configurable; disabled by default).
8. **Documented security constraints & limitations:**
   - **TOFU enrollment (V1 dev/demo only):** Does not defend against a malicious/compromised Gateway during initial registration; production requires authenticated provisioning.
   - **`key_fp` is NOT a security boundary:** Public equality check only; HMAC `confirm_i`/`confirm_r` authenticate keys.
   - **Loopback ML trust:** Assumes host process isolation; no auth on `127.0.0.1:5000`.
   - **PseudoQuantum claim boundary:** Classical noise coexists with photon shot noise; no NIST SP 800-90B or FIPS 140-3 certification; no optical-injection immunity tested.
   - **Lazy blocklist expiry:** Checked on `isBlocked()`, not via background timer.
   - **Gateway self-protection deferred:** DoS/DDoS against Gateway, auth flooding, resource exhaustion, and software/key tampering defenses are deferred to **End-of-V1**.
   - **Out of scope:** TLS 1.3/PHA, eBPF syscall tracing, HPC/cache-side-channel collection, TEEs, HSMs, hardware attestation, PKCS#11/cloud KMS, and 10 Gbps testbeds.
   - **Simulator dev keys:** `VirtualIoTSim` stores Ed25519 private keys in plaintext JSON (`scripts/data/virtual_devices.json`, dev only).

---

## K. Project Novelty and Differentiation (`docs/Novelty Paper.docx`)

> Note: `Novelty Paper.docx` (last modified 2026-09-22) is pre-Phase-A — its RSA, shared-library, and 6-feature references are superseded by the 2026-12-28 Phase A freeze, while its literature review, research gap, target environments, and honest PQRNG caveats remain authoritative.

### Core Research Gap

> *"There remains a comparatively less-developed area concerning the integration of these mechanisms into a lightweight gateway architecture in which ML-derived threat assessment dynamically influences both network enforcement and the cryptographic posture of active communication sessions, while hardware-derived entropy is incorporated into the cryptographic key-generation pipeline."*

### Research Positioning

KAIROS demonstrates that hardware-entropy-anchored, ML-driven adaptive cryptographic response is achievable on **commodity edge hardware** (ESP32 + laptop-class host) at edge-appropriate rates, characterizing latency, memory, entropy throughput, and per-session overhead — without assuming datacenter-class HSMs/TEEs.

### Competitive Comparison (vs. 2026 eBPF/ML Gateway & Literature)

| Capability | KAIROS | 2026 eBPF/ML Gateway |
|-----------|--------|----------------------|
| Unsupervised anomaly detection | ✓ Isolation Forest | ✓ eBPF-integrated ML |
| Known-attack classification | ✓ Rule-based + XGBoost | ✓ Supervised ensemble |
| Real-time network blocking | ✓ DTRE (`block_ip`, `rate_limit`) | ✓ Kernel eBPF / iptables |
| Adaptive cryptographic session posture | ✓ D10 key rotation / lifetime / re-auth | ✗ Not primary focus |
| Hardware-derived entropy integration | ✓ Optical PseudoQuantum → `:8080` pool | ✗ Not present |
| Human-readable security reporting | ✓ Template NLG + chatbot | ✗ Not primary focus |
| Commodity edge hardware focus | ✓ ESP32 + laptop-class host | ✗ Linux kernel eBPF server |

### Target Deployment Environments

- **Educational institutions**, **small medical clinics**, **small businesses**, and **IoT-heavy environments** (illustrated by the **GreenLeaf Farms** 40-acre agricultural greenhouse case study: sensors, cameras, irrigation controllers; network scan → Orange → brute-force → Red adaptive response loop: `Observe → Analyze → Assess → Adapt → Explain`).

---

## L. Testing, Evaluation, and Performance

| Component | Suite / Tool | Status / Details |
|-----------|-------------|------------------|
| **Gateway & DTRE** | Jest (`npm --prefix nodejs test`) | **6/6 suites, 55/55 tests passing (2026-12-27)** — covers DTRE engine, actions, blocklist, rate limiter, ML pipeline contract + 3-failure degradation/recovery, and `VirtualIoTSim`-to-Gateway E2E integration |
| **Gateway Management CLI** | `scripts/gateway_cli.js` (`runGateway.bat`/`.sh`) | 11 menus over REST + WS (`__monitor__`): health, module connectivity, device manager (disconnect/revoke/nuke), sessions, live events, message inspector, ML degraded status, DTRE events, blocklist, logs/timeline, validation suite |
| **Virtual IoT Simulator** | `scripts/virtual_iot_sim.js` (`VirtualIoTSim.bat`) | Persistent Ed25519 `DeviceStore` (`scripts/data/virtual_devices.json`, atomic write-rename), `VirtualIoTSimulator` (`EventEmitter`, 300-event ring buffer, `prepareForMessage()`), multi-terminal support (`4009` enforcement), negative probes (malformed JSON, tampered sig, invalid session). *Limitation: no high-rate DoS / brute-force / port-scan traffic generators yet; dev-only plaintext private keys.* |
| **Entropy Module (C++)** | `EntropyCLI.exe` (`runEntropy.bat`) | Fill level, throughput speedometer, Hex/Base64/bitstream gen, PBKDF2/AES-GCM round trips, source & whitening toggle (Galois LFSR vs SHA-256), NIST SP 800-22 Quick/Full/Exhaustive (10-bin p-value uniformity histogram). *Results reported as observed statistical tests only.* |
| **Python ML Service** | `pytest` + `python/ml_menu.py` (`runML.bat`) | 4 test modules (`test_api.py`, `test_features.py`, `test_model.py`, `test_schemas.py`; prior summary notes 58 tests); CLI supports preset attack scenarios, 50-packet timeline plots, score distributions, retraining, live launch. Live E2E with Gateway pending external ML team completion. |
| **Load & E2E (Planned)** | k6 / Supertest / `wscat` / Playwright | Spec targets: 100 concurrent WS, 1,000 msg/s, 50 simultaneous session requests; ML 1,000 req/s sustained / 5,000 spike; DTRE 1,000 decisions/s & 10k blocked IPs. |

### Evaluation Requirements & Targets

- **ML spec targets:** FPR `< 5%`, detection `> 90%`, precision `DOS > 0.90` / `BRUTE_FORCE > 0.85` / `PORT_SCAN > 0.80`, latency `< 10 ms`, throughput `> 100 req/s`, memory `< 200 MB`, model `< 20 MB`.
- **DTRE spec targets:** Decision latency `< 1 ms`, memory `< 50 MB`.
- **Planned V1 measurements:** `rotateSessionKey()` median/P95/P99 latency & per-session overhead vs. static baseline; entropy-source throughput, conditioning cost, DRBG throughput/reseed latency (if wired); two-tier ML metrics (within-KAIROS + qualified external anchors).
- **Important caveat:** Previously recorded `AI_SUMMARY.md` numbers (`synthetic-dev-v2`, 12f IF FPR `3.85%` / detection `83.21%` / `3.49 ms`, Hybrid `100%` / `3.66 ms` / `1.78 MB`) are **not** verified inside the four authoritative DOCX files and derive from cleanly separated synthetic data; they must be verified against `python/models/metadata.json` and real datasets (CIC-IDS2017 / TON_IoT) before external citation.

---

## M. Scope, Startup Order & Roadmap

### Operational Startup Order (V1)

1. **ESP32 (`PQHardware.ino`)** — Powers on and begins continuous UART entropy streaming at 921,600 baud.
2. **C++ Entropy Service (`EntropyModule.exe`, `:8080`)** — Opens UART, fills `EntropyPool` (automatic OpenSSL fallback if unavailable), exposes HTTP REST API (`GET /entropy?bytes=N`, `/health`, `/status`).
3. **Python ML Service (`python -m uvicorn ml_service.app:app --host 127.0.0.1 --port 5000`)** — Loads model/scaler/metadata; serves `/health` and `/api/threat/analyze`.
4. **Node.js Gateway (`node server.js`, `:3000`)** — Connects to `:8080` via `EntropyClient` (fail-closed) and checks `:5000/health` (enters degraded mode if unreachable); begins accepting device registrations, auth, and WS connections.

Shutdown order: **Gateway → ML Service → Entropy Service → ESP32**.

### Unified Roadmap (Reconciled to 2026-12-28 Phase A Freeze)

| Phase / Version | Scope |
|-----------------|-------|
| **V1 — Phase A (Done, Frozen)** | Architecture freeze: `KAIROS-CLASSIC-01` (Ed25519 + X25519 + HKDF-SHA-256 + AES-256-GCM), endpoint-owned E2E keys, Gateway ciphertext relay, HTTP `EntropyPool` `:8080` (C2/C3), C5 WS upgrade tokens, irrevocable D10 two-phase rotation, TOFU dev-only enrollment. |
| **V1 — Phases B–E (Pending)** | Implement frozen `KAIROS-CLASSIC-01` handshake, canonical framing, replay window, GCM budget, C5 WS auth & D10 state machine (Phase B **not started**); Phase D Module 3 ML metadata-only schema alignment & live E2E integration; simulated-network validation; optional Phase E browser frontend/cookie-auth WS if added. |
| **End-of-V1** | Gateway self-protection (DoS/DDoS against Gateway, auth flooding, resource exhaustion, software/key tampering). |
| **V1+ Reserved (`C6`)** | `targetDevice === 'gateway'` authorized control/telemetry channel (not an implicit E2E encryption participant). |
| **Phase F (Post-V1 PQC)** | **`KAIROS-HYBRID-01`**: ephemeral X25519 + **ML-KEM-768 (NIST FIPS 203)** with vetted hybrid combiner, executed strictly on endpoints through the crypto-agile suite interface. |
| **V2 (Medium-Term)** | Multi-suite crypto agility (e.g., `KAIROS-HYBRID-02` with ChaCha20-Poly1305), Docker containerization, Redis session storage, X.509 device certs, dynamic ML thresholds, UDP transport, Qwen2.5-3B/Ollama chatbot (per `Frontend.docx`). |
| **V3+ (Long-Term)** | **Federated learning** (possibility only — multi-site/wing), Reinforcement Learning policy optimization, multi-gateway clustering, Edge AI acceleration, TPM/Secure Element/HSM, zero-trust, SCADA/IIoT. |

---

## N. Known Discrepancies in Source Documents

AI agents reading the raw DOCX specs should watch for these uncleaned internal conflicts:

| Topic | Conflict Across Authoritative Docs | Authoritative Resolution / Flag |
|-------|----------------------------------|---------------------------------|
| **Key exchange & Gateway decryption** | `Gateway.docx` Phase A freeze (2026-12-28) = `KAIROS-CLASSIC-01`, endpoint-owned keys, **no Gateway decryption**; `ML and Engine.docx` (2026-09-05), `Novelty Paper.docx` (2026-09-22), and legacy snippets in `Gateway.docx` (§6.2, §6.5, §7.3–7.4, §10.3) still mention RSA-OAEP / Gateway holding `key` / decrypting plaintext | **Phase A freeze wins** (`KAIROS-CLASSIC-01`, relay-only, zero plaintext). Legacy ML `plaintext` field to be reconciled in Phase D. |
| **`KAIROS-HYBRID-01` timing** | Prior `Project summary.docx` V1 note & `AI_SUMMARY.md` §D put `KAIROS-HYBRID-01` in V1; `Gateway.docx` §1.1/§15.0.2 & `Hardware Entropy.docx` §6.8.1 (2026-12-28) explicitly defer it to **Phase F** | **Deferred to Phase F.** `HybridKEM.cpp` has zero callers (X25519 helpers only). |
| **Entropy transport** | Legacy `Gateway.docx` §§2.3, 4.3, 13.1, 13.3 (`pool.sohttp://...` typo), 14.1, `ML and Engine.docx`, `Novelty Paper.docx` mention **`ffi-napi` / `.so` / `.dll`** | **HTTP REST `:8080` (`EntropyClient`) wins** (C2 freeze). Zero FFI bindings in V1. |
| **ESP32 frame & extraction** | `Hardware Entropy.docx` mixes **66-byte `[0xAA][0x55][64B]` + 60 kHz DMA + 4-bit XOR nibble** (§§2.1, 4.4, 4.6, 4.8, 5.1, 5.3, 5.9, 5.13, 10.1, 13.3) with legacy **2-byte `[0xAA][DATA]` + single-bit LSB discard** (§§1.3, 4.5–4.7, 5.4, 5.6–5.10, 10.2) | **Unresolved cleanup inside `Hardware Entropy.docx`.** Verify against actual `hardware/PQHardware.ino` before modifying parser code. |
| **Pool size & serial timeout** | `EntropyPool` buffer size: `4096 B` (`Hardware Entropy.docx` §7.2) vs `64 KB` (`Gateway.docx` §4.5 diagram) vs `8,192 B` (prior `AI_SUMMARY.md`). Serial timeout: `5000 ms` (§7.2) vs `100–1000 ms` (§5.15) vs `1,200 ms` (prior `AI_SUMMARY.md`). | **Flagged — check `config/backend_config.json` & code.** |
| **Firmware filename / GPIO 25** | `Hardware Entropy.docx` specifies `hardware/PQHardware.ino` with no GPIO 25 button; prior `AI_SUMMARY.md` listed `hardware/hardware.ino` and GPIO 25 pause button. | **Flagged — check repo `hardware/`.** |
| **XGBoost & feature count** | `ML and Engine.docx` §4.1/§4.7/§15.3 call XGBoost v2.0 stretch & show 7 or 8 features; §4.8 mandates V1 expansion to ~12–14 features & retraining IF + XGBoost in V1. | **§4.8 reflects newer V1 direction**; confirm exact `FEATURE_ORDER` & artifacts with Module 3 owner in Phase D. |
| **PQC naming in legacy roadmaps** | Older tables (`Gateway.docx` §15.2/§15.5, `ML and Engine.docx` §15.5/§15.10) say "Kyber/CRYSTALS" | Superseded by NIST-standardized **ML-KEM-768 (FIPS 203)** (`KAIROS-HYBRID-01`, Phase F). |
| **Threat-level boundaries** | Tables show `0.00–0.24 / 0.25–0.49 / 0.50–0.74 / 0.75–1.00`; `config.json` uses upper bounds `0.25 / 0.50 / 0.75 / 1.00`. | Confirm `<=` vs `<` boundary condition directly in `model.py` & `thresholds.js`. |
| **ML numeric metrics** | `synthetic-dev-v2` metrics in prior `AI_SUMMARY.md` are **not** in the 4 authoritative DOCX files. | Re-verify against `python/models/metadata.json` before quoting. |

---

## Cross-Reference: Module-to-File Mapping

| Subsystem | Key Files |
|-----------|-----------|
| ESP32 Firmware | `hardware/PQHardware.ino` *(spec path)* |
| Serial / OpenSSL Entropy Sources | `backend/src/entropy/IEntropySource.h`, `SerialEntropySource.cpp/h`, `OpenSSLEntropySource.cpp/h` |
| Entropy Collector & Pool | `backend/src/EntropyCollector.cpp/h`, `backend/src/EntropyPool.cpp/h` |
| Entropy Module Crypto / Server | `backend/src/crypto/{Encryptor,KeyGenerator,Hasher}.cpp/h`, `HostDRBG.cpp/h` *(compiled, unwired)*, `HybridKEM.cpp/h` *(compiled, unwired, X25519 only)*, `backend/src/WebServer.cpp/h` |
| Entropy CLI & Analyzer | `backend/src/cli/EntropyCLI.cpp` (`scripts/runEntropy.bat`), `analyzer/{entropy_analyzer.py,nist_tests.py,test_results_schema.json}` |
| Gateway Server & Infra | `nodejs/server.js`, `nodejs/src/{config.js,logger.js}`, `nodejs/src/events/eventBus.js`, `nodejs/src/api/routes.js`, `nodejs/src/websocket/server.js` |
| Gateway Registry & Sessions | `nodejs/src/devices/registry.js`, `nodejs/src/sessions/manager.js`, `nodejs/data/devices.json` |
| Gateway Crypto & Entropy Client | `nodejs/src/crypto/cryptoEngine.js`, `nodejs/src/crypto/entropyClient.js` *(HTTP `:8080`, fail-closed)* |
| Gateway Pipeline & ML Client | `nodejs/src/gateway/pipeline.js`, `nodejs/src/monitoring/featureExtractor.js`, `nodejs/src/ml/client.js` |
| DTRE Policy & Audit | `nodejs/src/policy/{engine,actions,thresholds,blocklist,rateLimiter,auditLedger,index}.js`, `nodejs/config/config.json`, `nodejs/data/blocklist.json` |
| Gateway CLI & Simulator | `scripts/gateway_cli.js` (`runGateway.bat`/`.sh`), `scripts/virtual_iot_sim.js` (`VirtualIoTSim.bat`), `scripts/data/virtual_devices.json` |
| Gateway Tests | `nodejs/tests/unit/ml_pipeline_contract.test.js`, `nodejs/tests/integration/virtual_iot_e2e.test.js` *(6/6 suites, 55/55 passing)* |
| Python ML Service (External Owner) | `python/ml_service/{app,model,features,schemas,config,constants}.py`, `python/training/{train,preprocess,data_loader,evaluate}.py`, `python/models/{isolation_forest.pkl,scaler.pkl,metadata.json}`, `python/ml_menu.py` (`scripts/runML.bat`) |
| Config & Logs | `config/backend_config.json`, `config/logging_config.json`, `logs/backend.log`, `nodejs/logs/{gateway.log,policy_engine.log}`, `python/logs/ml_service.log` |
| Frontend *(Supplementary)* | `frontend/src/{App.tsx,types.ts,mockData.ts}`, `frontend/js/` (legacy SPA) |
| **Authoritative Specs** | `docs/Gateway.docx`, `docs/Hardware Entropy.docx`, `docs/ML and Engine.docx`, `docs/Novelty Paper.docx` |
| **Supplementary / Summary Docs** | `docs/Frontend.docx` *(supplementary)*, `docs/Project summary.docx` *(human-facing summary)* |

---

*Synchronized against the four authoritative specification documents in `docs/` as of the 2026-12-28 Phase A Architecture Freeze. Supplementary frontend notes reference `docs/Frontend.docx` separately. Check Section N before modifying code where legacy pre-freeze passages remain inside source DOCX files.*
