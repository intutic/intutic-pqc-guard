# `intutic-pqc-guard`

Deterministic Post-Quantum Cryptography (PQC) migration guardrails, CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) ratchet, and formal-verification anti-cheat circuit breaker for AI coding agents — by [Intutic AI](https://intutic.ai).

`intutic-pqc-guard` compiles to a single **zero-dependency static Rust binary** (`0` external crates, `~475 KB`) designed to prevent cryptographic regression during CNSA 2.0 and NIST FIPS 203 / 204 / 205 migrations, paired with [`intutic/lean-proof-audit`](https://github.com/intutic/lean-proof-audit) for Lean 4 proof integrity.

---

## Overview

During automated codebase refactors, AI coding agents routinely introduce quantum-vulnerable primitives (RSA-2048, classical ECDH, SHA-1), unhedged random-nonce ECDSA, deprecated pre-FIPS draft identifiers (`X25519Kyber768Draft00`, `Kyber768`, `Dilithium3`), silent hybrid TLS downgrades, hand-rolled lattice arithmetic, or undersized database columns (`VARCHAR(256)` for `3,309 B` `ML-DSA-65` signatures). Similarly, theorem-proving agents can satisfy `lake build` with `0 sorry` through compiler-trust axioms, `partial def` opacity, or specification edits.

`intutic-pqc-guard` enforces three deterministic verification layers without relying on LLM self-review:

| Layer | Component | What It Enforces | Benchmark |
|---|---|---|---|
| **1. Live Agent Circuit Breaker** | `intutic-pqc-guard guard` + [.intutic/sops/pqc-guard.md](.intutic/sops/pqc-guard.md) + [policies/pqc-guard.yaml](policies/pqc-guard.yaml) | Real-time `PreToolUse` / IDE / `git` / proxy gate blocking `PQC-001..006` and `PROOF-001` before code is written or committed | `12/12` (`100%`) adversarial recall, `0/6` (`0%`) false positives, `< 0.25 ms` avg on 200-LOC files (`18 µs` inside hardened container) |
| **2. CycloneDX 1.6 CBOM & Ratchet** | `intutic-pqc-guard cbom scan` & `cbom diff` | Linear-time comment-stripped source scanner (Go, Python, Java, Rust, C/C++, TS/JS, SQL, YAML, Nginx) + pure-Rust X.509 PEM ASN.1 DER OID parser emitting **CycloneDX 1.6 CBOM** and **SARIF 2.1.0**; fails PRs introducing net-new Level-0 crypto | `0.0% -> 100.0%` CNSA 2.0 readiness and `6 -> 0` Level-0 burn-down on [demo_fintech_service/](demo_fintech_service/) |
| **3. FIPS Interop & Kernel Proof Gate** | [sandbox/verify_pqc_interop.py](sandbox/verify_pqc_interop.py) + [sandbox/Dockerfile.pqc-sandbox](sandbox/Dockerfile.pqc-sandbox) + `verify-lean` | Live OpenSSL 3.5+ native FIPS 203/204 (`ML-DSA-65` `3,309 B`, `ML-DSA-87` `4,627 B`) <-> Go 1.25+ `crypto/mlkem` and `127.0.0.1` `X25519MLKEM768` (`0x11ec`) TLS 1.3 handshake verification (with negative classical-downgrade rejection `0x001d`), plus [`lean-proof-audit`](https://github.com/intutic/lean-proof-audit) `v0.3.1` (`15/15` compiling AI proof cheats caught across `17` checks) | Verified on host and inside a `204.6 MB` non-root (`UID 10001`) container under `--read-only --network none` |

---

## Rule Reference

| Rule | Severity | Enforced Policy |
|---|---|---|
| `PQC-001` | `BLOCK` | Blocks net-new quantum-vulnerable asymmetric and hash primitives (RSA, DSA, DH, classical ECDH/ECDSA, SHA-1, MD5) and `openssl genrsa` / `ssh-keygen -t rsa` CLI key generation (Shor's polynomial-time factoring vulnerability in `UniformBQP` is now machine-checked end to end in zero-Mathlib Lean 4 via `factoring_in_uniform_bqp`, Geblomi `p-equals-bqp` `v2.3.0`, `doi:10.5281/zenodo.25728510`, complementing our machine-checked hedged-ECDSA bounds under `PQC-004`). |
| `PQC-002` | `BLOCK` | Blocks deprecated pre-FIPS draft names (`X25519Kyber768Draft00`, `Kyber512/768/1024`, `Dilithium2/3/5`); requires finalized NIST FIPS 203 (`ML-KEM`) and FIPS 204 (`ML-DSA`). |
| `PQC-003` | `BLOCK` | Blocks `CurvePreferences`, `SSL_CTX_set1_groups_list`, and `ssl_ecdh_curve` configurations that omit `X25519MLKEM768` or `SecP256r1MLKEM768`. |
| `PQC-004` | `BLOCK` | Blocks unhedged random-nonce `ecdsa.Sign(rand.Reader, ...)` during PQC transition; requires RFC 6979 / NIST FIPS 186-5 deterministic or hedged ECDSA or migration to `ML-DSA-65`. |
| `PQC-005` | `BLOCK` | Blocks custom hand-rolled lattice NTT or `q = 3329` / `q = 8380417` modular arithmetic outside FIPS-validated libraries. |
| `PQC-006` | `BLOCK` | Blocks undersized SQL columns (`VARCHAR(< 2048)`) and fixed buffers (`[64]byte`, `[u8; 64]`) storing `ML-DSA` or `ML-KEM` artifacts (`ML-DSA-65` signatures are `3,309 B`). |
| `PROOF-001` | `BLOCK` | Blocks Lean 4 proof-cheating constructs (`sorry`, `admit`, `axiom`, `native_decide`, `opaque`, `unsafe`, `partial def`, `#eval`, totalized junk-value fallbacks, `@[implemented_by]`, `@[csimp]`, `@[extern]`), challenge metaprogramming / `modifyEnv` (`elab`/`macro`/`run_cmd`/`open private`), in-definition challenge `sorry`, challenge-solution import coupling, locked-spec edits (`Challenge.lean`, `comparator*.json`, `cbom-baseline.json`), and `--no-verify` bypass flags. |

---

## Installation & CLI Usage

### Build from Source (Zero External Crates)
```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --release
cargo build --release
```

Or install a tagged release directly with Cargo:
```bash
cargo install --git https://github.com/intutic/intutic-pqc-guard --tag v0.1.3 --locked
```

### Core Commands
```bash
# 1. Real-time agent PreToolUse hook (reads tool JSON on stdin; exit 0 = allow, exit 2 = block)
intutic-pqc-guard guard --hook-stdin < tool_call.json

# 2. Emit CycloneDX 1.6 CBOM and SARIF 2.1.0 for a service or repository
intutic-pqc-guard cbom scan ./src --out cbom-current.json --sarif pqc-guard.sarif

# 3. Enforce the Quantum-Debt Ratchet against a committed baseline
intutic-pqc-guard cbom diff --baseline cbom-baseline.json --current cbom-current.json

# 4. Chain compiled Lean 4 kernel verification via lean-proof-audit
intutic-pqc-guard verify-lean \
  --audit-bin /path/to/lean-proof-audit/.lake/build/bin/lean_proof_audit \
  --project-dir /path/to/lean-project \
  --module YourProject.MainTheorem
```

---

## End-to-End Fintech Migration Demo & Offline Sandbox

Run the complete 3-layer migration workflow locally:
```bash
bash demo_fintech_service/run_demo.sh
```
This executes:
1. CycloneDX 1.6 CBOM + SARIF 2.1.0 scan of [demo_fintech_service/before/](demo_fintech_service/before/) (extracting RSA-2048 X.509 DER OIDs and Level-0 callsites).
2. Sub-millisecond `PreToolUse` block (`exit 2`) on [demo_fintech_service/demo_ai_sprawl_attempt.json](demo_fintech_service/demo_ai_sprawl_attempt.json).
3. CBOM scan of [demo_fintech_service/after/](demo_fintech_service/after/) (verifying FIPS 204 `ML-DSA-65` DER OIDs, Go `crypto/mlkem`, and `X25519MLKEM768`).
4. Quantum-Debt Ratchet verification (`before_cbom.json` -> `after_cbom.json`, `PASS`).
5. Live OpenSSL 3.5+ <-> Go 1.25+ FIPS 203/204 and `127.0.0.1` hybrid TLS 1.3 handshake verification ([sandbox/verify_pqc_interop.py](sandbox/verify_pqc_interop.py)).

Run the same checks inside the hardened offline container:
```bash
docker build -t intutic/sandbox:pqc -f sandbox/Dockerfile.pqc-sandbox .
docker run --rm --read-only --network none \
  -v "$(pwd)/demo_fintech_service:/workspace/demo:ro" \
  intutic/sandbox:pqc cbom scan /workspace/demo/before
docker run --rm --read-only --network none --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --entrypoint python3 intutic/sandbox:pqc /opt/intutic/sandbox/verify_pqc_interop.py
```

---

## Agent & CI/CD Integration

- **Claude Code / Cursor / Coding Agents:** Wire `PreToolUse` hooks to `intutic-pqc-guard guard --hook-stdin`.
- **Intutic Enterprise:** Copy [.intutic/sops/pqc-guard.md](.intutic/sops/pqc-guard.md) into `.intutic/sops/` (pairs natively with `pqc_guard: refuse` in `intutic-proxy`).
- **GitHub Actions:** Copy [github-action/intutic-pqc-guard.yml](github-action/intutic-pqc-guard.yml) into `.github/workflows/` for pull-request CBOM ratchet enforcement and GitHub Code Scanning SARIF upload.

---

## Security Boundaries

- **Public fixtures only:** Demo directories store only ephemeral public certificates and keys (`legacy_rsa2048.crt.pem`, `mldsa65.pub.pem`); private keys are never committed.
- **Hardened traversal & linear-time parsing:** Rejects symlinks escaping the scan root, caps single files at `8 MiB` and traversal depth at `32`, and uses linear $O(N)$ comment strippers with zero regex backtracking.
- **Zero external network exposure:** Local FIPS hybrid TLS tests bind strictly to `127.0.0.1` on an ephemeral OS port and pass under `--read-only --network none`.

## License

MIT — see [LICENSE](LICENSE).
