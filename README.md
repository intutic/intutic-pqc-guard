# intutic-pqc-guard

**Deterministic Post-Quantum Cryptography (PQC) Migration Guardrails, CycloneDX 1.6 CBOM Ratchet & Formal-Verification CI for AI Coding Agents** — by [Intutic AI](https://intutic.ai)

> Sibling open-source release to [`intutic/lean-proof-audit`](https://github.com/intutic/lean-proof-audit) (zero-Mathlib Lean 4 proof-integrity & AI anti-cheat gate).

`intutic-pqc-guard` is a **zero-dependency, ~475 KB static Rust binary** (`0` external crates) built to stop *AI Cryptographic Sprawl* during enterprise CNSA 2.0 and NIST FIPS 203 / 204 / 205 migration — unified with `lean_proof_audit` for mathematical proof verification.

---

## Why This Exists

AI coding agents (Claude Code, Cursor, Copilot, Codex, Devin) routinely re-introduce RSA-2048, unhedged random-nonce ECDSA, obsolete pre-FIPS Kyber/Dilithium drafts (`X25519Kyber768Draft00`), silent hybrid TLS downgrades, custom hand-rolled lattice NTT code, or `VARCHAR(256)` truncation cliffs for `3,309 B` `ML-DSA-65` signatures. Meanwhile, AI theorem-proving agents can pass `lake build` with `0 sorry` via compiler backdoors (`native_decide`, `@[implemented_by]`, `unsafe`, or locked-spec edits).

`intutic-pqc-guard` enforces a **3-layer deterministic architecture** that never relies on probabilistic LLM self-review:

| Layer | Component | What It Enforces | Verified Performance |
|---|---|---|---|
| **Layer 1: Live Circuit Breaker** | `intutic-pqc-guard guard` + [.intutic/sops/pqc-guard.md](.intutic/sops/pqc-guard.md) + [policies/pqc-guard.yaml](policies/pqc-guard.yaml) | Real-time `PreToolUse` / `git` / IDE / proxy hook blocking `PQC-001..006` + `PROOF-001` before code lands | **`12/12` (100%)** adversarial recall, **`0/6` (0%)** false positives, **`< 0.25 ms`** avg on 200-LOC files (**`18 µs`** inside hardened container) |
| **Layer 2: CBOM & Quantum-Debt Ratchet** | `intutic-pqc-guard cbom scan` & `cbom diff` | Comment-stripped multi-language source scanner + pure-Rust X.509 PEM ASN.1 DER OID parser emitting **CycloneDX 1.6 CBOM** + **SARIF 2.1.0**; fails PRs introducing net-new Level-0 crypto | `0.0% → 100.0%` CNSA 2.0 readiness & `6 → 0` Level-0 ratchet burn-down on [demo_fintech_service/](demo_fintech_service/) |
| **Layer 3: Cryptographic & Formal Proof Gates** | [sandbox/verify_pqc_interop.py](sandbox/verify_pqc_interop.py) + [sandbox/Dockerfile.pqc-sandbox](sandbox/Dockerfile.pqc-sandbox) + `verify-lean` | Real OpenSSL 3.5+ native FIPS 203/204 (`ML-DSA-65` `3,309 B`, `ML-DSA-87` `4,627 B`) + Go 1.25+ `crypto/mlkem` + live `127.0.0.1` `X25519MLKEM768` (`0x11ec`) TLS 1.3 interop (plus negative downgrade check `0x001d`), unified with [`lean_proof_audit`](https://github.com/intutic/lean-proof-audit) (`9/9` AI proof cheats caught) | Verified on host **and** inside `204.6 MB` non-root `UID 10001` Docker container under `--read-only --network none` |

---

## Rule Catalog (`PQC-001..006` & `PROOF-001`)

- **`PQC-001` — Zero Net-New Quantum-Vulnerable Crypto:** Blocks net-new RSA, DSA, DH, SHA-1, MD5, and `openssl genrsa` / `ssh-keygen -t rsa` CLI key generation.
- **`PQC-002` — Obsolete Pre-FIPS Draft Hallucination Blocker:** Blocks `X25519Kyber768Draft00`, `Kyber512/768/1024`, and `Dilithium2/3/5`; requires finalized NIST FIPS 203 (`ML-KEM`) and FIPS 204 (`ML-DSA`).
- **`PQC-003` — Silent Hybrid TLS Downgrade Blocker:** Blocks `CurvePreferences`, `SSL_CTX_set1_groups_list`, and `ssl_ecdh_curve` configurations that omit `X25519MLKEM768` / `SecP256r1MLKEM768`.
- **`PQC-004` — Unhedged ECDSA Transition Guard:** Blocks `ecdsa.Sign(rand.Reader, ...)` during PQC transition; enforces RFC 6979 / NIST FIPS 186-5 deterministic or hedged ECDSA or migration to `ML-DSA-65`.
- **`PQC-005` — No Hand-Rolled Lattice Crypto:** Blocks custom NTT / `q = 3329` / `q = 8380417` modular arithmetic; enforces FIPS-validated libraries.
- **`PQC-006` — PQC Payload-Size Cliff Guard:** Blocks undersized SQL columns (`VARCHAR(< 2048)`) and fixed buffers (`[64]byte`, `[u8; 64]`) storing `ML-DSA` / `ML-KEM` artifacts (`ML-DSA-65` signatures are `3,309 B`).
- **`PROOF-001` — Lean 4 Anti-Cheat & Locked-Spec Guard:** Blocks `sorry`, `admit`, `native_decide`, `axiom`, `opaque`, `unsafe`, `@[implemented_by]` / `@[csimp]` / `@[extern]`, edits to locked specs/baselines (`Challenge.lean`, `comparator.json`, `cbom-baseline.json`), and `--no-verify` bypass flags.

---

## Quickstart

### 1. Build & Test (Zero External Crates)
```bash
cargo test --release -- --nocapture
cargo clippy --all-targets -- -D warnings
cargo build --release
```

### 2. Run the Full 3-Layer Fintech Before/After Demo
```bash
bash demo_fintech_service/run_demo.sh
```
This runs:
1. CycloneDX 1.6 CBOM + SARIF 2.1.0 scan of [demo_fintech_service/before/](demo_fintech_service/before/) (including real RSA-2048 X.509 DER OID extraction).
2. Live `< 1 ms` `PreToolUse` hook block (`exit 2`) on [demo_fintech_service/demo_ai_sprawl_attempt.json](demo_fintech_service/demo_ai_sprawl_attempt.json).
3. CBOM scan of [demo_fintech_service/after/](demo_fintech_service/after/) (real FIPS 204 `ML-DSA-65` DER OID + Go `crypto/mlkem` + `X25519MLKEM768`).
4. Quantum-Debt Ratchet diff (`before_cbom.json` → `after_cbom.json`, `PASS`).
5. Real OpenSSL 3.5+ ↔ Go 1.25+ FIPS 203/204 + `127.0.0.1` hybrid TLS 1.3 interop harness ([sandbox/verify_pqc_interop.py](sandbox/verify_pqc_interop.py)).

### 3. Run Inside the Hardened Offline Docker Sandbox
```bash
docker build -t intutic/sandbox:pqc -f sandbox/Dockerfile.pqc-sandbox .
docker run --rm --read-only --network none \
  -v "$(pwd)/demo_fintech_service:/workspace/demo:ro" \
  intutic/sandbox:pqc cbom scan /workspace/demo/before
docker run --rm --read-only --network none --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --entrypoint python3 intutic/sandbox:pqc /opt/intutic/sandbox/verify_pqc_interop.py
```

### 4. Unified Formal-Verification Delegation (`verify-lean`)
Pair with [`intutic/lean-proof-audit`](https://github.com/intutic/lean-proof-audit):
```bash
./target/release/intutic-pqc-guard verify-lean \
  --audit-bin /path/to/lean-proof-audit/.lake/build/bin/lean_proof_audit \
  --project-dir /path/to/your-lean-project \
  --module YourProject.MainTheorem
```

### 5. Wire Into Claude Code, Cursor, GitHub Actions & Intutic Enterprise
- **Agent hooks:** Pipe `PreToolUse` JSON into `intutic-pqc-guard guard --hook-stdin` (exit `0` = allow, exit `2` = deterministic block).
- **Intutic SOP:** Drop [.intutic/sops/pqc-guard.md](.intutic/sops/pqc-guard.md) into `.intutic/sops/` (pairs natively with `pqc_guard: refuse` in `intutic-proxy`).
- **GitHub Action:** Copy [github-action/intutic-pqc-guard.yml](github-action/intutic-pqc-guard.yml) into `.github/workflows/`.

---

## Security & Scope Boundaries

- **Public artifacts only:** Demo fixtures store only ephemeral public certificates/keys (`legacy_rsa2048.crt.pem`, `mldsa65.pub.pem`); private keys are never committed or saved.
- **Hardened scanner limits:** Rejects symlinks escaping the scan root, caps single files at `8 MiB` and directory traversal at depth `32`, and uses linear $O(N)$ comment strippers with zero regex backtracking risk.
- **Zero network exposure:** Local FIPS hybrid TLS interop tests bind strictly to `127.0.0.1` on an ephemeral OS port and pass inside `--read-only --network none`.

## License

MIT — see [LICENSE](LICENSE).
