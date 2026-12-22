# Project Charter — Airlock

> Canonical Height-1 entry point. **One authoritative home per fact:** link to `docs/airlock-architecture.md` and `contracts/README.md`.

## 1. Problem, Edge & Bounds (IS / IS NOT)
- **What this project IS:** An unbypassable outer Rust fortress (`airlock` CLI + embeddable `AirlockHost` library) providing OS kernel sandboxing, blind TLS secret injection, hard micro-USD spend caps, Ed25519-ratcheted `trust.toml`/`trust.lock` manifests, crash-safe `DurableGate`, cryptographic `TenantAuthenticator` + `StoreBroker`, and hash-chained JSONL audit logs.
- **The Edge (where we win):** Moves security outside fast-moving AI-authored apps so humans audit a 30-line Ed25519-signed `trust.toml` instead of 100k lines of code — verified live in ~200ms by 15 real OS/proxy canary probes (`airlock test-walls`).
- **What this project IS NOT:**
  - Not a custom policy DSL (plain `trust.toml` only).
  - Not an LLM agent harness, chat UI, or application business-logic engine.
  - Not a compile-time source linter that trusts the sandboxed process.
- **Lifecycle stance:** `shipped` *(published GitHub Action `v0.3.2` and embedded in outer hosts like Mothership & Vivarium — preserve `trust.toml`/`trust.lock`/audit-chain formats)*
- **Horizon goals (`HORIZON`):** Full Linux `bwrap`/seccomp parity with macOS Seatbelt canaries; hardware-key (YubiKey/Secure Enclave) Ed25519 signers.

## 2. Key Domain Nouns (Non-Obvious Words Only)
- **`trust.toml` / `trust.lock` Ratchet:** Ed25519-signed capability manifest where tightening auto-passes CI and any widening or `protected_files` edit fails closed until re-signed by the out-of-repo operator key.
- **`DurableGate`:** POSIX `flock`-serialized, `SIGKILL`-tested irreversible action gate with atomic tmp-fsync-rename ledger + audit outbox.
- **`VerifiedTenant` & `StoreBroker`:** Unforgeable Ed25519-verified tenant token gating Air Rail `store_policy.json` SQLite access with hex-encoded values (`CAST(X'...' AS TEXT)`).

## 3. Organ Map
| Organ / Path | One-Sentence Job | Explicit "Is Not" |
|---|---|---|
| `crates/airlock-gate` | Pure policy manifest, Ed25519 ratchet, static lethal-trifecta/local-only proofs, `DurableGate`, `TenantAuthenticator`, `StoreBroker` | Zero OS sandbox execution or HTTP UI |
| `crates/airlock-fence` | OS kernel sandbox (`sandbox-exec`/`bwrap`), `denied_subpaths` cutouts, streaming authenticated egress & blind `Secret<T>` TLS proxy, live canary probes | Zero Ed25519 approval UI |
| `crates/airlock-sidecar` | Authenticated Ed25519 human approval medium and audit viewer | Not a general chat or app frontend |
| `crates/airlock-cli` | Standalone `airlock` binary (`keygen`, `run`, `check`, `test-walls`, `approve`) + CI Action target | Thin CLI wrapper only |

## 4. Project-Specific Lints & Mechanical Commands (`$0` First)
1. **Never weaken fail-closed invariants or canary probes:** Every widening must fail closed without an operator Ed25519 signature; all 15 `test-walls` probes must pass live on macOS.
```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p airlock-cli
./target/release/airlock test-walls examples/mothership.trust.toml
```

## 5. Authoritative Pointers (Zero Duplication)
- **Living Use Cases:** `.fractal/USE-CASES.md`
- **Living Floor & Rulings:** `.fractal/FLOOR.md`
- **Executable Contracts:** `contracts/README.md`
- **Architecture & Adversarial Audit:** `docs/airlock-architecture.md`, `docs/airlock-use-cases-and-kernel.md`, `docs/airlock-adversarial-audit.md`, `docs/airlock-homework.md`
