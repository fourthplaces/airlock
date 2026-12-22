# Executable Contracts — Airlock

> Visible, runnable determinism anchor outside `.fractal/`. Status is a runnable command, never a stale sentence.

## 1. External Boundaries & Wire / Storage Formats
| Contract | File | What It Locks | Verify Command |
|---|---|---|---|
| `trust.toml` / `trust.lock` ratchet, `DurableGate`, `StoreBroker` | `crates/airlock-gate` | Ed25519 signature verification, attenuation, lethal-trifecta proofs, POSIX `flock` + `SIGKILL` durability, tenant-brokered SQLite | `cargo test -p airlock-gate` |
| Kernel sandbox, `denied_subpaths`, blind TLS proxy | `crates/airlock-fence` | Seatbelt/bwrap confinement, DNS pinning, HTTP/chunked smuggling rejection, secret echo scrubbing | `cargo test -p airlock-fence` |
| Live 15-probe macOS fortress proof | `examples/mothership.trust.toml` | Real OS kernel + proxy + hash-chained audit ledger verification | `cargo build --release -p airlock-cli && ./target/release/airlock test-walls examples/mothership.trust.toml` |

## 2. Golden Test Vectors & Boundary Examples
| Suite | File | Scope | Verify Command |
|---|---|---|---|
| Workspace test & clippy suite | `crates/` | Full unit + integration + `SIGKILL` assurance suite | `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings` |
| Trust-wall script | `scripts/check-trust-walls.mjs` | Guard-file integrity helper | `node scripts/check-trust-walls.mjs` *(if applicable to host repo)* |

## 3. Visual References, Simulators & Eval Bars
- **Visual references:** `docs/assets/sidecar-ui.png`
- **Fault / chaos simulator:** `airlock test-walls` + `SIGKILL` harness in `airlock-gate`
- **Model / taste eval set:** `N/A` (100% deterministic Rust fortress)
