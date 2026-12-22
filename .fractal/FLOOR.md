# Living Floor & Rulings — Airlock

> Single authoritative home for settled truth in `fourthplaces/airlock`. **Status is a command, not a sentence.**

## Current Baseline
- **Milestone:** `M0 — Fractal Grounding` · **Commit:** `9c650e1` (`2026-12-22`) · **Conservative Grade:** `UNVERIFIED` *(pending blind Fractal grade run)*
- **Verify command:** `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo build --release -p airlock-cli && ./target/release/airlock test-walls examples/mothership.trust.toml`
- **Reconstruction status:** `UNVERIFIED`

## 1. Settled Rulings & Chesterton's Fences
| Date / SHA | Ruling or Fence | Why (What Breaks If Undone) | State |
|---|---|---|---|
| `v0.3.2` | **Asymmetric Ed25519 `trust.lock` ratchet (tightening auto-passes; widening/protected-file edits fail closed)** | Stops AI PRs from silently loosening spend caps, egress domains, or CI walls. | `SETTLED` |
| `v0.3.2` | **Static Lethal Trifecta & `local_only` rejection in `TrustManifest::from_toml`** | Prevents unsafe combinations of untrusted input + private data + unmediated egress from ever booting. | `SETTLED` |
| `9789214` | **Streaming HTTP/chunked smuggling guard + `SIGKILL`-tested `DurableGate` & `StoreBroker`** | Eliminates dual `Content-Length`/chunked smuggling, crash-induced double runs, and tenant spoofing. | `SETTLED` |
| `9c650e1` | **`denied_subpaths` kernel cutouts + parent-rename lock in `airlock-fence`** | Prevents a sandboxed agent from reading nested `LocalOnly` folders or escaping cutouts via directory renames. | `SETTLED` |

## 2. Retired Terms (Banned in Live Docs)
- *(None retired yet.)*

## 3. Emergent Behaviors ("Not Bugs") & Locked Details
- **Locked:** Operator key `~/.config/airlock/operator.key` stays `0600` strictly outside all git repos and is kernel-sealed from every sandbox (`test-walls` canary asserts this live).

## 4. Data Model, Flows & Executable Contracts
- **Canonical state owners:** `airlock-gate` owns manifest/ratchet/durable-gate/broker invariants; `airlock-fence` owns kernel sandbox profiles, blind proxy, and live canaries; `airlock-sidecar` owns human approval UX.
- **Executable contracts:** `contracts/README.md`

## 5. Known Cracks & Open P0/P1 Ledger
| ID | Severity | Location (`file:line`) | Honest Description of Crack / Tangle | State |
|---|---|---|---|---|
| *(None logged yet — see historical audit in `docs/airlock-adversarial-audit.md`.)* | — | — | — | — |

## 6. Milestone History
| Milestone | Commit | Conservative Grade | Key Movement |
|---|---|---|---|
| `M0 — Fractal Grounding` | `9c650e1` | `UNVERIFIED` | Wired `.fractal/` Floor, Use Cases, `contracts/README.md`, and `AGENTS.md`. |
