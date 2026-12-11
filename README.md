# Airlock — `cargo`-Native Security, State & Boundary Compiler for AI-Built Software

**Airlock** turns a tiny (~90–130 line) pure-topology `.airlock` contract into uncheatable walls across **Rust crates, cross-network wires, frontend SDKs, Postgres RLS/`CHECK`, and ~20 KB WebAssembly** — with **zero external dependencies** and **1-line `build.rs` integration** so any Rust workspace (`omono`, `rootsignal`, `mothership`, `dotwork`) enforces security walls directly inside `cargo check`.

## 1-Line `build.rs` Integration (Library Mode for Existing Rust Crates)

```rust
// build.rs
fn main() {
    airlock_build::compile("app.airlock");
}
```
```rust
// src/lib.rs
#![forbid(unsafe_code)]
#[allow(dead_code, unused_variables, unused_parens, unused_comparisons, non_camel_case_types)]
pub mod generated { include!(concat!(env!("OUT_DIR"), "/airlock/generated.rs")); }
#[allow(dead_code, unused_variables, non_camel_case_types)]
pub mod wire { include!(concat!(env!("OUT_DIR"), "/airlock/wire.rs")); }
```

Running normal `cargo check` / `cargo test` automatically enforces:
- **`Secret<T>` IFC & `ReadOnly<T>` replica walls**
- **Explicit `policy read <Entity>`** (compiled into both `project_*_for_actor` and Postgres `FOR SELECT` RLS)
- **Cross-entity `reads: [...]` (`WorldRead<'_>`)** & **`RejectCommit(Err)` / `Reject(Err)`**
- **Unified Crate Boundary Walls (`boundary <name> { path, reaches, forbids }`)** — replaces separate `check-walls.mjs`, `blocks.toml`, and `misuse.md` scripts
- **Signed `airlock.lock` Anti-Cheat Ratchet** (blocks Prompt #14 security regressions) + **Red-Team Gate** + **Purity Gate**
- **Thin `AirlockLiveViewAdapter` trait** for zero-rewrite embedding into `axum` / `live-view`

## Pure-Rust Workspace (`crates/`)

- `crates/airlock-core` — Zero-dependency pure-Rust parser, boundary wall checker, SHA-256 lockfile, anti-cheat ratchet, and Rust/Wire/SQL/TS/WASM/Z3/Kani/WIT/Safety-Certificate emitters (`#![forbid(unsafe_code)]`).
- `crates/airlock-build` — 1-line `build.rs` compiler crate.
- `crates/airlock-cli` — Native `airlock` binary (`build`, `approve`, `check` with automatic `z3` & SQLite DDL checks, and native `airlock mcp`).

## Quickstart

```bash
# 1. Run pure-Rust compiler workspace + embedded build.rs v1.1 + diff-oracle proofs
RUSTC_WRAPPER='' cargo test --workspace
(cd examples/embedded-crate && RUSTC_WRAPPER='' cargo test -- --nocapture)

# 2. Run native Rust `airlock` CLI check on any example
RUSTC_WRAPPER='' cargo run -p airlock-cli -- check examples/embedded-crate
RUSTC_WRAPPER='' cargo run -p airlock-cli -- check examples/omono --no-lock

# 3. Run full Node + Rust + Live HTTP/HMAC/SQLite + ~20KB WebAssembly suite across Omono, Dotwork, RootSignal
npm test

# 4. Boot interactive "Try to Hack It" Console
npm run dev:omono
```

## What One `.airlock` File Compiles Into

| Layer | Output | What It Guarantees |
|---|---|---|
| **1a. Backend Core** | `src/generated.rs` | `Secret<T>` IFC, `ReadOnly<T>` replica walls, exhaustive per-edge state transition enums, per-edge effect handles, pre-commit `check_invariants()` rollback, deterministic Auto-DST PRNG |
| **1b. Formal Proofs** | `airtight/policy_proofs.smt2`, `airtight/kani_proofs.rs` | Exhaustive policy proofs across all abstract worlds + Z3 SMT-LIB v2 & AWS Kani harnesses |
| **2. WASM Sandbox** | `airtight/sandbox.wit`, `airtight/wasmtime_policy.json` | Capability-only WASI 0.2 world (zero raw sockets, filesystem, shell, or env vars) + CPU fuel & memory caps |
| **3. Cross-Network Wire** | `src/wire.rs` | Actor-scoped wire DTO projections (`@visibility(secret)` absent, `@visibility(owner)` redacted), mTLS/Session zone isolation, replay window + nonce dedup, SSRF egress firewall (`PinnedOrigin` & `PublicInternetNoPrivateIps`), runtime `@rate_limit` & `@budget_cap` |
| **4. Frontend SDK** | `frontend/client_sdk.ts` | Strict TypeScript SDK (pairs with Paperclip `.pc` / React): zero `@visibility(secret)` fields, zero `internal_peer` commands, zero actor/role spoofing fields, `client_visible`-only push events, schema-hash pinned HTTPS transport |
| **5. Database Walls** | `airtight/schema_rls.sql` | Postgres 16 DDL + table-level `CHECK` constraints + `FORCE ROW LEVEL SECURITY` + secret-stripped `*_safe_api` views |
| **6. Trust & Ratchet** | `airtight/SAFETY_CERTIFICATE.txt`, `airlock anti-cheat` | Plain-English Safety Certificate (cannot drift from binary), Static Red-Team Gate, and Prompt #7 Anti-Cheat ratchet preventing future AI edits from weakening any wall |

## Quickstart

```bash
# 1. Run full verification suite (Omono, Dotwork, RootSignal: Rust/WASM, Frontend SDK,
#    SSRF/mTLS/replay/rate/budget, Postgres/SQLite CHECK, signed airlock.lock, MCP, and live attack console)
npm test

# 2. Boot the live compiled Rust security kernel + interactive "Try to Hack It" Console
npm run dev:omono
# -> Open http://127.0.0.1:4111

# 3. Approve a topology (writes SHA-256 signed airlock.lock) & run the CI/PR gate
node src/cli.mjs approve examples/omono
node src/cli.mjs check examples/omono
```

## Plug Into Any Coding Agent (Zero-Dependency MCP Server)

Add `airlock-mcp` to Antigravity, Claude Code, Cursor, or Codex:

```json
{
  "mcpServers": {
    "airlock": {
      "command": "node",
      "args": ["/Users/craig/Developer/fourthplaces/airlock/src/mcp.mjs"]
    }
  }
}
```

Tools exposed: `airlock_spec_guide`, `airlock_propose`, `airlock_build`, `airlock_verify`, `airlock_diff_lock`.

## Real-World Examples Included

- [`examples/omono/app.airlock`](examples/omono/app.airlock) — Multi-tenant SaaS: `@secret` OTP, `@owner` phone, non-negative `Wallet`, private `Space` + read-only `LiveViewCache`, mTLS `rhizome` peer, pinned `twilio` SMS egress + rate/budget caps.
- [`examples/dotwork/app.airlock`](examples/dotwork/app.airlock) — Collaborative Studio: private rooms with `@secret` invite tokens, exclusive edit leases, read-only `CanvasReplica`, mTLS `sync_peer` & `render_gpu` workers, and Shotgun batch coordination.
- [`examples/rootsignal/app.airlock`](examples/rootsignal/app.airlock) — Autonomous OSINT Pipeline: SSRF-hardened `web_crawler` (`public_internet_no_private_ips`), pinned `llm_api` origin + daily budget cap, mTLS-only `scout_worker` commands (physically absent from browser SDK), and public `Murmur` feed projection.
