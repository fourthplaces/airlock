# ⚠️ EXPERIMENT — PARKED / ARCHIVED RESEARCH PROTOTYPE ⚠️

> **STATUS: EXPERIMENT (PARKED)**
>
> This repository is a completed research experiment exploring whether a small security-first DSL (`.airlock`) earns its weight for AI-generated Rust/Postgres/TypeScript backends.
>
> **Honest Verdict (after 4 rounds of adversarial security auditing):**
> - **What worked:** Encoding secrets, default-deny read/write policies, Postgres `FORCE RLS` + `SECURITY DEFINER` guards, SSRF allowlists, and a semantic PR diff ratchet (`airlock diff --git-base`) in one small spec.
> - **Why it's parked:** For a real `axum` / `sqlx` / Postgres stack, maintaining a custom DSL + in-memory `World` runtime does **not** clear a 9/10 bar over native Rust + Postgres primitives. ~85% of the security value can be extracted directly as tiny, zero-DSL Rust libraries (`Secret<T>`, DNS-pinning SSRF guard, `AuthedPgTx` forcing `SET LOCAL app.actor_id`, workspace crate isolation, and route-level auth/IDOR CI tests).
> - **Revisit only if:** Building a standalone guardrail product for non-engineers vibe-coding multi-tenant SaaS backends who cannot read Rust or SQL.

---

# Airlock — Pure-Rust Verifiable Security Compiler (Experiment)

**Single Responsibility: Verifiable Security Boundaries.**

Airlock compiles a concise (~100-line) `.airlock` security contract into compile-time & database-time walls across **Rust crates, Postgres 16 RLS + `SECURITY DEFINER` guards, cross-network wire boundaries, secret-free TypeScript SDKs, and ~20 KB WebAssembly** — with **zero external dependencies** and **1-line `build.rs` integration** so any Rust workspace enforces security walls directly inside `cargo check` and CI PR diffs.

> **What Airlock intentionally does NOT do:** Airlock is **not** a cloud deployer, durability engine, or observability suite. Pair Airlock's pure Rust crate / `.wasm` / Postgres SQL with your existing `axum` / `sqlx` / Restate / Cloudflare / Fly / Pulumi stack.

---

## 1-Line `build.rs` Integration (Drop Into Any Rust Crate)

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
pub mod wire      { include!(concat!(env!("OUT_DIR"), "/airlock/wire.rs")); }
#[allow(dead_code, unused_variables, non_camel_case_types)]
pub mod protocols { include!(concat!(env!("OUT_DIR"), "/airlock/protocols.rs")); }
```

---

## What Airlock Enforces (Zero Theater, Verified by `rustc`, Postgres, & CI)

| Security Boundary | Output | Concrete Guarantee |
|---|---|---|
| **1. Secrets & Data Integrity** | `generated.rs` | Field-level `<Comp>Mut<'a>` capability handles: `owner_id`/`holder_id` are immutable `&'a str` and `@visibility(secret)` fields are `&'a Secret<T>` (constant-time `verify_eq_str` only — impossible to reassign or leak); typed newtype `EntityId(u64)`; private `World` maps; invariant-checked `spawn_* -> Result`; zero `.unwrap()` in policies; `ReadOnly<'a, Comp>` on `replicated_read` in both `CmdTx` & `EvTx` |
| **2. Authorization & Postgres 16** | `schema_rls.sql`, `generated.rs`, `wire.rs` | Default-deny `policy command` & `policy read` matching across BOTH Rust (`project_*_for_actor`) and Postgres (`FORCE ROW LEVEL SECURITY`); `WITH (security_invoker = true)` secret-stripped views; isolated per-command `SECURITY DEFINER SET search_path = pg_catalog, pg_temp` guard functions with schema-qualified `public.<table>` and `REVOKE ALL ON FUNCTION ... FROM PUBLIC`; compile fails loudly on untranslatable, cross-entity, or multi-ID SQL |
| **3. State & Cross-Network Protocol Integrity** | `generated.rs`, `protocols.rs` | Per-edge scoped read handles (`Read_<Machine>_<State>_<Trigger><'a>`) granting access ONLY to entities declared in `reads [...]`; exhaustive per-edge `*_Next` (`Reject` / `RejectCommit`) & scoped `Fx_*`; deadlock-free `protocol` wires enforcing declared `ProtoAuth` (`mtls`/`session`/`hmac_webhook`) + bounded dedup |
| **4. Wire & SSRF Firewall** | `wire.rs`, `wasm_abi.rs` | Private-field `WireEnvelope::from_verified_auth`, per-zone isolated replay nonce stores expiring at `timestamp_s + window_s`, SSRF firewall rejecting non-ASCII, `%` authority, `?`/`#` host smuggling, trailing dots, short-form/octal/hex/decimal IPv4, IPv4-mapped IPv6, credentials, plus `validate_egress_with_dns` enforced in `guard_effect_*` |
| **5. Secret-Free Frontend SDK** | `client_sdk.ts` | `@visibility(secret)` fields physically absent, `internal_peer` commands absent from `BrowserCommandMap`, `@visibility(owner)` redacted server-side, actor/role spoof guard |
| **6. Purity & Crate Boundary Walls** | `airlock-core::purity` | Real Rust tokenizer enforcing `handlers.rs` purity (blocks `std` aliasing, `extern crate`, `include!`, `#[path]`, external `mod`, `macro_rules!`, `chrono`/`rand`/`uuid`/`tokio`/`std::io`/atomics) AND declared `boundary { path, reaches, forbids }` walls (blocks wildcard `crate::*`/`super::*`, fails hard on missing paths). For maximum isolation against adversarial agents, place handlers in a `#![no_std]` + `alloc` crate |
| **7. Semantic PR Security Diff** | `airlock diff --git-base` | Strict git-backed PR diff (`--git-base` NEVER reads local filenames with `:`) proving finite-domain non-widening + multi-ID target tracking (catches IDOR `cmd.src -> cmd.dst` swaps), trust/auth rank downgrades, pinned origin swaps, numeric `@rate_limit`/`@budget_cap` weakenings, invariant edits, and boundary regressions. Protect `airlock.lock` via GitHub `CODEOWNERS` |

---

## Pure-Rust Workspace (`crates/`)

- `crates/airlock-core` — Zero-dependency pure-Rust parser, Rust tokenizer purity & crate-wall verifier, semantic security ratchet, SHA-256 integrity lockfile, and Rust / Wire / Protocol / Postgres SQL / TS / WASM / Z3 / WIT emitters (`#![forbid(unsafe_code)]`).
- `crates/airlock-build` — 1-line `build.rs` crate (unconditional Red-Team, Lockfile, Purity, & Boundary enforcement — zero env-var bypasses).
- `crates/airlock-cli` — Native `airlock` binary (`build`, `approve`, `check` with fresh stdin `z3 -in`, `diff --git-base`, `mcp`).

## Quickstart

```bash
# 1. Run pure-Rust compiler unit tests + embedded crate security proofs
RUSTC_WRAPPER='' cargo test --workspace
(cd examples/embedded-crate && RUSTC_WRAPPER='' cargo test -- --nocapture)

# 2. Run native CLI security check & git-backed PR semantic diff gate
RUSTC_WRAPPER='' cargo run -p airlock-cli -- check examples/embedded-crate
RUSTC_WRAPPER='' cargo run -p airlock-cli -- diff --git-base origin/main:examples/embedded-crate/app.airlock examples/embedded-crate/app.airlock
```
