# Airlock — Security-First Topology Compiler for AI-Built Software

**Airlock** turns a tiny (~90–130 line) pure-topology `.airlock` security & protocol contract into uncheatable walls across **backend, frontend, database, WASM sandbox, and cross-network boundaries** — so AI agents can write normal application logic freely while being mathematically unable to compile a secret leak, broken access control, SSRF bypass, illegal state jump, or silent security regression.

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
