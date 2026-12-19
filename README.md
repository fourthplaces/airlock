# Airlock (`airlock`)

**The unbypassable outer fortress for AI apps and agents: kernel sandboxing, blind secret injection, hard spend caps, crash-safe durable ledgers, tenant-isolated SQLite brokering, Ed25519 human approvals, and a tamper-proof AI audit log — with zero custom DSL.**

---

## The Problem

AI agents — both the ones **running** your software and the ones **vibe-coding** it — create two incompatible risks on your computer and servers:

1. **You can't trust runtime AI with your private life, tenants, or production keys.**
   A single coding agent (`claude`, `codex`, `agy`), open-web researcher, or prompt-injected webpage/email/PDF running inside your normal OS user boundary can silently read `~/.ssh`, `~/Documents`, browser cookies, Keychains, or the clipboard, spoof another user's `tenant_id`, burn \$400 in an infinite LLM loop, SSRF internal services, or publish/push/send irreversible output without a human ever seeing it.
2. **You can't trust vibe-coded security checks that live *inside* the app.**
   Compile-time linters catch accidental shortcuts in your own source code, but they give **0% protection** against runtime shell commands, prompt injection, compromised `npm`/`cargo`/`build.rs` dependencies, or vibe-coded micro-apps. If the running process still holds your API keys, open internet, DB file, and `$HOME` access, one slip walks right past every linter.

**The choice today is broken:** either hand over the keys and pray, or manually audit 100,000 lines of fast-moving AI code and lose all speed.

---

## Why Airlock

Airlock flips the trust model inside out. Instead of embedding guardrails *inside* the AI app you're vibe-coding, **`airlock` is a tiny, frozen outer guardian process** (and embeddable Rust library) that wraps the app from the outside:

- **Move at vibe-code speed, audit 30 lines instead of 100,000:** Your entire blast radius (spend caps, allowed domains, forbidden paths, human sign-offs, and protected CI walls) lives in one human-readable, Ed25519-signed `trust.toml` enforced *outside* the app.
- **"All AI calls go through `airlock`" becomes a law of physics, not a coding convention:** Wrapped apps and agents **never possess your raw API or publish keys** and have **no raw outbound internet**. Every LLM call and external request must pass through `airlock`'s per-session authenticated proxy — which validates streaming HTTP/chunked framing, pins DNS (blocking private/loopback/metadata IPs & DNS rebinding), injects `Secret<T>` strictly on TLS, scrubs raw + URL-encoded secret echoes, enforces PID-free day-partitioned micro-USD spend caps, and blocks cloud models in `local_only` rooms.
- **Unbypassable human-in-the-loop & crash-safe durability (`DurableGate`):** Irreversible actions pause until authorized humans cryptographically sign the **exact canonical payload hash** (preventing bait-and-switch). `DurableGate` serializes dispatch under POSIX `flock(LOCK_EX)` with worker liveness leases, atomic transactional ledger + audit outbox commits (`write tmp -> fsync -> rename -> dir fsync`), and explicit `IdempotentReconcilable` vs. `AtMostOnceNoRetry` crash recovery (`SIGKILL`-tested).
- **Cryptographic tenant isolation & SQL-injection-proof storage (`TenantAuthenticator` + `StoreBroker`):** Sandboxed code can never self-assert `tenant_id: "alice"`. The outer boundary verifies an Ed25519-signed expiring `TenantSessionToken` into an unforgeable `VerifiedTenant` handle, which `StoreBroker` enforces over [Air Rail](../airail)-emitted `store_policy.json` (rejecting undeclared tables, serializing CAS `rev` updates under `flock`, and hex-encoding all values as `CAST(X'...' AS TEXT)`).
- **Tamper-proof "Black-Box Flight Recorder" for free:** Every process spawn, LLM call, source fetch, dollar spent, secret injection, and blocked SSRF/domain attempt is recorded in a **hash-chained JSONL audit ledger** outside the sandboxed process.
- **One-line CI guard-file sealing (`fourthplaces/airlock@v0.3.2`):** Drop Airlock's composite GitHub Action into any repo to cryptographically seal CI walls and `trust.toml` — zero secrets required (downloads signed prebuilt binaries or builds pinned source with cache fallback).
- **Zero-config ambient UX for end users:** Embedded directly via `AirlockHost::open_ambient()` inside trusted outer hosts like `mothership-host`, Airlock auto-generates an operator key and seals private life on first launch in ~50ms — regular users never touch a terminal, a TOML file, or extra sidecar binaries.

---

## How It Works (The Outer Fortress Architecture)

```text
┌───────────────────────────────────────────────────────────────────────────┐
│  OUTER FORTRESS: `airlock run` / `AirlockHost` (Frozen Rust Guardian)     │
│                                                                           │
│  The ONLY process holding:                                                │
│   1. Ed25519-verified `trust.toml` / `trust.lock` (fail-closed ratchet)   │
│   2. Authenticated Egress & Blind-Key LLM Proxy (DNS-pinning SSRF guard,  │
│      streaming HTTP/chunked validator, `Secret<T>` TLS injection, echo    │
│      scrubbing, PID-free `ProxySpendLedger`, `local_only` cloud block)    │
│   3. OS Kernel Fence (`sandbox-exec` Seatbelt on macOS / `bwrap` Linux)   │
│   4. Crash-Safe `DurableGate` + `TenantAuthenticator` + `StoreBroker`     │
│   5. Tamper-Evident Hash-Chained JSONL AI Audit Ledger (atomic outbox)    │
│   6. Authenticated Ed25519 Human Approval Medium (`airlock-sidecar`)      │
└────────────────────────────────────▲──────────────────────────────────────┘
                                     │  Session Proxy / Broker Boundary ONLY
                                     │  (Zero raw net · Zero raw keys · Zero $HOME secrets)
┌────────────────────────────────────┴──────────────────────────────────────┐
│  INNER VIBE-CODE ZONE (Zero Trust Required — Move at 100 mph)             │
│                                                                           │
│  • `mothershipd` + coding agents (`claude`, `codex`, `agy`)               │
│  • Web crawlers, MCP servers, `npm`/`cargo` builds, disposable micro-apps │
│  • + Mechanical lints (`clippy.toml` + `protected_files`) sealed in CI    │
└───────────────────────────────────────────────────────────────────────────┘
```

### Key Guarantees Enforced Mechanically

1. **Asymmetric Ed25519 `trust.lock` Ratchet (`airlock-gate`):** Tightening `trust.toml` (lower budget, fewer domains, higher quorum, stricter `local_only`, more `protected_files`) auto-passes CI. **Any widening** — or editing any file sealed in `protected_files` — blocks CI and fails closed at startup until re-signed with the operator's `0600` Ed25519 private key stored outside all repos (`~/.config/airlock/operator.key`, kernel-sealed from every sandbox).
2. **Static Lethal Trifecta & Local-Only Proofs (`airlock-gate`):** `TrustManifest::from_toml` statically rejects combining `untrusted_inbound = true` + `private_data = true` + unmediated outbound egress in a single cage; `local_only = true` mechanically forbids all external domains and cloud LLM proxy routes; `TrustManifest::narrow(&child)` enforces Russian-doll attenuation (`child <= parent`).
3. **Zero-Leak `Secret<T>` + Hardened Streaming Proxy (`airlock-fence`):** Raw keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GITHUB_TOKEN`, etc.) are stripped from the child environment and swapped for blind handles (`airlock-blind-handle:<route>`). The proxy requires per-session CSPRNG auth, locks `CONNECT` to port 443, rejects CRLF/dual `Content-Length`/chunked smuggling, caps responses at 32 MiB, pins DNS, injects real secrets strictly on TLS, scrubs raw + URL-encoded echoes, and drains cleanly on shutdown.
4. **Crash-Safe `DurableGate` & Brokered SQLite (`airlock-gate`):** POSIX `flock(LOCK_EX)` (kernel-released on `SIGKILL`) + atomic tmp-fsync-rename snapshots + transactional audit outbox + worker liveness leases + `VerifiedTenant`-gated `StoreBroker` (`CAST(X'...' AS TEXT)` hex encoding makes SQL injection structurally impossible).
5. **Live Kernel & Proxy Proof (`airlock test-walls` / `AirlockHost::test_walls()`):** Never trust sandbox config on faith. In ~200ms, `airlock test-walls` executes **15 real live canary probes** inside macOS `sandbox-exec` + the live egress proxy + audit ledger (`control.rw_ok`, `.env` + `.ENV` case-insensitive APFS, `$HOME/.ssh`, `$HOME/Documents`, `/Volumes`, `$HOME/.config/airlock`, `pbpaste`, raw `1.1.1.1`, `proxy.block(evil+ssrf)`, `proxy.auth_required`, `net.dns_exfil`, `audit.hash_chain`, `fs.persist(hooks+agents)`, and `fs.nuclear(rm_outside_rw)`).

---

## Concrete Examples

### Example 1 — Drop-In GitHub Action (Seal CI Walls & `trust.toml` in 6 Lines)

Prevent coding agents or PRs from silently weakening your linter rules, wall scripts, or runtime capability manifest:

```yaml
# .github/workflows/airlock.yml
name: Airlock Guard-File Seal
on: [pull_request, push]
jobs:
  airlock:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: fourthplaces/airlock@v0.3.2
        with:
          trust: trust.toml
          root: .
```

Works with zero repository secrets: downloads verified release tarballs when a token is provided, or builds the pinned tag once from checked-out action source and caches it across runs.

### Example 2 — Zero-Config Ambient Protection (1 Command, Zero Setup)

```sh
# First run auto-generates ~/.config/airlock/operator.key (0600) and signs
# ~/.config/airlock/mothership.ambient.trust.toml + .lock automatically:
airlock run --ambient -- claude
```

### Example 3 — Explicit Ed25519-Signed Outer Fortress (`trust.toml`)

**1. Generate your operator keypair once (saved `0600` outside all repos):**
```sh
airlock keygen --signer craig
# Prints: operator_pubkeys = ["ed25519:..."]
```

**2. Define a 30-line `trust.toml`:**
```toml
version = 1
workflow = "mothership-outer-fortress"
max_budget_micro_usd = 5000000      # $5.00 hard metered ceiling per day
stratified_audit_pct = 10           # 10% permanent random human audit
allowed_declassify_sites = 0
operator_pubkeys = ["ed25519:<your-pubkey-from-keygen>"]

# Seal mechanical walls so vibe-coding agents cannot weaken them
protected_files = [
  "scripts/check-walls.mjs",
  "crates/mothership-core/clippy.toml",
]

[capabilities.workspace_edit]
egress_label = "workspace"
irreversible = false
approvers = []
max_call_micro_usd = 1000000

[capabilities.git_push_or_deploy]
egress_label = "public"
irreversible = true                 # requires signed human approval over exact payload hash
approvers = ["craig"]
quorum = 1
channels = ["sidecar:curtain"]
max_call_micro_usd = 0

[fence]
fail_closed = true
rw_paths = ["."]
hide_globs = [".env", ".env.*", "*.key", "*.pem", "*.kdbx"]
forbid_paths = ["$HOME/.ssh", "$HOME/Documents", "$HOME/Library/Keychains", "/Volumes"]
allow_domains = ["api.anthropic.com", "api.github.com", "crates.io"]
deny_desktop = ["clipboard", "screen_capture", "accessibility"]
```

**3. Sign, prove all 15 walls live, run inside the fortress, and verify the AI audit log:**
```sh
# Sign trust.lock (sealing trust.toml + all protected_files)
airlock sign trust.toml --root .

# Prove all 15 live macOS kernel + egress proxy + audit hash-chain walls (~200ms)
airlock test-walls trust.toml

# Run any app/agent with raw API keys stripped and blind-injected on the wire
airlock run --trust trust.toml --audit-log ./session.jsonl -- claude

# Cryptographically verify the tamper-evident AI audit ledger
airlock verify-audit ./session.jsonl
```

### Example 4 — Local-Only Private Room (Taxes / Medical / Personal Vault)

```toml
version = 1
workflow = "private-finances"
local_only = true                   # mechanically blocks ALL external domains & cloud LLMs
private_data = true
operator_pubkeys = ["ed25519:<your-pubkey>"]

[fence]
fail_closed = true
rw_paths = ["./finances-2026"]
hide_globs = ["*.key", "*.kdbx"]
forbid_paths = ["$HOME/.ssh", "$HOME/Library/Keychains", "/Volumes"]
allow_domains = []
deny_desktop = ["clipboard", "screen_capture", "accessibility"]
```

### Example 5 — Unforgeable Tenant Identity, Brokered SQLite (`StoreBroker`) & Crash-Safe `DurableGate`

Consume [Air Rail](../airail)'s `store_policy.json` and `trust.toml` directly in Rust with cryptographic tenant authentication, SQL-injection-proof CAS storage, and `SIGKILL`-safe durable execution:

```rust
use airlock_gate::{
    OperatorKeypair, StoreBroker, StorePolicy, TenantAuthenticator, TenantSessionToken,
};
use serde_json::json;
use std::path::PathBuf;

// 1. Outer auth boundary verifies an Ed25519-signed session token -> unforgeable VerifiedTenant
let issuer = OperatorKeypair::generate("auth-issuer")?;
let auth = TenantAuthenticator::new(vec![issuer.pubkey()])?;
let token = TenantSessionToken::sign(&issuer, "alice", "sess-01", 1_000, 60_000);
let alice = auth.verify(&token, 5_000)?;

// 2. StoreBroker enforces Air Rail's store_policy.json outside the sandbox:
//    undeclared tables rejected, every value hex-encoded (zero SQLi), owner + CAS rev enforced under flock
let policy: StorePolicy = serde_json::from_str(store_policy_json)?;
let broker = StoreBroker::open(policy, PathBuf::from("./data/app.sqlite"))?;

let created = broker.put_new(&alice, "runs", "run-42", &json!({ "status": "queued" }))?;
let updated = broker.update_cas(&alice, "runs", "run-42", created.rev, &json!({ "status": "done" }))?;
assert_eq!(updated.rev, 2);
```

### Example 6 — Payload-Bound Ed25519 Human Approvals (`airlock-gate` + `airlock-sidecar`)

![Airlock Sidecar Approvals UI](docs/assets/sidecar-ui.png)

```sh
# Launch the authenticated Sidecar UI (prints one-time Bearer token URL):
airlock dev examples/omono-curtain.trust.toml --port 4180
```

```rust
use airlock_gate::{
    canonical_payload_sha256, EffectRequest, Gate, GateOutcome,
    OperatorKeypair, SignedApproval,
};

let op = OperatorKeypair::generate("craig")?;
let tim = OperatorKeypair::generate("tim")?;
let trusted = vec![op.pubkey(), tim.pubkey()];

let mut gate = Gate::open_fail_closed(toml_src, lock_src, &trusted)?;
let payload = serde_json::json!({ "headline": "Verified Civic Brief" });
let payload_sha256 = canonical_payload_sha256(&payload);

// 1. Unsigned irreversible call pauses for Tim:
let held = EffectRequest {
    capability: "omono_publish_broadsheet".into(),
    metered_micro_usd: 0,
    payload_sha256: payload_sha256.clone(),
    approvals: vec![],
};
assert!(matches!(gate.execute(&held, 42), GateOutcome::HeldForHumanApproval { .. }));

// 2. Tim signs the exact payload hash + nonce with Ed25519:
let approval = SignedApproval::sign(
    &tim, None, "hold-01", "omono_publish_broadsheet", &payload_sha256, "nonce-01"
);
let signed_req = EffectRequest { approvals: vec![approval], ..held };
assert!(matches!(gate.execute(&signed_req, 42), GateOutcome::Executed { .. }));
```

---

## What Airlock Is — and Is Not

| Airlock **IS** | Airlock **IS NOT** |
| :--- | :--- |
| An **unbypassable outer OS, proxy, ledger & storage enforcement hull** (`sandbox-exec`/`bwrap`, blind `Secret<T>` injection, DNS-pinning SSRF guard, crash-safe `DurableGate`, `VerifiedTenant`-scoped `StoreBroker`, Ed25519 human approvals, hash-chained audit ledger) | A business-logic verifier or statechart runtime (legal transitions, timers, views, and invariants live in [Tinkertank](../tinkertank)) |
| A **fail-closed `trust.toml` + Ed25519 `trust.lock` authority ratchet** with a drop-in GitHub Action that stops AI agents from silently widening runtime permissions or loosening CI walls | An architecture schematic or UI ↔ state wiring compiler (module layers, organ deps, taint graphs, and `trust.toml` / `store_policy.json` emission live in [Air Rail](../airail)) |
| Safe to wrap **any** process — Rust, Node, Python, coding agents, MCP servers, or disposable micro-apps — with zero custom DSL required | A guarantee that every *permitted* action is semantically intended (Airlock bounds blast radius; correctness still comes from tests, `.machine`, and human sign-off on irreversible actions) |

### Pairing with the Four-Pillar Stack

Airlock works completely standalone with hand-written `trust.toml` files, **or** consumes artifacts compiled directly by [Air Rail](../airail) (`rail build app.rail --out ./policy` emits fail-closed `trust.toml` + `store_policy.json` with spend-rate normalization, Lethal Trifecta proofs, and `[fence]` bounds) alongside [Paperclip / Dotwork](../dotwork) and [Tinkertank](../tinkertank).

---

## Use Cases

- **Mothership (Ambient Personal OS & Multi-Agent Coding Cockpit):** `mothership-host` embeds `airlock-gate` + `airlock-fence` (`AirlockHost::open_ambient()`) directly in-process, fencing `mothershipd` and coding agents (`claude`, `codex`, `agy`) with `AllowPublicHttps` / opt-in in-app domain confirmation over SSE, kernel-sealed private life (`~/.ssh`, `~/Documents`, Keychains, clipboard, screen capture), and `local_only` private rooms.
- **Omono (Editorial Broadsheets & Quorum Sign-Off):** Uses `airlock-gate` for `DurableGate` + payload-hashed Ed25519 `SignedApproval` quorums, two-cage prompt-injection isolation (blind OAuth scout + 100% offline renderer), and hash-chained provenance receipts.
- **Root Signal (Open-Web Crawlers & Guard-File Sealing):** Combines DNS-pinning `ssrf` checks, hash-chained `AuditLedger` provenance, and `fourthplaces/airlock@v0.3.2` CI sealing so coding agents can never silently loosen repo boundary checks.
- **Standalone CLI Agents & Disposable Micro-Apps:** Run `airlock run --ambient -- claude` or wrap any 30-second vibe-coded tool with zero fear of leaked API keys or silent exfiltration.

---

## CLI Reference (`airlock`)

| Command | What It Does | Exit Codes |
| --- | --- | --- |
| `airlock ensure-ready [--trust f] [--key-file k]` | Zero-config first-boot setup (auto-generates `0600` Ed25519 key + signed ambient `trust.toml`) | `0` ready |
| `airlock keygen [--signer name] [--key-file path]` | Generates Ed25519 operator keypair (`0600`, stored outside repos) | `0` created |
| `airlock sign <trust.toml> [--lock f] [--root d] [--key-file k]` | Signs Ed25519 `trust.lock` (sealing manifest + all `protected_files` SHA-256 hashes) | `0` signed |
| `airlock check <trust.toml> [--lock f] [--root d] [--pubkey k]` | Fail-closed Ed25519 lock verification, plain-English Trust Diff & `protected_files` check | `0` ok/narrowed · `3` widened/modified · `4` unsigned/tampered |
| `airlock run --trust <f> \| --ambient [--audit-log f] -- <cmd>` | Launches `<cmd>` inside Outer Fortress (Seatbelt/bwrap + DNS-pinning Egress/LLM Proxy + blind keys + Audit Ledger) | child exit code |
| `airlock test-walls <trust.toml>` | Runs **15 live macOS kernel + egress proxy + audit hash-chain probes** | `0` all 15 verified · `1` breach |
| `airlock verify-audit <audit.jsonl>` | Cryptographically verifies hash chain of an AI/egress audit log | `0` intact · `4` tampered |
| `airlock dev <trust.toml> [--port 4180]` | Launches authenticated Ed25519 Approvals Sidecar UI (`401` on unauthenticated mutations) | runs HTTP server |
| `airlock audit <dir>` | Runs calibrated `airlock_gate::bar` checks over `*.pages.json` broadsheets | `0` audit printed |

---

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| [`crates/airlock-gate`](crates/airlock-gate) | Ed25519 signing (`OperatorKeypair` / `OperatorPubkey`), `TenantAuthenticator` / `VerifiedTenant`, `Secret<T>`, `Private<T>` / `Public<T>` / `declassify()`, `TrustManifest` + Lethal Trifecta + `narrow()`, `trust.lock` ratchet + `protected_files`, payload-bound `SignedApproval` + `Gate`, crash-safe `flock` + `fsync` `DurableGate` & `ProxySpendLedger`, tenant-isolated `StoreBroker`, `AuditLedger`, DNS-pinning `ssrf`, calibrated `bar` |
| [`crates/airlock-fence`](crates/airlock-fence) | Outer Fortress OS kernel fence (`sandbox-exec` Seatbelt / Linux `bwrap`), streaming HTTP/chunked Egress & Blind-Key LLM Proxy (`proxy.rs`) with `DomainHoldMode` & shutdown drain, `AirlockHost` embeddable control-plane API (`host.rs`), workspace boundary guards (`workspace.rs`), and 15-probe live canary (`run_live_wall_tests`) |
| [`crates/airlock-sidecar`](crates/airlock-sidecar) | Authenticated 2-pane Human-in-the-Loop Approvals UI (CSPRNG Bearer auth, loopback Origin check, Ed25519 payload-bound approval signing) |
| [`crates/airlock-cli`](crates/airlock-cli) | `airlock ensure-ready \| keygen \| sign \| check \| run \| test-walls \| verify-audit \| dev \| audit` |
| [`action.yml`](action.yml) | Composite GitHub Action (`fourthplaces/airlock@v0.3.2`) for zero-secret CI `trust.toml` / `protected_files` enforcement |

---

## Build & Verify Locally

Requires **Rust** (stable) — or download prebuilt `airlock` release tarballs (macOS arm64 & Linux x64) from [GitHub Releases](https://github.com/fourthplaces/airlock/releases).

```sh
# 1. Run all 33 workspace tests (gate, durable SIGKILL crash-recovery harness, StoreBroker, auth, streaming proxy, SSRF, audit chain, sidecar)
RUSTC_WRAPPER='' cargo test --workspace

# 2. Build optimized release binary
RUSTC_WRAPPER='' cargo build --release -p airlock-cli

# 3. Run 15 live macOS kernel + egress proxy + audit chain probes
./target/release/airlock test-walls examples/mothership.trust.toml
```

### Related Design & Historical Docs

- [`docs/airlock-use-cases-and-kernel.md`](docs/airlock-use-cases-and-kernel.md) — 30 use cases across creative, engineering, personal OS, commerce, civic journalism, hardware, and regulated workflows.
- [`docs/airlock-adversarial-audit.md`](docs/airlock-adversarial-audit.md) — Red-team findings that drove moving from a custom `.rail` DSL to the smaller, fail-closed `trust.toml` + Outer Fortress model.
- [`docs/airlock-architecture.md`](docs/airlock-architecture.md) & [`docs/airlock-homework.md`](docs/airlock-homework.md) — Original v1/v2 design homework and `.rail` exploration.
