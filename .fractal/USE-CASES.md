# Living Use Cases — Airlock

> Neutral, implementation-free demand ledger for `fourthplaces/airlock`.

## Use-Case Matrix

| ID | Lifecycle | Neutral Scenario (Situation → Need → Unacceptable Outcome) | Fit Today | Evidence / Contract |
|---|---|---|---|---|
| `UC-01` | `LIVE` | An untrusted AI coding agent or app runs on a developer machine → OS kernel blocks reads of private keys/documents/clipboard and blocks raw outbound internet → process silently reads `~/.ssh`, `.env`, or exfiltrates via raw sockets/DNS | `NATURAL` | `airlock test-walls` (15 live canaries) |
| `UC-02` | `LIVE` | A wrapped app calls LLM or external HTTP APIs → outer proxy injects secrets strictly over TLS, pins DNS, scrubs echoes, and enforces daily micro-USD spend caps → raw API keys enter child env, SSRF hits private IPs, or loop burns uncapped money | `NATURAL` | `crates/airlock-fence` proxy tests |
| `UC-03` | `LIVE` | A private/local-only workspace runs an agent with `denied_subpaths` cutouts → all cloud routes are blocked and denied subfolders cannot be read or bypassed via parent renames → cloud leak or symlink/rename escape | `NATURAL` | `9c650e1` + `airlock-fence` tests |
| `UC-04` | `LIVE` | A PR widens capabilities, raises spend caps, or edits a protected CI wall script → CI and startup fail closed until re-signed by the out-of-repo operator key → agent silently weakens its own guardrails | `NATURAL` | `airlock-gate` Ed25519 ratchet + `action.yml` |
| `UC-05` | `LIVE` | An irreversible action runs under crash risk (`SIGKILL`) → durable gate enforces signed payload hash approval, serializes execution, and records hash-chained audit outbox atomically → bait-and-switch payload or silent double execution | `NATURAL` | `DurableGate` `SIGKILL` harness (`9789214`) |
| `UC-06` | `LIVE` | Multi-tenant sandboxed code accesses SQLite storage → outer broker requires cryptographic tenant token and enforces declared table/CAS policy without SQL injection → spoofed `tenant_id` or raw SQL injection | `NATURAL` | `TenantAuthenticator` + `StoreBroker` (`b9b4d55`) |
| `UC-07` | `REFUSED` | Turning Airlock into a general LLM orchestrator, custom Turing-complete policy language, or inner-app linter that trusts sandboxed processes → violating outer-fortress SRP | `N/A` | `PROJECT.md §1` |
