//! Crash-safe, `flock`-locked, `fsync`-committed Durable Execution Ledger & `DurableGate`.
//!
//! Wave 3.5 hardened design:
//! - Cross-process mutual exclusion via POSIX `flock(LOCK_EX)` (kernel-released on `SIGKILL`).
//! - Transactional execution state + audit outbox committed in ONE atomic
//!   `write tmp -> fsync -> rename -> dir fsync` (no split crash window between ledger and audit!).
//! - Durable worker ownership & liveness leases (`attempt_id`, `owner_pid`, `lease_expires_at_unix_ms`):
//!   recovery NEVER interferes with a live worker holding an unexpired lease.
//! - Explicit lifecycle: `Reserved -> Dispatching -> Settled | OutcomeUnknown -> Reconciled*`
//!   plus explicit `resolve_outcome_unknown(...)` operator/reconciler adjudication.
//! - PID-free, day-partitioned `ProxySpendLedger` for `airlock-fence` LLM proxy routes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::audit::AuditLedger;
use crate::auth::VerifiedTenant;
use crate::crypto::{OperatorPubkey, SignedApproval};
use crate::{approver_matches, RatchetVerdict, TrustManifest};

pub const LEDGER_SCHEMA_VERSION: u32 = 2;
pub const DEFAULT_DISPATCH_LEASE_MS: u64 = 30_000;
static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderContract {
    /// Upstream provider supports durable Idempotency-Key deduplication AND status lookup by `op_id`.
    IdempotentReconcilable,
    /// Upstream provider cannot deduplicate or reconcile; once dispatched, ambiguous crashes MUST NOT auto-retry.
    AtMostOnceNoRetry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    Reserved,
    Dispatching,
    Settled,
    OutcomeUnknown,
    ReconciledCommitted,
    ReconciledNotCommitted,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRecord {
    pub op_id: String,
    #[serde(default)]
    pub attempt_id: String,
    #[serde(default)]
    pub owner_pid: u32,
    #[serde(default)]
    pub lease_expires_at_unix_ms: u64,
    pub tenant_id: String,
    pub day_bucket: String,
    pub capability: String,
    pub payload_sha256: String,
    pub policy_digest: String,
    pub reserved_micro_usd: u64,
    pub settled_micro_usd: u64,
    pub provider_contract: ProviderContract,
    pub state: ExecutionState,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl OperationRecord {
    /// Amount this operation currently holds against the tenant's daily ceiling.
    /// `Reserved`, `Dispatching`, AND `OutcomeUnknown` keep `reserved_micro_usd` locked!
    pub fn effective_consumed_micro_usd(&self) -> u64 {
        match self.state {
            ExecutionState::Reserved
            | ExecutionState::Dispatching
            | ExecutionState::OutcomeUnknown => self.reserved_micro_usd,
            ExecutionState::Settled | ExecutionState::ReconciledCommitted => self.settled_micro_usd,
            ExecutionState::ReconciledNotCommitted | ExecutionState::Aborted => 0,
        }
    }
}

/// Transactional audit event persisted atomically inside `DurableLedgerSnapshot` before being
/// drained into `audit.jsonl`, eliminating any crash window between state commit and audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingAuditEvent {
    audit_id: u64,
    event: String,
    method: String,
    host: String,
    path: String,
    status: String,
    micro_usd: u64,
    detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DurableLedgerSnapshot {
    schema_version: u32,
    operations: BTreeMap<String, OperationRecord>,
    consumed_nonces: BTreeSet<String>,
    #[serde(default)]
    next_attempt_seq: u64,
    #[serde(default)]
    next_audit_id: u64,
    #[serde(default)]
    flushed_audit_id: u64,
    #[serde(default)]
    pending_audit: Vec<PendingAuditEvent>,
}

impl Default for DurableLedgerSnapshot {
    fn default() -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            operations: BTreeMap::new(),
            consumed_nonces: BTreeSet::new(),
            next_attempt_seq: 1,
            next_audit_id: 1,
            flushed_audit_id: 0,
            pending_audit: Vec::new(),
        }
    }
}

/// Request submitted to `DurableGate::begin_dispatch`.
#[derive(Debug, Clone)]
pub struct DurableExecutionRequest {
    /// Cryptographically authenticated caller identity (terminated at Airlock boundary).
    pub authenticated_tenant: String,
    /// Account / resource owner the operation acts upon. Must match `authenticated_tenant`.
    pub resource_owner: String,
    pub op_id: String,
    pub day_bucket: String,
    pub capability: String,
    /// Conservative upper-bound reservation (exact transfer amount, or max LLM token cost).
    pub reserve_micro_usd: u64,
    pub payload_sha256: String,
    pub approvals: Vec<SignedApproval>,
    pub provider_contract: ProviderContract,
    pub now_unix_ms: u64,
    /// Target endpoint description recorded in audit logs.
    pub target_host: String,
    pub target_path: String,
}

/// Token proving reservation + pre-dispatch persistence + attempt lease succeeded on disk
/// before wire dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchPermit {
    pub op_id: String,
    pub attempt_id: String,
    pub tenant_id: String,
    pub day_bucket: String,
    pub reserved_micro_usd: u64,
    pub remaining_after_reserve_micro_usd: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchBlock {
    TenantMismatch { authenticated: String, owner: String },
    AlreadySettled { op_id: String },
    InFlightActiveLease { op_id: String, owner_pid: u32 },
    NeedsReconciliation { op_id: String, state: ExecutionState },
    OutcomeUnknownRefusedRetry { op_id: String },
    ReplayedNonce { nonce_key: String },
    ApprovalInvalid(String),
    HeldForApproval { capability: String, needed_quorum: u32 },
    BudgetExceeded {
        tenant_id: String,
        day_bucket: String,
        consumed_micro_usd: u64,
        requested_micro_usd: u64,
        ceiling_micro_usd: u64,
    },
    UndeclaredCapability(String),
    IoError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderLookup {
    Committed {
        settled_micro_usd: u64,
        provider_ref: Option<String>,
    },
    /// Only when `definitive_final == true` (e.g., provider guarantees an expired/cancelled
    /// idempotency key can never subsequently commit) may Airlock release the reservation.
    /// Otherwise Airlock holds the reservation in `OutcomeUnknown`.
    NotFound {
        definitive_final: bool,
    },
    Indeterminate(String),
}

/// Returns `true` iff `pid` is definitively no longer running on this Unix host (`ESRCH`).
fn is_pid_dead(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return false;
        }
        let err = std::io::Error::last_os_error();
        matches!(err.raw_os_error(), Some(libc::ESRCH))
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

struct FileLockGuard {
    file: File,
}

impl FileLockGuard {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create lock parent dir: {e}"))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| format!("failed to open lock file `{}`: {e}", lock_path.display()))?;
        #[cfg(unix)]
        {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(format!(
                    "flock(LOCK_EX) failed on `{}`: {}",
                    lock_path.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(Self { file })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub struct DurableGate {
    manifest: TrustManifest,
    policy_digest: String,
    trusted_pubkeys: Vec<OperatorPubkey>,
    ledger_path: PathBuf,
    lock_path: PathBuf,
    audit_path: PathBuf,
    lease_ms: u64,
}

impl DurableGate {
    /// Fail-closed open: verifies `trust.toml` does not widen beyond Ed25519-signed `trust.lock`,
    /// binds a durable execution ledger file (`ledger_path`) and hash-chained `audit_path`, and
    /// immediately flushes any un-drained transactional audit outbox entries from a prior crash.
    pub fn open_fail_closed(
        toml_src: &str,
        lock_src: &str,
        trusted_pubkeys: &[OperatorPubkey],
        ledger_path: PathBuf,
        audit_path: PathBuf,
    ) -> Result<Self, String> {
        let current = TrustManifest::from_toml(toml_src)?;
        let signed = TrustManifest::parse_lockfile_full(lock_src, trusted_pubkeys)?;
        if let RatchetVerdict::Widened(reasons) = current.diff_against(&signed.manifest) {
            return Err(format!(
                "REFUSING TO START: trust.toml widens beyond signed trust.lock: {}",
                reasons.join(" | ")
            ));
        }
        let mut effective_pubkeys: Vec<OperatorPubkey> = if !trusted_pubkeys.is_empty() {
            trusted_pubkeys.to_vec()
        } else {
            signed.manifest.parsed_operator_pubkeys()?
        };
        if !effective_pubkeys.iter().any(|k| k == &signed.pubkey) {
            effective_pubkeys.push(signed.pubkey);
        }
        let policy_digest = current.digest();
        let lock_path = ledger_path.with_extension("lock");
        let gate = Self {
            manifest: current,
            policy_digest,
            trusted_pubkeys: effective_pubkeys,
            ledger_path,
            lock_path,
            audit_path,
            lease_ms: DEFAULT_DISPATCH_LEASE_MS,
        };
        // Drain any pending transactional audit entries left over from a prior SIGKILL
        {
            let _guard = FileLockGuard::acquire(&gate.lock_path)?;
            let mut snap = gate.load_snapshot()?;
            if !snap.pending_audit.is_empty() {
                gate.flush_pending_audit_locked(&mut snap)?;
            }
        }
        Ok(gate)
    }

    pub fn with_lease_ms(mut self, lease_ms: u64) -> Self {
        self.lease_ms = lease_ms.max(1);
        self
    }

    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    pub fn manifest(&self) -> &TrustManifest {
        &self.manifest
    }

    fn load_snapshot(&self) -> Result<DurableLedgerSnapshot, String> {
        if !self.ledger_path.exists() {
            return Ok(DurableLedgerSnapshot::default());
        }
        let raw = fs::read_to_string(&self.ledger_path)
            .map_err(|e| format!("failed to read durable ledger: {e}"))?;
        if raw.trim().is_empty() {
            return Ok(DurableLedgerSnapshot::default());
        }
        let mut snap: DurableLedgerSnapshot = serde_json::from_str(&raw)
            .map_err(|e| format!("corrupt durable ledger `{}`: {e}", self.ledger_path.display()))?;
        match snap.schema_version {
            LEDGER_SCHEMA_VERSION => Ok(snap),
            1 => {
                // Explicit v1 -> v2 in-place migration preserving all operations, reservations, and consumed nonces.
                snap.schema_version = LEDGER_SCHEMA_VERSION;
                for op in snap.operations.values_mut() {
                    if op.attempt_id.is_empty() {
                        op.attempt_id = format!("{}-migrated-v1", op.op_id);
                    }
                }
                Ok(snap)
            }
            other => Err(format!(
                "unsupported durable ledger schema_version {other} (expected 1 or {LEDGER_SCHEMA_VERSION})"
            )),
        }
    }

    fn save_snapshot_atomic(&self, snap: &DurableLedgerSnapshot) -> Result<(), String> {
        if let Some(parent) = self.ledger_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        let bytes = serde_json::to_vec_pretty(snap)
            .map_err(|e| format!("failed to serialize durable ledger: {e}"))?;
        let pid = std::process::id();
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.ledger_path.with_extension(format!("tmp.{pid}.{seq}"));
        let write_res = (|| -> Result<(), String> {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| format!("failed to open tmp ledger: {e}"))?;
            f.write_all(&bytes)
                .map_err(|e| format!("failed to write tmp ledger: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("fsync tmp ledger failed: {e}"))?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(e) = fs::rename(&tmp_path, &self.ledger_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("atomic rename failed: {e}"));
        }
        if let Some(parent) = self.ledger_path.parent() {
            let dir = File::open(parent)
                .map_err(|e| format!("failed to open parent dir for fsync: {e}"))?;
            dir.sync_all()
                .map_err(|e| format!("failed to fsync ledger parent dir: {e}"))?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_audit(
        snap: &mut DurableLedgerSnapshot,
        event: &str,
        method: &str,
        host: &str,
        path: &str,
        status: &str,
        micro_usd: u64,
        detail: String,
    ) {
        let id = snap.next_audit_id.max(1);
        snap.next_audit_id = id + 1;
        snap.pending_audit.push(PendingAuditEvent {
            audit_id: id,
            event: event.to_string(),
            method: method.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            status: status.to_string(),
            micro_usd,
            detail,
        });
    }

    /// Commits snapshot (including any queued `pending_audit` entries) atomically, then drains
    /// `pending_audit` into `audit.jsonl` idempotently (deduped by `audit_id` marker).
    fn commit_and_flush_audit_locked(&self, snap: &mut DurableLedgerSnapshot) -> Result<(), String> {
        self.save_snapshot_atomic(snap)?;
        self.flush_pending_audit_locked(snap)
    }

    fn flush_pending_audit_locked(&self, snap: &mut DurableLedgerSnapshot) -> Result<(), String> {
        if snap.pending_audit.is_empty() {
            return Ok(());
        }
        let ledger = AuditLedger::open(&self.manifest.workflow, self.audit_path.clone())?;
        // Read already-written audit_ids from audit.jsonl to guarantee idempotent drain after crash
        let mut already_written: BTreeSet<u64> = BTreeSet::new();
        if self.audit_path.exists()
            && let Ok(raw) = fs::read_to_string(&self.audit_path)
        {
            for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(entry) = serde_json::from_str::<crate::audit::AuditEntry>(line)
                    && let Some(id_str) = entry
                        .detail
                        .split_whitespace()
                        .find_map(|tok| tok.strip_prefix("audit_id="))
                    && let Ok(id) = id_str.parse::<u64>()
                {
                    already_written.insert(id);
                }
            }
        }

        let mut max_flushed = snap.flushed_audit_id;
        for ev in &snap.pending_audit {
            if ev.audit_id <= snap.flushed_audit_id || already_written.contains(&ev.audit_id) {
                max_flushed = max_flushed.max(ev.audit_id);
                continue;
            }
            let detail = format!("audit_id={} {}", ev.audit_id, ev.detail);
            ledger.record(
                &ev.event,
                &ev.method,
                &ev.host,
                &ev.path,
                &ev.status,
                ev.micro_usd,
                None,
                &detail,
            )?;
            max_flushed = max_flushed.max(ev.audit_id);
        }
        snap.flushed_audit_id = max_flushed;
        snap.pending_audit.clear();
        self.save_snapshot_atomic(snap)?;
        Ok(())
    }

    fn tenant_day_consumed(snap: &DurableLedgerSnapshot, tenant_id: &str, day_bucket: &str) -> u64 {
        snap.operations
            .values()
            .filter(|op| op.tenant_id == tenant_id && op.day_bucket == day_bucket)
            .fold(0u64, |acc, op| acc.saturating_add(op.effective_consumed_micro_usd()))
    }

    pub fn consumed_micro_usd(&self, tenant_id: &str, day_bucket: &str) -> Result<u64, String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let snap = self.load_snapshot()?;
        Ok(Self::tenant_day_consumed(&snap, tenant_id, day_bucket))
    }

    pub fn get_operation(
        &self,
        authenticated_tenant: &str,
        op_id: &str,
    ) -> Result<Option<OperationRecord>, String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let snap = self.load_snapshot()?;
        let Some(op) = snap.operations.get(op_id) else {
            return Ok(None);
        };
        if op.tenant_id != authenticated_tenant {
            return Err(format!(
                "TENANT ISOLATION DENIED: `{authenticated_tenant}` cannot inspect `{op_id}` owned by `{}`",
                op.tenant_id
            ));
        }
        Ok(Some(op.clone()))
    }

    /// Convenience entry point accepting an unforgeable `&VerifiedTenant`.
    pub fn begin_dispatch_verified(
        &self,
        verified: &VerifiedTenant,
        mut req: DurableExecutionRequest,
    ) -> Result<DispatchPermit, DispatchBlock> {
        req.authenticated_tenant = verified.tenant_id().to_string();
        self.begin_dispatch(&req)
    }

    /// Phase 1 (atomic, `flock` + transactional audit outbox + `fsync`):
    /// Validates tenant isolation, replay/crash/lease state, strict v2 cryptographic approvals,
    /// durable nonces, and per-(tenant, day) daily budget ceiling.
    pub fn begin_dispatch(
        &self,
        req: &DurableExecutionRequest,
    ) -> Result<DispatchPermit, DispatchBlock> {
        let _guard = FileLockGuard::acquire(&self.lock_path).map_err(DispatchBlock::IoError)?;
        let mut snap = self.load_snapshot().map_err(DispatchBlock::IoError)?;
        if !snap.pending_audit.is_empty() {
            self.flush_pending_audit_locked(&mut snap)
                .map_err(DispatchBlock::IoError)?;
        }

        // 1. Strict inbound tenant identity check
        if req.authenticated_tenant.trim().is_empty()
            || req.authenticated_tenant != req.resource_owner
        {
            Self::enqueue_audit(
                &mut snap,
                "tenant_denied",
                "POST",
                &req.target_host,
                &req.target_path,
                "DENIED",
                0,
                format!(
                    "op_id={} authenticated={} owner={} attempted_micro_usd={}",
                    req.op_id, req.authenticated_tenant, req.resource_owner, req.reserve_micro_usd
                ),
            );
            let _ = self.commit_and_flush_audit_locked(&mut snap);
            return Err(DispatchBlock::TenantMismatch {
                authenticated: req.authenticated_tenant.clone(),
                owner: req.resource_owner.clone(),
            });
        }

        // 2. Existing operation check (handles live active lease, replay, AND post-SIGKILL crash!)
        if let Some(existing) = snap.operations.get_mut(&req.op_id) {
            if existing.tenant_id != req.authenticated_tenant {
                let owner = existing.tenant_id.clone();
                Self::enqueue_audit(
                    &mut snap,
                    "tenant_denied",
                    "POST",
                    &req.target_host,
                    &req.target_path,
                    "DENIED",
                    0,
                    format!(
                        "op_id={} cross-tenant replay attempt by {} against {}",
                        req.op_id, req.authenticated_tenant, owner
                    ),
                );
                let _ = self.commit_and_flush_audit_locked(&mut snap);
                return Err(DispatchBlock::TenantMismatch {
                    authenticated: req.authenticated_tenant.clone(),
                    owner,
                });
            }
            match existing.state {
                ExecutionState::Settled | ExecutionState::ReconciledCommitted => {
                    Self::enqueue_audit(
                        &mut snap,
                        "replay_denied",
                        "POST",
                        &req.target_host,
                        &req.target_path,
                        "DENIED",
                        0,
                        format!("op_id={} already settled/committed", req.op_id),
                    );
                    let _ = self.commit_and_flush_audit_locked(&mut snap);
                    return Err(DispatchBlock::AlreadySettled {
                        op_id: req.op_id.clone(),
                    });
                }
                ExecutionState::Dispatching => {
                    let owner_pid = existing.owner_pid;
                    let lease_active =
                        req.now_unix_ms < existing.lease_expires_at_unix_ms && !is_pid_dead(owner_pid);
                    if lease_active {
                        return Err(DispatchBlock::InFlightActiveLease {
                            op_id: req.op_id.clone(),
                            owner_pid,
                        });
                    }
                    if existing.provider_contract == ProviderContract::AtMostOnceNoRetry {
                        existing.state = ExecutionState::OutcomeUnknown;
                        existing.updated_at_unix_ms = req.now_unix_ms;
                        existing.note = Some(
                            "crash during dispatch against non-idempotent provider; retry refused, reserve held"
                                .into(),
                        );
                        let held = existing.reserved_micro_usd;
                        Self::enqueue_audit(
                            &mut snap,
                            "transfer_outcome_unknown",
                            "POST",
                            &req.target_host,
                            &req.target_path,
                            "UNKNOWN",
                            0,
                            format!(
                                "op_id={} tenant={} held_micro_usd={held} non-idempotent crash; retry refused",
                                req.op_id, req.authenticated_tenant
                            ),
                        );
                        self.commit_and_flush_audit_locked(&mut snap)
                            .map_err(DispatchBlock::IoError)?;
                        return Err(DispatchBlock::OutcomeUnknownRefusedRetry {
                            op_id: req.op_id.clone(),
                        });
                    } else {
                        let held = existing.reserved_micro_usd;
                        Self::enqueue_audit(
                            &mut snap,
                            "reconciliation_required",
                            "POST",
                            &req.target_host,
                            &req.target_path,
                            "PENDING_RECONCILE",
                            0,
                            format!(
                                "op_id={} held_micro_usd={held} lease expired/dead pid={owner_pid}; reconcile before retry",
                                req.op_id
                            ),
                        );
                        let _ = self.commit_and_flush_audit_locked(&mut snap);
                        return Err(DispatchBlock::NeedsReconciliation {
                            op_id: req.op_id.clone(),
                            state: ExecutionState::Dispatching,
                        });
                    }
                }
                ExecutionState::OutcomeUnknown => {
                    let held = existing.reserved_micro_usd;
                    Self::enqueue_audit(
                        &mut snap,
                        "replay_denied",
                        "POST",
                        &req.target_host,
                        &req.target_path,
                        "UNKNOWN",
                        0,
                        format!(
                            "op_id={} held_micro_usd={held} remains outcome_unknown; unsafe retry refused",
                            req.op_id
                        ),
                    );
                    let _ = self.commit_and_flush_audit_locked(&mut snap);
                    return Err(DispatchBlock::OutcomeUnknownRefusedRetry {
                        op_id: req.op_id.clone(),
                    });
                }
                ExecutionState::Reserved => {
                    return Err(DispatchBlock::NeedsReconciliation {
                        op_id: req.op_id.clone(),
                        state: ExecutionState::Reserved,
                    });
                }
                ExecutionState::Aborted | ExecutionState::ReconciledNotCommitted => {}
            }
        }

        // 3. Capability declaration check
        let Some(cap) = self.manifest.capabilities.get(&req.capability) else {
            return Err(DispatchBlock::UndeclaredCapability(req.capability.clone()));
        };

        // 4. Cryptographic v2 approval verification + durable nonce replay check
        let mut batch_nonce_keys: Vec<String> = Vec::new();
        if cap.irreversible || !cap.approvers.is_empty() {
            if req.payload_sha256.trim().is_empty() {
                return Err(DispatchBlock::ApprovalInvalid(
                    "missing canonical payload_sha256".into(),
                ));
            }
            let mut valid_signers: BTreeSet<String> = BTreeSet::new();
            for approval in &req.approvals {
                if let Err(err) = approval.verify_bound(
                    &req.authenticated_tenant,
                    &req.op_id,
                    &req.capability,
                    &req.payload_sha256,
                    &self.policy_digest,
                    req.now_unix_ms,
                    &self.trusted_pubkeys,
                ) {
                    Self::enqueue_audit(
                        &mut snap,
                        "approval_denied",
                        "POST",
                        &req.target_host,
                        &req.target_path,
                        "DENIED",
                        0,
                        format!("op_id={} reason={err}", req.op_id),
                    );
                    let _ = self.commit_and_flush_audit_locked(&mut snap);
                    return Err(DispatchBlock::ApprovalInvalid(err));
                }
                let nonce_key = format!(
                    "{}|{}|{}|{}",
                    req.authenticated_tenant, approval.item_id, approval.approver, approval.nonce
                );
                if snap.consumed_nonces.contains(&nonce_key) {
                    Self::enqueue_audit(
                        &mut snap,
                        "replay_denied",
                        "POST",
                        &req.target_host,
                        &req.target_path,
                        "DENIED",
                        0,
                        format!("op_id={} replayed durable nonce={}", req.op_id, approval.nonce),
                    );
                    let _ = self.commit_and_flush_audit_locked(&mut snap);
                    return Err(DispatchBlock::ReplayedNonce { nonce_key });
                }
                if cap
                    .approvers
                    .iter()
                    .any(|allowed| approver_matches(allowed, &approval.approver))
                    && valid_signers.insert(approval.approver.clone())
                {
                    batch_nonce_keys.push(nonce_key);
                }
            }
            if (valid_signers.len() as u32) < cap.quorum {
                return Err(DispatchBlock::HeldForApproval {
                    capability: req.capability.clone(),
                    needed_quorum: cap.quorum,
                });
            }
        }

        // 5. Atomic per-(tenant, day_bucket) budget ceiling reservation check
        if cap.max_call_micro_usd > 0 && req.reserve_micro_usd > cap.max_call_micro_usd {
            Self::enqueue_audit(
                &mut snap,
                "budget_denied",
                "POST",
                &req.target_host,
                &req.target_path,
                "DENIED",
                0,
                format!(
                    "op_id={} reserve {} exceeds per-call cap {}",
                    req.op_id, req.reserve_micro_usd, cap.max_call_micro_usd
                ),
            );
            let _ = self.commit_and_flush_audit_locked(&mut snap);
            return Err(DispatchBlock::BudgetExceeded {
                tenant_id: req.authenticated_tenant.clone(),
                day_bucket: req.day_bucket.clone(),
                consumed_micro_usd: 0,
                requested_micro_usd: req.reserve_micro_usd,
                ceiling_micro_usd: cap.max_call_micro_usd,
            });
        }
        let ceiling = self.manifest.max_budget_micro_usd;
        let consumed = Self::tenant_day_consumed(&snap, &req.authenticated_tenant, &req.day_bucket);
        if ceiling > 0 && consumed.saturating_add(req.reserve_micro_usd) > ceiling {
            Self::enqueue_audit(
                &mut snap,
                "budget_denied",
                "POST",
                &req.target_host,
                &req.target_path,
                "DENIED",
                0,
                format!(
                    "op_id={} tenant={} day={} consumed={} + requested={} > ceiling={}",
                    req.op_id,
                    req.authenticated_tenant,
                    req.day_bucket,
                    consumed,
                    req.reserve_micro_usd,
                    ceiling
                ),
            );
            let _ = self.commit_and_flush_audit_locked(&mut snap);
            return Err(DispatchBlock::BudgetExceeded {
                tenant_id: req.authenticated_tenant.clone(),
                day_bucket: req.day_bucket.clone(),
                consumed_micro_usd: consumed,
                requested_micro_usd: req.reserve_micro_usd,
                ceiling_micro_usd: ceiling,
            });
        }

        // 6. Single transactional commit of state + attempt lease + nonces + pre-dispatch audit!
        let attempt_seq = snap.next_attempt_seq.max(1);
        snap.next_attempt_seq = attempt_seq + 1;
        let owner_pid = std::process::id();
        let attempt_id = format!("att-{owner_pid}-{attempt_seq}");
        let lease_expires_at = req.now_unix_ms.saturating_add(self.lease_ms);

        for k in batch_nonce_keys {
            snap.consumed_nonces.insert(k);
        }
        let rec = OperationRecord {
            op_id: req.op_id.clone(),
            attempt_id: attempt_id.clone(),
            owner_pid,
            lease_expires_at_unix_ms: lease_expires_at,
            tenant_id: req.authenticated_tenant.clone(),
            day_bucket: req.day_bucket.clone(),
            capability: req.capability.clone(),
            payload_sha256: req.payload_sha256.clone(),
            policy_digest: self.policy_digest.clone(),
            reserved_micro_usd: req.reserve_micro_usd,
            settled_micro_usd: 0,
            provider_contract: req.provider_contract,
            state: ExecutionState::Dispatching,
            created_at_unix_ms: req.now_unix_ms,
            updated_at_unix_ms: req.now_unix_ms,
            provider_ref: None,
            note: None,
        };
        snap.operations.insert(req.op_id.clone(), rec);
        Self::enqueue_audit(
            &mut snap,
            "transfer_reserved",
            "POST",
            &req.target_host,
            &req.target_path,
            "RESERVED",
            0, // Reservations record 0 in metered total so receipt never double-counts settlement!
            format!(
                "op_id={} attempt={} pid={} tenant={} day={} reserved_micro_usd={} policy={}",
                req.op_id,
                attempt_id,
                owner_pid,
                req.authenticated_tenant,
                req.day_bucket,
                req.reserve_micro_usd,
                self.policy_digest
            ),
        );
        Self::enqueue_audit(
            &mut snap,
            "transfer_dispatching",
            "POST",
            &req.target_host,
            &req.target_path,
            "DISPATCHING",
            0,
            format!(
                "op_id={} attempt={} tenant={} contract={:?} lease_until={}",
                req.op_id, attempt_id, req.authenticated_tenant, req.provider_contract, lease_expires_at
            ),
        );
        self.commit_and_flush_audit_locked(&mut snap)
            .map_err(DispatchBlock::IoError)?;

        let remaining = ceiling.saturating_sub(consumed.saturating_add(req.reserve_micro_usd));
        Ok(DispatchPermit {
            op_id: req.op_id.clone(),
            attempt_id,
            tenant_id: req.authenticated_tenant.clone(),
            day_bucket: req.day_bucket.clone(),
            reserved_micro_usd: req.reserve_micro_usd,
            remaining_after_reserve_micro_usd: remaining,
        })
    }

    /// Phase 3: Durably settles a `Dispatching` operation, verifying tenant + `attempt_id` ownership.
    pub fn settle(
        &self,
        permit: &DispatchPermit,
        actual_micro_usd: u64,
        provider_ref: Option<String>,
        now_unix_ms: u64,
        target_host: &str,
        target_path: &str,
    ) -> Result<OperationRecord, String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load_snapshot()?;
        let op = snap
            .operations
            .get_mut(&permit.op_id)
            .ok_or_else(|| format!("unknown op_id `{}` during settle", permit.op_id))?;
        if op.tenant_id != permit.tenant_id {
            return Err(format!(
                "TENANT MISMATCH DURING SETTLE: permit tenant `{}` != op owner `{}`",
                permit.tenant_id, op.tenant_id
            ));
        }
        if op.attempt_id != permit.attempt_id {
            return Err(format!(
                "ATTEMPT MISMATCH DURING SETTLE: permit `{}` != active `{}`",
                permit.attempt_id, op.attempt_id
            ));
        }
        if op.state != ExecutionState::Dispatching {
            return Err(format!(
                "INVALID STATE TRANSITION: cannot settle `{}` from state `{:?}`",
                permit.op_id, op.state
            ));
        }
        let overrun = actual_micro_usd > op.reserved_micro_usd;
        op.state = ExecutionState::Settled;
        op.settled_micro_usd = actual_micro_usd;
        op.provider_ref = provider_ref;
        op.updated_at_unix_ms = now_unix_ms;
        if overrun {
            op.note = Some(format!(
                "metered overrun: settled {} > reserved {}",
                actual_micro_usd, op.reserved_micro_usd
            ));
        }
        let cloned = op.clone();
        let event = if overrun {
            "transfer_settled_overrun"
        } else {
            "transfer_settled"
        };
        Self::enqueue_audit(
            &mut snap,
            event,
            "POST",
            target_host,
            target_path,
            "200",
            actual_micro_usd,
            format!(
                "op_id={} attempt={} tenant={} reserved={} settled={}",
                cloned.op_id, cloned.attempt_id, cloned.tenant_id, cloned.reserved_micro_usd, actual_micro_usd
            ),
        );
        self.commit_and_flush_audit_locked(&mut snap)?;
        Ok(cloned)
    }

    /// Cleanly aborts an operation strictly BEFORE any bytes left the socket.
    pub fn abort_before_send(
        &self,
        permit: &DispatchPermit,
        reason: &str,
        now_unix_ms: u64,
        target_host: &str,
        target_path: &str,
    ) -> Result<OperationRecord, String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load_snapshot()?;
        let op = snap
            .operations
            .get_mut(&permit.op_id)
            .ok_or_else(|| format!("unknown op_id `{}` during abort", permit.op_id))?;
        if op.tenant_id != permit.tenant_id || op.attempt_id != permit.attempt_id {
            return Err("OWNERSHIP MISMATCH DURING ABORT".into());
        }
        if op.state != ExecutionState::Dispatching {
            return Err(format!(
                "INVALID STATE TRANSITION: cannot abort `{}` from `{:?}`",
                permit.op_id, op.state
            ));
        }
        op.state = ExecutionState::Aborted;
        op.settled_micro_usd = 0;
        op.updated_at_unix_ms = now_unix_ms;
        op.note = Some(format!("aborted before wire send: {reason}"));
        let cloned = op.clone();
        Self::enqueue_audit(
            &mut snap,
            "transfer_aborted",
            "POST",
            target_host,
            target_path,
            "ABORTED",
            0,
            format!(
                "op_id={} attempt={} tenant={} reason={reason}",
                cloned.op_id, cloned.attempt_id, cloned.tenant_id
            ),
        );
        self.commit_and_flush_audit_locked(&mut snap)?;
        Ok(cloned)
    }

    /// Transitions an in-flight `Dispatching` operation to `OutcomeUnknown` after a mid-stream error.
    pub fn mark_outcome_unknown(
        &self,
        permit: &DispatchPermit,
        reason: &str,
        now_unix_ms: u64,
        target_host: &str,
        target_path: &str,
    ) -> Result<OperationRecord, String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load_snapshot()?;
        let op = snap
            .operations
            .get_mut(&permit.op_id)
            .ok_or_else(|| format!("unknown op_id `{}` during mark_outcome_unknown", permit.op_id))?;
        if op.tenant_id != permit.tenant_id || op.attempt_id != permit.attempt_id {
            return Err("OWNERSHIP MISMATCH DURING MARK_UNKNOWN".into());
        }
        if op.state != ExecutionState::Dispatching {
            return Err(format!(
                "INVALID STATE TRANSITION: cannot mark `{}` outcome_unknown from `{:?}`",
                permit.op_id, op.state
            ));
        }
        op.state = ExecutionState::OutcomeUnknown;
        op.updated_at_unix_ms = now_unix_ms;
        op.note = Some(format!("ambiguous I/O outcome: {reason}"));
        let cloned = op.clone();
        Self::enqueue_audit(
            &mut snap,
            "transfer_outcome_unknown",
            "POST",
            target_host,
            target_path,
            "UNKNOWN",
            0,
            format!(
                "op_id={} attempt={} tenant={} held_micro_usd={} reason={reason}",
                cloned.op_id, cloned.attempt_id, cloned.tenant_id, cloned.reserved_micro_usd
            ),
        );
        self.commit_and_flush_audit_locked(&mut snap)?;
        Ok(cloned)
    }

    /// Atomically extends an in-flight worker's dispatch lease so long-running legitimate
    /// upstream calls (>30s) remain protected from concurrent `recover_in_flight`.
    pub fn renew_dispatch_lease(
        &self,
        permit: &DispatchPermit,
        now_unix_ms: u64,
        lease_duration_ms: u64,
    ) -> Result<u64, String> {
        if lease_duration_ms == 0 {
            return Err("renew_dispatch_lease requires lease_duration_ms > 0".into());
        }
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load_snapshot()?;
        let op = snap
            .operations
            .get_mut(&permit.op_id)
            .ok_or_else(|| format!("unknown op_id `{}` during renew_dispatch_lease", permit.op_id))?;
        if op.tenant_id != permit.tenant_id {
            return Err(format!(
                "TENANT MISMATCH DURING LEASE RENEWAL: permit `{}` != owner `{}`",
                permit.tenant_id, op.tenant_id
            ));
        }
        if op.attempt_id != permit.attempt_id {
            return Err(format!(
                "ATTEMPT MISMATCH DURING LEASE RENEWAL: permit `{}` != active `{}`",
                permit.attempt_id, op.attempt_id
            ));
        }
        if op.state != ExecutionState::Dispatching {
            return Err(format!(
                "INVALID STATE TRANSITION: cannot renew lease on `{}` in state `{:?}`",
                permit.op_id, op.state
            ));
        }
        let new_expiry = now_unix_ms.saturating_add(lease_duration_ms);
        op.lease_expires_at_unix_ms = new_expiry;
        op.owner_pid = std::process::id();
        op.updated_at_unix_ms = now_unix_ms;
        self.save_snapshot_atomic(&snap)?;
        Ok(new_expiry)
    }

    /// Explicit, audited, attempt-bound resolution lifecycle for an `OutcomeUnknown` operation
    /// (operator adjudication or delayed provider reconciliation) so reservations are never
    /// permanently stranded AND stale adjudications for earlier attempts cannot clobber a newer attempt.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_outcome_unknown(
        &self,
        op_id: &str,
        expected_attempt_id: &str,
        committed: bool,
        settled_micro_usd: u64,
        resolver: &str,
        note: &str,
        now_unix_ms: u64,
        target_host: &str,
        target_path: &str,
    ) -> Result<OperationRecord, String> {
        if resolver.trim().is_empty() {
            return Err("resolve_outcome_unknown requires non-empty resolver identity".into());
        }
        if expected_attempt_id.trim().is_empty() {
            return Err("resolve_outcome_unknown requires non-empty expected_attempt_id".into());
        }
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load_snapshot()?;
        let op = snap
            .operations
            .get_mut(op_id)
            .ok_or_else(|| format!("unknown op_id `{op_id}` during resolve_outcome_unknown"))?;
        if op.state != ExecutionState::OutcomeUnknown {
            return Err(format!(
                "INVALID STATE TRANSITION: cannot resolve `{op_id}` from `{:?}` (expected OutcomeUnknown)",
                op.state
            ));
        }
        if op.attempt_id != expected_attempt_id {
            return Err(format!(
                "ATTEMPT MISMATCH DURING RESOLVE: expected `{expected_attempt_id}`, active `{}`",
                op.attempt_id
            ));
        }
        if committed {
            op.state = ExecutionState::ReconciledCommitted;
            op.settled_micro_usd = settled_micro_usd;
        } else {
            op.state = ExecutionState::ReconciledNotCommitted;
            op.settled_micro_usd = 0;
        }
        op.updated_at_unix_ms = now_unix_ms;
        op.note = Some(format!("resolved by {resolver} (attempt={expected_attempt_id}): {note}"));
        let cloned = op.clone();
        let (event, status, metered) = if committed {
            ("transfer_resolved_committed", "RESOLVED_COMMITTED", settled_micro_usd)
        } else {
            ("transfer_resolved_not_committed", "RESOLVED_NOT_COMMITTED", 0)
        };
        Self::enqueue_audit(
            &mut snap,
            event,
            "RESOLVE",
            target_host,
            target_path,
            status,
            metered,
            format!(
                "op_id={} attempt={} tenant={} resolver={resolver} note={note}",
                cloned.op_id, cloned.attempt_id, cloned.tenant_id
            ),
        );
        self.commit_and_flush_audit_locked(&mut snap)?;
        Ok(cloned)
    }

    /// Phase 4: Ownership-aware post-crash recovery for stale/dead `Dispatching` operations.
    /// - NEVER touches a `Dispatching` op whose worker PID is alive AND lease is unexpired!
    /// - Runs external `lookup_fn` strictly OUTSIDE `flock(LOCK_EX)`.
    /// - Re-acquires lock and CAS-verifies BOTH `state == Dispatching` AND `attempt_id` match!
    pub fn recover_in_flight<F>(
        &self,
        now_unix_ms: u64,
        target_host: &str,
        target_path: &str,
        mut lookup_fn: F,
    ) -> Result<Vec<OperationRecord>, String>
    where
        F: FnMut(&OperationRecord) -> ProviderLookup,
    {
        // Step 1: Snapshot ONLY stale (lease expired OR dead owner PID) Dispatching ops.
        let recoverable: Vec<OperationRecord> = {
            let _guard = FileLockGuard::acquire(&self.lock_path)?;
            let mut snap = self.load_snapshot()?;
            if !snap.pending_audit.is_empty() {
                self.flush_pending_audit_locked(&mut snap)?;
            }
            snap.operations
                .values()
                .filter(|op| {
                    op.state == ExecutionState::Dispatching
                        && (now_unix_ms >= op.lease_expires_at_unix_ms || is_pid_dead(op.owner_pid))
                })
                .cloned()
                .collect()
        };

        // Step 2: Network lookups strictly OUTSIDE `flock(LOCK_EX)`.
        enum RecoveryDecision {
            NonIdempotentUnknown,
            Lookup(ProviderLookup),
        }
        let mut decisions: Vec<(String, String, RecoveryDecision)> =
            Vec::with_capacity(recoverable.len());
        for op in &recoverable {
            let decision = match op.provider_contract {
                ProviderContract::AtMostOnceNoRetry => RecoveryDecision::NonIdempotentUnknown,
                ProviderContract::IdempotentReconcilable => {
                    RecoveryDecision::Lookup(lookup_fn(op))
                }
            };
            decisions.push((op.op_id.clone(), op.attempt_id.clone(), decision));
        }

        // Step 3: Re-acquire lock and CAS-verify `(state == Dispatching && attempt_id == expected)`.
        let mut recovered = Vec::new();
        for (op_id, expected_attempt, decision) in decisions {
            let _guard = FileLockGuard::acquire(&self.lock_path)?;
            let mut snap = self.load_snapshot()?;
            let Some(op) = snap.operations.get_mut(&op_id) else {
                continue;
            };
            if op.state != ExecutionState::Dispatching || op.attempt_id != expected_attempt {
                continue; // Settled or superseded concurrently
            }
            // Revalidate live-worker lease eligibility under lock: if the worker renewed its
            // lease while provider lookup ran outside flock, NEVER clobber the active attempt!
            if op.owner_pid != 0
                && !is_pid_dead(op.owner_pid)
                && now_unix_ms < op.lease_expires_at_unix_ms
            {
                continue;
            }
            match decision {
                RecoveryDecision::NonIdempotentUnknown => {
                    op.state = ExecutionState::OutcomeUnknown;
                    op.updated_at_unix_ms = now_unix_ms;
                    op.note = Some(
                        "recovered after crash on non-idempotent provider; outcome unknown, reserve held"
                            .into(),
                    );
                    let cloned = op.clone();
                    Self::enqueue_audit(
                        &mut snap,
                        "transfer_outcome_unknown",
                        "RECOVER",
                        target_host,
                        target_path,
                        "UNKNOWN",
                        0,
                        format!(
                            "op_id={} attempt={} tenant={} held_micro_usd={} non-idempotent crash halted retry",
                            cloned.op_id, cloned.attempt_id, cloned.tenant_id, cloned.reserved_micro_usd
                        ),
                    );
                    self.commit_and_flush_audit_locked(&mut snap)?;
                    recovered.push(cloned);
                }
                RecoveryDecision::Lookup(ProviderLookup::Committed {
                    settled_micro_usd,
                    provider_ref,
                }) => {
                    op.state = ExecutionState::ReconciledCommitted;
                    op.settled_micro_usd = settled_micro_usd;
                    op.provider_ref = provider_ref;
                    op.updated_at_unix_ms = now_unix_ms;
                    op.note = Some("reconciled committed with idempotent provider".into());
                    let cloned = op.clone();
                    Self::enqueue_audit(
                        &mut snap,
                        "transfer_reconciled_committed",
                        "GET",
                        target_host,
                        target_path,
                        "RECONCILED_COMMITTED",
                        settled_micro_usd,
                        format!(
                            "op_id={} attempt={} tenant={} provider confirmed commit; zero duplicate dispatch",
                            cloned.op_id, cloned.attempt_id, cloned.tenant_id
                        ),
                    );
                    self.commit_and_flush_audit_locked(&mut snap)?;
                    recovered.push(cloned);
                }
                RecoveryDecision::Lookup(ProviderLookup::NotFound { definitive_final: true }) => {
                    op.state = ExecutionState::ReconciledNotCommitted;
                    op.settled_micro_usd = 0;
                    op.updated_at_unix_ms = now_unix_ms;
                    op.note = Some("provider confirmed definitive non-commit; reserve released".into());
                    let cloned = op.clone();
                    Self::enqueue_audit(
                        &mut snap,
                        "transfer_reconciled_not_committed",
                        "GET",
                        target_host,
                        target_path,
                        "RECONCILED_NOT_COMMITTED",
                        0,
                        format!(
                            "op_id={} attempt={} tenant={} reserve released (definitive final)",
                            cloned.op_id, cloned.attempt_id, cloned.tenant_id
                        ),
                    );
                    self.commit_and_flush_audit_locked(&mut snap)?;
                    recovered.push(cloned);
                }
                RecoveryDecision::Lookup(ProviderLookup::NotFound { definitive_final: false }) => {
                    // Non-final NotFound cannot prove a slow in-flight POST won't still commit!
                    op.state = ExecutionState::OutcomeUnknown;
                    op.updated_at_unix_ms = now_unix_ms;
                    op.note = Some(
                        "provider returned non-final NotFound; holding reserve in OutcomeUnknown until adjudicated"
                            .into(),
                    );
                    let cloned = op.clone();
                    Self::enqueue_audit(
                        &mut snap,
                        "transfer_outcome_unknown",
                        "GET",
                        target_host,
                        target_path,
                        "UNKNOWN",
                        0,
                        format!(
                            "op_id={} attempt={} tenant={} held_micro_usd={} non-final NotFound held conservatively",
                            cloned.op_id, cloned.attempt_id, cloned.tenant_id, cloned.reserved_micro_usd
                        ),
                    );
                    self.commit_and_flush_audit_locked(&mut snap)?;
                    recovered.push(cloned);
                }
                RecoveryDecision::Lookup(ProviderLookup::Indeterminate(reason)) => {
                    op.state = ExecutionState::OutcomeUnknown;
                    op.updated_at_unix_ms = now_unix_ms;
                    op.note = Some(format!("reconciliation indeterminate: {reason}"));
                    let cloned = op.clone();
                    Self::enqueue_audit(
                        &mut snap,
                        "transfer_outcome_unknown",
                        "GET",
                        target_host,
                        target_path,
                        "UNKNOWN",
                        0,
                        format!(
                            "op_id={} attempt={} tenant={} held_micro_usd={} reason={reason}",
                            cloned.op_id, cloned.attempt_id, cloned.tenant_id, cloned.reserved_micro_usd
                        ),
                    );
                    self.commit_and_flush_audit_locked(&mut snap)?;
                    recovered.push(cloned);
                }
            }
        }
        Ok(recovered)
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Durable Proxy Spend Ledger (PID-Free, Day-Partitioned, `flock` + `fsync`)
// ═══════════════════════════════════════════════════════════════════════════════

/// Returns a stable, PID-free spend ledger path inside the audit directory:
/// `<audit_dir>/<safe_workflow>.spend.json`, so ordinary proxy restarts open the exact same ledger!
pub fn stable_spend_ledger_path(audit_path: &Path, workflow: &str) -> PathBuf {
    let safe_wf: String = workflow
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dir = audit_path.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!("{safe_wf}.spend.json"))
}

/// Returns current UTC day bucket (`YYYY-MM-DD`) without external date crates.
pub fn utc_day_bucket_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    // Civil date from Unix day count (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Conservative per-1k-token pricing in micro-USD for best-effort usage reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePricing {
    pub input_micro_usd_per_1k: u64,
    pub output_micro_usd_per_1k: u64,
}

impl RoutePricing {
    pub fn for_route(route_name: &str) -> Self {
        match route_name {
            "anthropic" => Self {
                input_micro_usd_per_1k: 3_000,
                output_micro_usd_per_1k: 15_000,
            },
            "openai" => Self {
                input_micro_usd_per_1k: 2_500,
                output_micro_usd_per_1k: 10_000,
            },
            "gemini" => Self {
                input_micro_usd_per_1k: 1_250,
                output_micro_usd_per_1k: 5_000,
            },
            _ => Self {
                input_micro_usd_per_1k: 5_000,
                output_micro_usd_per_1k: 15_000,
            },
        }
    }

    pub fn cost_micro_usd(&self, input_tokens: u64, output_tokens: u64) -> u64 {
        let in_cost = input_tokens
            .saturating_mul(self.input_micro_usd_per_1k)
            .div_ceil(1_000);
        let out_cost = output_tokens
            .saturating_mul(self.output_micro_usd_per_1k)
            .div_ceil(1_000);
        in_cost.saturating_add(out_cost)
    }
}

/// Extracts actual LLM token spend from Anthropic, OpenAI, or Gemini JSON response bodies.
pub fn extract_llm_usage_micro_usd(route_name: &str, body: &[u8]) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let pricing = RoutePricing::for_route(route_name);
    if let Some(u) = v.get("usage") {
        if let (Some(inp), Some(out)) = (
            u.get("input_tokens").and_then(|x| x.as_u64()),
            u.get("output_tokens").and_then(|x| x.as_u64()),
        ) {
            return Some(pricing.cost_micro_usd(inp, out));
        }
        if let (Some(inp), Some(out)) = (
            u.get("prompt_tokens").and_then(|x| x.as_u64()),
            u.get("completion_tokens").and_then(|x| x.as_u64()),
        ) {
            return Some(pricing.cost_micro_usd(inp, out));
        }
    }
    if let Some(u) = v.get("usageMetadata") {
        let inp = u.get("promptTokenCount").and_then(|x| x.as_u64())?;
        let out = u
            .get("candidatesTokenCount")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        return Some(pricing.cost_micro_usd(inp, out));
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProxyCallRecord {
    call_id: String,
    #[serde(default)]
    day_bucket: String,
    route: String,
    reserved_micro_usd: u64,
    settled_micro_usd: u64,
    state: ExecutionState,
}

impl ProxyCallRecord {
    fn effective_micro_usd(&self) -> u64 {
        match self.state {
            ExecutionState::Reserved
            | ExecutionState::Dispatching
            | ExecutionState::OutcomeUnknown => self.reserved_micro_usd,
            ExecutionState::Settled | ExecutionState::ReconciledCommitted => self.settled_micro_usd,
            ExecutionState::ReconciledNotCommitted | ExecutionState::Aborted => 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingProxyAudit {
    audit_id: u64,
    #[serde(default)]
    target_audit_path: String,
    event: String,
    method: String,
    host: String,
    path: String,
    status: String,
    metered_micro_usd: u64,
    secret_handle: Option<String>,
    detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ProxySpendSnapshot {
    schema_version: u32,
    calls: BTreeMap<String, ProxyCallRecord>,
    #[serde(default)]
    next_audit_seq: u64,
    #[serde(default)]
    pending_audit: Vec<PendingProxyAudit>,
}

/// Crash-safe, `flock`-locked, day-partitioned durable spend ledger for `EgressProxyHandle`.
pub struct ProxySpendLedger {
    ledger_path: PathBuf,
    lock_path: PathBuf,
    ceiling_micro_usd: u64,
}

impl ProxySpendLedger {
    pub fn open(ledger_path: PathBuf, ceiling_micro_usd: u64) -> Self {
        let lock_path = ledger_path.with_extension("spend.lock");
        Self {
            ledger_path,
            lock_path,
            ceiling_micro_usd,
        }
    }

    pub fn path(&self) -> &Path {
        &self.ledger_path
    }

    fn load(&self) -> Result<ProxySpendSnapshot, String> {
        if !self.ledger_path.exists() {
            return Ok(ProxySpendSnapshot {
                schema_version: LEDGER_SCHEMA_VERSION,
                calls: BTreeMap::new(),
                next_audit_seq: 0,
                pending_audit: Vec::new(),
            });
        }
        let raw = fs::read_to_string(&self.ledger_path).map_err(|e| e.to_string())?;
        if raw.trim().is_empty() {
            return Ok(ProxySpendSnapshot {
                schema_version: LEDGER_SCHEMA_VERSION,
                calls: BTreeMap::new(),
                next_audit_seq: 0,
                pending_audit: Vec::new(),
            });
        }
        let mut snap: ProxySpendSnapshot =
            serde_json::from_str(&raw).map_err(|e| format!("corrupt proxy spend ledger: {e}"))?;
        match snap.schema_version {
            LEDGER_SCHEMA_VERSION => Ok(snap),
            1 => {
                snap.schema_version = LEDGER_SCHEMA_VERSION;
                let fallback_day = utc_day_bucket_now();
                for call in snap.calls.values_mut() {
                    if call.day_bucket.is_empty() {
                        call.day_bucket = fallback_day.clone();
                    }
                }
                Ok(snap)
            }
            other => Err(format!(
                "unsupported proxy spend ledger schema_version {other} (expected 1 or {LEDGER_SCHEMA_VERSION})"
            )),
        }
    }

    fn save_atomic(&self, snap: &ProxySpendSnapshot) -> Result<(), String> {
        if let Some(parent) = self.ledger_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let bytes = serde_json::to_vec_pretty(snap).map_err(|e| e.to_string())?;
        let pid = std::process::id();
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self.ledger_path.with_extension(format!("spend.tmp.{pid}.{seq}"));
        let res = (|| -> Result<(), String> {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| e.to_string())?;
            f.write_all(&bytes).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            Ok(())
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, &self.ledger_path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        if let Some(parent) = self.ledger_path.parent() {
            let dir = File::open(parent).map_err(|e| format!("open spend dir: {e}"))?;
            dir.sync_all().map_err(|e| format!("fsync spend dir: {e}"))?;
        }
        Ok(())
    }

    fn day_consumed(snap: &ProxySpendSnapshot, day_bucket: &str) -> u64 {
        snap.calls
            .values()
            .filter(|c| c.day_bucket == day_bucket)
            .fold(0u64, |acc, c| acc.saturating_add(c.effective_micro_usd()))
    }

    /// Reads total durable consumed micro-USD for today's UTC day bucket.
    pub fn consumed_micro_usd(&self) -> Result<u64, String> {
        self.consumed_micro_usd_for_day(&utc_day_bucket_now())
    }

    pub fn consumed_micro_usd_for_day(&self, day_bucket: &str) -> Result<u64, String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let snap = self.load()?;
        Ok(Self::day_consumed(&snap, day_bucket))
    }

    /// Atomically reserves `reserve_micro_usd` on disk for today's UTC day bucket BEFORE wire I/O.
    pub fn reserve(&self, call_id: &str, route: &str, reserve_micro_usd: u64) -> Result<u64, String> {
        self.reserve_for_day(call_id, route, &utc_day_bucket_now(), reserve_micro_usd)
    }

    pub fn reserve_for_day(
        &self,
        call_id: &str,
        route: &str,
        day_bucket: &str,
        reserve_micro_usd: u64,
    ) -> Result<u64, String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load()?;
        let consumed = Self::day_consumed(&snap, day_bucket);
        if self.ceiling_micro_usd > 0
            && reserve_micro_usd > 0
            && consumed.saturating_add(reserve_micro_usd) > self.ceiling_micro_usd
        {
            return Err(format!(
                "durable daily spend ({day_bucket}) {} + reserve {} would exceed max_budget_micro_usd={}",
                consumed, reserve_micro_usd, self.ceiling_micro_usd
            ));
        }
        snap.calls.insert(
            call_id.to_string(),
            ProxyCallRecord {
                call_id: call_id.to_string(),
                day_bucket: day_bucket.to_string(),
                route: route.to_string(),
                reserved_micro_usd: reserve_micro_usd,
                settled_micro_usd: 0,
                state: ExecutionState::Dispatching,
            },
        );
        self.save_atomic(&snap)?;
        Ok(consumed.saturating_add(reserve_micro_usd))
    }

    pub fn abort_before_send(&self, call_id: &str) -> Result<(), String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load()?;
        if let Some(rec) = snap.calls.get_mut(call_id)
            && rec.state == ExecutionState::Dispatching
        {
            rec.state = ExecutionState::Aborted;
            rec.settled_micro_usd = 0;
            self.save_atomic(&snap)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_proxy_audit(
        snap: &mut ProxySpendSnapshot,
        target_audit_path: &Path,
        event: &str,
        method: &str,
        host: &str,
        path: &str,
        status: &str,
        metered_micro_usd: u64,
        secret_handle: Option<&str>,
        detail: String,
    ) {
        snap.next_audit_seq = snap.next_audit_seq.saturating_add(1);
        snap.pending_audit.push(PendingProxyAudit {
            audit_id: snap.next_audit_seq,
            target_audit_path: target_audit_path.to_string_lossy().into_owned(),
            event: event.to_string(),
            method: method.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            status: status.to_string(),
            metered_micro_usd,
            secret_handle: secret_handle.map(|s| s.to_string()),
            detail,
        });
    }

    fn drain_pending_audit_locked(
        &self,
        snap: &mut ProxySpendSnapshot,
        audit_ledger: &AuditLedger,
    ) -> Result<(), String> {
        if snap.pending_audit.is_empty() {
            return Ok(());
        }
        let current_raw = fs::read_to_string(audit_ledger.path()).unwrap_or_default();
        let mut drained = 0usize;
        for pending in &snap.pending_audit {
            let marker = format!("proxy_audit_id={}", pending.audit_id);
            // Check BOTH the originating PID-stamped audit file (if distinct and present) AND the
            // active session's audit file so a crash after append and before outbox clear NEVER
            // duplicates a settlement receipt across PID-stamped restarts!
            let already_in_origin = !pending.target_audit_path.is_empty()
                && Path::new(&pending.target_audit_path) != audit_ledger.path()
                && fs::read_to_string(&pending.target_audit_path)
                    .map(|raw| raw.contains(&marker))
                    .unwrap_or(false);
            if !already_in_origin && !current_raw.contains(&marker) {
                let full_detail = format!("{marker} {}", pending.detail);
                audit_ledger.record(
                    &pending.event,
                    &pending.method,
                    &pending.host,
                    &pending.path,
                    &pending.status,
                    pending.metered_micro_usd,
                    pending.secret_handle.as_deref(),
                    &full_detail,
                )?;
            }
            drained += 1;
        }
        if drained > 0 {
            snap.pending_audit.drain(0..drained);
            self.save_atomic(snap)?;
        }
        Ok(())
    }

    /// Idempotently drains any committed proxy spend audit events left in the transactional
    /// outbox by a prior crash. Safe to call on startup and repeatedly.
    pub fn drain_pending_audit(&self, audit_ledger: &AuditLedger) -> Result<(), String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load()?;
        self.drain_pending_audit_locked(&mut snap, audit_ledger)
    }

    pub fn mark_outcome_unknown(&self, call_id: &str) -> Result<(), String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load()?;
        if let Some(rec) = snap.calls.get_mut(call_id)
            && rec.state == ExecutionState::Dispatching
        {
            rec.state = ExecutionState::OutcomeUnknown;
            self.save_atomic(&snap)?;
        }
        Ok(())
    }

    /// Atomically transitions a proxy call to `OutcomeUnknown` AND commits its audit outbox
    /// record (`metered_micro_usd = 0`; held reserve stays in `detail`), then drains to `audit_ledger`.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_outcome_unknown_with_audit(
        &self,
        call_id: &str,
        audit_ledger: &AuditLedger,
        method: &str,
        host: &str,
        path: &str,
        secret_handle: Option<&str>,
        detail: String,
    ) -> Result<(), String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load()?;
        if let Some(rec) = snap.calls.get_mut(call_id)
            && rec.state == ExecutionState::Dispatching
        {
            rec.state = ExecutionState::OutcomeUnknown;
        }
        Self::enqueue_proxy_audit(
            &mut snap,
            audit_ledger.path(),
            "llm_outcome_unknown",
            method,
            host,
            path,
            "UNKNOWN",
            0, // Held/unresolved reserve is NEVER counted as settled metered spend!
            secret_handle,
            detail,
        );
        self.save_atomic(&snap)?;
        self.drain_pending_audit_locked(&mut snap, audit_ledger)
    }

    pub fn settle(&self, call_id: &str, actual_micro_usd: u64) -> Result<(u64, bool), String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load()?;
        let Some(rec) = snap.calls.get_mut(call_id) else {
            return Err(format!("unknown proxy call_id `{call_id}`"));
        };
        if rec.state != ExecutionState::Dispatching {
            return Err(format!(
                "cannot settle proxy call `{call_id}` from state `{:?}`",
                rec.state
            ));
        }
        let overrun = actual_micro_usd > rec.reserved_micro_usd;
        rec.state = ExecutionState::Settled;
        rec.settled_micro_usd = actual_micro_usd;
        self.save_atomic(&snap)?;
        Ok((actual_micro_usd, overrun))
    }

    /// Atomically settles a proxy call AND commits its metered audit record in the same
    /// transactional outbox snapshot, then drains idempotently to `audit_ledger`.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_with_audit(
        &self,
        call_id: &str,
        actual_micro_usd: u64,
        parsed_actual: bool,
        audit_ledger: &AuditLedger,
        method: &str,
        host: &str,
        path: &str,
        status: &str,
        secret_handle: Option<&str>,
        detail: String,
    ) -> Result<(u64, bool), String> {
        let _guard = FileLockGuard::acquire(&self.lock_path)?;
        let mut snap = self.load()?;
        let Some(rec) = snap.calls.get_mut(call_id) else {
            return Err(format!("unknown proxy call_id `{call_id}`"));
        };
        if rec.state != ExecutionState::Dispatching {
            return Err(format!(
                "cannot settle proxy call `{call_id}` from state `{:?}`",
                rec.state
            ));
        }
        let overrun = actual_micro_usd > rec.reserved_micro_usd;
        rec.state = ExecutionState::Settled;
        rec.settled_micro_usd = actual_micro_usd;
        let event_name = if overrun {
            "llm_call_overrun"
        } else if parsed_actual {
            "llm_call"
        } else {
            "llm_call_estimated"
        };
        Self::enqueue_proxy_audit(
            &mut snap,
            audit_ledger.path(),
            event_name,
            method,
            host,
            path,
            status,
            actual_micro_usd,
            secret_handle,
            detail,
        );
        self.save_atomic(&snap)?;
        self.drain_pending_audit_locked(&mut snap, audit_ledger)?;
        Ok((actual_micro_usd, overrun))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{canonical_payload_sha256, verify_audit_chain, OperatorKeypair};

    fn tmp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let d = std::env::temp_dir().join(format!("airlock-ledger-unit-{name}-{nanos}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn test_gate(dir: &Path) -> (DurableGate, OperatorKeypair, OperatorKeypair) {
        let alice = OperatorKeypair::generate("alice").unwrap();
        let bob = OperatorKeypair::generate("bob").unwrap();
        let toml_src = format!(
            "version = 1\n\
             workflow = \"unit-ledger\"\n\
             max_budget_micro_usd = 500000000\n\
             operator_pubkeys = [\"{}\", \"{}\"]\n\
             [capabilities.transfer]\n\
             egress_label = \"public\"\n\
             irreversible = true\n\
             approvers = [\"alice\", \"bob\"]\n\
             quorum = 1\n\
             max_call_micro_usd = 500000000\n",
            alice.pubkey().to_encoded(),
            bob.pubkey().to_encoded()
        );
        let manifest = TrustManifest::from_toml(&toml_src).unwrap();
        let lock_src = manifest.to_lockfile(&alice);
        let gate = DurableGate::open_fail_closed(
            &toml_src,
            &lock_src,
            &[],
            dir.join("ledger.json"),
            dir.join("audit.jsonl"),
        )
        .unwrap();
        (gate, alice, bob)
    }

    #[test]
    fn length_prefixed_v2_approval_blocks_delimiter_injection() {
        let key = OperatorKeypair::generate("a|b").unwrap();
        let sig = SignedApproval::sign_bound(
            &key,
            Some("a|b"),
            "c",
            "op-1",
            "transfer",
            "sha256:abc",
            "sha256:pol",
            9999,
            "n1",
        );
        let mut forged = sig.clone();
        forged.approver = "a".into();
        forged.tenant_id = Some("b|c".into());
        assert!(forged
            .verify_bound("b|c", "op-1", "transfer", "sha256:abc", "sha256:pol", 100, &[key.pubkey()])
            .is_err());
    }

    #[test]
    fn settle_enforces_state_machine_and_abort_releases_budget_while_burning_nonce() {
        let dir = tmp_dir("settle_abort");
        let (gate, alice, _) = test_gate(&dir);
        let sha = canonical_payload_sha256(&serde_json::json!({"x": 1}));
        let ap1 = SignedApproval::sign_bound(
            &alice,
            Some("alice"),
            "alice",
            "op-1",
            "transfer",
            &sha,
            gate.policy_digest(),
            2000,
            "n-1",
        );
        let req1 = DurableExecutionRequest {
            authenticated_tenant: "alice".into(),
            resource_owner: "alice".into(),
            op_id: "op-1".into(),
            day_bucket: "2026-12-18".into(),
            capability: "transfer".into(),
            reserve_micro_usd: 300_000_000,
            payload_sha256: sha,
            approvals: vec![ap1],
            provider_contract: ProviderContract::IdempotentReconcilable,
            now_unix_ms: 1000,
            target_host: "bank".into(),
            target_path: "/t".into(),
        };
        let permit = gate.begin_dispatch(&req1).unwrap();
        assert_eq!(gate.consumed_micro_usd("alice", "2026-12-18").unwrap(), 300_000_000);

        let mut bad_permit = permit.clone();
        bad_permit.tenant_id = "bob".into();
        assert!(gate.settle(&bad_permit, 300_000_000, None, 1001, "bank", "/t").is_err());

        gate.abort_before_send(&permit, "tcp refused", 1002, "bank", "/t").unwrap();
        assert_eq!(gate.consumed_micro_usd("alice", "2026-12-18").unwrap(), 0);
        assert!(gate.settle(&permit, 300_000_000, None, 1003, "bank", "/t").is_err());
        assert!(matches!(
            gate.begin_dispatch(&req1),
            Err(DispatchBlock::ReplayedNonce { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_never_touches_live_worker_lease_and_resolves_outcome_unknown() {
        let dir = tmp_dir("live_lease_and_resolve");
        let (gate, alice, bob) = test_gate(&dir);
        let sha = canonical_payload_sha256(&serde_json::json!({"a": 1}));
        let ap_alice = SignedApproval::sign_bound(
            &alice,
            Some("alice"),
            "alice",
            "op-alice-live",
            "transfer",
            &sha,
            gate.policy_digest(),
            100_000,
            "n-a",
        );
        let req_alice = DurableExecutionRequest {
            authenticated_tenant: "alice".into(),
            resource_owner: "alice".into(),
            op_id: "op-alice-live".into(),
            day_bucket: "2026-12-18".into(),
            capability: "transfer".into(),
            reserve_micro_usd: 300_000_000,
            payload_sha256: sha.clone(),
            approvals: vec![ap_alice],
            provider_contract: ProviderContract::IdempotentReconcilable,
            now_unix_ms: 1000,
            target_host: "bank".into(),
            target_path: "/t".into(),
        };
        let permit = gate.begin_dispatch(&req_alice).unwrap();

        // 1. Recovery running at now=5000 (< lease_expires=31000) with LIVE PID MUST NOT touch op-alice-live!
        let touched_while_live = gate
            .recover_in_flight(5_000, "bank", "/t", |_| {
                panic!("must NOT invoke lookup for an active live-lease worker!");
            })
            .unwrap();
        assert!(touched_while_live.is_empty());
        assert!(matches!(
            gate.begin_dispatch(&req_alice),
            Err(DispatchBlock::InFlightActiveLease { .. })
        ));

        // 1b. Legitimate long-running worker renews its dispatch lease past 30s -> recovery STILL skips it at 35_000!
        let renewed_until = gate.renew_dispatch_lease(&permit, 25_000, 15_000).unwrap();
        assert_eq!(renewed_until, 40_000);
        let touched_after_renew = gate
            .recover_in_flight(35_000, "bank", "/t", |_| {
                panic!("must NOT invoke lookup while renewed lease is still unexpired!");
            })
            .unwrap();
        assert!(touched_after_renew.is_empty());

        // 1c. Concurrent renewal DURING recovery lookup: if lease looked expired at recovery start
        //     (now=41_000) but the live worker renews its lease inside lookup_fn before recovery
        //     re-acquires the lock, recovery MUST re-check lease validity and SKIP clobbering it!
        let touched_during_concurrent_renew = gate
            .recover_in_flight(41_000, "bank", "/t", |_op| {
                gate.renew_dispatch_lease(&permit, 41_000, 10_000)
                    .expect("concurrent worker lease renewal succeeds while lookup runs outside flock");
                ProviderLookup::NotFound { definitive_final: false }
            })
            .unwrap();
        assert!(
            touched_during_concurrent_renew.is_empty(),
            "recovery must NOT clobber an attempt whose lease was renewed concurrently during lookup"
        );

        // 2. Once renewed lease expires (now=55_000), recovery runs OUTSIDE flock (Bob can dispatch inside lookup_fn)
        //    and a non-final NotFound holds reserve conservatively in OutcomeUnknown!
        let ap_bob = SignedApproval::sign_bound(
            &bob,
            Some("bob"),
            "bob",
            "op-bob",
            "transfer",
            &sha,
            gate.policy_digest(),
            100_000,
            "n-b",
        );
        let req_bob = DurableExecutionRequest {
            authenticated_tenant: "bob".into(),
            resource_owner: "bob".into(),
            op_id: "op-bob".into(),
            day_bucket: "2026-12-18".into(),
            capability: "transfer".into(),
            reserve_micro_usd: 100_000_000,
            payload_sha256: sha,
            approvals: vec![ap_bob],
            provider_contract: ProviderContract::IdempotentReconcilable,
            now_unix_ms: 55_001,
            target_host: "bank".into(),
            target_path: "/t".into(),
        };
        let recovered = gate
            .recover_in_flight(55_000, "bank", "/t", |_op| {
                let bob_permit = gate.begin_dispatch(&req_bob).expect("lock must be free");
                gate.settle(&bob_permit, 100_000_000, None, 55_002, "bank", "/t").unwrap();
                ProviderLookup::NotFound { definitive_final: false }
            })
            .unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].state, ExecutionState::OutcomeUnknown);
        assert_eq!(gate.consumed_micro_usd("alice", "2026-12-18").unwrap(), 300_000_000);
        // Late settle from old permit fails cleanly
        assert!(gate.settle(&permit, 300_000_000, None, 45_005, "bank", "/t").is_err());

        // 3a. Stale adjudication with WRONG attempt_id MUST be rejected!
        let stale_err = gate
            .resolve_outcome_unknown(
                "op-alice-live",
                "stale-attempt-0",
                false,
                0,
                "ops:craig",
                "stale adjudication",
                45_009,
                "bank",
                "/t",
            )
            .unwrap_err();
        assert!(stale_err.contains("ATTEMPT MISMATCH"), "unexpected err: {stale_err}");

        // 3b. Operator resolves OutcomeUnknown with exact matching attempt_id -> ReconciledNotCommitted, releasing Alice's reserve!
        let resolved = gate
            .resolve_outcome_unknown(
                "op-alice-live",
                &permit.attempt_id,
                false,
                0,
                "ops:craig",
                "confirmed bank never received wire",
                45_010,
                "bank",
                "/t",
            )
            .unwrap();
        assert_eq!(resolved.state, ExecutionState::ReconciledNotCommitted);
        assert_eq!(gate.consumed_micro_usd("alice", "2026-12-18").unwrap(), 0);
        verify_audit_chain(&dir.join("audit.jsonl")).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_trailing_audit_line_recovers_cleanly_and_stable_spend_path_strips_pid() {
        let dir = tmp_dir("torn_audit_and_path");
        let audit_path = dir.join("mothership-ambient-12345.jsonl");
        let ledger = AuditLedger::open("mothership-ambient", audit_path.clone()).unwrap();
        ledger.record("ok_ev", "POST", "h", "/p", "200", 1000, None, "clean").unwrap();

        // Case A: SIGKILL tearing a partial JSON line at EOF
        let mut f = OpenOptions::new().append(true).open(&audit_path).unwrap();
        f.write_all(b"{\"seq\":2,\"partial_torn_line").unwrap();
        f.sync_all().unwrap();
        drop(f);
        let ledger2 = AuditLedger::open("mothership-ambient", audit_path.clone()).unwrap();
        ledger2.record("after_json_recover", "POST", "h", "/p", "200", 500, None, "ok").unwrap();
        let (count, _) = verify_audit_chain(&audit_path).unwrap();
        assert_eq!(count, 2);

        // Case B: SIGKILL tearing a partial UTF-8 multibyte character at EOF (0xE2 0x82 without final byte)
        let mut f = OpenOptions::new().append(true).open(&audit_path).unwrap();
        f.write_all(&[b'{', b'"', 0xE2, 0x82]).unwrap();
        f.sync_all().unwrap();
        drop(f);
        let ledger3 = AuditLedger::open("mothership-ambient", audit_path.clone()).unwrap();
        ledger3.record("after_utf8_recover", "POST", "h", "/p", "200", 250, None, "ok").unwrap();
        let (count, _) = verify_audit_chain(&audit_path).unwrap();
        assert_eq!(count, 3);

        // Case C: Complete valid final JSON entry missing its trailing '\n' (crash between payload and newline)
        let raw = fs::read(&audit_path).unwrap();
        assert_eq!(raw.last(), Some(&b'\n'));
        fs::write(&audit_path, &raw[..raw.len() - 1]).unwrap();
        let ledger4 = AuditLedger::open("mothership-ambient", audit_path.clone()).unwrap();
        ledger4.record("after_newline_repair", "POST", "h", "/p", "200", 100, None, "ok").unwrap();
        let (count, _) = verify_audit_chain(&audit_path).unwrap();
        assert_eq!(count, 4);
        assert_eq!(ledger4.summary().2, 1850);

        // Case D: Crash mid-outbox-drain in DurableGate recovers cleanly and idempotently on reopen
        let alice = OperatorKeypair::generate("alice").unwrap();
        let toml = format!(
            "version = 1\nworkflow = \"outbox-drain\"\nmax_budget_micro_usd = 500000000\noperator_pubkeys = [\"{}\"]\n\n[fence]\nfail_closed = true\nallow_domains = [\"bank\"]\n",
            alice.pubkey().to_encoded()
        );
        let lock = TrustManifest::from_toml(&toml).unwrap().to_lockfile(&alice);
        let gate_ledger = dir.join("outbox_ledger.json");
        let gate_audit = dir.join("outbox_audit.jsonl");
        let gate1 = DurableGate::open_fail_closed(&toml, &lock, &[], gate_ledger.clone(), gate_audit.clone()).unwrap();
        // Write a committed snapshot with a pending_audit item as if SIGKILL hit right after atomic
        // ledger commit and before outbox drain!
        {
            let snap = DurableLedgerSnapshot {
                schema_version: LEDGER_SCHEMA_VERSION,
                next_audit_id: 1,
                pending_audit: vec![PendingAuditEvent {
                    audit_id: 1,
                    event: "simulated_crash_outbox".into(),
                    method: "POST".into(),
                    host: "bank".into(),
                    path: "/t".into(),
                    status: "200".into(),
                    micro_usd: 12_345,
                    detail: "op_id=op-outbox".into(),
                }],
                ..Default::default()
            };
            fs::write(&gate_ledger, serde_json::to_string_pretty(&snap).unwrap()).unwrap();
        }
        drop(gate1);
        // Reopening DurableGate drains the pending event ONCE; ALSO simulate a crash AFTER audit
        // append and BEFORE outbox clearance (re-inject same audit_id=1 while audit.jsonl already
        // contains it) and verify dedupe prevents any duplicate audit record!
        let gate2 = DurableGate::open_fail_closed(&toml, &lock, &[], gate_ledger.clone(), gate_audit.clone()).unwrap();
        drop(gate2);
        {
            let snap_re_injected = DurableLedgerSnapshot {
                schema_version: LEDGER_SCHEMA_VERSION,
                next_audit_id: 1,
                pending_audit: vec![PendingAuditEvent {
                    audit_id: 1,
                    event: "simulated_crash_outbox".into(),
                    method: "POST".into(),
                    host: "bank".into(),
                    path: "/t".into(),
                    status: "200".into(),
                    micro_usd: 12_345,
                    detail: "op_id=op-outbox".into(),
                }],
                ..Default::default()
            };
            fs::write(&gate_ledger, serde_json::to_string_pretty(&snap_re_injected).unwrap()).unwrap();
        }
        let gate3 = DurableGate::open_fail_closed(&toml, &lock, &[], gate_ledger.clone(), gate_audit.clone()).unwrap();
        drop(gate3);
        let (outbox_count, _) = verify_audit_chain(&gate_audit).unwrap();
        assert_eq!(outbox_count, 1, "post-append-pre-clear outbox replay must dedupe with zero duplicates");
        let reopened_snap: DurableLedgerSnapshot = serde_json::from_str(&fs::read_to_string(&gate_ledger).unwrap()).unwrap();
        assert!(reopened_snap.pending_audit.is_empty(), "pending_audit outbox must be empty after drain");

        // Stable spend path is identical across different PIDs
        let p1 = stable_spend_ledger_path(&dir.join("mothership-ambient-111.jsonl"), "mothership-ambient");
        let p2 = stable_spend_ledger_path(&dir.join("mothership-ambient-999.jsonl"), "mothership-ambient");
        assert_eq!(p1, p2);
        assert_eq!(p1.file_name().unwrap(), "mothership-ambient.spend.json");

        // Explicit schema v1 -> v2 migration preserves outstanding reservations & consumed nonces!
        let v1_ledger_path = dir.join("v1_ledger.json");
        let v1_json = serde_json::json!({
            "schema_version": 1,
            "consumed_nonces": ["alice:n-old"],
            "operations": {
                "op-v1": {
                    "op_id": "op-v1",
                    "tenant_id": "alice",
                    "day_bucket": "2026-12-18",
                    "capability": "transfer",
                    "payload_sha256": "sha256:abc",
                    "policy_digest": "sha256:pol",
                    "reserved_micro_usd": 200_000_000u64,
                    "settled_micro_usd": 0u64,
                    "provider_contract": "idempotent_reconcilable",
                    "state": "outcome_unknown",
                    "created_at_unix_ms": 100u64,
                    "updated_at_unix_ms": 100u64
                }
            }
        });
        fs::write(&v1_ledger_path, serde_json::to_string_pretty(&v1_json).unwrap()).unwrap();
        let migrated_gate = DurableGate::open_fail_closed(
            &toml,
            &lock,
            &[],
            v1_ledger_path,
            dir.join("v1_audit.jsonl"),
        )
        .unwrap();
        assert_eq!(migrated_gate.consumed_micro_usd("alice", "2026-12-18").unwrap(), 200_000_000);
        let migrated_op = migrated_gate.get_operation("alice", "op-v1").unwrap().unwrap();
        assert_eq!(migrated_op.attempt_id, "op-v1-migrated-v1");

        // v1 ProxySpendLedger migrates cleanly to v2 as well
        let v1_spend_path = dir.join("v1_spend.json");
        let today = utc_day_bucket_now();
        let v1_spend_json = serde_json::json!({
            "schema_version": 1,
            "calls": {
                "c1": {
                    "call_id": "c1",
                    "route": "anthropic",
                    "reserved_micro_usd": 15_000u64,
                    "settled_micro_usd": 12_000u64,
                    "state": "settled"
                }
            }
        });
        fs::write(&v1_spend_path, serde_json::to_string_pretty(&v1_spend_json).unwrap()).unwrap();
        let migrated_spend = ProxySpendLedger::open(v1_spend_path, 50_000);
        assert_eq!(migrated_spend.consumed_micro_usd_for_day(&today).unwrap(), 12_000);

        let _ = fs::remove_dir_all(&dir);
    }
}
