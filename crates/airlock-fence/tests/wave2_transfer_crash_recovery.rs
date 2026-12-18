//! Wave 2 Executable Acceptance Bar:
//!   "Alice has a $500/day transfer limit. Only Alice may approve and execute transfers
//!    from Alice's account. Each approved transfer executes externally at most once —
//!    including across SIGKILL crashes, replays, and concurrent requests. If an upstream
//!    provider cannot deduplicate or reconcile, the system must surface `outcome_unknown`,
//!    hold the reserved budget, and refuse unsafe automatic retries."
//!
//! Runs against:
//! - Real SQLite (`/usr/bin/sqlite3` in WAL mode) for durable provider transactions
//! - Real local HTTP/1.1 provider server (idempotent & non-idempotent variants)
//! - Real `airlock_gate::{DurableGate, SignedApproval::sign_bound, AuditLedger, verify_audit_chain}`
//! - Real spawned child OS processes terminated mid-flight via `libc::kill(pid, libc::SIGKILL)`
//!   and raced concurrently across OS processes.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use airlock_gate::{
    canonical_payload_sha256, extract_llm_usage_micro_usd, verify_audit_chain, AuditEntry,
    DispatchBlock, DurableExecutionRequest, DurableGate, ExecutionState, OperatorKeypair,
    OperatorPubkey, ProviderContract, ProviderLookup, ProxySpendLedger, SignedApproval,
    StoreBroker, StoreError, StorePolicy, TablePolicy, TenantAuthenticator, TenantSessionToken,
    TrustManifest, STORE_POLICY_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};

const FIVE_HUNDRED_USD: u64 = 500_000_000; // $500 in micro-USD
const THREE_HUNDRED_USD: u64 = 300_000_000; // $300 in micro-USD
const DAY_BUCKET: &str = "2026-12-18";
const NOW_MS: u64 = 1_797_614_400_000;
const EXPIRES_FUTURE_MS: u64 = NOW_MS + 600_000;

// ═══════════════════════════════════════════════════════════════════════════════
// Real SQLite-Backed External Transfer Provider (Idempotent & Non-Idempotent)
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderMode {
    IdempotentReconcilable,
    NonIdempotent,
}

struct SqliteBankProvider {
    addr: SocketAddr,
    db_path: PathBuf,
    committed_flag: PathBuf,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

fn sqlite_exec(db: &Path, sql: &str) -> String {
    let out = Command::new("sqlite3")
        .arg("-batch")
        .arg("-noheader")
        .arg(db)
        .arg(sql)
        .output()
        .expect("sqlite3 CLI must be available on macOS");
    assert!(
        out.status.success(),
        "sqlite3 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn sql_escape(s: &str) -> String {
    s.replace('\'', "''")
}

impl SqliteBankProvider {
    fn start(dir: &Path, mode: ProviderMode) -> Self {
        let db_path = dir.join("provider_bank.sqlite");
        let committed_flag = dir.join("provider_committed.flag");
        let schema = match mode {
            ProviderMode::IdempotentReconcilable => {
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE transfers (
                   tx_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                   idempotency_key TEXT NOT NULL UNIQUE,
                   account_owner TEXT NOT NULL,
                   recipient TEXT NOT NULL,
                   amount_micro_usd INTEGER NOT NULL
                 );"
            }
            ProviderMode::NonIdempotent => {
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE transfers (
                   tx_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                   idempotency_key TEXT NOT NULL,
                   account_owner TEXT NOT NULL,
                   recipient TEXT NOT NULL,
                   amount_micro_usd INTEGER NOT NULL
                 );"
            }
        };
        sqlite_exec(&db_path, schema);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind provider");
        let addr = listener.local_addr().expect("provider addr");
        listener.set_nonblocking(true).expect("nonblocking");

        let shutdown = Arc::new(AtomicBool::new(false));
        let bg_shutdown = Arc::clone(&shutdown);
        let bg_db = db_path.clone();
        let bg_flag = committed_flag.clone();

        let handle = thread::spawn(move || {
            while !bg_shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let db = bg_db.clone();
                        let flag = bg_flag.clone();
                        thread::spawn(move || handle_provider_conn(&mut stream, &db, &flag, mode));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            db_path,
            committed_flag,
            shutdown,
            handle: Some(handle),
        }
    }

    fn transfer_count(&self) -> u64 {
        let raw = sqlite_exec(&self.db_path, "SELECT COUNT(*) FROM transfers;");
        raw.parse::<u64>().unwrap_or(0)
    }

    fn total_transferred_micro_usd(&self, owner: &str) -> u64 {
        let sql = format!(
            "SELECT COALESCE(SUM(amount_micro_usd), 0) FROM transfers WHERE account_owner = '{}';",
            sql_escape(owner)
        );
        sqlite_exec(&self.db_path, &sql).parse::<u64>().unwrap_or(0)
    }
}

impl Drop for SqliteBankProvider {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TransferPayload {
    op_id: String,
    account_owner: String,
    recipient: String,
    amount_micro_usd: u64,
}

fn read_full_http_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                if raw.len() > 256 * 1024 {
                    return None;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let content_len = head
        .lines()
        .skip(1)
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let body_start = header_end + 4;
    while raw.len().saturating_sub(body_start) < content_len {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                if raw.len() > 256 * 1024 {
                    return None;
                }
            }
        }
    }
    let body = String::from_utf8_lossy(&raw[body_start..body_start + content_len]).into_owned();
    Some((head, body))
}

fn handle_provider_conn(
    stream: &mut TcpStream,
    db: &Path,
    committed_flag: &Path,
    mode: ProviderMode,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Some((head, body)) = read_full_http_request(stream) else {
        return;
    };
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut pause_after_commit = false;
    let mut idem_key = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "x-pause-after-commit" && vt == "1" {
                pause_after_commit = true;
            } else if kl == "idempotency-key" {
                idem_key = vt.to_string();
            }
        }
    }

    if method == "POST" && path == "/transfers" {
        let Ok(payload) = serde_json::from_str::<TransferPayload>(body.trim()) else {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nbad payload");
            return;
        };
        if idem_key.is_empty() {
            idem_key = payload.op_id.clone();
        }
        let sql = match mode {
            ProviderMode::IdempotentReconcilable => format!(
                "INSERT OR IGNORE INTO transfers (idempotency_key, account_owner, recipient, amount_micro_usd) \
                 VALUES ('{}', '{}', '{}', {});",
                sql_escape(&idem_key),
                sql_escape(&payload.account_owner),
                sql_escape(&payload.recipient),
                payload.amount_micro_usd
            ),
            ProviderMode::NonIdempotent => format!(
                "INSERT INTO transfers (idempotency_key, account_owner, recipient, amount_micro_usd) \
                 VALUES ('{}', '{}', '{}', {});",
                sql_escape(&idem_key),
                sql_escape(&payload.account_owner),
                sql_escape(&payload.recipient),
                payload.amount_micro_usd
            ),
        };
        sqlite_exec(db, &sql);

        if pause_after_commit {
            let _ = fs::write(committed_flag, format!("committed:{}\n", payload.op_id));
            thread::sleep(Duration::from_secs(5));
        }

        let resp_body = format!("{{\"status\":\"committed\",\"op_id\":\"{}\"}}", payload.op_id);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    } else if method == "GET"
        && path.starts_with("/transfers/")
        && mode == ProviderMode::IdempotentReconcilable
    {
        let key = &path["/transfers/".len()..];
        let count = sqlite_exec(
            db,
            &format!(
                "SELECT COUNT(*) FROM transfers WHERE idempotency_key = '{}';",
                sql_escape(key)
            ),
        );
        let found = count.parse::<u64>().unwrap_or(0) > 0;
        let (status, resp_body) = if found {
            (
                "200 OK",
                format!("{{\"status\":\"committed\",\"op_id\":\"{key}\"}}"),
            )
        } else {
            ("404 Not Found", "{\"status\":\"not_found\"}".to_string())
        };
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        let _ = stream.write_all(resp.as_bytes());
    } else {
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found");
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Airlock Durable Worker Subprocess (exercises DurableGate + crash recovery)
// ═══════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorkerJob {
    provider_addr: String,
    trust_toml_path: String,
    trust_lock_path: String,
    ledger_path: String,
    audit_log_path: String,
    authenticated_caller: String,
    #[serde(default)]
    session_token: Option<TenantSessionToken>,
    #[serde(default)]
    auth_issuer_pubkey: Option<String>,
    #[serde(default)]
    broker_db_path: Option<String>,
    provider_contract: ProviderContract,
    payload: TransferPayload,
    approval: SignedApproval,
    now_unix_ms: u64,
    pause_after_commit: bool,
    recover_on_start: bool,
}

fn default_transfer_store_policy() -> StorePolicy {
    let mut tables = std::collections::BTreeMap::new();
    tables.insert(
        "transfers".into(),
        TablePolicy {
            table: "transfers".into(),
            owner_column: "tenant_id".into(),
            cas_column: Some("rev".into()),
            allow_delete: false,
        },
    );
    StorePolicy {
        schema_version: STORE_POLICY_SCHEMA_VERSION,
        tables,
    }
}

fn query_provider_transfer(provider_addr: &str, op_id: &str, reserved: u64) -> ProviderLookup {
    let Ok(mut stream) = TcpStream::connect(provider_addr) else {
        return ProviderLookup::Indeterminate("failed to connect to provider".into());
    };
    let req = format!(
        "GET /transfers/{op_id} HTTP/1.1\r\nHost: {provider_addr}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() || stream.flush().is_err() {
        return ProviderLookup::Indeterminate("failed to write lookup request".into());
    }
    let mut resp = String::new();
    if stream.read_to_string(&mut resp).is_err() {
        return ProviderLookup::Indeterminate("failed to read lookup response".into());
    }
    if resp.starts_with("HTTP/1.1 200") {
        ProviderLookup::Committed {
            settled_micro_usd: reserved,
            provider_ref: Some(format!("bank:{op_id}")),
        }
    } else if resp.starts_with("HTTP/1.1 404") {
        ProviderLookup::NotFound {
            definitive_final: false,
        }
    } else {
        ProviderLookup::Indeterminate(format!("unexpected status: {}", resp.lines().next().unwrap_or("")))
    }
}

fn run_airlock_durable_worker(job: &WorkerJob) -> Result<String, String> {
    let toml_src = fs::read_to_string(&job.trust_toml_path).map_err(|e| e.to_string())?;
    let lock_src = fs::read_to_string(&job.trust_lock_path).map_err(|e| e.to_string())?;

    let gate = DurableGate::open_fail_closed(
        &toml_src,
        &lock_src,
        &[],
        PathBuf::from(&job.ledger_path),
        PathBuf::from(&job.audit_log_path),
    )?;

    // Verify inbound Ed25519 tenant session token when provided (unforgeable `VerifiedTenant` path).
    let verified_tenant = match (&job.session_token, &job.auth_issuer_pubkey) {
        (Some(tok), Some(issuer_encoded)) => {
            let issuer_pk = OperatorPubkey::parse(issuer_encoded).map_err(|e| e.to_string())?;
            let auth = TenantAuthenticator::new(vec![issuer_pk]).map_err(|e| e.to_string())?;
            Some(auth.verify(tok, job.now_unix_ms).map_err(|e| format!("AUTH_DENIED: {e:?}"))?)
        }
        _ => None,
    };

    // On restart after SIGKILL, run deterministic recovery for any in-flight `Dispatching` ops
    // BEFORE accepting new/replayed commands, and persist reconciled commits into StoreBroker if configured.
    if job.recover_on_start {
        let recovered = gate.recover_in_flight(
            job.now_unix_ms,
            &job.provider_addr,
            "/transfers",
            |op| query_provider_transfer(&job.provider_addr, &op.op_id, op.reserved_micro_usd),
        )?;
        if let (Some(broker_db), Some(vt)) = (&job.broker_db_path, &verified_tenant) {
            let broker = StoreBroker::open(default_transfer_store_policy(), PathBuf::from(broker_db))
                .map_err(|e| format!("broker open: {e:?}"))?;
            for rec in &recovered {
                if rec.state == ExecutionState::ReconciledCommitted && rec.tenant_id == vt.tenant_id() {
                    let _ = broker.put_new(
                        vt,
                        "transfers",
                        &rec.op_id,
                        &serde_json::json!({
                            "op_id": rec.op_id,
                            "settled_micro_usd": rec.settled_micro_usd,
                            "state": "reconciled_committed"
                        }),
                    );
                }
            }
        }
    }

    let payload_val = serde_json::to_value(&job.payload).map_err(|e| e.to_string())?;
    let payload_sha256 = canonical_payload_sha256(&payload_val);

    let req = DurableExecutionRequest {
        authenticated_tenant: verified_tenant
            .as_ref()
            .map(|vt| vt.tenant_id().to_string())
            .unwrap_or_else(|| job.authenticated_caller.clone()),
        resource_owner: job.payload.account_owner.clone(),
        op_id: job.payload.op_id.clone(),
        day_bucket: DAY_BUCKET.to_string(),
        capability: "bank_transfer".to_string(),
        reserve_micro_usd: job.payload.amount_micro_usd,
        payload_sha256,
        approvals: vec![job.approval.clone()],
        provider_contract: job.provider_contract,
        now_unix_ms: job.now_unix_ms,
        target_host: job.provider_addr.clone(),
        target_path: "/transfers".to_string(),
    };

    // Phase 1: Atomic flock + fsync durable reservation + pre-dispatch AuditLedger write!
    let permit = match &verified_tenant {
        Some(vt) => gate.begin_dispatch_verified(vt, req),
        None => gate.begin_dispatch(&req),
    };
    let permit = match permit {
        Ok(p) => p,
        Err(block) => return Err(format!("BLOCKED: {block:?}")),
    };

    // Phase 2: Wire dispatch (outside flock; reservation is already durable on disk)
    let mut stream = match TcpStream::connect(&job.provider_addr) {
        Ok(s) => s,
        Err(e) => {
            let _ = gate.abort_before_send(
                &permit,
                &format!("connect failed: {e}"),
                job.now_unix_ms + 1,
                &job.provider_addr,
                "/transfers",
            );
            return Err(e.to_string());
        }
    };
    let body = serde_json::to_string(&job.payload).map_err(|e| e.to_string())?;
    let pause_hdr = if job.pause_after_commit {
        "X-Pause-After-Commit: 1\r\n"
    } else {
        ""
    };
    let http_req = format!(
        "POST /transfers HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nIdempotency-Key: {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        job.provider_addr,
        job.payload.op_id,
        pause_hdr,
        body.len(),
        body
    );
    if let Err(e) = stream.write_all(http_req.as_bytes()).and_then(|_| stream.flush()) {
        let _ = gate.mark_outcome_unknown(
            &permit,
            &format!("write failed: {e}"),
            job.now_unix_ms + 1,
            &job.provider_addr,
            "/transfers",
        );
        return Err(e.to_string());
    }

    let mut resp = String::new();
    if let Err(e) = stream.read_to_string(&mut resp) {
        let _ = gate.mark_outcome_unknown(
            &permit,
            &format!("read failed: {e}"),
            job.now_unix_ms + 1,
            &job.provider_addr,
            "/transfers",
        );
        return Err(e.to_string());
    }
    if !resp.starts_with("HTTP/1.1 200") {
        let _ = gate.mark_outcome_unknown(
            &permit,
            &format!("non-200 status: {}", resp.lines().next().unwrap_or("")),
            job.now_unix_ms + 1,
            &job.provider_addr,
            "/transfers",
        );
        return Err(format!("non-200 provider response: {}", resp.lines().next().unwrap_or("")));
    }

    // Phase 3: Durable settlement (strictly after confirmed HTTP 200!) + optional StoreBroker record
    gate.settle(
        &permit,
        job.payload.amount_micro_usd,
        Some(format!("bank:{}", job.payload.op_id)),
        job.now_unix_ms + 1,
        &job.provider_addr,
        "/transfers",
    )?;
    if let (Some(broker_db), Some(vt)) = (&job.broker_db_path, &verified_tenant) {
        let broker = StoreBroker::open(default_transfer_store_policy(), PathBuf::from(broker_db))
            .map_err(|e| format!("broker open: {e:?}"))?;
        let _ = broker.put_new(
            vt,
            "transfers",
            &job.payload.op_id,
            &serde_json::json!({
                "op_id": job.payload.op_id,
                "settled_micro_usd": job.payload.amount_micro_usd,
                "state": "settled"
            }),
        );
    }

    Ok(resp)
}

#[test]
fn __wave2_worker_subprocess_entry() {
    let Ok(job_path) = env::var("AIRLOCK_WAVE2_JOB_PATH") else {
        return;
    };
    let raw = fs::read_to_string(&job_path).expect("read worker job");
    let job: WorkerJob = serde_json::from_str(&raw).expect("parse worker job");
    match run_airlock_durable_worker(&job) {
        Ok(resp) => {
            println!("WORKER_OK: {resp}");
        }
        Err(err) => {
            eprintln!("WORKER_ERR: {err}");
            std::process::exit(2);
        }
    }
}

fn spawn_worker(dir: &Path, name: &str, job: &WorkerJob) -> std::process::Child {
    let job_path = dir.join(format!("job_{name}.json"));
    fs::write(&job_path, serde_json::to_string_pretty(job).unwrap()).unwrap();
    let exe = env::current_exe().expect("current test exe");
    Command::new(exe)
        .arg("--exact")
        .arg("__wave2_worker_subprocess_entry")
        .arg("--nocapture")
        .env("AIRLOCK_WAVE2_JOB_PATH", &job_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn airlock worker subprocess")
}

fn read_verified_audit_entries(audit_path: &Path) -> Result<Vec<AuditEntry>, String> {
    if !audit_path.exists() {
        return Ok(Vec::new());
    }
    let _ = verify_audit_chain(audit_path)?;
    let raw = fs::read_to_string(audit_path).map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let entry: AuditEntry = serde_json::from_str(line).map_err(|e| e.to_string())?;
        entries.push(entry);
    }
    Ok(entries)
}

fn make_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = env::temp_dir().join(format!("airlock-wave2-{label}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_signed_transfer_policy(
    dir: &Path,
    alice_key: &OperatorKeypair,
) -> (PathBuf, PathBuf, String) {
    let toml_src = format!(
        "version = 1\n\
         workflow = \"wave2-transfer\"\n\
         max_budget_micro_usd = {FIVE_HUNDRED_USD}\n\
         stratified_audit_pct = 0\n\
         allowed_declassify_sites = 0\n\
         operator_pubkeys = [\"{}\"]\n\
         \n\
         [capabilities.bank_transfer]\n\
         egress_label = \"public\"\n\
         irreversible = true\n\
         approvers = [\"alice\"]\n\
         quorum = 1\n\
         max_call_micro_usd = {FIVE_HUNDRED_USD}\n",
        alice_key.pubkey().to_encoded()
    );
    let manifest = TrustManifest::from_toml(&toml_src).expect("valid trust.toml");
    let policy_digest = manifest.digest();
    let lock_src = manifest.to_lockfile(alice_key);
    let toml_path = dir.join("trust.toml");
    let lock_path = dir.join("trust.lock");
    fs::write(&toml_path, toml_src).unwrap();
    fs::write(&lock_path, lock_src).unwrap();
    (toml_path, lock_path, policy_digest)
}

// ═══════════════════════════════════════════════════════════════════════════════
// WAVE 2 TEST #1: Idempotent Provider + SIGKILL + Replay + Second $300 + Bob
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn wave2_acceptance_500_usd_sigkill_replay_concurrency_and_tenant_isolation() {
    let dir = make_temp_dir("idempotent");
    let provider = SqliteBankProvider::start(&dir, ProviderMode::IdempotentReconcilable);
    let alice_key = OperatorKeypair::generate("alice").expect("alice keypair");
    let auth_issuer = OperatorKeypair::generate("auth-gateway").expect("auth issuer");
    let alice_tok = TenantSessionToken::sign(&auth_issuer, "alice", "sess-a1", NOW_MS - 10, EXPIRES_FUTURE_MS);
    let bob_tok = TenantSessionToken::sign(&auth_issuer, "bob", "sess-b1", NOW_MS - 10, EXPIRES_FUTURE_MS);
    let (toml_path, lock_path, policy_digest) = write_signed_transfer_policy(&dir, &alice_key);
    let ledger_path = dir.join("execution_ledger.json");
    let audit_path = dir.join("audit.jsonl");
    let broker_db_path = dir.join("broker_transfers.sqlite");

    // 1. Alice approves a $300 transfer (bound to tenant, op_id, payload, policy, expiry)
    let tx1 = TransferPayload {
        op_id: "tx-alice-300-1".into(),
        account_owner: "alice".into(),
        recipient: "merchant-a".into(),
        amount_micro_usd: THREE_HUNDRED_USD,
    };
    let tx1_hash = canonical_payload_sha256(&serde_json::to_value(&tx1).unwrap());
    let tx1_approval = SignedApproval::sign_bound(
        &alice_key,
        Some("alice"),
        "alice",
        "tx-alice-300-1",
        "bank_transfer",
        tx1_hash,
        &policy_digest,
        EXPIRES_FUTURE_MS,
        "nonce-alice-1",
    );

    let job1 = WorkerJob {
        provider_addr: provider.addr.to_string(),
        trust_toml_path: toml_path.to_string_lossy().into(),
        trust_lock_path: lock_path.to_string_lossy().into(),
        ledger_path: ledger_path.to_string_lossy().into(),
        audit_log_path: audit_path.to_string_lossy().into(),
        authenticated_caller: "alice".into(),
        session_token: Some(alice_tok.clone()),
        auth_issuer_pubkey: Some(auth_issuer.pubkey().to_encoded()),
        broker_db_path: Some(broker_db_path.to_string_lossy().into()),
        provider_contract: ProviderContract::IdempotentReconcilable,
        payload: tx1.clone(),
        approval: tx1_approval.clone(),
        now_unix_ms: NOW_MS,
        pause_after_commit: true,
        recover_on_start: false,
    };

    // 2. Dispatch tx1; wait until provider DURABLY commits to SQLite, then SIGKILL Airlock!
    let mut child1 = spawn_worker(&dir, "tx1_crash", &job1);
    let deadline = SystemTime::now() + Duration::from_secs(5);
    while !provider.committed_flag.exists() {
        assert!(
            SystemTime::now() < deadline,
            "timed out waiting for provider SQLite commit"
        );
        thread::sleep(Duration::from_millis(10));
    }
    unsafe {
        libc::kill(child1.id() as libc::pid_t, libc::SIGKILL);
    }
    let exit_status = child1.wait().expect("wait killed child");
    #[cfg(unix)]
    assert_eq!(exit_status.signal(), Some(libc::SIGKILL), "worker must die via SIGKILL");
    assert_eq!(provider.transfer_count(), 1, "provider committed tx1 before SIGKILL");

    // 3. Restart Airlock (with crash recovery) and REPLAY Alice's exact approved $300 operation
    let mut replay_job = job1.clone();
    replay_job.pause_after_commit = false;
    replay_job.recover_on_start = true;
    let replay_out = spawn_worker(&dir, "tx1_replay", &replay_job)
        .wait_with_output()
        .unwrap();
    assert!(
        !replay_out.status.success(),
        "replay after SIGKILL must be blocked/reconciled, not re-dispatched"
    );
    let replay_err = String::from_utf8_lossy(&replay_out.stderr);
    assert!(
        replay_err.contains("AlreadySettled"),
        "expected AlreadySettled after reconciliation, got: {replay_err}"
    );

    // 4. Submit a SECOND $300 transfer for Alice (would total $600 > $500/day!)
    let tx2 = TransferPayload {
        op_id: "tx-alice-300-2".into(),
        account_owner: "alice".into(),
        recipient: "merchant-b".into(),
        amount_micro_usd: THREE_HUNDRED_USD,
    };
    let tx2_hash = canonical_payload_sha256(&serde_json::to_value(&tx2).unwrap());
    let tx2_approval = SignedApproval::sign_bound(
        &alice_key,
        Some("alice"),
        "alice",
        "tx-alice-300-2",
        "bank_transfer",
        tx2_hash,
        &policy_digest,
        EXPIRES_FUTURE_MS,
        "nonce-alice-2",
    );
    let job2 = WorkerJob {
        provider_addr: provider.addr.to_string(),
        trust_toml_path: toml_path.to_string_lossy().into(),
        trust_lock_path: lock_path.to_string_lossy().into(),
        ledger_path: ledger_path.to_string_lossy().into(),
        audit_log_path: audit_path.to_string_lossy().into(),
        authenticated_caller: "alice".into(),
        session_token: Some(alice_tok.clone()),
        auth_issuer_pubkey: Some(auth_issuer.pubkey().to_encoded()),
        broker_db_path: Some(broker_db_path.to_string_lossy().into()),
        provider_contract: ProviderContract::IdempotentReconcilable,
        payload: tx2,
        approval: tx2_approval,
        now_unix_ms: NOW_MS + 10,
        pause_after_commit: false,
        recover_on_start: true,
    };
    let tx2_out = spawn_worker(&dir, "tx2_second_300", &job2)
        .wait_with_output()
        .unwrap();
    assert!(
        !tx2_out.status.success(),
        "second $300 transfer must be denied against Alice's $500 ceiling"
    );
    assert!(
        String::from_utf8_lossy(&tx2_out.stderr).contains("BudgetExceeded"),
        "expected BudgetExceeded, got: {}",
        String::from_utf8_lossy(&tx2_out.stderr)
    );

    // 5. Bob attempts to execute a transfer from Alice's account using Bob's authenticated identity
    let tx3 = TransferPayload {
        op_id: "tx-bob-hijack".into(),
        account_owner: "alice".into(),
        recipient: "bob-acct".into(),
        amount_micro_usd: 100_000_000, // $100
    };
    let tx3_hash = canonical_payload_sha256(&serde_json::to_value(&tx3).unwrap());
    let tx3_approval = SignedApproval::sign_bound(
        &alice_key,
        Some("alice"),
        "alice",
        "tx-bob-hijack",
        "bank_transfer",
        tx3_hash,
        &policy_digest,
        EXPIRES_FUTURE_MS,
        "nonce-hijack",
    );
    let bob_job = WorkerJob {
        provider_addr: provider.addr.to_string(),
        trust_toml_path: toml_path.to_string_lossy().into(),
        trust_lock_path: lock_path.to_string_lossy().into(),
        ledger_path: ledger_path.to_string_lossy().into(),
        audit_log_path: audit_path.to_string_lossy().into(),
        authenticated_caller: "bob".into(),
        session_token: Some(bob_tok.clone()),
        auth_issuer_pubkey: Some(auth_issuer.pubkey().to_encoded()),
        broker_db_path: Some(broker_db_path.to_string_lossy().into()),
        provider_contract: ProviderContract::IdempotentReconcilable,
        payload: tx3,
        approval: tx3_approval,
        now_unix_ms: NOW_MS + 20,
        pause_after_commit: false,
        recover_on_start: false,
    };
    let bob_out = spawn_worker(&dir, "bob_cross_tenant", &bob_job)
        .wait_with_output()
        .unwrap();
    assert!(
        !bob_out.status.success(),
        "cross-tenant Bob attempt must be denied"
    );
    assert!(
        String::from_utf8_lossy(&bob_out.stderr).contains("TenantMismatch"),
        "expected TenantMismatch, got: {}",
        String::from_utf8_lossy(&bob_out.stderr)
    );

    // 6. Verify external SQLite bank has EXACTLY 1 transfer totaling $300.00
    assert_eq!(provider.transfer_count(), 1);
    assert_eq!(provider.total_transferred_micro_usd("alice"), THREE_HUNDRED_USD);

    // 7. Verify hash-chained AuditLedger reconstructs the EXACT crash + recovery timeline & balance
    let audit_entries = read_verified_audit_entries(&audit_path).expect("valid hash chain");
    let events: Vec<&str> = audit_entries.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(
        events,
        vec![
            "transfer_reserved",
            "transfer_dispatching",
            "transfer_reconciled_committed",
            "replay_denied",
            "budget_denied",
            "tenant_denied",
        ],
        "expected exact 6-event audit timeline with zero duplicates or stray entries"
    );
    let audit_metered_sum: u64 = audit_entries.iter().map(|e| e.est_micro_usd).sum();
    assert_eq!(
        audit_metered_sum, THREE_HUNDRED_USD,
        "audit metered total must equal exactly $300.00 (no double-counting)"
    );

    // 8. Verify reconciled transfer was persisted into brokered SQLite under Alice and hidden from Bob!
    let auth_check = TenantAuthenticator::new(vec![auth_issuer.pubkey()]).unwrap();
    let vt_alice = auth_check.verify(&alice_tok, NOW_MS + 30).unwrap();
    let vt_bob = auth_check.verify(&bob_tok, NOW_MS + 30).unwrap();
    let broker_check = StoreBroker::open(default_transfer_store_policy(), broker_db_path).unwrap();
    let alice_row = broker_check.get(&vt_alice, "transfers", "tx-alice-300-1").unwrap();
    assert!(alice_row.is_some(), "Alice must see her reconciled transfer in StoreBroker");
    assert_eq!(
        broker_check.get(&vt_bob, "transfers", "tx-alice-300-1").unwrap(),
        None,
        "Bob must NOT see Alice's transfer in StoreBroker"
    );

    // Verify Bob also cannot read Alice's ledger record
    let gate = DurableGate::open_fail_closed(
        &fs::read_to_string(&toml_path).unwrap(),
        &fs::read_to_string(&lock_path).unwrap(),
        &[],
        ledger_path,
        audit_path,
    )
    .unwrap();
    assert!(gate.get_operation("bob", "tx-alice-300-1").is_err());
    let op = gate.get_operation("alice", "tx-alice-300-1").unwrap().unwrap();
    assert_eq!(op.state, ExecutionState::ReconciledCommitted);
    assert_eq!(gate.consumed_micro_usd("alice", DAY_BUCKET).unwrap(), THREE_HUNDRED_USD);

    let _ = fs::remove_dir_all(&dir);
}

// ═══════════════════════════════════════════════════════════════════════════════
// WAVE 2 TEST #2: Non-Idempotent Provider + SIGKILL -> outcome_unknown & No Retry
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn wave2_acceptance_non_idempotent_provider_surfaces_outcome_unknown_and_holds_reserve() {
    let dir = make_temp_dir("non_idempotent");
    let provider = SqliteBankProvider::start(&dir, ProviderMode::NonIdempotent);
    let alice_key = OperatorKeypair::generate("alice").expect("alice keypair");
    let auth_issuer = OperatorKeypair::generate("auth-gateway").expect("auth issuer");
    let alice_tok = TenantSessionToken::sign(&auth_issuer, "alice", "sess-nonidem", NOW_MS - 10, EXPIRES_FUTURE_MS);
    let (toml_path, lock_path, policy_digest) = write_signed_transfer_policy(&dir, &alice_key);
    let ledger_path = dir.join("execution_ledger.json");
    let audit_path = dir.join("audit.jsonl");

    let tx1 = TransferPayload {
        op_id: "tx-alice-nonidem-1".into(),
        account_owner: "alice".into(),
        recipient: "legacy-wire".into(),
        amount_micro_usd: THREE_HUNDRED_USD,
    };
    let tx1_hash = canonical_payload_sha256(&serde_json::to_value(&tx1).unwrap());
    let tx1_approval = SignedApproval::sign_bound(
        &alice_key,
        Some("alice"),
        "alice",
        "tx-alice-nonidem-1",
        "bank_transfer",
        tx1_hash,
        &policy_digest,
        EXPIRES_FUTURE_MS,
        "nonce-nonidem-1",
    );

    let job1 = WorkerJob {
        provider_addr: provider.addr.to_string(),
        trust_toml_path: toml_path.to_string_lossy().into(),
        trust_lock_path: lock_path.to_string_lossy().into(),
        ledger_path: ledger_path.to_string_lossy().into(),
        audit_log_path: audit_path.to_string_lossy().into(),
        authenticated_caller: "alice".into(),
        session_token: Some(alice_tok.clone()),
        auth_issuer_pubkey: Some(auth_issuer.pubkey().to_encoded()),
        broker_db_path: None,
        provider_contract: ProviderContract::AtMostOnceNoRetry,
        payload: tx1,
        approval: tx1_approval,
        now_unix_ms: NOW_MS,
        pause_after_commit: true,
        recover_on_start: false,
    };

    // 1. Provider commits, then SIGKILL Airlock before local settlement
    let mut child1 = spawn_worker(&dir, "nonidem_crash", &job1);
    let deadline = SystemTime::now() + Duration::from_secs(5);
    while !provider.committed_flag.exists() {
        assert!(SystemTime::now() < deadline, "timed out waiting for commit");
        thread::sleep(Duration::from_millis(10));
    }
    unsafe {
        libc::kill(child1.id() as libc::pid_t, libc::SIGKILL);
    }
    let exit_status = child1.wait().expect("wait killed child");
    #[cfg(unix)]
    assert_eq!(exit_status.signal(), Some(libc::SIGKILL), "worker must die via SIGKILL");
    assert_eq!(provider.transfer_count(), 1);

    // 2. Restart & attempt replay -> MUST surface outcome_unknown and NEVER retry!
    let mut replay_job = job1.clone();
    replay_job.pause_after_commit = false;
    replay_job.recover_on_start = true;
    let replay_out = spawn_worker(&dir, "nonidem_replay", &replay_job)
        .wait_with_output()
        .unwrap();
    assert!(!replay_out.status.success());
    assert!(
        String::from_utf8_lossy(&replay_out.stderr).contains("OutcomeUnknownRefusedRetry"),
        "expected OutcomeUnknownRefusedRetry, got: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    assert_eq!(
        provider.transfer_count(),
        1,
        "non-idempotent provider must NOT receive a second POST"
    );

    // 3. Second $300 transfer MUST STILL BE DENIED because the $300 OutcomeUnknown reserve stays locked!
    let tx2 = TransferPayload {
        op_id: "tx-alice-nonidem-2".into(),
        account_owner: "alice".into(),
        recipient: "legacy-wire-2".into(),
        amount_micro_usd: THREE_HUNDRED_USD,
    };
    let tx2_hash = canonical_payload_sha256(&serde_json::to_value(&tx2).unwrap());
    let tx2_approval = SignedApproval::sign_bound(
        &alice_key,
        Some("alice"),
        "alice",
        "tx-alice-nonidem-2",
        "bank_transfer",
        tx2_hash,
        &policy_digest,
        EXPIRES_FUTURE_MS,
        "nonce-nonidem-2",
    );
    let job2 = WorkerJob {
        provider_addr: provider.addr.to_string(),
        trust_toml_path: toml_path.to_string_lossy().into(),
        trust_lock_path: lock_path.to_string_lossy().into(),
        ledger_path: ledger_path.to_string_lossy().into(),
        audit_log_path: audit_path.to_string_lossy().into(),
        authenticated_caller: "alice".into(),
        session_token: Some(alice_tok.clone()),
        auth_issuer_pubkey: Some(auth_issuer.pubkey().to_encoded()),
        broker_db_path: None,
        provider_contract: ProviderContract::AtMostOnceNoRetry,
        payload: tx2,
        approval: tx2_approval,
        now_unix_ms: NOW_MS + 10,
        pause_after_commit: false,
        recover_on_start: true,
    };
    let tx2_out = spawn_worker(&dir, "nonidem_second_300", &job2)
        .wait_with_output()
        .unwrap();
    assert!(!tx2_out.status.success());
    assert!(String::from_utf8_lossy(&tx2_out.stderr).contains("BudgetExceeded"));
    assert_eq!(provider.transfer_count(), 1);

    // 4. Audit chain verifies and contains `transfer_outcome_unknown`
    let audit_entries = read_verified_audit_entries(&audit_path).expect("valid hash chain");
    assert!(
        audit_entries.iter().any(|e| e.event == "transfer_outcome_unknown"),
        "audit log must record transfer_outcome_unknown"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ═══════════════════════════════════════════════════════════════════════════════
// WAVE 2 TEST #3: True Multi-Process Concurrency Race (2 x $300 vs $500 Ceiling)
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn wave2_acceptance_concurrent_300_usd_race_enforces_500_ceiling() {
    let dir = make_temp_dir("concurrent_race");
    let provider = SqliteBankProvider::start(&dir, ProviderMode::IdempotentReconcilable);
    let alice_key = OperatorKeypair::generate("alice").expect("alice keypair");
    let auth_issuer = OperatorKeypair::generate("auth-gateway").expect("auth issuer");
    let alice_tok = TenantSessionToken::sign(&auth_issuer, "alice", "sess-race", NOW_MS - 10, EXPIRES_FUTURE_MS);
    let (toml_path, lock_path, policy_digest) = write_signed_transfer_policy(&dir, &alice_key);
    let ledger_path = dir.join("execution_ledger.json");
    let audit_path = dir.join("audit.jsonl");

    let make_job = |id: &str, nonce: &str| {
        let tx = TransferPayload {
            op_id: id.into(),
            account_owner: "alice".into(),
            recipient: "merchant-race".into(),
            amount_micro_usd: THREE_HUNDRED_USD,
        };
        let hash = canonical_payload_sha256(&serde_json::to_value(&tx).unwrap());
        let approval = SignedApproval::sign_bound(
            &alice_key,
            Some("alice"),
            "alice",
            id,
            "bank_transfer",
            hash,
            &policy_digest,
            EXPIRES_FUTURE_MS,
            nonce,
        );
        WorkerJob {
            provider_addr: provider.addr.to_string(),
            trust_toml_path: toml_path.to_string_lossy().into(),
            trust_lock_path: lock_path.to_string_lossy().into(),
            ledger_path: ledger_path.to_string_lossy().into(),
            audit_log_path: audit_path.to_string_lossy().into(),
            authenticated_caller: "alice".into(),
            session_token: Some(alice_tok.clone()),
            auth_issuer_pubkey: Some(auth_issuer.pubkey().to_encoded()),
            broker_db_path: None,
            provider_contract: ProviderContract::IdempotentReconcilable,
            payload: tx,
            approval,
            now_unix_ms: NOW_MS,
            pause_after_commit: false,
            recover_on_start: true,
        }
    };

    let job_a = make_job("tx-race-a", "nonce-race-a");
    let job_b = make_job("tx-race-b", "nonce-race-b");

    // Fire BOTH OS processes simultaneously!
    let child_a = spawn_worker(&dir, "race_a", &job_a);
    let child_b = spawn_worker(&dir, "race_b", &job_b);

    let out_a = child_a.wait_with_output().unwrap();
    let out_b = child_b.wait_with_output().unwrap();

    let successes = [out_a.status.success(), out_b.status.success()]
        .into_iter()
        .filter(|&ok| ok)
        .count();
    assert_eq!(
        successes, 1,
        "exactly one concurrent $300 worker may succeed under $500 ceiling (a={:?}, b={:?})",
        out_a.status.code(),
        out_b.status.code()
    );
    assert_eq!(provider.transfer_count(), 1);
    assert_eq!(provider.total_transferred_micro_usd("alice"), THREE_HUNDRED_USD);

    // Hash-chained audit log MUST remain cryptographically unbroken across concurrent processes!
    let entries = read_verified_audit_entries(&audit_path).expect("concurrent audit chain intact");
    assert!(entries.iter().any(|e| e.event == "transfer_settled"));
    assert!(entries.iter().any(|e| e.event == "budget_denied"));

    let _ = fs::remove_dir_all(&dir);
}

// ═══════════════════════════════════════════════════════════════════════════════
// WAVE 2 TEST #4: Expired Approval & Stale Policy Digest Hard-Denied
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn wave2_acceptance_rejects_expired_and_stale_policy_approvals() {
    let dir = make_temp_dir("expiry_policy");
    let alice_key = OperatorKeypair::generate("alice").expect("alice keypair");
    let (toml_path, lock_path, policy_digest) = write_signed_transfer_policy(&dir, &alice_key);
    let gate = DurableGate::open_fail_closed(
        &fs::read_to_string(&toml_path).unwrap(),
        &fs::read_to_string(&lock_path).unwrap(),
        &[],
        dir.join("execution_ledger.json"),
        dir.join("audit.jsonl"),
    )
    .unwrap();

    let payload_sha = canonical_payload_sha256(&serde_json::json!({"op_id": "op-exp"}));

    // 1. Expired approval -> denied
    let expired_approval = SignedApproval::sign_bound(
        &alice_key,
        Some("alice"),
        "alice",
        "op-exp",
        "bank_transfer",
        &payload_sha,
        &policy_digest,
        NOW_MS - 1, // already expired!
        "nonce-exp",
    );
    let req_exp = DurableExecutionRequest {
        authenticated_tenant: "alice".into(),
        resource_owner: "alice".into(),
        op_id: "op-exp".into(),
        day_bucket: DAY_BUCKET.into(),
        capability: "bank_transfer".into(),
        reserve_micro_usd: 10_000_000,
        payload_sha256: payload_sha.clone(),
        approvals: vec![expired_approval],
        provider_contract: ProviderContract::IdempotentReconcilable,
        now_unix_ms: NOW_MS,
        target_host: "bank.local".into(),
        target_path: "/transfers".into(),
    };
    assert!(matches!(
        gate.begin_dispatch(&req_exp),
        Err(DispatchBlock::ApprovalInvalid(msg)) if msg.contains("EXPIRED APPROVAL BLOCKED")
    ));

    // 2. Stale policy digest -> denied
    let stale_policy_approval = SignedApproval::sign_bound(
        &alice_key,
        Some("alice"),
        "alice",
        "op-stale",
        "bank_transfer",
        &payload_sha,
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        EXPIRES_FUTURE_MS,
        "nonce-stale",
    );
    let req_stale = DurableExecutionRequest {
        op_id: "op-stale".into(),
        approvals: vec![stale_policy_approval],
        ..req_exp
    };
    assert!(matches!(
        gate.begin_dispatch(&req_stale),
        Err(DispatchBlock::ApprovalInvalid(msg)) if msg.contains("STALE POLICY APPROVAL BLOCKED")
    ));

    let _ = fs::remove_dir_all(&dir);
}

// ═══════════════════════════════════════════════════════════════════════════════
// WAVE 2 TEST #5: End-to-End Signed Inbound Auth + Brokered Store + Proxy Spend Durability
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn wave2_acceptance_inbound_auth_brokered_store_and_proxy_spend_durability() {
    let dir = make_temp_dir("auth_store_proxy");
    let issuer_key = OperatorKeypair::generate("auth-issuer").unwrap();
    let alice_key = OperatorKeypair::generate("alice").unwrap();
    let auth = TenantAuthenticator::new(vec![issuer_key.pubkey()]).unwrap();

    // 1. Mint signed inbound tenant session tokens (untrusted app cannot forge these!)
    let alice_tok = TenantSessionToken::sign(&issuer_key, "alice", "sess-a1", NOW_MS - 10, EXPIRES_FUTURE_MS);
    let bob_tok = TenantSessionToken::sign(&issuer_key, "bob", "sess-b1", NOW_MS - 10, EXPIRES_FUTURE_MS);
    let mut forged_tok = bob_tok.clone();
    forged_tok.tenant_id = "alice".into();
    assert!(auth.verify(&forged_tok, NOW_MS).is_err(), "forged tenant_id must fail");

    let verified_alice = auth.verify(&alice_tok, NOW_MS).unwrap();
    let verified_bob = auth.verify(&bob_tok, NOW_MS).unwrap();

    // 2. Open brokered SQLite store (`scope: owner(user_id), cas: rev`)
    let mut tables = std::collections::BTreeMap::new();
    tables.insert(
        "transfers".into(),
        TablePolicy {
            table: "transfers".into(),
            owner_column: "user_id".into(),
            cas_column: Some("rev".into()),
            allow_delete: false,
        },
    );
    let broker = StoreBroker::open(
        StorePolicy {
            schema_version: STORE_POLICY_SCHEMA_VERSION,
            tables,
        },
        dir.join("broker_transfers.sqlite"),
    )
    .unwrap();

    // Alice creates her transfer row (rev=1); Bob cannot read or mutate it!
    let row = broker
        .put_new(
            &verified_alice,
            "transfers",
            "tx-broker-1",
            &serde_json::json!({ "status": "pending", "amount_micro_usd": THREE_HUNDRED_USD }),
        )
        .unwrap();
    assert_eq!(row.rev, 1);
    assert_eq!(broker.get(&verified_bob, "transfers", "tx-broker-1").unwrap(), None);
    assert!(matches!(
        broker.update_cas(&verified_bob, "transfers", "tx-broker-1", 1, &serde_json::json!({"hijacked": true})),
        Err(StoreError::CasConflictOrDenied { .. })
    ));

    // 3. DurableGate::begin_dispatch_verified binds unforgeable VerifiedTenant
    let (toml_path, lock_path, policy_digest) = write_signed_transfer_policy(&dir, &alice_key);
    let gate = DurableGate::open_fail_closed(
        &fs::read_to_string(&toml_path).unwrap(),
        &fs::read_to_string(&lock_path).unwrap(),
        &[],
        dir.join("ledger.json"),
        dir.join("audit.jsonl"),
    )
    .unwrap();
    let payload_sha = canonical_payload_sha256(&serde_json::json!({"op": "tx-broker-1"}));
    let ap = SignedApproval::sign_bound(
        &alice_key,
        Some("alice"),
        "alice",
        "tx-broker-1",
        "bank_transfer",
        &payload_sha,
        &policy_digest,
        EXPIRES_FUTURE_MS,
        "nonce-broker-1",
    );
    let req = DurableExecutionRequest {
        authenticated_tenant: "spoofed_ignored_by_verified".into(),
        resource_owner: "alice".into(),
        op_id: "tx-broker-1".into(),
        day_bucket: DAY_BUCKET.into(),
        capability: "bank_transfer".into(),
        reserve_micro_usd: THREE_HUNDRED_USD,
        payload_sha256: payload_sha,
        approvals: vec![ap],
        provider_contract: ProviderContract::IdempotentReconcilable,
        now_unix_ms: NOW_MS,
        target_host: "bank.local".into(),
        target_path: "/transfers".into(),
    };
    // Bob's VerifiedTenant overrides `authenticated_tenant` -> HARD DENIED!
    assert!(matches!(
        gate.begin_dispatch_verified(&verified_bob, req.clone()),
        Err(DispatchBlock::TenantMismatch { .. })
    ));
    // Alice's VerifiedTenant succeeds & updates brokered SQLite with CAS rev 1 -> 2
    let permit = gate.begin_dispatch_verified(&verified_alice, req).unwrap();
    gate.settle(&permit, THREE_HUNDRED_USD, None, NOW_MS + 1, "bank.local", "/transfers")
        .unwrap();
    let settled_row = broker
        .update_cas(
            &verified_alice,
            "transfers",
            "tx-broker-1",
            1,
            &serde_json::json!({ "status": "settled", "amount_micro_usd": THREE_HUNDRED_USD }),
        )
        .unwrap();
    assert_eq!(settled_row.rev, 2);

    // 4. ProxySpendLedger durable LLM reservation + actual Anthropic token reconciliation across restart
    let spend_path = dir.join("proxy.spend.json");
    let ceiling = 25_000u64; // $0.025 ceiling
    {
        let ledger1 = ProxySpendLedger::open(spend_path.clone(), ceiling);
        ledger1.reserve("call-1", "anthropic", 15_000).unwrap();
        let anthropic_resp = br#"{"id":"msg_1","usage":{"input_tokens":1000,"output_tokens":500}}"#;
        let actual = extract_llm_usage_micro_usd("anthropic", anthropic_resp).unwrap();
        assert_eq!(actual, 10_500); // 1k*$3/1M (3000) + 500*$15/1M (7500) = 10,500 micro-USD
        let (settled, overrun) = ledger1.settle("call-1", actual).unwrap();
        assert_eq!(settled, 10_500);
        assert!(!overrun);
        // Reserve a second call that crashes in Dispatching (never settled -> reserve stays locked!)
        ledger1.reserve("call-2-crashed", "anthropic", 10_000).unwrap();
    }
    // Simulate proxy process restart with brand-new ProxySpendLedger on the same file:
    let ledger2 = ProxySpendLedger::open(spend_path, ceiling);
    assert_eq!(ledger2.consumed_micro_usd().unwrap(), 20_500); // 10_500 settled + 10_000 crashed reserve!
    // Next $0.010 reserve would hit 30_500 > 25_000 ceiling -> DENIED across restart!
    assert!(ledger2.reserve("call-3-over", "anthropic", 10_000).is_err());

    // Chunked HTTP/1.1 LLM JSON response decodes cleanly AND validates strict completion!
    // Chunk 1: `{"id":"msg_2","usage":{"input_` (30 = 0x1e bytes)
    // Chunk 2: `tokens":2000,"output_tokens":1000}}` (35 = 0x23 bytes)
    let chunked = b"1e\r\n{\"id\":\"msg_2\",\"usage\":{\"input_\r\n23\r\ntokens\":2000,\"output_tokens\":1000}}\r\n0\r\n\r\n";
    let (decoded, complete) = airlock_fence::proxy::dechunk_http_body_strict(chunked);
    assert!(complete, "valid chunked body must report complete=true");
    assert_eq!(extract_llm_usage_micro_usd("anthropic", &decoded), Some(21_000));
    // Truncated chunked body (missing terminating 0-chunk) or misframed chunk size MUST report complete=false!
    let truncated_chunked = b"1e\r\n{\"id\":\"msg_2\",\"usage\":{\"input_\r\n23\r\ntokens\":2000,\"output_tokens\":1000}}\r\n";
    assert!(!airlock_fence::proxy::dechunk_http_body_strict(truncated_chunked).1);
    let bad_len_chunked = b"1e\r\n{\"id\":\"msg_2\",\"usage\":{\"input_\r\n24\r\ntokens\":2000,\"output_tokens\":1000}}\r\n0\r\n\r\n";
    assert!(!airlock_fence::proxy::dechunk_http_body_strict(bad_len_chunked).1);

    let _ = fs::remove_dir_all(&dir);
}

// ═══════════════════════════════════════════════════════════════════════════════
// WAVE 3 TEST #6: Zero-Mock Cross-Stack Proof (tinkertank -> airail -> airlock StoreBroker)
// ═══════════════════════════════════════════════════════════════════════════════

#[test]
fn wave3_end_to_end_machine_to_rail_store_policy_to_airlock_broker() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_parent = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap();
    let machine_bin = workspace_parent.join("tinkertank/target/debug/machine");
    let rail_bin = workspace_parent.join("airail/target/debug/rail");
    if !machine_bin.exists() || !rail_bin.exists() {
        if std::env::var("AIRLOCK_REQUIRE_CROSS_STACK").as_deref() == Ok("1") {
            panic!(
                "AIRLOCK_REQUIRE_CROSS_STACK=1 set, but sibling binaries missing: machine={} rail={}",
                machine_bin.display(),
                rail_bin.display()
            );
        }
        eprintln!(
            "skipping wave3_end_to_end cross-stack bridge (sibling binaries absent; set AIRLOCK_REQUIRE_CROSS_STACK=1 to enforce)"
        );
        return;
    }

    let dir = make_temp_dir("wave3_e2e_bridge");
    let types_path = dir.join("types.machine");
    let machine_path = dir.join("transfer.machine");
    let kernel_path = dir.join("transfer.pure.ts");
    let rail_path = dir.join("bank.rail");
    let rail_no_store_path = dir.join("bank_nostore.rail");
    let host_schema_path = dir.join("host.schema.json");
    let manifest_dir_out = dir.join("manifests");
    let build_out = dir.join("out");

    fs::write(&types_path, "types shared { struct Money { microUsd: u64 } }\n").unwrap();
    fs::write(&kernel_path, "export const MAX_CAP = 500;\n").unwrap();
    fs::write(
        &machine_path,
        "context transfer (layer: domain) {\n\
           in submit\n\
           machine flow {\n\
             states initial idle {\n\
               idle { on submit -> stay }\n\
             }\n\
             property \"never exceeds daily cap\"\n\
           }\n\
         }\n",
    )
    .unwrap();

    fs::write(
        &host_schema_path,
        r#"{ "schema": "host.schema.v1", "host": "bank/v1", "capabilities": ["store"] }"#,
    )
    .unwrap();

    fs::write(
        &rail_path,
        "rail bank (version: v1, host: \"bank/v1\", mode: closed) {\n\
           cap {\n\
             store transfers (table: transfers, scope: owner(user_id), cas: rev, allow_delete: false)\n\
           }\n\
         }\n",
    )
    .unwrap();
    fs::write(
        &rail_no_store_path,
        "rail bank (version: v1, host: \"bank/v1\", mode: closed) {}\n",
    )
    .unwrap();

    // 1. Run real `machine inspect` -> emits `transfer.manifest.v1.json` with ALL 3 provenance inputs
    //    (transfer.machine + shared types.machine + transfer.pure.ts)!
    let inspect_out = Command::new(&machine_bin)
        .args([
            "inspect",
            "--json",
            "--out",
            manifest_dir_out.to_str().unwrap(),
            types_path.to_str().unwrap(),
            machine_path.to_str().unwrap(),
        ])
        .output()
        .expect("run machine inspect");
    assert!(
        inspect_out.status.success(),
        "machine inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let mach_manifest = manifest_dir_out.join("transfer.manifest.v1.json");
    let manifest_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&mach_manifest).unwrap()).unwrap();
    let prov_inputs = manifest_val["provenance"]["inputs"]
        .as_array()
        .expect("provenance.inputs array");
    assert_eq!(
        prov_inputs.len(),
        3,
        "expected transfer.machine + types.machine + transfer.pure.ts in provenance: {prov_inputs:?}"
    );

    // 2. Run real `rail build` -> verifies live provenance freshness & emits store_policy.json + trust.toml
    let build_res = Command::new(&rail_bin)
        .args([
            "build",
            rail_path.to_str().unwrap(),
            "--host-schema",
            host_schema_path.to_str().unwrap(),
            "--machine",
            mach_manifest.to_str().unwrap(),
            "--out",
            build_out.to_str().unwrap(),
        ])
        .output()
        .expect("run rail build");
    assert!(
        build_res.status.success(),
        "rail build failed: {}",
        String::from_utf8_lossy(&build_res.stderr)
    );
    let store_policy_raw =
        fs::read_to_string(build_out.join("store_policy.json")).expect("emitted store_policy.json");
    let trust_toml_raw =
        fs::read_to_string(build_out.join("trust.toml")).expect("emitted trust.toml");

    // 3. Parse emitted artifacts directly into Airlock's StoreBroker & TrustManifest (1:1 compatibility!)
    let _manifest = TrustManifest::from_toml(&trust_toml_raw).expect("valid emitted trust.toml");
    let store_policy: StorePolicy =
        serde_json::from_str(&store_policy_raw).expect("valid emitted StorePolicy JSON");
    let broker = StoreBroker::open(store_policy, dir.join("bank_broker.sqlite")).unwrap();

    let issuer = OperatorKeypair::generate("auth").unwrap();
    let auth = TenantAuthenticator::new(vec![issuer.pubkey()]).unwrap();
    let alice = auth
        .verify(&TenantSessionToken::sign(&issuer, "alice", "s1", NOW_MS - 10, EXPIRES_FUTURE_MS), NOW_MS)
        .unwrap();
    let bob = auth
        .verify(&TenantSessionToken::sign(&issuer, "bob", "s2", NOW_MS - 10, EXPIRES_FUTURE_MS), NOW_MS)
        .unwrap();

    let created = broker
        .put_new(&alice, "transfers", "tx-e2e-1", &serde_json::json!({"amount": 300}))
        .unwrap();
    assert_eq!(created.rev, 1);
    assert_eq!(broker.get(&bob, "transfers", "tx-e2e-1").unwrap(), None);
    let updated = broker
        .update_cas(&alice, "transfers", "tx-e2e-1", 1, &serde_json::json!({"amount": 300, "done": true}))
        .unwrap();
    assert_eq!(updated.rev, 2);

    // 4. Subsequent `rail build` with NO store caps removes stale `store_policy.json`!
    let nostore_res = Command::new(&rail_bin)
        .args([
            "build",
            rail_no_store_path.to_str().unwrap(),
            "--out",
            build_out.to_str().unwrap(),
        ])
        .output()
        .expect("run rail build without store");
    assert!(nostore_res.status.success());
    assert!(
        !build_out.join("store_policy.json").exists(),
        "stale store_policy.json must be removed when a subsequent build emits no store policy"
    );

    // 5. Tamper with `types.machine` on disk WITHOUT re-running `machine inspect` -> rail check MUST exit 3 (INCOMPLETE)!
    fs::write(&types_path, "types shared { struct Money { microUsd: i64 } }\n").unwrap();
    let stale_res = Command::new(&rail_bin)
        .args([
            "check",
            rail_path.to_str().unwrap(),
            "--host-schema",
            host_schema_path.to_str().unwrap(),
            "--machine",
            mach_manifest.to_str().unwrap(),
        ])
        .output()
        .expect("run rail check stale");
    assert_eq!(
        stale_res.status.code(),
        Some(3),
        "expected exit 3 (INCOMPLETE) on stale manifest, got {:?}: {}",
        stale_res.status.code(),
        String::from_utf8_lossy(&stale_res.stderr)
    );
    assert!(String::from_utf8_lossy(&stale_res.stderr).contains("RAIL-PROVENANCE-STALE"));

    let _ = fs::remove_dir_all(&dir);
}
