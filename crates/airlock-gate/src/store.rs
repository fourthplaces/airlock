//! Brokered SQLite Store Gate (`airlock-gate::store`).
//!
//! Enforces `.rail` storage policies (`store sqlite (table: runs, scope: owner(user_id), cas: rev)`)
//! outside the untrusted application sandbox:
//! - Requires a cryptographically verified `&VerifiedTenant` on every read/write/delete.
//! - Rejects any undeclared table (`StoreError::UndeclaredTable`) and validates every SQL identifier.
//! - Encodes all user-supplied strings and JSON payloads as pure hex literals (`CAST(X'...' AS TEXT)`),
//!   making SQL injection structurally impossible regardless of quotes, NUL bytes, or Unicode.
//! - Serializes CAS mutations under `flock(LOCK_EX)` and fails closed on stale revisions or
//!   cross-tenant access (`StoreError::CasConflictOrDenied`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::auth::VerifiedTenant;
use crate::crypto::hex_encode;

pub const STORE_POLICY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TablePolicy {
    pub table: String,
    pub owner_column: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_column: Option<String>,
    #[serde(default)]
    pub allow_delete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorePolicy {
    pub schema_version: u32,
    pub tables: BTreeMap<String, TablePolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRow {
    pub id: String,
    pub owner: String,
    pub rev: u64,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    InvalidPolicy(String),
    UndeclaredTable(String),
    DeleteForbidden(String),
    RowAlreadyExists { table: String, id: String },
    CasConflictOrDenied { table: String, id: String, expected_rev: u64 },
    Backend(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

fn validate_sql_ident(name: &str) -> Result<(), StoreError> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(StoreError::InvalidPolicy("empty SQL identifier".into()));
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(StoreError::InvalidPolicy(format!(
            "invalid SQL identifier `{name}`"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(StoreError::InvalidPolicy(format!(
            "invalid SQL identifier `{name}`"
        )));
    }
    Ok(())
}

/// Encodes arbitrary UTF-8 bytes as a SQLite hex text literal `CAST(X'<hex>' AS TEXT)`.
/// Rejects embedded NUL bytes (`\0`) because SQLite's C-string text routines truncate at NUL.
/// Only `[0-9a-f]` ever enters the SQL string, making SQL injection structurally impossible.
fn sql_hex_text(s: &str) -> Result<String, StoreError> {
    if s.contains('\0') {
        return Err(StoreError::InvalidPolicy(
            "embedded NUL byte forbidden in store value".into(),
        ));
    }
    if s.is_empty() {
        Ok("''".to_string())
    } else {
        Ok(format!("CAST(X'{}' AS TEXT)", hex_encode(s.as_bytes())))
    }
}

struct StoreLockGuard {
    file: File,
}

impl StoreLockGuard {
    fn acquire(lock_path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        #[cfg(unix)]
        {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(StoreError::Backend(format!(
                    "flock failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        Ok(Self { file })
    }
}

impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Broker-owned SQLite store enforcing per-tenant ownership and CAS revisions.
pub struct StoreBroker {
    policy: StorePolicy,
    db_path: PathBuf,
    lock_path: PathBuf,
}

impl StoreBroker {
    pub fn open(policy: StorePolicy, db_path: PathBuf) -> Result<Self, StoreError> {
        if policy.schema_version != STORE_POLICY_SCHEMA_VERSION {
            return Err(StoreError::InvalidPolicy(format!(
                "unsupported store policy schema_version {}",
                policy.schema_version
            )));
        }
        for (key, tp) in &policy.tables {
            if key != &tp.table {
                return Err(StoreError::InvalidPolicy(format!(
                    "table map key `{key}` != table `{}`",
                    tp.table
                )));
            }
            validate_sql_ident(&tp.table)?;
            validate_sql_ident(&tp.owner_column)?;
            if let Some(cas) = &tp.cas_column {
                validate_sql_ident(cas)?;
            }
        }
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        let lock_path = db_path.with_extension("store.lock");
        let broker = Self {
            policy,
            db_path,
            lock_path,
        };
        broker.init_schema()?;
        Ok(broker)
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        let _guard = StoreLockGuard::acquire(&self.lock_path)?;
        let mut create_ddl = String::from("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;\n");
        for tp in self.policy.tables.values() {
            let cas_col = tp.cas_column.as_deref().unwrap_or("rev");
            create_ddl.push_str(&format!(
                "CREATE TABLE IF NOT EXISTS {table} (\n\
                   id TEXT PRIMARY KEY,\n\
                   {owner} TEXT NOT NULL,\n\
                   {cas} INTEGER NOT NULL DEFAULT 1,\n\
                   payload TEXT NOT NULL\n\
                 );\n",
                table = tp.table,
                owner = tp.owner_column,
                cas = cas_col,
            ));
        }
        self.exec_sqlite(&create_ddl)?;
        // Verify every existing physical table actually matches the required StorePolicy columns
        // (`id`, owner_column, cas_column, `payload`) BEFORE creating indexes or accepting queries.
        let mut index_ddl = String::new();
        for tp in self.policy.tables.values() {
            let cas_col = tp.cas_column.as_deref().unwrap_or("rev");
            let info_out = self.exec_sqlite(&format!("PRAGMA table_info({});\n", tp.table))?;
            let cols: std::collections::BTreeSet<String> = info_out
                .lines()
                .filter_map(|line| line.split('|').nth(1).map(|s| s.trim().to_string()))
                .collect();
            for req_col in ["id", tp.owner_column.as_str(), cas_col, "payload"] {
                if !cols.contains(req_col) {
                    return Err(StoreError::InvalidPolicy(format!(
                        "physical SQLite table `{}` is incompatible with StorePolicy: missing required column `{req_col}` (found: {:?})",
                        tp.table, cols
                    )));
                }
            }
            index_ddl.push_str(&format!(
                "CREATE INDEX IF NOT EXISTS idx_{table}_{owner} ON {table}({owner});\n",
                table = tp.table,
                owner = tp.owner_column,
            ));
        }
        if !index_ddl.is_empty() {
            self.exec_sqlite(&index_ddl)?;
        }
        Ok(())
    }

    fn exec_sqlite(&self, sql: &str) -> Result<String, StoreError> {
        // Pipe SQL via stdin (never argv) so payloads cannot leak into `ps aux` or hit ARG_MAX.
        let mut child = Command::new("sqlite3")
            .arg("-batch")
            .arg("-noheader")
            .arg(&self.db_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| StoreError::Backend(format!("failed to invoke sqlite3: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(sql.as_bytes())
                .map_err(|e| StoreError::Backend(format!("failed to write sqlite3 stdin: {e}")))?;
            stdin
                .write_all(b"\n")
                .map_err(|e| StoreError::Backend(format!("failed to finalize sqlite3 stdin: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| StoreError::Backend(format!("failed waiting on sqlite3: {e}")))?;
        if !out.status.success() {
            return Err(StoreError::Backend(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn table_policy(&self, table: &str) -> Result<&TablePolicy, StoreError> {
        self.policy
            .tables
            .get(table)
            .ok_or_else(|| StoreError::UndeclaredTable(table.to_string()))
    }

    /// Inserts a new row strictly owned by `tenant.tenant_id()` at `rev = 1`.
    pub fn put_new(
        &self,
        tenant: &VerifiedTenant,
        table: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<StoredRow, StoreError> {
        let tp = self.table_policy(table)?;
        let cas_col = tp.cas_column.as_deref().unwrap_or("rev");
        let payload_str =
            serde_json::to_string(payload).map_err(|e| StoreError::Backend(e.to_string()))?;
        let _guard = StoreLockGuard::acquire(&self.lock_path)?;
        let sql = format!(
            "INSERT OR IGNORE INTO {t} (id, {owner}, {cas}, payload) VALUES ({id_sql}, {owner_sql}, 1, {payload_sql});\n\
             SELECT changes();",
            t = tp.table,
            owner = tp.owner_column,
            cas = cas_col,
            id_sql = sql_hex_text(id)?,
            owner_sql = sql_hex_text(tenant.tenant_id())?,
            payload_sql = sql_hex_text(&payload_str)?,
        );
        let out = self.exec_sqlite(&sql)?;
        let changes: u64 = out.lines().last().unwrap_or("0").trim().parse().unwrap_or(0);
        if changes == 0 {
            return Err(StoreError::RowAlreadyExists {
                table: table.to_string(),
                id: id.to_string(),
            });
        }
        Ok(StoredRow {
            id: id.to_string(),
            owner: tenant.tenant_id().to_string(),
            rev: 1,
            payload: payload.clone(),
        })
    }

    /// Reads a row ONLY if it belongs to `tenant.tenant_id()`. Cross-tenant reads return `Ok(None)`.
    pub fn get(
        &self,
        tenant: &VerifiedTenant,
        table: &str,
        id: &str,
    ) -> Result<Option<StoredRow>, StoreError> {
        let tp = self.table_policy(table)?;
        let cas_col = tp.cas_column.as_deref().unwrap_or("rev");
        let _guard = StoreLockGuard::acquire(&self.lock_path)?;
        let sql = format!(
            "SELECT json_object('id', id, 'owner', {owner}, 'rev', {cas}, 'payload_raw', payload) \
             FROM {t} WHERE id = {id_sql} AND {owner} = {owner_sql} LIMIT 1;",
            t = tp.table,
            owner = tp.owner_column,
            cas = cas_col,
            id_sql = sql_hex_text(id)?,
            owner_sql = sql_hex_text(tenant.tenant_id())?,
        );
        let out = self.exec_sqlite(&sql)?;
        if out.is_empty() {
            return Ok(None);
        }
        Self::parse_row_json(&out).map(Some)
    }

    /// Lists all rows owned by `tenant.tenant_id()` in `table`.
    pub fn list_owned(
        &self,
        tenant: &VerifiedTenant,
        table: &str,
    ) -> Result<Vec<StoredRow>, StoreError> {
        let tp = self.table_policy(table)?;
        let cas_col = tp.cas_column.as_deref().unwrap_or("rev");
        let _guard = StoreLockGuard::acquire(&self.lock_path)?;
        let sql = format!(
            "SELECT json_object('id', id, 'owner', {owner}, 'rev', {cas}, 'payload_raw', payload) \
             FROM {t} WHERE {owner} = {owner_sql} ORDER BY id ASC;",
            t = tp.table,
            owner = tp.owner_column,
            cas = cas_col,
            owner_sql = sql_hex_text(tenant.tenant_id())?,
        );
        let out = self.exec_sqlite(&sql)?;
        let mut rows = Vec::new();
        for line in out.lines().filter(|l| !l.trim().is_empty()) {
            rows.push(Self::parse_row_json(line)?);
        }
        Ok(rows)
    }

    /// Atomically updates a row iff `owner == tenant.tenant_id()` AND `rev == expected_rev`.
    pub fn update_cas(
        &self,
        tenant: &VerifiedTenant,
        table: &str,
        id: &str,
        expected_rev: u64,
        new_payload: &serde_json::Value,
    ) -> Result<StoredRow, StoreError> {
        let tp = self.table_policy(table)?;
        let cas_col = tp.cas_column.as_deref().unwrap_or("rev");
        let payload_str =
            serde_json::to_string(new_payload).map_err(|e| StoreError::Backend(e.to_string()))?;
        let _guard = StoreLockGuard::acquire(&self.lock_path)?;
        let sql = format!(
            "UPDATE {t} SET payload = {payload_sql}, {cas} = {cas} + 1 \
             WHERE id = {id_sql} AND {owner} = {owner_sql} AND {cas} = {expected_rev};\n\
             SELECT changes();",
            t = tp.table,
            owner = tp.owner_column,
            cas = cas_col,
            payload_sql = sql_hex_text(&payload_str)?,
            id_sql = sql_hex_text(id)?,
            owner_sql = sql_hex_text(tenant.tenant_id())?,
        );
        let out = self.exec_sqlite(&sql)?;
        let changes: u64 = out.lines().last().unwrap_or("0").trim().parse().unwrap_or(0);
        if changes == 0 {
            return Err(StoreError::CasConflictOrDenied {
                table: table.to_string(),
                id: id.to_string(),
                expected_rev,
            });
        }
        Ok(StoredRow {
            id: id.to_string(),
            owner: tenant.tenant_id().to_string(),
            rev: expected_rev + 1,
            payload: new_payload.clone(),
        })
    }

    /// Deletes a row iff policy permits delete, `owner == tenant.tenant_id()`, and `rev == expected_rev`.
    pub fn delete_cas(
        &self,
        tenant: &VerifiedTenant,
        table: &str,
        id: &str,
        expected_rev: u64,
    ) -> Result<(), StoreError> {
        let tp = self.table_policy(table)?;
        if !tp.allow_delete {
            return Err(StoreError::DeleteForbidden(table.to_string()));
        }
        let cas_col = tp.cas_column.as_deref().unwrap_or("rev");
        let _guard = StoreLockGuard::acquire(&self.lock_path)?;
        let sql = format!(
            "DELETE FROM {t} WHERE id = {id_sql} AND {owner} = {owner_sql} AND {cas} = {expected_rev};\n\
             SELECT changes();",
            t = tp.table,
            owner = tp.owner_column,
            cas = cas_col,
            id_sql = sql_hex_text(id)?,
            owner_sql = sql_hex_text(tenant.tenant_id())?,
        );
        let out = self.exec_sqlite(&sql)?;
        let changes: u64 = out.lines().last().unwrap_or("0").trim().parse().unwrap_or(0);
        if changes == 0 {
            return Err(StoreError::CasConflictOrDenied {
                table: table.to_string(),
                id: id.to_string(),
                expected_rev,
            });
        }
        Ok(())
    }

    fn parse_row_json(line: &str) -> Result<StoredRow, StoreError> {
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| StoreError::Backend(e.to_string()))?;
        let id = v["id"].as_str().unwrap_or_default().to_string();
        let owner = v["owner"].as_str().unwrap_or_default().to_string();
        let rev = v["rev"].as_u64().unwrap_or(0);
        let payload_raw = v["payload_raw"].as_str().unwrap_or("null");
        let payload: serde_json::Value =
            serde_json::from_str(payload_raw).map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(StoredRow {
            id,
            owner,
            rev,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{TenantAuthenticator, TenantSessionToken};
    use crate::crypto::OperatorKeypair;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enforces_tenant_isolation_cas_and_blocks_sql_injection() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("airlock-store-unit-{nanos}"));
        fs::create_dir_all(&dir).unwrap();

        let issuer = OperatorKeypair::generate("auth").unwrap();
        let auth = TenantAuthenticator::new(vec![issuer.pubkey()]).unwrap();
        let alice = auth
            .verify(&TenantSessionToken::sign(&issuer, "alice", "s1", 100, 999), 500)
            .unwrap();
        let bob = auth
            .verify(&TenantSessionToken::sign(&issuer, "bob", "s2", 100, 999), 500)
            .unwrap();

        let mut tables = BTreeMap::new();
        tables.insert(
            "transfers".into(),
            TablePolicy {
                table: "transfers".into(),
                owner_column: "user_id".into(),
                cas_column: Some("rev".into()),
                allow_delete: false,
            },
        );
        let policy = StorePolicy {
            schema_version: STORE_POLICY_SCHEMA_VERSION,
            tables,
        };
        let broker = StoreBroker::open(policy, dir.join("broker.sqlite")).unwrap();

        // SQL injection attempt inside row id & payload is harmlessly stored as literal hex text
        let evil_id = "tx-1'; DROP TABLE transfers; --";
        let evil_payload = serde_json::json!({ "note": "'; DELETE FROM transfers; --", "usd": 300 });
        let created = broker.put_new(&alice, "transfers", evil_id, &evil_payload).unwrap();
        assert_eq!(created.rev, 1);

        // Bob CANNOT read or update Alice's row
        assert_eq!(broker.get(&bob, "transfers", evil_id).unwrap(), None);
        assert!(matches!(
            broker.update_cas(&bob, "transfers", evil_id, 1, &serde_json::json!({"usd": 1})),
            Err(StoreError::CasConflictOrDenied { .. })
        ));

        // Alice updates with rev=1 -> rev=2; stale rev=1 then fails CAS!
        let updated = broker
            .update_cas(&alice, "transfers", evil_id, 1, &serde_json::json!({"usd": 300, "settled": true}))
            .unwrap();
        assert_eq!(updated.rev, 2);
        assert!(matches!(
            broker.update_cas(&alice, "transfers", evil_id, 1, &serde_json::json!({"usd": 999})),
            Err(StoreError::CasConflictOrDenied { .. })
        ));

        // Delete forbidden by policy + undeclared table rejected
        assert!(matches!(
            broker.delete_cas(&alice, "transfers", evil_id, 2),
            Err(StoreError::DeleteForbidden(_))
        ));
        assert!(matches!(
            broker.list_owned(&alice, "secret_admin_table"),
            Err(StoreError::UndeclaredTable(_))
        ));

        // Embedded NUL byte hard-rejected (prevents SQLite C-string truncation collisions)
        assert!(matches!(
            broker.put_new(&alice, "transfers", "tx\0trunc", &serde_json::json!({"ok": true})),
            Err(StoreError::InvalidPolicy(_))
        ));

        // Pre-existing physical SQLite table missing required owner/CAS columns MUST fail closed!
        let bad_db = dir.join("bad_schema.sqlite");
        let status = Command::new("sqlite3")
            .arg(&bad_db)
            .arg("CREATE TABLE transfers (id TEXT PRIMARY KEY, payload TEXT NOT NULL);")
            .status()
            .unwrap();
        assert!(status.success());
        let mut bad_tables = BTreeMap::new();
        bad_tables.insert(
            "transfers".into(),
            TablePolicy {
                table: "transfers".into(),
                owner_column: "tenant_id".into(),
                cas_column: Some("rev".into()),
                allow_delete: false,
            },
        );
        let bad_policy = StorePolicy {
            schema_version: STORE_POLICY_SCHEMA_VERSION,
            tables: bad_tables,
        };
        let schema_err = StoreBroker::open(bad_policy, bad_db).err().expect("mismatched physical schema must fail closed");
        assert!(
            matches!(schema_err, StoreError::InvalidPolicy(ref msg) if msg.contains("missing required column")),
            "unexpected error: {schema_err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
