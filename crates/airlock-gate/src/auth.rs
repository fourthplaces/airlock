//! Cryptographically verified inbound tenant identity (`airlock-gate::auth`).
//!
//! Solves the inbound tenant-spoofing vector: untrusted application code must NEVER be allowed
//! to self-assert `tenant_id: "alice"`. Instead, the outer Airlock boundary verifies an
//! Ed25519-signed, expiring `TenantSessionToken` and mints an unforgeable `VerifiedTenant`
//! handle (private fields) consumed by `DurableGate` and `StoreBroker`.

use serde::{Deserialize, Serialize};

use crate::crypto::{OperatorKeypair, OperatorPubkey};

pub const TENANT_SESSION_DOMAIN_SEP: &str = "airlock-tenant-session-ed25519-v1";

/// Signed inbound session token presented to the outer Airlock boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantSessionToken {
    pub tenant_id: String,
    pub session_id: String,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub pubkey: String,
    pub signature: String,
}

/// Unforgeable proof of inbound tenant identity.
/// Fields are private so callers outside `airlock-gate::auth` can ONLY obtain a `VerifiedTenant`
/// by passing cryptographic verification through `TenantAuthenticator::verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTenant {
    tenant_id: String,
    session_id: String,
}

impl VerifiedTenant {
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }
}

impl TenantSessionToken {
    fn canonical_signing_bytes(
        tenant_id: &str,
        session_id: &str,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> Vec<u8> {
        // Length-prefixed injective framing — immune to delimiter injection.
        let issued = issued_at_unix_ms.to_string();
        let expires = expires_at_unix_ms.to_string();
        let fields = [tenant_id, session_id, issued.as_str(), expires.as_str()];
        let mut out = Vec::with_capacity(128);
        for f in fields {
            use std::fmt::Write as _;
            let mut prefix = String::new();
            let _ = write!(&mut prefix, "{}:", f.len());
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(f.as_bytes());
            out.push(b';');
        }
        out
    }

    pub fn sign(
        issuer_key: &OperatorKeypair,
        tenant_id: impl Into<String>,
        session_id: impl Into<String>,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> Self {
        let tenant_id = tenant_id.into();
        let session_id = session_id.into();
        let msg = Self::canonical_signing_bytes(
            &tenant_id,
            &session_id,
            issued_at_unix_ms,
            expires_at_unix_ms,
        );
        let signature = issuer_key.sign(TENANT_SESSION_DOMAIN_SEP, &msg);
        Self {
            tenant_id,
            session_id,
            issued_at_unix_ms,
            expires_at_unix_ms,
            pubkey: issuer_key.pubkey().to_encoded(),
            signature,
        }
    }
}

/// Verifies inbound `TenantSessionToken`s against pinned Ed25519 issuer public keys.
#[derive(Debug, Clone)]
pub struct TenantAuthenticator {
    trusted_issuers: Vec<OperatorPubkey>,
}

impl TenantAuthenticator {
    pub fn new(trusted_issuers: Vec<OperatorPubkey>) -> Result<Self, String> {
        if trusted_issuers.is_empty() {
            return Err("TenantAuthenticator requires at least one trusted issuer pubkey".into());
        }
        Ok(Self { trusted_issuers })
    }

    pub fn verify(
        &self,
        token: &TenantSessionToken,
        now_unix_ms: u64,
    ) -> Result<VerifiedTenant, String> {
        if token.tenant_id.trim().is_empty() || token.tenant_id.contains('\0') {
            return Err("tenant session token has empty or NUL-containing tenant_id".into());
        }
        if token.session_id.trim().is_empty() || token.session_id.contains('\0') {
            return Err("tenant session token has empty or NUL-containing session_id".into());
        }
        if token.expires_at_unix_ms < token.issued_at_unix_ms {
            return Err("malformed tenant token: expires_at < issued_at".into());
        }
        if now_unix_ms < token.issued_at_unix_ms {
            return Err(format!(
                "NOT-YET-VALID TENANT TOKEN: issued_at={} > now={now_unix_ms}",
                token.issued_at_unix_ms
            ));
        }
        if now_unix_ms > token.expires_at_unix_ms {
            return Err(format!(
                "EXPIRED TENANT TOKEN: expired at {} (now={now_unix_ms})",
                token.expires_at_unix_ms
            ));
        }
        let pk = OperatorPubkey::parse(&token.pubkey)?;
        if !self.trusted_issuers.iter().any(|k| k == &pk) {
            return Err(format!(
                "UNTRUSTED TENANT TOKEN ISSUER: `{}` not in trusted_issuers",
                token.pubkey
            ));
        }
        let msg = TenantSessionToken::canonical_signing_bytes(
            &token.tenant_id,
            &token.session_id,
            token.issued_at_unix_ms,
            token.expires_at_unix_ms,
        );
        pk.verify(TENANT_SESSION_DOMAIN_SEP, &msg, &token.signature)?;
        Ok(VerifiedTenant {
            tenant_id: token.tenant_id.clone(),
            session_id: token.session_id.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_valid_token_and_blocks_forged_expired_and_untrusted_tokens() {
        let issuer = OperatorKeypair::generate("auth-issuer").unwrap();
        let rogue = OperatorKeypair::generate("rogue").unwrap();
        let auth = TenantAuthenticator::new(vec![issuer.pubkey()]).unwrap();

        let tok = TenantSessionToken::sign(&issuer, "alice", "sess-1", 1000, 2000);
        let verified = auth.verify(&tok, 1500).unwrap();
        assert_eq!(verified.tenant_id(), "alice");
        assert_eq!(verified.session_id(), "sess-1");

        // Tampered tenant_id fails signature verification
        let mut spoofed = tok.clone();
        spoofed.tenant_id = "bob".into();
        assert!(auth.verify(&spoofed, 1500).is_err());

        // Expired token rejected
        assert!(auth.verify(&tok, 2001).unwrap_err().contains("EXPIRED"));

        // Untrusted issuer rejected
        let rogue_tok = TenantSessionToken::sign(&rogue, "alice", "sess-2", 1000, 2000);
        assert!(auth.verify(&rogue_tok, 1500).unwrap_err().contains("UNTRUSTED"));
    }
}
