#![forbid(unsafe_code)]
//! Pure-Rust FIPS-180-4 SHA-256, canonical schema_hash, and integrity `airlock.lock` verification.
//! NOTE: `airlock.lock` uses an unkeyed SHA-256 integrity digest (NOT asymmetric signing).
//! Protect `airlock.lock` via GitHub `CODEOWNERS` and run `airlock diff origin/main:app.airlock app.airlock` in CI
//! so an AI coding agent cannot silently regenerate the baseline!

use crate::ast::TopologyAst;

const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut s = String::with_capacity(64);
    for v in h { s.push_str(&format!("{:08x}", v)); }
    s
}

pub fn compute_schema_hash(ast: &TopologyAst) -> String {
    let canonical = format!("{:?}", (
        &ast.zones, &ast.boundaries, &ast.components, &ast.entities,
        &ast.commands, &ast.command_policies, &ast.read_policies,
        &ast.effects, &ast.machines, &ast.protocols, &ast.invariants
    ));
    let mut h: u64 = 0xcbf29ce484222325;
    for b in canonical.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("0x{:016x}", h)
}

#[derive(Debug, Clone)]
pub struct Lockfile {
    pub app: String,
    pub schema_hash: String,
    pub source_sha256: String,
    pub lock_digest: String,
    pub topology_source: String,
}

impl Lockfile {
    pub fn create(app: &str, ast: &TopologyAst, src: &str) -> Self {
        let schema_hash = compute_schema_hash(ast);
        let source_sha256 = sha256_hex(src.as_bytes());
        let digest_input = format!("v1|{}|{}|{}", app, schema_hash, source_sha256);
        let lock_digest = sha256_hex(digest_input.as_bytes());
        Self {
            app: app.to_string(),
            schema_hash,
            source_sha256,
            lock_digest,
            topology_source: src.to_string(),
        }
    }

    pub fn to_toml_text(&self) -> String {
        format!(
            "# AIRLOCK SECURITY INTEGRITY LOCKFILE (protect via CODEOWNERS & CI `airlock diff`)\nversion = 1\napp = \"{}\"\nschema_hash = \"{}\"\nsource_sha256 = \"{}\"\nlock_digest = \"{}\"\n\n---TOPOLOGY---\n{}",
            self.app, self.schema_hash, self.source_sha256, self.lock_digest, self.topology_source
        )
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let Some((head, topo)) = text.split_once("\n---TOPOLOGY---\n") else {
            return Err("LOCK_MALFORMED: missing ---TOPOLOGY--- delimiter".into());
        };
        let get = |key: &str| -> Option<String> {
            head.lines().find_map(|l| {
                let rest = l.strip_prefix(&format!("{} = \"", key))?;
                rest.strip_suffix('"').map(|s| s.to_string())
            })
        };
        let app = get("app").ok_or("LOCK_MALFORMED: missing app")?;
        let schema_hash = get("schema_hash").ok_or("LOCK_MALFORMED: missing schema_hash")?;
        let source_sha256 = get("source_sha256").ok_or("LOCK_MALFORMED: missing source_sha256")?;
        let lock_digest = get("lock_digest").ok_or("LOCK_MALFORMED: missing lock_digest")?;

        let expected = sha256_hex(format!("v1|{}|{}|{}", app, schema_hash, source_sha256).as_bytes());
        if expected != lock_digest || sha256_hex(topo.as_bytes()) != source_sha256 {
            return Err("LOCK_TAMPERED: airlock.lock SHA-256 digest mismatch — lockfile was altered!".into());
        }
        Ok(Self { app, schema_hash, source_sha256, lock_digest, topology_source: topo.to_string() })
    }
}
