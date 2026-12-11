// Airlock v1.0 Cryptographic Lockfile & Approval Ratchet (`airlock.lock`)
// Freezes the human-approved security topology (AST + SHA-256 digest + schema hash + policy proofs).
// Future AI edits can add features freely, while ANY silent weakening of secrets, visibility,
// policies, mTLS/auth, SSRF egress, rate limits, budget caps, or invariants FAILS `airlock check`
// until a human explicitly approves the security delta (`airlock approve --delta`).

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { parseTopology } from './parser.mjs';
import { computeSchemaHash } from './compile_wire_rust.mjs';
import { emitFormalProofs, emitSafetyCertAndRedTeam } from './airtight_emitters.mjs';
import { checkTopologyAntiCheat } from './anti_cheat.mjs';

export function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export function createLockPayload(src, file = 'app.airlock', appName = 'app') {
  const ast = parseTopology(src, file);
  const schemaHash = computeSchemaHash(ast);
  const { proofResults } = emitFormalProofs(ast, appName);
  const { certificate, findings } = emitSafetyCertAndRedTeam(ast, appName, proofResults);

  const body = {
    version: 1,
    app: appName,
    schema_hash: schemaHash,
    source_sha256: sha256(src),
    approved_at: new Date().toISOString(),
    red_team_findings: findings.length,
    policy_proofs: proofResults.map(p => ({ command: p.command, classification: p.classification, worlds: p.totalWorlds })),
    topology_source: src
  };
  const lockDigest = sha256(JSON.stringify({
    version: body.version,
    app: body.app,
    schema_hash: body.schema_hash,
    source_sha256: body.source_sha256,
    policy_proofs: body.policy_proofs
  }));

  return {
    lock: { ...body, lock_digest: lockDigest },
    certificate,
    findings,
    ast
  };
}

export function writeLockfile(dir, { allowFindings = false } = {}) {
  const appName = path.basename(dir);
  const src = fs.readFileSync(path.join(dir, 'app.airlock'), 'utf8');
  const { lock, certificate, findings } = createLockPayload(src, 'app.airlock', appName);

  if (findings.length > 0 && !allowFindings) {
    return {
      ok: false,
      error: `Cannot lock ${appName}: ${findings.length} unresolved Red-Team findings. Fix them or pass --force-red-team.`,
      findings,
      certificate
    };
  }

  const lockPath = path.join(dir, 'airlock.lock');
  fs.writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n');
  return { ok: true, lockPath, lock, certificate, findings };
}

export function verifyAgainstLock(dir) {
  const lockPath = path.join(dir, 'airlock.lock');
  if (!fs.existsSync(lockPath)) {
    return { ok: false, missingLock: true, violations: ['LOCK_MISSING: No airlock.lock found. Run `airlock approve <dir>` after reviewing SAFETY_CERTIFICATE.txt.'] };
  }

  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  const expectedDigest = sha256(JSON.stringify({
    version: lock.version,
    app: lock.app,
    schema_hash: lock.schema_hash,
    source_sha256: lock.source_sha256,
    policy_proofs: lock.policy_proofs
  }));
  if (lock.lock_digest !== expectedDigest) {
    return { ok: false, tampered: true, violations: ['LOCK_TAMPERED: airlock.lock digest mismatch — lockfile was manually altered!'] };
  }

  const currentSrc = fs.readFileSync(path.join(dir, 'app.airlock'), 'utf8');
  const beforeAst = parseTopology(lock.topology_source, 'airlock.lock');
  const afterAst = parseTopology(currentSrc, 'app.airlock');
  const antiCheat = checkTopologyAntiCheat(beforeAst, afterAst);

  const currentHash = computeSchemaHash(afterAst);
  const changed = currentHash !== lock.schema_hash;

  return {
    ok: antiCheat.ok,
    changed,
    lockedHash: lock.schema_hash,
    currentHash,
    violations: antiCheat.violations
  };
}
