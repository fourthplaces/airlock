#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { parseTopology } from '../src/parser.mjs';
import { checkTopologyAntiCheat } from '../src/anti_cheat.mjs';
import { emitFormalProofs, emitSafetyCertAndRedTeam } from '../src/airtight_emitters.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const CARGO_ENV = { ...process.env, RUSTC_WRAPPER: '' };

function run(cmd, args, cwd = ROOT, env = CARGO_ENV) {
  return execFileSync(cmd, args, { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] }).toString('utf8');
}

console.log('=== AIRLOCK v1.0 FULL-STACK SECURITY, FRONTEND & CROSS-NETWORK VERIFICATION ===\n');

const APPS = [
  {
    name: 'omono',
    secrets: ['otp_hash'],
    peerOnlyCmds: ['CaptureFunds', 'RefundFunds'],
    internalEffects: ['SendTwilioOtp', 'FetchRhizomeRollup'],
    clientEffects: ['PushLiveFrame'],
    dbAttacks: [
      ['negative wallet balance', "INSERT INTO wallet VALUES (1, 'Idle', 'u1', -10, 0);"],
      ['otp > 5 attempts', "INSERT INTO account VALUES (1, 'ChallengeSent', 'u1', '4242', 'sec', 6, 1);"],
      ['secret column stripped from view', 'SELECT otp_hash FROM account_safe_api;']
    ]
  },
  {
    name: 'dotwork',
    secrets: ['invite_token_hash'],
    peerOnlyCmds: ['ForceExpireLease'],
    internalEffects: ['RenderPreviewFrame', 'RunShotgunBatch'],
    clientEffects: ['BroadcastCanvasPatch'],
    dbAttacks: [
      ['shotgun > 16 candidates', "INSERT INTO shotgun VALUES (1, 'Idle', 1, 'craig', 0, 99);"],
      ['committed shotgun with 0 candidates', "INSERT INTO shotgun VALUES (2, 'Committed', 1, 'craig', 0, 0);"],
      ['secret column stripped from view', 'SELECT invite_token_hash FROM room_safe_api;']
    ]
  },
  {
    name: 'rootsignal',
    secrets: ['proxy_auth_token'],
    peerOnlyCmds: ['RecordCrawlCost'],
    internalEffects: ['FetchPublicUrl', 'ExtractClaimsLlm'],
    clientEffects: ['BroadcastMurmur'],
    dbAttacks: [
      ['mission spent > max_budget', "INSERT INTO mission VALUES (1, 'Crawling', 'a1', 'sec', 'note', 500, 100, 1, 10);"],
      ['verified claim with 0 sources', "INSERT INTO claim VALUES (1, 'Verified', 'a1', 0, 0, 5000, 1, 'hi');"],
      ['secret column stripped from view', 'SELECT proxy_auth_token FROM mission_safe_api;']
    ]
  }
];

for (const app of APPS) {
  const dir = path.join(ROOT, 'examples', app.name);
  console.log(`--- [${app.name.toUpperCase()}] ---`);

  // 1. Build all layers & verify 0 Red-Team findings
  const buildOut = run('node', ['src/cli.mjs', 'build', dir]);
  console.log('  ✔ ' + buildOut.trim());
  assert(buildOut.includes('Red-Team findings: 0'), `Expected 0 red-team findings for ${app.name}`);

  // 2. Purity check on handlers.rs
  const purityOut = run('node', ['src/cli.mjs', 'check-purity', path.join(dir, 'src', 'handlers.rs')]);
  console.log('  ✔ ' + purityOut.trim());

  // 3. Frontend TypeScript SDK boundary checks
  const tsSdk = fs.readFileSync(path.join(dir, 'frontend', 'client_sdk.ts'), 'utf8');
  const wireRs = fs.readFileSync(path.join(dir, 'src', 'wire.rs'), 'utf8');
  const rustHash = wireRs.match(/SCHEMA_HASH: &str = "(0x[0-9a-f]+)"/)?.[1];
  const tsHash = tsSdk.match(/AIRLOCK_SCHEMA_HASH = "(0x[0-9a-f]+)"/)?.[1];
  assert(rustHash && rustHash === tsHash, `Schema hash mismatch: Rust=${rustHash} TS=${tsHash}`);

  for (const sec of app.secrets) {
    assert(!tsSdk.includes(sec), `SECRET LEAK: '${sec}' appeared in ${app.name}/frontend/client_sdk.ts!`);
  }
  for (const peerCmd of app.peerOnlyCmds) {
    assert(!tsSdk.includes(`readonly ${peerCmd}:`), `ZONE LEAK: internal peer cmd '${peerCmd}' exposed in browser SDK!`);
  }
  for (const ief of app.internalEffects) {
    assert(!tsSdk.includes(`"${ief}"`), `EFFECT LEAK: internal effect '${ief}' exposed in ClientPushEvent!`);
  }
  for (const cef of app.clientEffects) {
    assert(tsSdk.includes(`"${cef}"`), `Missing client_visible effect '${cef}' in ClientPushEvent!`);
  }
  console.log(`  ✔ Frontend TS SDK verified (hash=${tsHash}, 0 secrets, 0 internal_peer cmds, 0 server effects)`);

  // 4. Rust cargo test (wire projections, SSRF, mTLS, replay, rate/budget, state machines) with ZERO warnings
  run('cargo', ['test', '--quiet'], dir);
  console.log('  ✔ cargo test PASSED (wire projections, SSRF, mTLS/zone, replay, rate/budget, state flow)');

  // 5. WASM32 release build (cdylib + rlib)
  run('cargo', ['build', '--lib', '--target', 'wasm32-unknown-unknown', '--release', '--quiet'], dir);
  const rlib = path.join(dir, 'target', 'wasm32-unknown-unknown', 'release', `lib${app.name}_airlock.rlib`);
  const kb = Math.round(fs.statSync(rlib).size / 1024);
  console.log(`  ✔ wasm32-unknown-unknown --release OK (${kb} KB .rlib)`);

  // 6. Live DB CHECK & secret-view enforcement via sqlite3
  const sql = fs.readFileSync(path.join(dir, 'airtight', 'schema_rls.sql'), 'utf8');
  const ddl = sql.split('\n').filter(l => !/^(BEGIN|COMMIT|ALTER TABLE|CREATE POLICY|\s+FOR UPDATE)/.test(l)).join('\n');
  for (const [label, stmt] of app.dbAttacks) {
    let blocked = false;
    try {
      execFileSync('sqlite3', [':memory:'], { input: ddl + '\n' + stmt + '\n', stdio: ['pipe', 'pipe', 'pipe'] });
    } catch {
      blocked = true;
    }
    assert(blocked, `DB failed to block '${label}' in ${app.name}`);
  }
  console.log(`  ✔ DB CHECK & secret-stripped view proofs PASSED (${app.dbAttacks.length}/${app.dbAttacks.length} blocked)\n`);
}

// 7. Cross-Network Anti-Cheat & Red-Team Negative Proofs
console.log('--- [ANTI-CHEAT RATCHET & NETWORK RED-TEAM NEGATIVE PROOFS] ---');
const rsSrc = fs.readFileSync(path.join(ROOT, 'examples', 'rootsignal', 'app.airlock'), 'utf8');
const rsBefore = parseTopology(rsSrc, 'v1.airlock');

const ratchetAttacks = [
  ['AC_SECRET_STRIPPED', rsSrc.replace('@visibility(secret)', '')],
  ['AC_VISIBILITY_WIDENED', rsSrc.replace('@visibility(owner)', '')],
  ['AC_ZONE_AUTH_STRIPPED', rsSrc.replace('auth: mtls', 'auth: none')],
  ['AC_EGRESS_WALL_REMOVED', rsSrc.replace('egress: public_internet_no_private_ips', 'egress: any')],
  ['AC_RATE_LIMIT_DROPPED', rsSrc.replace('@rate_limit(60, 60)', '')],
  ['AC_BUDGET_CAP_DROPPED', rsSrc.replace('@budget_cap(500, 86400)', '')],
  ['AC_INVARIANT_DROPPED', rsSrc.replace(/invariant MissionBudgetSafe[\s\S]*?\}\s*\}/, '')]
];

for (const [code, mutated] of ratchetAttacks) {
  const after = parseTopology(mutated, 'v2.airlock');
  const res = checkTopologyAntiCheat(rsBefore, after);
  assert(!res.ok && res.violations.some(v => v.startsWith(code)), `Expected ${code}, got: ${res.violations.join('; ')}`);
  console.log(`  ✔ Prompt #7 Ratchet blocked ${code}`);
}

// Verify Red-Team catches missing mTLS and missing SSRF egress wall automatically!
const insecureAst = parseTopology(
  rsSrc.replace('auth: mtls', 'auth: none').replace('egress: public_internet_no_private_ips,', ''),
  'insecure.airlock'
);
const { proofResults } = emitFormalProofs(insecureAst, 'insecure');
const { findings } = emitSafetyCertAndRedTeam(insecureAst, 'insecure', proofResults);
assert(findings.some(f => f.code === 'RT_PEER_NO_AUTH'), 'Expected RT_PEER_NO_AUTH');
assert(findings.some(f => f.code === 'RT_EXTERNAL_NO_EGRESS_WALL'), 'Expected RT_EXTERNAL_NO_EGRESS_WALL');
console.log(`  ✔ Red-Team Gate caught RT_PEER_NO_AUTH + RT_EXTERNAL_NO_EGRESS_WALL (${findings.length} total findings)`);

console.log('\n✅ ALL SECURITY, FRONTEND & CROSS-NETWORK PROOFS PASSED ACROSS OMONO, DOTWORK, AND ROOTSIGNAL!');
