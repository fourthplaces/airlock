#!/usr/bin/env node
// End-to-End Verification of the No-Brainer Wedge:
//   1. Signed airlock.lock + `airlock check` CI gate + tamper detection
//   2. Live JSON-RPC stdio MCP server (`airlock mcp`)
//   3. Live compiled Rust `airlock_host` + HTTP console (`airlock dev`) firing all 7 live attacks!

import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { verifyAgainstLock } from '../src/lockfile.mjs';
import { startDevServer } from '../src/dev_server.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const ENV = { ...process.env, RUSTC_WRAPPER: '' };

function run(args) {
  return execFileSync('node', ['src/cli.mjs', ...args], { cwd: ROOT, env: ENV, stdio: ['pipe', 'pipe', 'pipe'] }).toString('utf8');
}

console.log('=== AIRLOCK WEDGE VERIFICATION (LOCKFILE + MCP + LIVE RUST SERVER) ===\n');

// 1. Approve & Check all 3 real apps (Omono, Dotwork, RootSignal)
for (const app of ['omono', 'dotwork', 'rootsignal']) {
  const dir = path.join(ROOT, 'examples', app);
  run(['approve', dir]);
  const chk = run(['check', dir]);
  assert(chk.includes('AIRLOCK CHECK PASSED'), `Expected check pass for ${app}`);
  console.log(`✔ [${app}] airlock approve + airlock check PASSED (signed airlock.lock verified)`);
}

// 1b. Verify lockfile tamper detection!
const omonoLockPath = path.join(ROOT, 'examples', 'omono', 'airlock.lock');
const origLock = fs.readFileSync(omonoLockPath, 'utf8');
try {
  const tampered = JSON.parse(origLock);
  tampered.schema_hash = '0x0000000000000000';
  fs.writeFileSync(omonoLockPath, JSON.stringify(tampered, null, 2));
  const tamperRes = verifyAgainstLock(path.join(ROOT, 'examples', 'omono'));
  assert(!tamperRes.ok && tamperRes.tampered, 'Expected LOCK_TAMPERED detection!');
  console.log('✔ [lockfile] Tampered airlock.lock caught immediately (LOCK_TAMPERED)');
} finally {
  fs.writeFileSync(omonoLockPath, origLock);
}

// 2. Live MCP Server JSON-RPC over stdio
const mcpInput = [
  JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
  JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
  JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'airlock_spec_guide', arguments: {} } }),
  JSON.stringify({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'airlock_propose',
      arguments: {
        app_name: 'omono',
        topology_source: fs.readFileSync(path.join(ROOT, 'examples', 'omono', 'app.airlock'), 'utf8')
      }
    }
  }),
  JSON.stringify({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: { name: 'airlock_verify', arguments: { dir: path.join(ROOT, 'examples', 'omono'), run_cargo: false } }
  })
].join('\n') + '\n';

const mcpOut = execFileSync('node', ['src/mcp.mjs'], { cwd: ROOT, input: mcpInput, stdio: ['pipe', 'pipe', 'pipe'] }).toString('utf8');
const mcpLines = mcpOut.trim().split('\n').map(l => JSON.parse(l));
assert.equal(mcpLines.length, 5);
assert.equal(mcpLines[0].result.serverInfo.name, 'airlock-mcp');
assert.equal(mcpLines[1].result.tools.length, 5);
assert(mcpLines[2].result.content[0].text.includes('Airlock v1.0'));
const proposeJson = JSON.parse(mcpLines[3].result.content[0].text);
assert.equal(proposeJson.ok, true);
assert.equal(proposeJson.red_team_findings_count, 0);
const verifyJson = JSON.parse(mcpLines[4].result.content[0].text);
assert.equal(verifyJson.ok, true);
console.log('✔ [airlock-mcp] Live JSON-RPC stdio verified (initialize, 5 tools, propose, verify)');

// 3. Live Compiled Rust `airlock_host` + HTTP Showcase Server + All 7 Live Attacks!
const PORT = 4199;
const { cleanup } = startDevServer(path.join(ROOT, 'examples', 'omono'), PORT);

try {
  // Wait briefly for server socket
  await new Promise(r => setTimeout(r, 250));

  const html = await (await fetch(`http://127.0.0.1:${PORT}/`)).text();
  assert(html.includes('Airtight Security Console — OMONO') && html.includes('airlock.lock VERIFIED'));

  // Alice sees her phone_last4 & private space; Mallory gets redacted phone_last4=null & Forbidden!
  const aliceState = await (await fetch(`http://127.0.0.1:${PORT}/api/state?who=alice`)).json();
  assert.equal(aliceState.account.phone_last4, '4242');
  assert.equal(aliceState.account.otp_hash_present_in_dto, false);
  assert.equal(aliceState.private_space.allowed, true);

  const malloryState = await (await fetch(`http://127.0.0.1:${PORT}/api/state?who=mallory`)).json();
  assert.equal(malloryState.account.phone_last4, null);
  assert.equal(malloryState.private_space.allowed, false);
  assert.equal(malloryState.private_space.error, 'Forbidden');

  // Execute real state-mutating commands through the compiled Rust kernel
  const dep = await (await fetch(`http://127.0.0.1:${PORT}/api/cmd`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ who: 'alice', cmd: 'DepositFunds', arg: '2500' })
  })).json();
  assert.equal(dep.ok, true);

  const afterDep = await (await fetch(`http://127.0.0.1:${PORT}/api/state?who=alice`)).json();
  assert.equal(afterDep.wallet.balance_cents, 7500);

  // Fire ALL 7 live exploits directly against the compiled Rust security kernel!
  const attacks = [
    ['ssrf_metadata', 'SsrfBlocked'],
    ['ssrf_lookalike', 'SsrfBlocked'],
    ['zone_bypass', 'ZoneViolation'],
    ['replay', 'ReplayDetected'],
    ['cross_tenant', 'Forbidden'],
    ['sms_pumping', 'RateLimitExceeded'],
    ['negative_money', 'Rejected']
  ];
  for (const [kind, expectedErr] of attacks) {
    const res = await (await fetch(`http://127.0.0.1:${PORT}/api/attack`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind })
    })).json();
    assert(res.blocked && res.result.includes(expectedErr), `Attack ${kind} did not return ${expectedErr}: ${JSON.stringify(res)}`);
  }
  console.log(`✔ [airlock dev] Live compiled Rust kernel + HTTP console verified (wire redaction + commands + 7/7 live exploits blocked)`);
} finally {
  cleanup();
}

console.log('\n✅ ALL NO-BRAINER WEDGE CHECKS PASSED!');
