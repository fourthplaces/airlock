#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { parseTopology } from './parser.mjs';
import { checkRustPurity } from './purity.mjs';
import { checkTopologyAntiCheat } from './anti_cheat.mjs';
import { buildProject, checkProject, writeLockfile } from './engine.mjs';
import { execFileSync, spawn } from 'node:child_process';
import { startMcpServer } from './mcp.mjs';
import { startDevServer } from './dev_server.mjs';

const [, , cmd, arg1, arg2] = process.argv;

if (cmd === 'build') {
  const b = buildProject(arg1);
  console.log(`AIRLOCK BUILD OK [${b.appName}]: ${b.topoLines}L topology -> Rust(${b.rustLines}L) + Wire(${b.wireLines}L) + FrontendTS(${b.tsLines}L) + Postgres(${b.sqlLines}L) + WIT + Z3/Kani | Red-Team findings: ${b.findings.length}`);
} else if (cmd === 'approve') {
  const dir = path.resolve(arg1);
  buildProject(dir);
  const res = writeLockfile(dir, { allowFindings: arg2 === '--force-red-team' });
  console.log(res.certificate);
  if (!res.ok) {
    console.error(`\n❌ ${res.error}`);
    process.exitCode = 1;
  } else {
    console.log(`\n✅ APPROVED & LOCKED -> ${res.lockPath}`);
    console.log(`   schema_hash: ${res.lock.schema_hash}`);
    console.log(`   lock_digest: ${res.lock.lock_digest.slice(0, 16)}...`);
  }
} else if (cmd === 'check') {
  const res = checkProject(arg1, {
    requireLock: !process.argv.includes('--no-lock'),
    runCargo: !process.argv.includes('--no-cargo')
  });
  for (const c of res.checks) console.log(`  ✔ ${c}`);
  if (!res.ok) {
    console.error(`\n❌ AIRLOCK CHECK FAILED [${res.appName}]:`);
    for (const e of res.errors) console.error(`  • ${e}`);
    process.exitCode = 1;
  } else {
    console.log(`\n✅ AIRLOCK CHECK PASSED [${res.appName}] (schema=${res.schemaHash})`);
  }
} else if (cmd === 'check-purity') {
  const p = path.resolve(arg1);
  const res = checkRustPurity(fs.readFileSync(p, 'utf8'), path.basename(p));
  for (const e of res.errors) console.log(e);
  if (res.ok) console.log(`PURITY OK: ${path.basename(p)}`);
  else process.exitCode = 1;
} else if (cmd === 'anti-cheat') {
  const a = parseTopology(fs.readFileSync(path.resolve(arg1), 'utf8'), arg1);
  const b = parseTopology(fs.readFileSync(path.resolve(arg2), 'utf8'), arg2);
  const res = checkTopologyAntiCheat(a, b);
  for (const v of res.violations) console.log(v);
  if (res.ok) console.log('ANTI-CHEAT OK (0 regressions)');
  else process.exitCode = 1;
} else if (cmd === 'mcp') {
  startMcpServer();
} else if (cmd === 'dev') {
  const dir = path.resolve(arg1 || 'examples/omono');
  const port = Number(arg2 || process.env.AIRLOCK_PORT || 4111);
  startDevServer(dir, port);
} else if (cmd === 'run') {
  const dir = path.resolve(arg1 || 'examples/omono');
  const port = Number(arg2 || process.env.AIRLOCK_PORT || 4120);
  buildProject(dir);
  execFileSync('cargo', ['build', '--bin', 'airlock_server', '--quiet'], {
    cwd: dir,
    env: { ...process.env, RUSTC_WRAPPER: '' },
    stdio: 'inherit'
  });
  const child = spawn(path.join(dir, 'target', 'debug', 'airlock_server'), [], {
    cwd: dir,
    env: {
      ...process.env,
      AIRLOCK_ADDR: `127.0.0.1:${port}`,
      AIRLOCK_DB_PATH: path.join(dir, '.airlock_dev.db'),
      AIRLOCK_SCHEMA_SQL: path.join(dir, 'airtight', 'schema_rls.sql')
    },
    stdio: 'inherit'
  });
  process.on('SIGINT', () => child.kill('SIGINT'));
  process.on('SIGTERM', () => child.kill('SIGTERM'));
} else {
  console.log(`Airlock v1.0 — Security-First Topology Compiler

Usage:
  airlock build <dir>              Compile .airlock -> Rust, Wire, Frontend TS, Postgres RLS/CHECK, WIT, Z3/Kani, Safety Cert
  airlock approve <dir>            Review Safety Certificate & write SHA-256 signed airlock.lock
  airlock check <dir>              Full CI/PR gate (build + Red-Team + airlock.lock anti-cheat + purity + frontend + cargo test)
  airlock dev [dir] [port]         Boot live compiled Rust security server + interactive Paperclip "Try to Hack It" console
  airlock mcp                      Start JSON-RPC stdio MCP server for Claude Code / Cursor / Antigravity / Codex
  airlock anti-cheat <v1> <v2>     Diff two .airlock files for security regressions
  airlock check-purity <file.rs>   Static purity gate for Rust handlers`);
  process.exitCode = 1;
}
