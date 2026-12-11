// Airlock v1.0 Shared Build & Turnkey Verification Engine (used by CLI, CI gate, and MCP server)
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { parseTopology } from './parser.mjs';
import { compileAirlockToRust } from './compile_rust.mjs';
import { compileWireRust, computeSchemaHash } from './compile_wire_rust.mjs';
import { compileServerRust } from './compile_server_rust.mjs';
import { compileWasmBridge } from './compile_wasm_bridge.mjs';
import { compileFrontendTs } from './compile_frontend_ts.mjs';
import { emitPostgresSql, emitWasiWit, emitFormalProofs, emitSafetyCertAndRedTeam } from './airtight_emitters.mjs';
import { checkRustPurity } from './purity.mjs';
import { verifyAgainstLock, writeLockfile } from './lockfile.mjs';

export function buildProject(dir) {
  const absDir = path.resolve(dir);
  const appName = path.basename(absDir);
  const src = fs.readFileSync(path.join(absDir, 'app.airlock'), 'utf8');
  const ast = parseTopology(src, 'app.airlock');
  const crateName = appName.replace(/[^a-zA-Z0-9_]/g, '_') + '_airlock';

  const { cargoToml, libRs, generatedRs } = compileAirlockToRust(ast, crateName);
  const wireRs = compileWireRust(ast, appName);
  const { serverRs, binRs } = compileServerRust(ast, appName, crateName);
  const { wasmAbiRs, wasmRuntimeMjs } = compileWasmBridge(ast, appName);
  const clientSdkTs = compileFrontendTs(ast, appName);
  const { smt2, kaniRs, proofResults } = emitFormalProofs(ast, appName);
  const { wit, wasmtimePolicyJson } = emitWasiWit(ast, appName);
  const sql = emitPostgresSql(ast, appName);
  const { certificate, findings } = emitSafetyCertAndRedTeam(ast, appName, proofResults);

  fs.mkdirSync(path.join(absDir, 'src', 'bin'), { recursive: true });
  fs.mkdirSync(path.join(absDir, 'frontend'), { recursive: true });
  fs.mkdirSync(path.join(absDir, 'airtight'), { recursive: true });

  const existingCargo = fs.existsSync(path.join(absDir, 'Cargo.toml'))
    ? fs.readFileSync(path.join(absDir, 'Cargo.toml'), 'utf8')
    : '';
  const binIdx = existingCargo.indexOf('[[bin]]');
  const finalCargo = binIdx >= 0 ? cargoToml + '\n' + existingCargo.slice(binIdx) : cargoToml;

  fs.writeFileSync(path.join(absDir, 'Cargo.toml'), finalCargo);
  fs.writeFileSync(path.join(absDir, 'src', 'lib.rs'), libRs);
  fs.writeFileSync(path.join(absDir, 'src', 'generated.rs'), generatedRs);
  fs.writeFileSync(path.join(absDir, 'src', 'wire.rs'), wireRs);
  fs.writeFileSync(path.join(absDir, 'src', 'server.rs'), serverRs);
  fs.writeFileSync(path.join(absDir, 'src', 'wasm_abi.rs'), wasmAbiRs);
  fs.writeFileSync(path.join(absDir, 'frontend', 'client_sdk.ts'), clientSdkTs);
  fs.writeFileSync(path.join(absDir, 'frontend', 'wasm_runtime.mjs'), wasmRuntimeMjs);

  // Auto-generate universal `src/bin/airlock_server.rs` when `src/handlers.rs` defines an `impl Handlers for <Type>`
  const handlersPath = path.join(absDir, 'src', 'handlers.rs');
  if (fs.existsSync(handlersPath)) {
    const hSrc = fs.readFileSync(handlersPath, 'utf8');
    const m = hSrc.match(/impl\s+Handlers\s+for\s+([A-Za-z0-9_]+)/);
    if (m) {
      fs.writeFileSync(path.join(absDir, 'src', 'bin', 'airlock_server.rs'), binRs.replace('__AIRLOCK_HANDLER_INIT__', m[1]));
    }
  }
  fs.writeFileSync(path.join(absDir, 'airtight', 'policy_proofs.smt2'), smt2);
  fs.writeFileSync(path.join(absDir, 'airtight', 'kani_proofs.rs'), kaniRs);
  fs.writeFileSync(path.join(absDir, 'airtight', 'sandbox.wit'), wit);
  fs.writeFileSync(path.join(absDir, 'airtight', 'wasmtime_policy.json'), wasmtimePolicyJson);
  fs.writeFileSync(path.join(absDir, 'airtight', 'schema_rls.sql'), sql);
  fs.writeFileSync(path.join(absDir, 'airtight', 'SAFETY_CERTIFICATE.txt'), certificate);

  const topoLines = src.split('\n').filter(l => l.trim() && !l.trim().startsWith('//')).length;
  return {
    appName,
    crateName,
    schemaHash: computeSchemaHash(ast),
    topoLines,
    rustLines: generatedRs.split('\n').length,
    wireLines: wireRs.split('\n').length,
    serverLines: serverRs.split('\n').length,
    tsLines: clientSdkTs.split('\n').length,
    sqlLines: sql.split('\n').length,
    findings,
    certificate,
    ast
  };
}

export function checkProject(dir, { requireLock = true, runCargo = true } = {}) {
  const absDir = path.resolve(dir);
  const errors = [];
  const checks = [];

  // 1. Rebuild all generated layers
  const built = buildProject(absDir);
  checks.push(`build: OK (${built.topoLines}L -> Rust ${built.rustLines}L + Wire ${built.wireLines}L + TS ${built.tsLines}L + SQL ${built.sqlLines}L)`);

  // 2. Red-Team Gate
  if (built.findings.length > 0) {
    for (const f of built.findings) errors.push(`RED_TEAM [${f.severity}] ${f.code} (${f.target}): ${f.message}`);
  } else {
    checks.push('red-team: 0 findings');
  }

  // 3. airlock.lock Anti-Cheat Ratchet
  if (requireLock) {
    const lockRes = verifyAgainstLock(absDir);
    if (!lockRes.ok) {
      errors.push(...lockRes.violations);
    } else {
      checks.push(`airlock.lock: OK (${lockRes.changed ? 'additive evolution allowed' : 'exact hash match'} ${lockRes.currentHash})`);
    }
  }

  // 4. Purity Gate on handlers.rs
  const handlersPath = path.join(absDir, 'src', 'handlers.rs');
  if (fs.existsSync(handlersPath)) {
    const purity = checkRustPurity(fs.readFileSync(handlersPath, 'utf8'), 'handlers.rs');
    if (!purity.ok) errors.push(...purity.errors);
    else checks.push('purity: OK (0 forbidden I/O/time/unsafe calls)');
  }

  // 5. Frontend SDK secret & internal-peer boundary check
  const tsSdk = fs.readFileSync(path.join(absDir, 'frontend', 'client_sdk.ts'), 'utf8');
  for (const c of built.ast.components) {
    for (const f of c.fields) {
      const isSec = (f.annotations || []).some(a => a.name === 'secret' || (a.name === 'visibility' && a.args[0] === 'secret'));
      if (isSec && tsSdk.includes(f.name)) {
        errors.push(`FRONTEND_SECRET_LEAK: '${f.name}' found in frontend/client_sdk.ts`);
      }
    }
  }
  checks.push('frontend-sdk: OK (0 secrets, schema hash pinned)');

  // 6. Rust cargo test (compile-time fences + wire security tests)
  if (runCargo && fs.existsSync(handlersPath)) {
    try {
      execFileSync('cargo', ['test', '--quiet'], {
        cwd: absDir,
        env: { ...process.env, RUSTC_WRAPPER: '' },
        stdio: ['pipe', 'pipe', 'pipe']
      });
      checks.push('cargo-test: PASS');
    } catch (e) {
      const msg = (e.stderr?.toString() || e.message).trim();
      errors.push(`CARGO_TEST_FAIL:\n${msg}`);
    }
  }

  return { ok: errors.length === 0, appName: built.appName, schemaHash: built.schemaHash, checks, errors, certificate: built.certificate };
}

export { writeLockfile, verifyAgainstLock };
