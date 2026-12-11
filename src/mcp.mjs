// Airlock v1.0 Agent-Native MCP Server (JSON-RPC 2.0 over stdio, zero external dependencies)
// Plug directly into Antigravity, Claude Code, Cursor, or Codex:
//   { "command": "node", "args": ["/path/to/airlock/src/mcp.mjs"] }

import readline from 'node:readline';
import path from 'node:path';
import { parseTopology } from './parser.mjs';
import { computeSchemaHash } from './compile_wire_rust.mjs';
import { emitFormalProofs, emitSafetyCertAndRedTeam } from './airtight_emitters.mjs';
import { buildProject, checkProject, verifyAgainstLock } from './engine.mjs';

const SPEC_GUIDE = `# Airlock v1.0 Pure-Topology Security Contract Guide

A \`.airlock\` file declares ONLY structural security & state topology (ZERO if/for/set control flow):

1. \`network { zone <name> { trust: untrusted|internal_peer|external, auth: session|mtls|hmac_webhook|none, egress: "https://..."|public_internet_no_private_ips, replay_window_s: 60 } }\`
2. \`type Role = enum { Admin, Member }\`, \`actor { id: string, role: Role }\`
3. \`@consistency(authoritative|replicated_read) component Name { @visibility(secret|owner) field: Type }\`
4. \`entity Name { required: [CompA], optional: [] }\`
5. \`@zone(browser) @rate_limit(30, 60) command Foo(id: Id<Ent>, ...) -> Result<bool, Err>\`
6. \`policy command Foo { authority: server, allow(actor, cmd) => ... }\` (default-deny: every command requires a policy!)
7. \`@zone(twilio) @rate_limit(3, 600) @budget_cap(5000, 86400) effect CallApi(...) -> event Ok | Err\`
8. \`client_visible effect PushUi(...) -> fire_and_forget\`
9. \`machine Name on Ent { initial: S0, state S0 { on command Foo -> S1 | same emits [CallApi] }, terminal state Done {} }\`
10. \`invariant Safe { forall e in Ent { ... } }\`

Workflow:
  1. Call \`airlock_propose\` with draft \`.airlock\` -> show Safety Certificate + Red-Team findings to the user.
  2. Fix any Red-Team findings until 0 findings.
  3. Have user run \`airlock approve <dir>\` to write SHA-256 signed \`airlock.lock\`.
  4. Write normal Rust in \`src/handlers.rs\` inside compiler-generated capability fences.
  5. Loop on \`airlock_verify\` until all compile-time, purity, frontend, DB, and lockfile checks pass.`;

const TOOLS = [
  {
    name: 'airlock_spec_guide',
    description: 'Return the compact Airlock v1.0 pure-topology grammar and security workflow guide.',
    inputSchema: { type: 'object', properties: {} }
  },
  {
    name: 'airlock_propose',
    description: 'Audit a draft .airlock topology string in memory and return its Plain-English Safety Certificate, exhaustive policy proofs, and Red-Team security findings for human sign-off.',
    inputSchema: {
      type: 'object',
      properties: {
        app_name: { type: 'string', description: 'Short app identifier (e.g. omono)' },
        topology_source: { type: 'string', description: 'Complete contents of app.airlock' }
      },
      required: ['topology_source']
    }
  },
  {
    name: 'airlock_build',
    description: 'Compile <dir>/app.airlock into all 6 security layers: capability-fenced Rust, cross-network wire.rs, TypeScript frontend SDK, Postgres RLS/CHECK SQL, WASI 0.2 WIT, Z3/Kani proofs, and Safety Certificate.',
    inputSchema: {
      type: 'object',
      properties: { dir: { type: 'string', description: 'Path to project directory containing app.airlock' } },
      required: ['dir']
    }
  },
  {
    name: 'airlock_verify',
    description: 'Run the full Airlock security verification gate (build, Red-Team == 0, airlock.lock Anti-Cheat Ratchet, Rust Purity Gate, Frontend SDK boundary check, and cargo test).',
    inputSchema: {
      type: 'object',
      properties: {
        dir: { type: 'string', description: 'Path to project directory' },
        require_lock: { type: 'boolean', description: 'Require signed airlock.lock (default true)' },
        run_cargo: { type: 'boolean', description: 'Run cargo test (default true)' }
      },
      required: ['dir']
    }
  },
  {
    name: 'airlock_diff_lock',
    description: 'Check <dir>/app.airlock against the human-approved <dir>/airlock.lock via the Prompt #7 Anti-Cheat Ratchet.',
    inputSchema: {
      type: 'object',
      properties: { dir: { type: 'string', description: 'Path to project directory' } },
      required: ['dir']
    }
  }
];

export function handleMcpRequest(msg) {
  if (!msg || typeof msg !== 'object') return null;
  const { id, method, params } = msg;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'airlock-mcp', version: '0.1.0' }
      }
    };
  }
  if (method === 'notifications/initialized') return null;

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  }

  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    try {
      let text = '';
      if (name === 'airlock_spec_guide') {
        text = SPEC_GUIDE;
      } else if (name === 'airlock_propose') {
        const appName = args.app_name || 'app';
        const ast = parseTopology(args.topology_source, 'app.airlock');
        const schemaHash = computeSchemaHash(ast);
        const { proofResults } = emitFormalProofs(ast, appName);
        const { certificate, findings } = emitSafetyCertAndRedTeam(ast, appName, proofResults);
        text = JSON.stringify({
          ok: findings.length === 0,
          schema_hash: schemaHash,
          red_team_findings_count: findings.length,
          findings,
          certificate
        }, null, 2);
      } else if (name === 'airlock_build') {
        const res = buildProject(path.resolve(args.dir));
        text = JSON.stringify({
          ok: true,
          app: res.appName,
          schema_hash: res.schemaHash,
          lines: { topology: res.topoLines, rust: res.rustLines, wire: res.wireLines, frontend_ts: res.tsLines, postgres_sql: res.sqlLines },
          red_team_findings: res.findings
        }, null, 2);
      } else if (name === 'airlock_verify') {
        const res = checkProject(path.resolve(args.dir), {
          requireLock: args.require_lock !== false,
          runCargo: args.run_cargo !== false
        });
        text = JSON.stringify({ ok: res.ok, app: res.appName, schema_hash: res.schemaHash, checks: res.checks, errors: res.errors }, null, 2);
      } else if (name === 'airlock_diff_lock') {
        const res = verifyAgainstLock(path.resolve(args.dir));
        text = JSON.stringify(res, null, 2);
      } else {
        return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } };
      }
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }] } };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: { isError: true, content: [{ type: 'text', text: String(err?.message || err) }] }
      };
    }
  }

  if (id !== undefined) {
    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
  }
  return null;
}

export function startMcpServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', line => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = handleMcpRequest(req);
      if (res) process.stdout.write(JSON.stringify(res) + '\n');
    } catch (e) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: e.message } }) + '\n');
    }
  });
}

// Allow direct execution: `node src/mcp.mjs`
if (import.meta.url === `file://${process.argv[1]}`) {
  startMcpServer();
}
