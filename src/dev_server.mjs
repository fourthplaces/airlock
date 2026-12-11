// Airlock v1.0 Turnkey Live Dev Server (`airlock dev [dir] [port]`)
// 1. Rebuilds all security layers from `app.airlock`
// 2. Compiles & spawns the REAL Rust `airlock_host` binary (zero mocks!)
// 3. Serves HTTP JSON API + interactive Paperclip-styled "Try to Hack It" Trust Console

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { execFileSync, spawn } from 'node:child_process';
import readline from 'node:readline';
import { buildProject } from './engine.mjs';
import { verifyAgainstLock } from './lockfile.mjs';

function renderConsoleHtml(appName, schemaHash, lockStatus, certificate) {
  const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Airlock v1.0 — Airtight Console (${esc(appName)})</title>
<style>
  :root { --bg:#0b0f17; --panel:#121826; --border:#233047; --text:#e6edf7; --muted:#8fa3bf; --safe:#22c55e; --danger:#ef4444; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:20px; }
  .header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }
  .badge { background:#0ea5e922; color:var(--accent); border:1px solid #38bdf855; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; }
  .badge.ok { background:#22c55e22; color:var(--safe); border-color:#22c55e55; }
  h1 { margin:4px 0 0; font-size:20px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:16px; }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }
  .panel.full { grid-column:1 / -1; }
  h2 { margin:0 0 12px; font-size:15px; color:var(--accent); letter-spacing:.02em; }
  .row { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
  button { background:#1c2638; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 12px; cursor:pointer; font-size:13px; font-weight:600; }
  button:hover { border-color:var(--accent); }
  button.active { background:#0ea5e933; border-color:var(--accent); color:#fff; }
  button.attack { background:#ef444418; border-color:#ef444455; color:#fca5a5; text-align:left; }
  button.attack:hover { border-color:var(--danger); background:#ef444430; }
  pre { background:#070a10; border:1px solid #1b2436; border-radius:8px; padding:12px; overflow:auto; font-size:12px; line-height:1.45; margin:0; color:#cfe0f5; }
  .log { max-height:240px; }
  .muted { color:var(--muted); font-size:12px; }
</style>
</head>
<body>
  <header class="header">
    <div>
      <span class="badge">AIRLOCK v1.0 LIVE RUST KERNEL</span>
      <span class="badge ok">SCHEMA ${esc(schemaHash)}</span>
      <span class="badge ${lockStatus.ok ? 'ok' : ''}">${lockStatus.ok ? 'airlock.lock VERIFIED' : 'UNLOCKED'}</span>
      <h1>Airtight Security Console — ${esc(appName.toUpperCase())}</h1>
    </div>
    <div class="row">
      <button id="who-alice" class="active" onclick="setWho('alice')">👤 Alice (Owner)</button>
      <button id="who-mallory" onclick="setWho('mallory')">🕵️ Mallory (Attacker)</button>
      <button id="who-admin" onclick="setWho('admin')">🔑 Admin (Root)</button>
    </div>
  </header>

  <main class="grid">
    <section class="panel">
      <h2>1. Live Server-Projected Wire DTO (Notice: ZERO otp_hash!)</h2>
      <div class="row">
        <button onclick="runCmd('DepositFunds','5000')">+ Deposit $50</button>
        <button onclick="runCmd('ReserveFunds','2000')">Reserve $20</button>
        <button onclick="runCmd('RequestOtp','0')">Request OTP</button>
        <button onclick="runCmd('AddNote','hello')">Add Public Note</button>
        <button onclick="runCmd('TriggerRollup','1')">Trigger Rollup</button>
      </div>
      <pre id="state-json">Loading live Rust kernel...</pre>
    </section>

    <section class="panel">
      <h2>2. Try to Hack It (Live Attacks Against Compiled Rust wire.rs)</h2>
      <p class="muted">Every click sends a real exploit attempt directly into the compiled Rust security kernel.</p>
      <div class="row" style="flex-direction:column;">
        <button class="attack" onclick="runAttack('ssrf_metadata')">🔴 SSRF → AWS/GCP Metadata (http://169.254.169.254)</button>
        <button class="attack" onclick="runAttack('ssrf_lookalike')">🔴 SSRF → Lookalike Host (https://api.twilio.com.evil.com)</button>
        <button class="attack" onclick="runAttack('zone_bypass')">🔴 Zone Bypass → Browser calling mTLS CaptureFunds</button>
        <button class="attack" onclick="runAttack('replay')">🔴 Replay Attack → Resend Captured Nonce</button>
        <button class="attack" onclick="runAttack('cross_tenant')">🔴 Cross-Tenant Read → Mallory reading Alice's Private Space</button>
        <button class="attack" onclick="runAttack('sms_pumping')">🔴 SMS Pumping → 4th Twilio OTP within 600s</button>
        <button class="attack" onclick="runAttack('negative_money')">🔴 Overdraft Attack → Reserve $99,999.99</button>
      </div>
      <pre id="attack-log" class="log">Click any attack above to watch the Rust wall block it live.</pre>
    </section>

    <section class="panel full">
      <h2>3. Plain-English Safety Certificate (Compiled Mechanically From app.airlock)</h2>
      <pre>${esc(certificate)}</pre>
    </section>
  </main>

<script>
let currentWho = 'alice';
const logs = [];
function log(entry) {
  logs.unshift(new Date().toLocaleTimeString() + '  ' + JSON.stringify(entry));
  document.getElementById('attack-log').textContent = logs.slice(0, 12).join('\\n');
}
async function refresh() {
  const r = await fetch('/api/state?who=' + currentWho);
  const data = await r.json();
  document.getElementById('state-json').textContent = JSON.stringify(data, null, 2);
}
function setWho(w) {
  currentWho = w;
  for (const k of ['alice','mallory','admin']) document.getElementById('who-'+k).classList.toggle('active', k === w);
  refresh();
}
async function runCmd(cmd, arg) {
  const r = await fetch('/api/cmd', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ who: currentWho, cmd, arg }) });
  log(await r.json());
  refresh();
}
async function runAttack(kind) {
  const r = await fetch('/api/attack', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ kind }) });
  log(await r.json());
  refresh();
}
refresh();
</script>
</body>
</html>`;
}

export function startDevServer(dir, port = 4111) {
  const absDir = path.resolve(dir);
  const built = buildProject(absDir);
  const lockStatus = verifyAgainstLock(absDir);

  const hostBinSrc = path.join(absDir, 'src', 'bin', 'airlock_host.rs');
  if (!fs.existsSync(hostBinSrc)) {
    throw new Error(`No runnable host binary found at ${hostBinSrc}`);
  }

  // Compile the real Rust host binary
  execFileSync('cargo', ['build', '--bin', 'airlock_host', '--quiet'], {
    cwd: absDir,
    env: { ...process.env, RUSTC_WRAPPER: '' },
    stdio: 'inherit'
  });

  const binPath = path.join(absDir, 'target', 'debug', 'airlock_host');
  const child = spawn(binPath, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const rl = readline.createInterface({ input: child.stdout });
  const queue = [];

  rl.on('line', line => {
    const resolve = queue.shift();
    if (resolve) resolve(JSON.parse(line));
  });

  function sendRust(op) {
    return new Promise(resolve => {
      queue.push(resolve);
      child.stdin.write(op + '\n');
    });
  }

  const html = renderConsoleHtml(built.appName, built.schemaHash, lockStatus, built.certificate);

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://127.0.0.1:${port}`);
    const sendJson = obj => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(obj));
    };

    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }
    if (req.method === 'GET' && url.pathname === '/api/state') {
      const who = (url.searchParams.get('who') || 'alice').replace(/[^a-z]/g, '');
      return sendJson(await sendRust(`STATE|${who}`));
    }
    if (req.method === 'POST' && (url.pathname === '/api/cmd' || url.pathname === '/api/attack')) {
      let body = '';
      for await (const chunk of req) body += chunk;
      const parsed = JSON.parse(body || '{}');
      if (url.pathname === '/api/cmd') {
        const who = String(parsed.who || 'alice').replace(/[|\n]/g, '');
        const cmd = String(parsed.cmd || '').replace(/[|\n]/g, '');
        const arg = String(parsed.arg ?? '0').replace(/[|\n]/g, '');
        return sendJson(await sendRust(`CMD|${who}|${cmd}|${arg}`));
      }
      const kind = String(parsed.kind || '').replace(/[|\n]/g, '');
      return sendJson(await sendRust(`ATTACK|${kind}`));
    }
    res.writeHead(404);
    res.end('Not found');
  });

  server.listen(port, '127.0.0.1', () => {
    console.log(`🛡️  AIRLOCK DEV LIVE [${built.appName}] -> http://127.0.0.1:${port}`);
    console.log(`   Real Rust kernel: ${binPath}`);
    console.log(`   Schema hash:      ${built.schemaHash}`);
  });

  const cleanup = () => { child.kill(); server.close(); };
  process.on('SIGINT', cleanup);
  process.on('SIGTERM', cleanup);
  return { server, child, cleanup };
}
