// Airlock v1.0 Pure-Topology Security & Protocol Parser
// Zero imperative control flow — declares ONLY structural truth:
//   - network zones (trust boundary, auth scheme, egress allowlist, replay window)
//   - types & actor identity (server-verified, NEVER client-supplied)
//   - components (@consistency, @visibility) & entities & resources
//   - commands + world-aware default-deny policies + @zone / @rate_limit
//   - events + @zone / @replay_window
//   - effects (@zone, @egress, @rate_limit, @budget_cap, client_visible)
//   - pure topology state machines (states, legal transitions, declared effects)
//   - executable safety invariants

const KEYWORDS = new Set([
  'network', 'zone', 'trust', 'auth', 'egress', 'replay_window_s',
  'type', 'enum', 'actor', 'component', 'entity', 'resource',
  'command', 'event', 'policy', 'authority', 'allow', 'effect', 'client_visible',
  'fire_and_forget', 'machine', 'on', 'initial', 'state', 'terminal', 'any', 'same',
  'emits', 'reads', 'writes', 'invariant', 'forall', 'exists', 'in', 'get', 'in_state',
  'true', 'false', 'null', 'required', 'optional'
]);

export function tokenize(src, file = 'app.airlock') {
  const toks = [];
  let i = 0, line = 1, col = 1;
  const push = (type, value, l, c) => toks.push({ type, value, line: l, col: c, file });
  while (i < src.length) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r') { i++; col++; continue; }
    if (ch === '\n') { i++; line++; col = 1; continue; }
    if (ch === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') { i++; col++; }
      continue;
    }
    if (ch === '"') {
      const sl = line, sc = col; i++; col++;
      let s = '';
      while (i < src.length && src[i] !== '"') {
        if (src[i] === '\\' && i + 1 < src.length) { s += src[i + 1]; i += 2; col += 2; continue; }
        s += src[i++]; col++;
      }
      if (i >= src.length) throw new Error(`${file}:${sl}:${sc}: Unterminated string`);
      i++; col++;
      push('string', s, sl, sc); continue;
    }
    if (ch >= '0' && ch <= '9') {
      const sl = line, sc = col;
      let n = '';
      while (i < src.length && src[i] >= '0' && src[i] <= '9') { n += src[i++]; col++; }
      push('number', Number(n), sl, sc); continue;
    }
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_') {
      const sl = line, sc = col;
      let id = '';
      while (i < src.length && /[a-zA-Z0-9_]/.test(src[i])) { id += src[i++]; col++; }
      push(KEYWORDS.has(id) ? 'kw' : 'ident', id, sl, sc); continue;
    }
    const two = src.slice(i, i + 2);
    if (['->', '=>', '==', '!=', '<=', '>=', '&&', '||'].includes(two)) {
      push('op', two, line, col); i += 2; col += 2; continue;
    }
    if ('{}[]().,:;+-*/%<>!=|@'.includes(ch)) {
      push('punc', ch, line, col); i++; col++; continue;
    }
    throw new Error(`${file}:${line}:${col}: Unexpected char '${ch}'`);
  }
  push('eof', '', line, col);
  return toks;
}

export function parseTopology(src, file = 'app.airlock') {
  const p = new TopoParser(tokenize(src, file), file);
  return p.parseFile();
}

class TopoParser {
  constructor(toks, file) { this.toks = toks; this.pos = 0; this.file = file; }
  peek(o = 0) { return this.toks[Math.min(this.pos + o, this.toks.length - 1)]; }
  next() { return this.toks[this.pos++]; }
  at(t, v) { const k = this.peek(); return k.type === t && (v === undefined || k.value === v); }
  expect(t, v) {
    const k = this.peek();
    if (k.type === t && (v === undefined || k.value === v)) return this.next();
    throw new Error(`${this.file}:${k.line}:${k.col}: Expected ${v ?? t}, got '${k.value || k.type}'`);
  }
  expectName() {
    const k = this.peek();
    if (k.type === 'ident' || k.type === 'kw') return this.next();
    throw new Error(`${this.file}:${k.line}:${k.col}: Expected identifier, got '${k.value || k.type}'`);
  }

  parseAnnotations() {
    const anns = [];
    while (this.at('punc', '@')) {
      this.next();
      const name = this.expectName().value;
      const args = [];
      if (this.at('punc', '(')) {
        this.next();
        while (!this.at('punc', ')') && !this.at('eof')) {
          const k = this.peek();
          if (k.type === 'string' || k.type === 'number') {
            args.push(this.next().value);
          } else {
            args.push(this.expectName().value);
          }
          if (this.at('punc', ',')) this.next();
        }
        this.expect('punc', ')');
      }
      anns.push({ name, args });
    }
    return anns;
  }

  parseFile() {
    const ast = {
      file: this.file,
      zones: [],
      types: [],
      actor: null,
      components: [],
      entities: [],
      resources: [],
      commands: [],
      events: [],
      policies: [],
      effects: [],
      machines: [],
      invariants: []
    };
    while (!this.at('eof')) {
      const anns = this.parseAnnotations();
      if (this.at('kw', 'client_visible')) {
        this.next();
        anns.push({ name: 'client_visible', args: [] });
      }
      if (this.at('kw', 'network')) {
        ast.zones.push(...this.parseNetworkBlock());
      } else if (this.at('kw', 'type')) ast.types.push(this.parseType());
      else if (this.at('kw', 'actor')) ast.actor = this.parseFieldDecl('actor');
      else if (this.at('kw', 'component')) { const c = this.parseNamedFieldDecl('component'); c.annotations = anns; ast.components.push(c); }
      else if (this.at('kw', 'resource')) { const r = this.parseNamedFieldDecl('resource'); r.annotations = anns; ast.resources.push(r); }
      else if (this.at('kw', 'entity')) { const e = this.parseEntity(); e.annotations = anns; ast.entities.push(e); }
      else if (this.at('kw', 'command')) { const c = this.parseCommand(); c.annotations = anns; ast.commands.push(c); }
      else if (this.at('kw', 'event')) { const ev = this.parseEvent(); ev.annotations = anns; ast.events.push(ev); }
      else if (this.at('kw', 'policy')) ast.policies.push(this.parsePolicy());
      else if (this.at('kw', 'effect')) { const ef = this.parseEffect(); ef.annotations = anns; ef.clientVisible = anns.some(a => a.name === 'client_visible'); ast.effects.push(ef); }
      else if (this.at('kw', 'machine')) ast.machines.push(this.parseMachine());
      else if (this.at('kw', 'invariant')) ast.invariants.push(this.parseInvariant());
      else throw new Error(`${this.file}:${this.peek().line}:${this.peek().col}: Unexpected '${this.peek().value}'`);
    }
    return ast;
  }

  parseNetworkBlock() {
    this.expect('kw', 'network');
    this.expect('punc', '{');
    const zones = [];
    while (!this.at('punc', '}') && !this.at('eof')) {
      this.expect('kw', 'zone');
      const name = this.expectName().value;
      this.expect('punc', '{');
      const z = { name, trust: 'external', auth: 'none', egress: null, replay_window_s: null };
      while (!this.at('punc', '}') && !this.at('eof')) {
        const key = this.expectName().value;
        this.expect('punc', ':');
        const k = this.peek();
        if (k.type === 'string' || k.type === 'number') z[key] = this.next().value;
        else z[key] = this.expectName().value;
        if (this.at('punc', ',')) this.next();
      }
      this.expect('punc', '}');
      zones.push(z);
    }
    this.expect('punc', '}');
    return zones;
  }

  parseType() {
    this.expect('kw', 'type');
    const name = this.expectName().value;
    this.expect('punc', '=');
    if (this.at('kw', 'enum')) {
      this.next();
      this.expect('punc', '{');
      const variants = [];
      while (!this.at('punc', '}') && !this.at('eof')) {
        variants.push(this.expectName().value);
        if (this.at('punc', ',')) this.next();
      }
      this.expect('punc', '}');
      return { kind: 'enum', name, variants };
    }
    const fields = this.parseFieldBlock();
    return { kind: 'struct', name, fields };
  }

  parseTypeExpr() {
    const base = this.expectName().value;
    if (this.at('punc', '<')) {
      this.next();
      const args = [];
      while (!this.at('punc', '>') && !this.at('eof')) {
        args.push(this.parseTypeExpr());
        if (this.at('punc', ',')) this.next();
      }
      this.expect('punc', '>');
      return { kind: 'generic', name: base, args };
    }
    return { kind: 'named', name: base };
  }

  parseFieldBlock() {
    this.expect('punc', '{');
    const fields = [];
    while (!this.at('punc', '}') && !this.at('eof')) {
      const annotations = this.parseAnnotations();
      const name = this.expectName().value;
      this.expect('punc', ':');
      const type = this.parseTypeExpr();
      fields.push({ name, type, annotations });
      if (this.at('punc', ',')) this.next();
    }
    this.expect('punc', '}');
    return fields;
  }

  parseFieldDecl(kw) {
    this.expect('kw', kw);
    return { fields: this.parseFieldBlock() };
  }

  parseNamedFieldDecl(kw) {
    this.expect('kw', kw);
    const name = this.expectName().value;
    const fields = this.parseFieldBlock();
    return { name, fields, annotations: [] };
  }

  parseIdentList() {
    this.expect('punc', '[');
    const items = [];
    while (!this.at('punc', ']') && !this.at('eof')) {
      items.push(this.expectName().value);
      if (this.at('punc', ',')) this.next();
    }
    this.expect('punc', ']');
    return items;
  }

  parseEntity() {
    this.expect('kw', 'entity');
    const name = this.expectName().value;
    this.expect('punc', '{');
    let required = [], optional = [];
    while (!this.at('punc', '}') && !this.at('eof')) {
      if (this.at('kw', 'required')) { this.next(); this.expect('punc', ':'); required = this.parseIdentList(); }
      else if (this.at('kw', 'optional')) { this.next(); this.expect('punc', ':'); optional = this.parseIdentList(); }
      else throw new Error(`Expected required/optional in entity ${name}`);
      if (this.at('punc', ',')) this.next();
    }
    this.expect('punc', '}');
    return { name, required, optional, annotations: [] };
  }

  parseParamList() {
    this.expect('punc', '(');
    const params = [];
    while (!this.at('punc', ')') && !this.at('eof')) {
      const name = this.expectName().value;
      this.expect('punc', ':');
      const type = this.parseTypeExpr();
      params.push({ name, type });
      if (this.at('punc', ',')) this.next();
    }
    this.expect('punc', ')');
    return params;
  }

  parseCommand() {
    this.expect('kw', 'command');
    const name = this.expectName().value;
    const params = this.parseParamList();
    let errType = { kind: 'named', name: 'string' };
    if (this.at('op', '->')) {
      this.next();
      const rt = this.parseTypeExpr();
      if (rt.kind === 'generic' && rt.name === 'Result' && rt.args[1]) errType = rt.args[1];
    }
    return { name, params, errType, annotations: [] };
  }

  parseEvent() {
    this.expect('kw', 'event');
    const name = this.expectName().value;
    const params = this.parseParamList();
    return { name, params, annotations: [] };
  }

  parsePolicy() {
    this.expect('kw', 'policy');
    this.expect('kw', 'command');
    const commandName = this.expectName().value;
    this.expect('punc', '{');
    let authority = 'server', allowExpr = null;
    while (!this.at('punc', '}') && !this.at('eof')) {
      if (this.at('kw', 'authority')) { this.next(); this.expect('punc', ':'); authority = this.expectName().value; }
      else if (this.at('kw', 'allow')) {
        this.next();
        this.expect('punc', '(');
        while (!this.at('punc', ')')) this.next();
        this.expect('punc', ')');
        this.expect('op', '=>');
        allowExpr = this.parseExpr();
      } else throw new Error(`Unexpected in policy ${commandName}`);
      if (this.at('punc', ',')) this.next();
    }
    this.expect('punc', '}');
    return { commandName, authority, allowExpr };
  }

  parseEffect() {
    this.expect('kw', 'effect');
    const name = this.expectName().value;
    const params = this.parseParamList();
    let mode = 'fire_and_forget';
    const callbackEvents = [];
    if (this.at('op', '->')) {
      this.next();
      if (this.at('kw', 'fire_and_forget')) { this.next(); mode = 'fire_and_forget'; }
      else if (this.at('kw', 'event')) {
        this.next(); mode = 'events';
        callbackEvents.push(this.expectName().value);
        while (this.at('punc', '|')) { this.next(); callbackEvents.push(this.expectName().value); }
      }
    }
    return { name, params, mode, callbackEvents, clientVisible: false, annotations: [] };
  }

  parseMachine() {
    this.expect('kw', 'machine');
    const name = this.expectName().value;
    this.expect('kw', 'on');
    const target = this.expectName().value;
    this.expect('punc', '{');
    let initial = null;
    const states = [];
    const anyEdges = [];
    while (!this.at('punc', '}') && !this.at('eof')) {
      if (this.at('kw', 'initial')) { this.next(); this.expect('punc', ':'); initial = this.expectName().value; }
      else if (this.at('kw', 'any')) {
        this.next(); this.expect('kw', 'state'); this.expect('punc', '{');
        while (!this.at('punc', '}') && !this.at('eof')) {
          anyEdges.push(this.parseEdge());
          if (this.at('punc', ';') || this.at('punc', ',')) this.next();
        }
        this.expect('punc', '}');
      } else if (this.at('kw', 'terminal') || this.at('kw', 'state')) {
        let terminal = false;
        if (this.at('kw', 'terminal')) { terminal = true; this.next(); }
        this.expect('kw', 'state');
        const sNames = [this.expectName().value];
        while (this.at('punc', '|')) { this.next(); sNames.push(this.expectName().value); }
        this.expect('punc', '{');
        const edges = [];
        while (!this.at('punc', '}') && !this.at('eof')) {
          edges.push(this.parseEdge());
          if (this.at('punc', ';') || this.at('punc', ',')) this.next();
        }
        this.expect('punc', '}');
        for (const sName of sNames) {
          states.push({ name: sName, terminal, edges: edges.map(e => ({ ...e })) });
        }
      } else throw new Error(`Unexpected '${this.peek().value}' in machine ${name}`);
      if (this.at('punc', ',')) this.next();
    }
    this.expect('punc', '}');
    return { name, target, initial, states, anyEdges };
  }

  parseEdge() {
    this.expect('kw', 'on');
    const triggerKind = this.expectName().value;
    const triggerName = this.expectName().value;
    this.expect('op', '->');
    const targets = [this.expectName().value];
    while (this.at('punc', '|')) {
      this.next();
      targets.push(this.expectName().value);
    }
    let emits = [];
    let writes = null;
    let reads = [];
    while (this.at('kw', 'emits') || this.at('kw', 'writes') || this.at('kw', 'reads')) {
      if (this.at('kw', 'emits')) { this.next(); emits = this.parseIdentList(); }
      else if (this.at('kw', 'writes')) { this.next(); writes = this.parseIdentList(); }
      else if (this.at('kw', 'reads')) { this.next(); reads = this.parseIdentList(); }
    }
    return { triggerKind, triggerName, targets, emits, writes, reads };
  }

  parseInvariant() {
    this.expect('kw', 'invariant');
    const name = this.expectName().value;
    this.expect('punc', '{');
    const expr = this.parseExpr();
    this.expect('punc', '}');
    return { name, expr };
  }

  parseExpr() { return this.parseOr(); }
  parseOr() { let l = this.parseAnd(); while (this.at('op', '||')) { this.next(); l = { kind: 'binary', op: '||', left: l, right: this.parseAnd() }; } return l; }
  parseAnd() { let l = this.parseEq(); while (this.at('op', '&&')) { this.next(); l = { kind: 'binary', op: '&&', left: l, right: this.parseEq() }; } return l; }
  parseEq() { let l = this.parseCmp(); while (this.at('op', '==') || this.at('op', '!=')) { const op = this.next().value; l = { kind: 'binary', op, left: l, right: this.parseCmp() }; } return l; }
  parseCmp() { let l = this.parseAdd(); while (['<','>','<=','>='].includes(this.peek().value)) { const op = this.next().value; l = { kind: 'binary', op, left: l, right: this.parseAdd() }; } return l; }
  parseAdd() { let l = this.parseUnary(); while (this.at('punc', '+') || this.at('punc', '-')) { const op = this.next().value; l = { kind: 'binary', op, left: l, right: this.parseUnary() }; } return l; }
  parseUnary() { if (this.at('punc', '!') || this.at('punc', '-')) { const op = this.next().value; return { kind: 'unary', op, expr: this.parseUnary() }; } return this.parsePostfix(); }
  parsePostfix() {
    let e = this.parsePrimary();
    while (this.at('punc', '.')) { this.next(); e = { kind: 'member', object: e, property: this.expectName().value }; }
    return e;
  }
  parsePrimary() {
    const t = this.peek();
    if (t.type === 'number') { this.next(); return { kind: 'literal', value: t.value, valueType: 'number' }; }
    if (t.type === 'string') { this.next(); return { kind: 'literal', value: t.value, valueType: 'string' }; }
    if (this.at('kw', 'true') || this.at('kw', 'false')) { this.next(); return { kind: 'literal', value: t.value === 'true', valueType: 'bool' }; }
    if (this.at('kw', 'null')) { this.next(); return { kind: 'literal', value: null, valueType: 'null' }; }
    if (this.at('punc', '(')) { this.next(); const e = this.parseExpr(); this.expect('punc', ')'); return e; }
    if (this.at('kw', 'get')) {
      this.next(); this.expect('punc', '(');
      const entityName = this.expectName().value;
      this.expect('punc', ',');
      const idExpr = this.parseExpr();
      this.expect('punc', ')');
      return { kind: 'get_entity', entityName, idExpr };
    }
    if (this.at('kw', 'in_state')) {
      this.next(); this.expect('punc', '(');
      const targetExpr = this.parseExpr();
      this.expect('punc', ',');
      const machineName = this.expectName().value;
      this.expect('punc', '.');
      const stateName = this.expectName().value;
      this.expect('punc', ')');
      return { kind: 'in_state', targetExpr, machineName, stateName };
    }
    if (this.at('kw', 'forall') || this.at('kw', 'exists')) {
      const op = this.next().value;
      const bindVar = this.expectName().value;
      this.expect('kw', 'in');
      const entityName = this.expectName().value;
      this.expect('punc', '{');
      const bodyExpr = this.parseExpr();
      this.expect('punc', '}');
      return { kind: 'quantifier', op, bindVar, entityName, bodyExpr };
    }
    if (t.type === 'ident' || t.type === 'kw') { this.next(); return { kind: 'ident', name: t.value }; }
    throw new Error(`${this.file}:${t.line}:${t.col}: Unexpected '${t.value}' in expr`);
  }
}
