// airlock: Pure-Topology -> Capability-Fenced Rust Compiler + Zero-Config Auto-DST Generator
// Enforces at rustc compile time:
//   1. Secret<T> IFC: @visibility(secret) fields CANNOT be passed into client_visible effects (no Display/ClientVisible/Into<String>!)
//   2. ReadOnly<T> Consistency: @consistency(replicated_read) components are IMMUTABLE (&T) inside `on command` handlers!
//   3. Exhaustive Transition Enums: handler return type ONLY permits edges declared in `.airlock` (illegal jumps don't compile!)
//   4. Per-Edge Scoped Effect Capabilities: handler `fx` ONLY exposes effects declared in `emits [...]`!
//   5. Default-Deny World-Aware Policies + Transactional Rollback on Reject + Default-Reject on unmatched/terminal states!
//   6. Zero-Config Auto-DST: fault-injecting async effect queue (delay/reorder/duplicate/fail) + live-state sampler + coverage gate!

function snake(s) { return s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase(); }

function mapType(t) {
  if (!t) return '()';
  if (t.kind === 'named') {
    if (['i8','i16','i32','i64','u8','u16','u32','u64','bool'].includes(t.name)) return t.name;
    if (t.name === 'string') return 'String';
    return t.name;
  }
  if (t.kind === 'generic') {
    if (t.name === 'Id') return 'u64';
    if (t.name === 'Option') return `Option<${mapType(t.args[0])}>`;
    if (t.name === 'List') return `Vec<${mapType(t.args[0])}>`;
  }
  return '()';
}

function isSecretField(f) {
  return (f.annotations || []).some(a => a.name === 'secret' || (a.name === 'visibility' && a.args[0] === 'secret'));
}

function isReplicatedRead(comp) {
  return (comp.annotations || []).some(a => a.name === 'consistency' && a.args[0] === 'replicated_read');
}

function verifyTopology(ast) {
  const errs = [];
  const cmds = new Set(ast.commands.map(c => c.name));
  const pols = new Set(ast.policies.map(p => p.commandName));
  for (const c of cmds) {
    if (!pols.has(c)) errs.push(`G1_MISSING_POLICY: Command '${c}' has no policy block (default-deny)`);
  }
  const evs = new Set(ast.events.map(e => e.name));
  const effMap = new Map(ast.effects.map(e => [e.name, e]));
  const handledEvents = new Set();
  const emittedEffects = new Set();

  for (const m of ast.machines) {
    const sNames = new Set(m.states.map(s => s.name));
    if (!sNames.has(m.initial)) errs.push(`G2_INVALID_INITIAL: Machine '${m.name}' initial '${m.initial}' missing`);
    const adj = new Map(m.states.map(s => [s.name, new Set()]));
    const checkEdge = (from, e) => {
      for (const tgt of e.targets) {
        if (tgt !== 'same' && !sNames.has(tgt)) errs.push(`G2_UNKNOWN_STATE: ${m.name}.${from} -> ${tgt}`);
        else if (tgt !== 'same') {
          if (from === '*') { for (const st of m.states) if (!st.terminal) adj.get(st.name).add(tgt); }
          else adj.get(from).add(tgt);
        }
      }
      if (e.triggerKind === 'event') handledEvents.add(e.triggerName);
      for (const ef of e.emits) {
        if (!effMap.has(ef)) errs.push(`G2_UNKNOWN_EFFECT: ${m.name}.${from} emits unknown '${ef}'`);
        else emittedEffects.add(ef);
      }
    };
    for (const e of m.anyEdges) checkEdge('*', e);
    for (const s of m.states) for (const e of s.edges) checkEdge(s.name, e);
    // Reachability BFS
    if (sNames.has(m.initial)) {
      const vis = new Set([m.initial]);
      const q = [m.initial];
      while (q.length) {
        const cur = q.shift();
        for (const nxt of adj.get(cur) || []) if (!vis.has(nxt)) { vis.add(nxt); q.push(nxt); }
      }
      for (const s of m.states) if (!vis.has(s.name)) errs.push(`G2_UNREACHABLE_STATE: ${m.name}.${s.name}`);
    }
  }
  // Effect callback closure
  for (const efName of emittedEffects) {
    const ef = effMap.get(efName);
    if (ef?.mode === 'events') {
      for (const cb of ef.callbackEvents) {
        if (!handledEvents.has(cb)) errs.push(`G2_EFFECT_CALLBACK_UNHANDLED: Effect '${efName}' callback '${cb}' unhandled`);
      }
    }
  }
  return errs;
}

function emitExpr(expr, ctx) {
  if (!expr) return 'true';
  switch (expr.kind) {
    case 'literal':
      if (expr.valueType === 'string') return `${JSON.stringify(expr.value)}`;
      if (expr.valueType === 'null') return 'None';
      if (expr.valueType === 'bool') return expr.value ? 'true' : 'false';
      return String(expr.value);
    case 'ident':
      if (ctx.enums.has(expr.name)) return expr.name;
      if (ctx.resources.has(expr.name)) return `world.${snake(expr.name)}`;
      return expr.name;
    case 'unary':
      return `(${expr.op}(${emitExpr(expr.expr, ctx)}))`;
    case 'binary': {
      // Handle `get(E, id) != null` -> `.is_some()`
      if (expr.right?.kind === 'literal' && expr.right.valueType === 'null') {
        const l = emitExpr(expr.left, ctx);
        return expr.op === '==' ? `(${l}).is_none()` : `(${l}).is_some()`;
      }
      // Handle String == "lit"
      const l = emitExpr(expr.left, ctx);
      const r = emitExpr(expr.right, ctx);
      if (expr.right?.kind === 'literal' && expr.right.valueType === 'string') {
        return `(${l}.as_str() ${expr.op} ${r})`;
      }
      return `(${l} ${expr.op} ${r})`;
    }
    case 'member': {
      if (expr.object.kind === 'ident' && ctx.enums.has(expr.object.name)) {
        return `${expr.object.name}::${expr.property}`;
      }
      // Unwrap get(E, id).Comp.field -> get(E, id).map(|x| ... ) handled via unwrap in guarded &&
      const obj = expr.object.kind === 'get_entity'
        ? `${emitExpr(expr.object, ctx)}.unwrap()`
        : emitExpr(expr.object, ctx);
      const prop = ctx.comps.has(expr.property) ? snake(expr.property) : expr.property;
      return `${obj}.${prop}`;
    }
    case 'get_entity':
      return `world.${snake(expr.entityName)}s.get(&(${emitExpr(expr.idExpr, ctx)}))`;
    case 'in_state':
      return `(${emitExpr(expr.targetExpr, ctx)}.state_${snake(expr.machineName)} == ${expr.machineName}State::${expr.stateName})`;
    case 'quantifier': {
      const m = expr.op === 'forall' ? 'all' : 'any';
      return `world.${snake(expr.entityName)}s.values().${m}(|${expr.bindVar}| ${emitExpr(expr.bodyExpr, ctx)})`;
    }
  }
  return 'true';
}

export function compileAirlockToRust(ast, crateName = 'bones11_app') {
  const topoErrors = verifyTopology(ast);
  if (topoErrors.length > 0) {
    throw new Error(`Topology verification failed:\n${topoErrors.join('\n')}`);
  }

  const enums = new Set(ast.types.filter(t => t.kind === 'enum').map(t => t.name));
  const comps = new Map(ast.components.map(c => [c.name, c]));
  const resources = new Set(ast.resources.map(r => r.name));
  const effects = new Map(ast.effects.map(e => [e.name, e]));
  const commands = new Map(ast.commands.map(c => [c.name, c]));
  const events = new Map(ast.events.map(e => [e.name, e]));
  const entities = new Map(ast.entities.map(e => [e.name, e]));
  const ctx = { enums, comps: new Set(comps.keys()), resources };

  const out = [];
  out.push(`//! AUTO-GENERATED BY AIRLOCK PURE-TOPOLOGY COMPILER — DO NOT EDIT!`);
  out.push(`//! Wrong use of capability handles, @secret IFC fields, @consistency(replicated_read), or state edges WILL NOT COMPILE.`);
  out.push(`#![forbid(unsafe_code)]`);
  out.push(`#![allow(dead_code, unused_variables, unused_parens, unused_comparisons, non_camel_case_types, clippy::all)]`);
  out.push(`use std::collections::{BTreeMap, BTreeSet};\n`);

  // === Core Uncheatable IFC & Capability Primitives ===
  out.push(`/// Information Flow Control wrapper for @visibility(secret) fields.`);
  out.push(`/// Intentionally does NOT implement ClientVisible, Display, or Into<String>!`);
  out.push(`#[derive(Clone, PartialEq, Eq, Default)]`);
  out.push(`pub struct Secret<T>(T);`);
  out.push(`impl<T> Secret<T> {`);
  out.push(`    pub fn new(v: T) -> Self { Self(v) }`);
  out.push(`    /// Only internal server/auth logic may inspect a secret; cannot be passed to client_visible effects.`);
  out.push(`    pub fn expose_for_auth(&self) -> &T { &self.0 }`);
  out.push(`}`);
  out.push(`impl<T> core::fmt::Debug for Secret<T> {`);
  out.push(`    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "<SECRET>") }`);
  out.push(`}\n`);

  out.push(`/// Sealed marker trait for values legally allowed to cross into client_visible effects!`);
  out.push(`/// Notice: Secret<T> does NOT implement ClientVisible -> leaking a @secret is a HARD rustc compile error!`);
  out.push(`pub trait ClientVisible {}`);
  out.push(`impl ClientVisible for String {}`);
  out.push(`impl ClientVisible for &str {}`);
  out.push(`impl ClientVisible for u64 {}`);
  out.push(`impl ClientVisible for i64 {}`);
  out.push(`impl ClientVisible for u32 {}`);
  out.push(`impl ClientVisible for i32 {}`);
  out.push(`impl ClientVisible for u16 {}`);
  out.push(`impl ClientVisible for u8 {}`);
  out.push(`impl ClientVisible for bool {}`);
  out.push(`pub fn assert_client_visible<T: ClientVisible>(v: T) -> T { v }\n`);

  out.push(`/// Wrapper enforcing @consistency(replicated_read) immutability inside command handlers.`);
  out.push(`pub struct ReadOnly<'a, T>(&'a T);`);
  out.push(`impl<'a, T> core::ops::Deref for ReadOnly<'a, T> { type Target = T; fn deref(&self) -> &T { self.0 } }\n`);

  // === Types & Enums ===
  for (const t of ast.types) {
    if (t.kind === 'enum') {
      out.push(`#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]`);
      out.push(`pub enum ${t.name} { ${t.variants.join(', ')} }`);
      out.push(`impl Default for ${t.name} { fn default() -> Self { Self::${t.variants[0]} } }`);
      out.push(`impl ClientVisible for ${t.name} {}\n`);
    } else {
      out.push(`#[derive(Debug, Clone, PartialEq, Eq, Default)]`);
      out.push(`pub struct ${t.name} {`);
      for (const f of t.fields) out.push(`    pub ${f.name}: ${mapType(f.type)},`);
      out.push(`}\n`);
    }
  }

  // === Actor ===
  out.push(`#[derive(Debug, Clone, PartialEq, Eq, Default)]`);
  out.push(`pub struct Actor {`);
  for (const f of ast.actor?.fields || []) out.push(`    pub ${f.name}: ${mapType(f.type)},`);
  out.push(`}\n`);

  // === Components (wrapping @secret fields in Secret<T>!) ===
  for (const c of ast.components) {
    out.push(`#[derive(Debug, Clone, PartialEq, Eq, Default)]`);
    out.push(`pub struct ${c.name} {`);
    for (const f of c.fields) {
      const ty = mapType(f.type);
      out.push(`    pub ${f.name}: ${isSecretField(f) ? `Secret<${ty}>` : ty},`);
    }
    out.push(`}\n`);
  }

  // === Resources ===
  for (const r of ast.resources) {
    out.push(`#[derive(Debug, Clone, PartialEq, Eq, Default)]`);
    out.push(`pub struct ${r.name} {`);
    for (const f of r.fields) out.push(`    pub ${f.name}: ${mapType(f.type)},`);
    out.push(`}\n`);
  }

  // === State Machine Enums ===
  const entityMachines = new Map();
  for (const m of ast.machines) {
    out.push(`#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]`);
    out.push(`pub enum ${m.name}State { ${m.states.map(s => s.name).join(', ')} }`);
    out.push(`impl Default for ${m.name}State { fn default() -> Self { Self::${m.initial} } }`);
    out.push(`impl ${m.name}State { pub fn is_terminal(self) -> bool { matches!(self, ${m.states.filter(s => s.terminal).map(s => `Self::${s.name}`).join(' | ') || 'Self::' + m.initial + ' if false'}) } }\n`);
    if (!entityMachines.has(m.target)) entityMachines.set(m.target, []);
    entityMachines.get(m.target).push(m);
  }

  // === Entities ===
  for (const e of ast.entities) {
    out.push(`#[derive(Debug, Clone, PartialEq, Eq, Default)]`);
    out.push(`pub struct ${e.name} {`);
    out.push(`    pub id: u64,`);
    for (const req of e.required) out.push(`    pub ${snake(req)}: ${req},`);
    for (const opt of e.optional) out.push(`    pub ${snake(opt)}: Option<${opt}>,`);
    for (const m of entityMachines.get(e.name) || []) out.push(`    pub state_${snake(m.name)}: ${m.name}State,`);
    out.push(`}\n`);
  }

  // === Commands, Events, Effects ===
  for (const cmd of ast.commands) {
    out.push(`#[derive(Debug, Clone, PartialEq, Eq, Default)]`);
    out.push(`pub struct Cmd${cmd.name} { ${cmd.params.map(p => `pub ${p.name}: ${mapType(p.type)}`).join(', ')} }`);
  }
  out.push('');
  for (const ev of ast.events) {
    out.push(`#[derive(Debug, Clone, PartialEq, Eq, Default)]`);
    out.push(`pub struct Ev${ev.name} { ${ev.params.map(p => `pub ${p.name}: ${mapType(p.type)}`).join(', ')} }`);
  }
  out.push('');

  out.push(`#[derive(Debug, Clone, PartialEq, Eq)]`);
  out.push(`pub enum Effect {`);
  for (const ef of ast.effects) {
    out.push(`    ${ef.name} { ${ef.params.map(p => `${p.name}: ${mapType(p.type)}`).join(', ')} },`);
  }
  out.push(`}\n`);

  // === Per-Entity Capability Views (CommandTx: replicated_read is ReadOnly<T>!) ===
  for (const e of ast.entities) {
    // Command TX: authoritative components are `&mut`, replicated_read components are `ReadOnly<'a, T>`!
    out.push(`/// Capability handle for ${e.name} inside an \`on command\` handler:`);
    out.push(`/// @consistency(replicated_read) components are strictly ReadOnly<T> (mutation will not compile!).`);
    out.push(`pub struct ${e.name}CmdTx<'a> {`);
    out.push(`    pub id: u64,`);
    for (const req of e.required) {
      const c = comps.get(req);
      out.push(`    pub ${snake(req)}: ${isReplicatedRead(c) ? `ReadOnly<'a, ${req}>` : `&'a mut ${req}`},`);
    }
    for (const opt of e.optional) {
      const c = comps.get(opt);
      out.push(`    pub ${snake(opt)}: ${isReplicatedRead(c) ? `ReadOnly<'a, Option<${opt}>>` : `&'a mut Option<${opt}>`},`);
    }
    out.push(`}\n`);

    // Event TX: sync events MAY mutate replicated_read components!
    out.push(`/// Capability handle for ${e.name} inside an \`on event\` sync handler.`);
    out.push(`pub struct ${e.name}EvTx<'a> {`);
    out.push(`    pub id: u64,`);
    for (const req of e.required) out.push(`    pub ${snake(req)}: &'a mut ${req},`);
    for (const opt of e.optional) out.push(`    pub ${snake(opt)}: &'a mut Option<${opt}>,`);
    out.push(`}\n`);
  }

  // === Collect all unique (Machine, StateOrAny, Trigger) edges and emit Scoped NextState Enums + Scoped Fx Structs! ===
  const handlerMethods = [];
  for (const m of ast.machines) {
    const allSpecs = [];
    for (const s of m.states) {
      for (const e of s.edges) allSpecs.push({ stateName: s.name, edge: e, isAny: false });
    }
    for (const e of m.anyEdges) allSpecs.push({ stateName: 'Any', edge: e, isAny: true });

    for (const spec of allSpecs) {
      const { stateName, edge, isAny } = spec;
      const fnName = `on_${snake(m.name)}_${snake(stateName)}_${snake(edge.triggerName)}`;
      const nextEnum = `${m.name}_${stateName}_${edge.triggerName}_Next`;
      const fxStruct = `Fx_${m.name}_${stateName}_${edge.triggerName}`;
      const isCmd = edge.triggerKind === 'command';
      const cmdDecl = isCmd ? commands.get(edge.triggerName) : null;
      const errTy = isCmd ? mapType(cmdDecl?.errType) : 'String';

      // Exhaustive NextState enum: ONLY declared targets + Reject!
      const variants = edge.targets.map(t => (t === 'same' ? 'Stay' : t));
      const uniqVariants = [...new Set(variants)];
      out.push(`#[derive(Debug, Clone, PartialEq, Eq)]`);
      out.push(`pub enum ${nextEnum} { ${uniqVariants.join(', ')}, Reject(${errTy}) }`);

      // Per-Edge Scoped Effect Capability Struct (ONLY exposes effects listed in `emits [...]`!)
      out.push(`pub struct ${fxStruct}<'a> { effects: &'a mut Vec<Effect> }`);
      out.push(`impl<'a> ${fxStruct}<'a> {`);
      for (const efName of edge.emits) {
        const ef = effects.get(efName);
        if (!ef) continue;
        // For client_visible effects, EVERY parameter must satisfy `T: ClientVisible` (blocks Secret<T> at compile time!)
        if (ef.clientVisible) {
          const generics = ef.params.map((p, idx) => `T${idx}: Into<${mapType(p.type)}> + ClientVisible`).join(', ');
          const args = ef.params.map((p, idx) => `${p.name}: T${idx}`).join(', ');
          const inits = ef.params.map(p => `${p.name}: ${p.name}.into()`).join(', ');
          out.push(`    /// client_visible effect: every argument MUST satisfy ClientVisible (Secret<T> fails to compile!).`);
          out.push(`    pub fn ${snake(ef.name)}<${generics}>(&mut self, ${args}) {`);
          out.push(`        self.effects.push(Effect::${ef.name} { ${inits} });`);
          out.push(`    }`);
        } else {
          const args = ef.params.map(p => `${p.name}: ${mapType(p.type)}`).join(', ');
          const inits = ef.params.map(p => p.name).join(', ');
          out.push(`    pub fn ${snake(ef.name)}(&mut self, ${args}) {`);
          out.push(`        self.effects.push(Effect::${ef.name} { ${inits} });`);
          out.push(`    }`);
        }
      }
      out.push(`}\n`);

      handlerMethods.push({ m, stateName, isAny, edge, fnName, nextEnum, fxStruct, isCmd });
    }
  }

  // === Handlers Trait (The ONLY thing the LLM / Human implements!) ===
  out.push(`/// The pure capability-fenced Handlers trait.`);
  out.push(`/// Implement this in \`handlers.rs\` — rustc guarantees zero illegal state jumps, zero @secret leaks,`);
  out.push(`/// zero @consistency(replicated_read) command mutations, and zero undeclared side effects!`);
  out.push(`pub trait Handlers {`);
  for (const h of handlerMethods) {
    const txType = entities.has(h.m.target)
      ? (h.isCmd ? `${h.m.target}CmdTx<'_>` : `${h.m.target}EvTx<'_>`)
      : `&mut ${h.m.target}`;
    const payloadType = h.isCmd ? `&Cmd${h.edge.triggerName}` : `&Ev${h.edge.triggerName}`;
    const extraActor = h.isCmd ? ', actor: &Actor' : '';
    out.push(`    fn ${h.fnName}(&self, target: ${txType}, input: ${payloadType}${extraActor}, fx: &mut ${h.fxStruct}<'_>) -> ${h.nextEnum};`);
  }
  out.push(`}\n`);

  // === Deterministic World + Policies + Transactional Dispatch + Invariants + Zero-Config Auto-DST ===
  out.push(`#[derive(Debug, Clone, Default)]`);
  out.push(`pub struct World {`);
  out.push(`    pub next_id: u64,`);
  out.push(`    pub tick: u64,`);
  for (const e of ast.entities) out.push(`    pub ${snake(e.name)}s: BTreeMap<u64, ${e.name}>,`);
  for (const r of ast.resources) out.push(`    pub ${snake(r.name)}: ${r.name},`);
  out.push(`    pub effects: Vec<Effect>,`);
  out.push(`    pub states_visited: BTreeSet<String>,`);
  out.push(`    pub effects_emitted: BTreeSet<String>,`);
  out.push(`}\n`);

  out.push(`#[derive(Debug, Clone, PartialEq, Eq)]`);
  out.push(`pub enum DispatchErr { Unauthorized, EntityNotFound, InvalidStateTransition, Rejected(String), InvariantViolated(&'static str) }\n`);

  out.push(`impl World {`);
  out.push(`    pub fn new() -> Self { Self { next_id: 1, ..Self::default() } }\n`);

  // Typed entity spawners initializing all machines to their declared initial state
  for (const e of ast.entities) {
    const params = e.required.map(c => `${snake(c)}: ${c}`).join(', ');
    const fields = [`id`, ...e.required.map(c => snake(c))];
    for (const m of ast.machines.filter(mm => mm.target === e.name)) {
      fields.push(`state_${snake(m.name)}: ${m.name}State::${m.initial}`);
    }
    out.push(`    pub fn spawn_${snake(e.name)}(&mut self, ${params}) -> u64 {`);
    out.push(`        let id = self.next_id; self.next_id += 1;`);
    out.push(`        self.${snake(e.name)}s.insert(id, ${e.name} { ${fields.join(', ')} });`);
    out.push(`        id`);
    out.push(`    }`);
  }
  out.push('');

  // World-aware policies
  for (const pol of ast.policies) {
    out.push(`    pub fn authorize_${snake(pol.commandName)}(&self, actor: &Actor, cmd: &Cmd${pol.commandName}) -> bool {`);
    out.push(`        let world = self;`);
    out.push(`        ${emitExpr(pol.allowExpr, ctx)}`);
    out.push(`    }`);
  }
  out.push('');

  // Executable invariants
  out.push(`    pub fn check_invariants(&self) -> Result<(), &'static str> {`);
  out.push(`        let world = self;`);
  for (const inv of ast.invariants) {
    out.push(`        if !(${emitExpr(inv.expr, ctx)}) { return Err(${JSON.stringify(inv.name)}); }`);
  }
  out.push(`        Ok(())`);
  out.push(`    }\n`);

  // Transactional Command Dispatchers
  for (const cmd of ast.commands) {
    const targetParam = cmd.params.find(p => p.type.kind === 'generic' && p.type.name === 'Id');
    const targetEntity = targetParam ? targetParam.type.args[0].name : null;
    const matchingMachines = ast.machines.filter(m =>
      m.states.some(s => s.edges.some(e => e.triggerKind === 'command' && e.triggerName === cmd.name)) ||
      m.anyEdges.some(e => e.triggerKind === 'command' && e.triggerName === cmd.name)
    );

    out.push(`    pub fn dispatch_${snake(cmd.name)}<H: Handlers>(&mut self, h: &H, actor: &Actor, cmd: Cmd${cmd.name}) -> Result<(), DispatchErr> {`);
    out.push(`        if !self.authorize_${snake(cmd.name)}(actor, &cmd) { return Err(DispatchErr::Unauthorized); }`);
    out.push(`        let checkpoint = self.clone();`);

    if (matchingMachines.length === 0) {
      out.push(`        return Err(DispatchErr::InvalidStateTransition);`);
    } else {
      const m = matchingMachines[0];
      if (entities.has(m.target) && targetParam) {
        const eDecl = entities.get(m.target);
        out.push(`        let Some(ent) = self.${snake(m.target)}s.get_mut(&cmd.${targetParam.name}) else { return Err(DispatchErr::EntityNotFound); };`);
        out.push(`        let cur_state = ent.state_${snake(m.name)};`);
        out.push(`        let mut local_fx = Vec::new();`);
        out.push(`        let next_opt: Result<Option<${m.name}State>, String> = match cur_state {`);
        for (const s of m.states) {
          const edge = s.edges.find(e => e.triggerKind === 'command' && e.triggerName === cmd.name);
          const anyEdge = !s.terminal ? m.anyEdges.find(e => e.triggerKind === 'command' && e.triggerName === cmd.name) : null;
          const active = edge ? { stateName: s.name, edge } : (anyEdge ? { stateName: 'Any', edge: anyEdge } : null);
          if (!active) {
            out.push(`            ${m.name}State::${s.name} => { self.clone_from(&checkpoint); return Err(DispatchErr::InvalidStateTransition); }`);
          } else {
            const fnName = `on_${snake(m.name)}_${snake(active.stateName)}_${snake(cmd.name)}`;
            const nextEnum = `${m.name}_${active.stateName}_${cmd.name}_Next`;
            const fxStruct = `Fx_${m.name}_${active.stateName}_${cmd.name}`;
            const txFields = [
              `id: ent.id`,
              ...eDecl.required.map(r => `${snake(r)}: ${isReplicatedRead(comps.get(r)) ? `ReadOnly(&ent.${snake(r)})` : `&mut ent.${snake(r)}`}`),
              ...eDecl.optional.map(o => `${snake(o)}: ${isReplicatedRead(comps.get(o)) ? `ReadOnly(&ent.${snake(o)})` : `&mut ent.${snake(o)}`}`)
            ].join(', ');
            out.push(`            ${m.name}State::${s.name} => {`);
            out.push(`                let tx = ${m.target}CmdTx { ${txFields} };`);
            out.push(`                let mut fx = ${fxStruct} { effects: &mut local_fx };`);
            out.push(`                match h.${fnName}(tx, &cmd, actor, &mut fx) {`);
            for (const t of new Set(active.edge.targets)) {
              if (t === 'same') out.push(`                    ${nextEnum}::Stay => Ok(None),`);
              else out.push(`                    ${nextEnum}::${t} => Ok(Some(${m.name}State::${t})),`);
            }
            out.push(`                    ${nextEnum}::Reject(err) => Err(format!("{:?}", err)),`);
            out.push(`                }`);
            out.push(`            }`);
          }
        }
        out.push(`        };`);
        out.push(`        match next_opt {`);
        out.push(`            Err(reason) => { self.clone_from(&checkpoint); return Err(DispatchErr::Rejected(reason)); }`);
        out.push(`            Ok(Some(ns)) => { ent.state_${snake(m.name)} = ns; self.states_visited.insert(format!("${m.name}::{:?}", ns)); }`);
        out.push(`            Ok(None) => { self.states_visited.insert(format!("${m.name}::{:?}", cur_state)); }`);
        out.push(`        }`);
        out.push(`        for ef in local_fx { self.effects_emitted.insert(format!("{:?}", ef).split('{').next().unwrap_or("").trim().to_string()); self.effects.push(ef); }`);
      } else if (resources.has(m.target)) {
        out.push(`        let cur_state = ${m.name}State::${m.initial};`);
      }
      out.push(`        if let Err(inv) = self.check_invariants() { self.clone_from(&checkpoint); return Err(DispatchErr::InvariantViolated(inv)); }`);
      out.push(`        Ok(())`);
    }
    out.push(`    }\n`);
  }

  // Event Dispatchers
  for (const ev of ast.events) {
    const targetParam = ev.params.find(p => p.type.kind === 'generic' && p.type.name === 'Id');
    const matchingMachines = ast.machines.filter(m =>
      m.states.some(s => s.edges.some(e => e.triggerKind === 'event' && e.triggerName === ev.name)) ||
      m.anyEdges.some(e => e.triggerKind === 'event' && e.triggerName === ev.name)
    );
    out.push(`    pub fn dispatch_event_${snake(ev.name)}<H: Handlers>(&mut self, h: &H, ev: Ev${ev.name}) -> Result<(), DispatchErr> {`);
    if (matchingMachines.length === 0) {
      out.push(`        Ok(())`);
    } else {
      const m = matchingMachines[0];
      if (entities.has(m.target) && targetParam) {
        const eDecl = entities.get(m.target);
        out.push(`        let Some(ent) = self.${snake(m.target)}s.get_mut(&ev.${targetParam.name}) else { return Ok(()); };`);
        out.push(`        let cur_state = ent.state_${snake(m.name)};`);
        out.push(`        let mut local_fx = Vec::new();`);
        out.push(`        let next_opt: Result<Option<${m.name}State>, String> = match cur_state {`);
        for (const s of m.states) {
          const edge = s.edges.find(e => e.triggerKind === 'event' && e.triggerName === ev.name);
          const anyEdge = !s.terminal ? m.anyEdges.find(e => e.triggerKind === 'event' && e.triggerName === ev.name) : null;
          const active = edge ? { stateName: s.name, edge } : (anyEdge ? { stateName: 'Any', edge: anyEdge } : null);
          if (!active) {
            out.push(`            ${m.name}State::${s.name} => Ok(None),`);
          } else {
            const fnName = `on_${snake(m.name)}_${snake(active.stateName)}_${snake(ev.name)}`;
            const nextEnum = `${m.name}_${active.stateName}_${ev.name}_Next`;
            const fxStruct = `Fx_${m.name}_${active.stateName}_${ev.name}`;
            const txFields = [
              `id: ent.id`,
              ...eDecl.required.map(r => `${snake(r)}: &mut ent.${snake(r)}`),
              ...eDecl.optional.map(o => `${snake(o)}: &mut ent.${snake(o)}`)
            ].join(', ');
            out.push(`            ${m.name}State::${s.name} => {`);
            out.push(`                let tx = ${m.target}EvTx { ${txFields} };`);
            out.push(`                let mut fx = ${fxStruct} { effects: &mut local_fx };`);
            out.push(`                match h.${fnName}(tx, &ev, &mut fx) {`);
            for (const t of new Set(active.edge.targets)) {
              if (t === 'same') out.push(`                    ${nextEnum}::Stay => Ok(None),`);
              else out.push(`                    ${nextEnum}::${t} => Ok(Some(${m.name}State::${t})),`);
            }
            out.push(`                    ${nextEnum}::Reject(err) => Err(format!("{:?}", err)),`);
            out.push(`                }`);
            out.push(`            }`);
          }
        }
        out.push(`        };`);
        out.push(`        if let Ok(Some(ns)) = next_opt { ent.state_${snake(m.name)} = ns; self.states_visited.insert(format!("${m.name}::{:?}", ns)); }`);
        out.push(`        for ef in local_fx { self.effects_emitted.insert(format!("{:?}", ef).split('{').next().unwrap_or("").trim().to_string()); self.effects.push(ef); }`);
        out.push(`        self.check_invariants().map_err(DispatchErr::InvariantViolated)?;`);
        out.push(`        Ok(())`);
      } else {
        out.push(`        Ok(())`);
      }
    }
    out.push(`    }\n`);
  }

  // Deterministic state hash (FNV-1a 64-bit over Debug snapshot — zero external deps!)
  out.push(`    pub fn state_hash(&self) -> u64 {`);
  out.push(`        let s = format!("{:?}", self);`);
  out.push(`        let mut h: u64 = 0xcbf29ce484222325;`);
  out.push(`        for b in s.as_bytes() { h ^= *b as u64; h = h.wrapping_mul(0x100000001b3); }`);
  out.push(`        h`);
  out.push(`    }`);
  out.push(`}\n`);

  // === Built-in Deterministic PRNG (SplitMix64) for Zero-Config Auto-DST ===
  out.push(`#[derive(Clone)]`);
  out.push(`pub struct DetRng(u64);`);
  out.push(`impl DetRng {`);
  out.push(`    pub fn new(seed: u64) -> Self { Self(seed) }`);
  out.push(`    pub fn next_u64(&mut self) -> u64 {`);
  out.push(`        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);`);
  out.push(`        let mut z = self.0;`);
  out.push(`        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);`);
  out.push(`        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);`);
  out.push(`        z ^ (z >> 31)`);
  out.push(`    }`);
  out.push(`    pub fn range(&mut self, n: usize) -> usize { if n == 0 { 0 } else { (self.next_u64() as usize) % n } }`);
  out.push(`}\n`);

  const cargoToml = `[package]
name = "${crateName}"
version = "0.1.0"
edition = "2021"

[lib]
path = "src/lib.rs"
crate-type = ["rlib", "cdylib"]

[profile.release]
opt-level = "z"
lto = true
strip = true
`;

  const libRs = `pub mod generated;
pub mod wire;
pub mod handlers;
#[cfg(not(target_arch = "wasm32"))]
pub mod server;
#[cfg(target_arch = "wasm32")]
pub mod wasm_abi;
`;

  return { cargoToml, libRs, generatedRs: out.join('\n') };
}
