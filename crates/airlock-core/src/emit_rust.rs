#![forbid(unsafe_code)]
//! Airlock v1.1 Pure-Topology -> Capability-Fenced Rust Compiler
//! New v1.1 capabilities:
//!   1. `RejectRollback(Err)` AND `RejectCommit(Err)` (e.g., VerifyOtp increments failed_attempts while returning Err!)
//!   2. Cross-entity read-only views (`reads: [Space, Lease]` -> typed `WorldRead<'_>` handle!)
//!   3. Explicit `policy read <Entity>` -> `World::authorize_read_<entity>(&self, actor, e) -> bool`

use std::collections::{BTreeMap, BTreeSet};
use crate::ast::*;

pub fn map_rust_type(t: &TypeExpr) -> String {
    match t {
        TypeExpr::Named(n) => match n.as_str() {
            "i8"|"i16"|"i32"|"i64"|"u8"|"u16"|"u32"|"u64"|"bool" => n.clone(),
            "string" => "String".into(),
            other => other.to_string(),
        },
        TypeExpr::Generic { name, args } => match name.as_str() {
            "Id" => "u64".into(),
            "Option" => format!("Option<{}>", args.first().map(map_rust_type).unwrap_or_else(|| "()".into())),
            "List" => format!("Vec<{}>", args.first().map(map_rust_type).unwrap_or_else(|| "()".into())),
            _ => "()".into(),
        },
    }
}

pub fn is_secret_field(f: &Field) -> bool {
    has_ann(&f.annotations, "secret", None) || has_ann(&f.annotations, "visibility", Some("secret"))
}

pub fn is_replicated_read(c: &ComponentDecl) -> bool {
    has_ann(&c.annotations, "consistency", Some("replicated_read"))
}

pub fn verify_topology(ast: &TopologyAst) -> Vec<String> {
    let mut errs = Vec::new();
    let pols: BTreeSet<&str> = ast.command_policies.iter().map(|p| p.command_name.as_str()).collect();
    for c in &ast.commands {
        if !pols.contains(c.name.as_str()) {
            errs.push(format!("G1_MISSING_POLICY: Command '{}' has no policy command block (default-deny)", c.name));
        }
    }
    let eff_map: BTreeMap<&str, &EffectDecl> = ast.effects.iter().map(|e| (e.name.as_str(), e)).collect();
    let mut handled_events = BTreeSet::new();
    let mut emitted_effects = BTreeSet::new();

    for m in &ast.machines {
        let s_names: BTreeSet<&str> = m.states.iter().map(|s| s.name.as_str()).collect();
        if !s_names.contains(m.initial.as_str()) {
            errs.push(format!("G2_INVALID_INITIAL: Machine '{}' initial '{}' missing", m.name, m.initial));
        }
        let mut adj: BTreeMap<String, BTreeSet<String>> = m.states.iter().map(|s| (s.name.clone(), BTreeSet::new())).collect();
        let mut check_edge = |from: &str, e: &EdgeDecl| {
            for tgt in &e.targets {
                if tgt != "same" && !s_names.contains(tgt.as_str()) {
                    errs.push(format!("G2_UNKNOWN_STATE: {}.{} -> {}", m.name, from, tgt));
                } else if tgt != "same" {
                    if from == "*" {
                        for st in &m.states {
                            if !st.terminal {
                                if let Some(set) = adj.get_mut(&st.name) { set.insert(tgt.clone()); }
                            }
                        }
                    } else if let Some(set) = adj.get_mut(from) {
                        set.insert(tgt.clone());
                    }
                }
            }
            if e.trigger_kind == "event" { handled_events.insert(e.trigger_name.clone()); }
            for ef in &e.emits {
                if !eff_map.contains_key(ef.as_str()) {
                    errs.push(format!("G2_UNKNOWN_EFFECT: {}.{} emits unknown '{}'", m.name, from, ef));
                } else {
                    emitted_effects.insert(ef.clone());
                }
            }
        };
        for e in &m.any_edges { check_edge("*", e); }
        for s in &m.states { for e in &s.edges { check_edge(s.name.as_str(), e); } }

        if s_names.contains(m.initial.as_str()) {
            let mut vis = BTreeSet::new();
            let mut q = vec![m.initial.clone()];
            vis.insert(m.initial.clone());
            while let Some(cur) = q.pop() {
                if let Some(nexts) = adj.get(&cur) {
                    for nxt in nexts {
                        if vis.insert(nxt.clone()) { q.push(nxt.clone()); }
                    }
                }
            }
            for s in &m.states {
                if !vis.contains(&s.name) {
                    errs.push(format!("G2_UNREACHABLE_STATE: {}.{}", m.name, s.name));
                }
            }
        }
    }

    for ef_name in &emitted_effects {
        if let Some(ef) = eff_map.get(ef_name.as_str()) {
            for cb in &ef.callback_events {
                if !handled_events.contains(cb) {
                    errs.push(format!("G2_EFFECT_CALLBACK_UNHANDLED: Effect '{}' callback '{}' unhandled", ef_name, cb));
                }
            }
        }
    }
    errs
}

fn emit_expr(e: &Expr, enums: &BTreeSet<&str>, comps: &BTreeSet<&str>) -> String {
    match e {
        Expr::Bool(b) => b.to_string(),
        Expr::Int(n) => n.to_string(),
        Expr::Str(s) => format!("String::from({:?})", s),
        Expr::Null => "None".into(),
        Expr::Ident(n) => n.clone(),
        Expr::Unary { op, expr } => format!("({}{})", op, emit_expr(expr, enums, comps)),
        Expr::Binary { op, left, right } => {
            if let (Expr::GetEntity { entity_name, id_expr }, Expr::Null) = (left.as_ref(), right.as_ref()) {
                let is_some = if op == "!=" { "is_some()" } else { "is_none()" };
                return format!("world.{}s.get(&{}).{}", snake_case(entity_name), emit_expr(id_expr, enums, comps), is_some);
            }
            format!("({} {} {})", emit_expr(left, enums, comps), op, emit_expr(right, enums, comps))
        }
        Expr::Member { object, property } => {
            if let Expr::Ident(n) = object.as_ref() {
                if enums.contains(n.as_str()) {
                    return format!("{}::{}", n, property);
                }
            }
            if let Expr::GetEntity { entity_name, id_expr } = object.as_ref() {
                let p = if comps.contains(property.as_str()) { snake_case(property) } else { property.clone() };
                return format!("world.{}s.get(&{}).unwrap().{}", snake_case(entity_name), emit_expr(id_expr, enums, comps), p);
            }
            let p = if comps.contains(property.as_str()) { snake_case(property) } else { property.clone() };
            format!("{}.{}", emit_expr(object, enums, comps), p)
        }
        Expr::GetEntity { entity_name, id_expr } => {
            format!("world.{}s.get(&{})", snake_case(entity_name), emit_expr(id_expr, enums, comps))
        }
        Expr::InState { target_expr, machine_name, state_name } => {
            format!("({}.state_{} == {}State::{})", emit_expr(target_expr, enums, comps), snake_case(machine_name), machine_name, state_name)
        }
        Expr::Quantifier { op, bind_var, entity_name, body } => {
            let method = if op == "forall" { "all" } else { "any" };
            format!("world.{}s.values().{}(|{}| {})", snake_case(entity_name), method, bind_var, emit_expr(body, enums, comps))
        }
    }
}

pub fn compile_airlock_to_rust(ast: &TopologyAst) -> Result<String, String> {
    let errs = verify_topology(ast);
    if !errs.is_empty() {
        return Err(format!("Topology verification failed:\n{}", errs.join("\n")));
    }

    let enums: BTreeSet<&str> = ast.types.iter().filter_map(|t| match t {
        TypeDecl::Enum { name, .. } => Some(name.as_str()),
        _ => None,
    }).collect();
    let comp_map: BTreeMap<&str, &ComponentDecl> = ast.components.iter().map(|c| (c.name.as_str(), c)).collect();
    let comps: BTreeSet<&str> = comp_map.keys().copied().collect();
    let eff_map: BTreeMap<&str, &EffectDecl> = ast.effects.iter().map(|e| (e.name.as_str(), e)).collect();
    let cmd_map: BTreeMap<&str, &CommandDecl> = ast.commands.iter().map(|c| (c.name.as_str(), c)).collect();
    let ent_map: BTreeMap<&str, &EntityDecl> = ast.entities.iter().map(|e| (e.name.as_str(), e)).collect();

    let mut out: Vec<String> = Vec::new();
    out.push("// AUTO-GENERATED BY AIRLOCK v1.1 PURE-TOPOLOGY RUST COMPILER — DO NOT EDIT!".into());
    out.push("// Wrong use of Secret<T>, ReadOnly<T>, state edges, or effects WILL NOT COMPILE.".into());
    out.push("use std::collections::{BTreeMap, BTreeSet};\n".into());

    // Core IFC & Capability primitives
    out.push("#[derive(Clone, PartialEq, Eq, Default)]".into());
    out.push("pub struct Secret<T>(T);".into());
    out.push("impl<T> Secret<T> {".into());
    out.push("    pub fn new(v: T) -> Self { Self(v) }".into());
    out.push("    pub fn expose_for_auth(&self) -> &T { &self.0 }".into());
    out.push("}".into());
    out.push("impl<T> core::fmt::Debug for Secret<T> {".into());
    out.push("    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, \"<SECRET>\") }".into());
    out.push("}\n".into());

    out.push("pub trait ClientVisible {}".into());
    for ty in ["String", "&str", "u64", "i64", "u32", "i32", "u16", "u8", "bool"] {
        out.push(format!("impl ClientVisible for {} {{}}", ty));
    }
    out.push("pub fn assert_client_visible<T: ClientVisible>(v: T) -> T { v }\n".into());

    out.push("pub struct ReadOnly<'a, T>(&'a T);".into());
    out.push("impl<'a, T> ReadOnly<'a, T> { pub fn new(v: &'a T) -> Self { Self(v) } }".into());
    out.push("impl<'a, T> core::ops::Deref for ReadOnly<'a, T> { type Target = T; fn deref(&self) -> &T { self.0 } }\n".into());

    // User types
    for t in &ast.types {
        match t {
            TypeDecl::Enum { name, variants } => {
                out.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]".into());
                out.push(format!("pub enum {} {{ {} }}", name, variants.join(", ")));
                out.push(format!("impl Default for {} {{ fn default() -> Self {{ Self::{} }} }}\n", name, variants[0]));
            }
            TypeDecl::Struct { name, fields } => {
                out.push("#[derive(Debug, Clone, PartialEq, Eq, Default)]".into());
                out.push(format!("pub struct {} {{", name));
                for f in fields { out.push(format!("    pub {}: {},", f.name, map_rust_type(&f.ty))); }
                out.push("}\n".into());
            }
        }
    }

    // Actor
    out.push("#[derive(Debug, Clone, PartialEq, Eq, Default)]".into());
    out.push("pub struct Actor {".into());
    for f in &ast.actor_fields { out.push(format!("    pub {}: {},", f.name, map_rust_type(&f.ty))); }
    out.push("}\n".into());

    // Components
    for c in &ast.components {
        out.push("#[derive(Debug, Clone, PartialEq, Eq, Default)]".into());
        out.push(format!("pub struct {} {{", c.name));
        for f in &c.fields {
            let ty = map_rust_type(&f.ty);
            let wrapped = if is_secret_field(f) { format!("Secret<{}>", ty) } else { ty };
            out.push(format!("    pub {}: {},", f.name, wrapped));
        }
        out.push("}\n".into());
    }

    // Machine State enums
    for m in &ast.machines {
        out.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]".into());
        out.push(format!("pub enum {}State {{ {} }}", m.name, m.states.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", ")));
        out.push(format!("impl Default for {}State {{ fn default() -> Self {{ Self::{} }} }}", m.name, m.initial));
        let terms: Vec<String> = m.states.iter().filter(|s| s.terminal).map(|s| format!("Self::{}", s.name)).collect();
        let term_body = if terms.is_empty() { "false".into() } else { format!("matches!(self, {})", terms.join(" | ")) };
        out.push(format!("impl {}State {{ pub fn is_terminal(self) -> bool {{ {} }} }}\n", m.name, term_body));
    }

    // Entity structs
    for e in &ast.entities {
        out.push("#[derive(Debug, Clone, PartialEq, Eq, Default)]".into());
        out.push(format!("pub struct {} {{", e.name));
        out.push("    pub id: u64,".into());
        for c in &e.required { out.push(format!("    pub {}: {},", snake_case(c), c)); }
        for m in ast.machines.iter().filter(|m| m.target == e.name) {
            out.push(format!("    pub state_{}: {}State,", snake_case(&m.name), m.name));
        }
        out.push("}\n".into());
    }

    // Cross-entity read-only WorldRead<'a> snapshot view (for edges declaring `reads: [...]`!)
    out.push("/// Read-only cross-entity snapshot for edges declaring `reads: [...]`.".into());
    out.push("pub struct WorldRead<'a> {".into());
    for e in &ast.entities {
        out.push(format!("    {}s: &'a BTreeMap<u64, {}>,", snake_case(&e.name), e.name));
    }
    out.push("}".into());
    out.push("impl<'a> WorldRead<'a> {".into());
    for e in &ast.entities {
        let sn = snake_case(&e.name);
        out.push(format!("    pub fn get_{}(&self, id: u64) -> Option<&'a {}> {{ self.{}s.get(&id) }}", sn, e.name, sn));
    }
    out.push("}\n".into());

    // Commands, Events, Effects
    for cmd in &ast.commands {
        out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
        out.push(format!("pub struct Cmd{} {{", cmd.name));
        for p in &cmd.params { out.push(format!("    pub {}: {},", p.name, map_rust_type(&p.ty))); }
        out.push("}\n".into());
    }
    for ev in &ast.events {
        out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
        out.push(format!("pub struct Ev{} {{", ev.name));
        for p in &ev.params { out.push(format!("    pub {}: {},", p.name, map_rust_type(&p.ty))); }
        out.push("}\n".into());
    }
    out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
    out.push("pub enum Effect {".into());
    for ef in &ast.effects {
        let fs: Vec<String> = ef.params.iter().map(|p| format!("{}: {}", p.name, map_rust_type(&p.ty))).collect();
        out.push(format!("    {} {{ {} }},", ef.name, fs.join(", ")));
    }
    out.push("}\n".into());

    // Entity Command & Event Tx Handles
    for e in &ast.entities {
        out.push(format!("pub struct {}CmdTx<'a> {{", e.name));
        out.push("    pub id: u64,".into());
        for c_name in &e.required {
            let comp = comp_map[c_name.as_str()];
            if is_replicated_read(comp) {
                out.push(format!("    pub {}: ReadOnly<'a, {}>,", snake_case(c_name), c_name));
            } else {
                out.push(format!("    pub {}: &'a mut {},", snake_case(c_name), c_name));
            }
        }
        out.push("}".into());
        out.push(format!("pub struct {}EvTx<'a> {{", e.name));
        out.push("    pub id: u64,".into());
        for c_name in &e.required {
            out.push(format!("    pub {}: &'a mut {},", snake_case(c_name), c_name));
        }
        out.push("}\n".into());
    }

    // Per-edge Next enums (with BOTH Reject(E) [rollback] AND RejectCommit(E)!) & Scoped Fx handles
    let mut trait_methods: Vec<String> = Vec::new();
    for m in &ast.machines {
        let mut expanded: Vec<(String, EdgeDecl)> = Vec::new();
        for s in &m.states {
            if s.terminal { continue; }
            for ae in &m.any_edges {
                if !s.edges.iter().any(|e| e.trigger_kind == ae.trigger_kind && e.trigger_name == ae.trigger_name) {
                    expanded.push((s.name.clone(), ae.clone()));
                }
            }
            for e in &s.edges { expanded.push((s.name.clone(), e.clone())); }
        }
        for (state_name, edge) in &expanded {
            let enum_name = format!("{}_{}_{}_Next", m.name, state_name, edge.trigger_name);
            let fx_name = format!("Fx_{}_{}_{}", m.name, state_name, edge.trigger_name);
            let mut variants: Vec<String> = edge.targets.iter().map(|t| if t == "same" { "Stay".into() } else { t.clone() }).collect();
            if edge.trigger_kind == "command" {
                let err_t = cmd_map.get(edge.trigger_name.as_str()).map(|c| map_rust_type(&c.err_type)).unwrap_or_else(|| "String".into());
                variants.push(format!("Reject({})", err_t));
                variants.push(format!("RejectCommit({})", err_t));
            }
            out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
            out.push(format!("pub enum {} {{ {} }}", enum_name, variants.join(", ")));
            out.push(format!("pub struct {}<'a> {{ effects: &'a mut Vec<Effect> }}", fx_name));
            out.push(format!("impl<'a> {}<'a> {{", fx_name));
            for ef_name in &edge.emits {
                let ef = eff_map[ef_name.as_str()];
                if ef.client_visible {
                    let g: Vec<String> = ef.params.iter().enumerate().map(|(i, p)| format!("T{}: Into<{}> + ClientVisible", i, map_rust_type(&p.ty))).collect();
                    let args: Vec<String> = ef.params.iter().enumerate().map(|(i, p)| format!("{}: T{}", p.name, i)).collect();
                    let inits: Vec<String> = ef.params.iter().map(|p| format!("{}: assert_client_visible({}).into()", p.name, p.name)).collect();
                    out.push(format!("    pub fn {}<{}>(&mut self, {}) {{ self.effects.push(Effect::{} {{ {} }}); }}", snake_case(ef_name), g.join(", "), args.join(", "), ef_name, inits.join(", ")));
                } else {
                    let args: Vec<String> = ef.params.iter().map(|p| format!("{}: {}", p.name, map_rust_type(&p.ty))).collect();
                    let inits: Vec<String> = ef.params.iter().map(|p| p.name.clone()).collect();
                    out.push(format!("    pub fn {}(&mut self, {}) {{ self.effects.push(Effect::{} {{ {} }}); }}", snake_case(ef_name), args.join(", "), ef_name, inits.join(", ")));
                }
            }
            out.push("}\n".into());

            let fn_name = format!("on_{}_{}_{}", snake_case(&m.name), snake_case(state_name), snake_case(&edge.trigger_name));
            let tx_type = if edge.trigger_kind == "command" { format!("{}CmdTx<'_>", m.target) } else { format!("{}EvTx<'_>", m.target) };
            let in_type = if edge.trigger_kind == "command" { format!("&Cmd{}", edge.trigger_name) } else { format!("&Ev{}", edge.trigger_name) };
            let read_arg = if edge.reads.is_empty() { String::new() } else { ", world_read: &WorldRead<'_>".into() };
            if edge.trigger_kind == "command" {
                trait_methods.push(format!("    fn {}(&self, target: {}, input: {}, actor: &Actor, fx: &mut {}<'_>{}) -> {};", fn_name, tx_type, in_type, fx_name, read_arg, enum_name));
            } else {
                trait_methods.push(format!("    fn {}(&self, target: {}, input: {}, fx: &mut {}<'_>{}) -> {};", fn_name, tx_type, in_type, fx_name, read_arg, enum_name));
            }
        }
    }

    out.push("pub trait Handlers {".into());
    out.extend(trait_methods);
    out.push("}\n".into());

    // World struct + DispatchErr
    out.push("#[derive(Debug, Clone, Default)]".into());
    out.push("pub struct World {".into());
    out.push("    pub next_id: u64,".into());
    for e in &ast.entities { out.push(format!("    pub {}s: BTreeMap<u64, {}>,", snake_case(&e.name), e.name)); }
    out.push("    pub effects: Vec<Effect>,".into());
    out.push("    pub states_visited: BTreeSet<String>,".into());
    out.push("    pub effects_emitted: BTreeSet<String>,".into());
    out.push("}\n".into());

    out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
    out.push("pub enum DispatchErr { Unauthorized, EntityNotFound, InvalidStateTransition, Rejected(String), RejectedCommitted(String), InvariantViolated(&'static str) }\n".into());

    out.push("impl World {".into());
    out.push("    pub fn new() -> Self { Self { next_id: 1, ..Self::default() } }\n".into());

    // Typed spawners
    for e in &ast.entities {
        let params: Vec<String> = e.required.iter().map(|c| format!("{}: {}", snake_case(c), c)).collect();
        let mut fields = vec!["id".to_string()];
        for c in &e.required { fields.push(snake_case(c)); }
        for m in ast.machines.iter().filter(|m| m.target == e.name) {
            fields.push(format!("state_{}: {}State::{}", snake_case(&m.name), m.name, m.initial));
        }
        out.push(format!("    pub fn spawn_{}(&mut self, {}) -> u64 {{", snake_case(&e.name), params.join(", ")));
        out.push("        let id = self.next_id; self.next_id += 1;".into());
        out.push(format!("        self.{}s.insert(id, {} {{ {} }});", snake_case(&e.name), e.name, fields.join(", ")));
        out.push("        id".into());
        out.push("    }".into());
    }
    out.push(String::new());

    // World-aware command policies
    for pol in &ast.command_policies {
        out.push(format!("    pub fn authorize_{}(&self, actor: &Actor, cmd: &Cmd{}) -> bool {{", snake_case(&pol.command_name), pol.command_name));
        out.push("        let world = self;".into());
        out.push(format!("        {}", emit_expr(&pol.allow_expr, &enums, &comps)));
        out.push("    }".into());
    }
    // Explicit Read policies (`policy read <Entity>`)
    for rp in &ast.read_policies {
        out.push(format!("    pub fn authorize_read_{}(&self, actor: &Actor, {}: &{}) -> bool {{", snake_case(&rp.entity_name), rp.bind_var, rp.entity_name));
        out.push("        let world = self;".into());
        out.push(format!("        {}", emit_expr(&rp.allow_expr, &enums, &comps)));
        out.push("    }".into());
    }
    out.push(String::new());

    // Invariants
    out.push("    pub fn check_invariants(&self) -> Result<(), &'static str> {".into());
    out.push("        let world = self;".into());
    for inv in &ast.invariants {
        out.push(format!("        if !({}) {{ return Err({:?}); }}", emit_expr(&inv.expr, &enums, &comps), inv.name));
    }
    out.push("        Ok(())".into());
    out.push("    }\n".into());

    // Command dispatchers (with WorldRead snapshot + RejectRollback / RejectCommit!)
    for cmd in &ast.commands {
        let target_param = cmd.params.iter().find(|p| matches!(&p.ty, TypeExpr::Generic { name, .. } if name == "Id"));
        let matching: Vec<&MachineDecl> = ast.machines.iter().filter(|m| {
            m.states.iter().any(|s| s.edges.iter().any(|e| e.trigger_kind == "command" && e.trigger_name == cmd.name))
                || m.any_edges.iter().any(|e| e.trigger_kind == "command" && e.trigger_name == cmd.name)
        }).collect();

        out.push(format!("    pub fn dispatch_{}<H: Handlers>(&mut self, h: &H, actor: &Actor, cmd: Cmd{}) -> Result<(), DispatchErr> {{", snake_case(&cmd.name), cmd.name));
        out.push(format!("        if !self.authorize_{}(actor, &cmd) {{ return Err(DispatchErr::Unauthorized); }}", snake_case(&cmd.name)));
        out.push("        let checkpoint = self.clone();".into());
        if let (Some(m), Some(tp)) = (matching.first(), target_param) {
            let e_decl = ent_map[m.target.as_str()];
            let needs_world_read = m.states.iter().flat_map(|s| s.edges.iter()).chain(m.any_edges.iter())
                .any(|e| e.trigger_kind == "command" && e.trigger_name == cmd.name && !e.reads.is_empty());
            if needs_world_read {
                let wr_fields: Vec<String> = ast.entities.iter().map(|e| format!("{}s: &checkpoint.{}s", snake_case(&e.name), snake_case(&e.name))).collect();
                out.push(format!("        let world_read = WorldRead {{ {} }};", wr_fields.join(", ")));
            }
            out.push(format!("        let Some(ent) = self.{}s.get_mut(&cmd.{}) else {{ return Err(DispatchErr::EntityNotFound); }};", snake_case(&m.target), tp.name));
            out.push(format!("        let cur_state = ent.state_{};", snake_case(&m.name)));
            out.push("        let mut local_fx = Vec::new();".into());
            out.push("        let outcome: Result<Option<_>, (bool, String)> = match cur_state {".into());
            for s in &m.states {
                let edge = if s.terminal { None } else {
                    s.edges.iter().find(|e| e.trigger_kind == "command" && e.trigger_name == cmd.name)
                        .or_else(|| m.any_edges.iter().find(|e| e.trigger_kind == "command" && e.trigger_name == cmd.name))
                };
                if let Some(edge) = edge {
                    let enum_name = format!("{}_{}_{}_Next", m.name, s.name, cmd.name);
                    let fx_name = format!("Fx_{}_{}_{}", m.name, s.name, cmd.name);
                    let fn_name = format!("on_{}_{}_{}", snake_case(&m.name), snake_case(&s.name), snake_case(&cmd.name));
                    let tx_fields: Vec<String> = e_decl.required.iter().map(|c_name| {
                        let comp = comp_map[c_name.as_str()];
                        let sn = snake_case(c_name);
                        if is_replicated_read(comp) { format!("{}: ReadOnly::new(&ent.{})", sn, sn) } else { format!("{}: &mut ent.{}", sn, sn) }
                    }).collect();
                    let wr_pass = if edge.reads.is_empty() { "" } else { ", &world_read" };
                    out.push(format!("            {}State::{} => {{", m.name, s.name));
                    out.push(format!("                let tx = {}CmdTx {{ id: ent.id, {} }};", m.target, tx_fields.join(", ")));
                    out.push(format!("                let mut fx = {} {{ effects: &mut local_fx }};", fx_name));
                    out.push(format!("                match h.{}(tx, &cmd, actor, &mut fx{}) {{", fn_name, wr_pass));
                    for tgt in &edge.targets {
                        if tgt == "same" { out.push(format!("                    {}::Stay => Ok(None),", enum_name)); }
                        else { out.push(format!("                    {}::{} => Ok(Some({}State::{})),", enum_name, tgt, m.name, tgt)); }
                    }
                    out.push(format!("                    {}::Reject(err) => Err((false, format!(\"{{:?}}\", err))),", enum_name));
                    out.push(format!("                    {}::RejectCommit(err) => Err((true, format!(\"{{:?}}\", err))),", enum_name));
                    out.push("                }".into());
                    out.push("            }".into());
                } else {
                    out.push(format!("            {}State::{} => {{ self.clone_from(&checkpoint); return Err(DispatchErr::InvalidStateTransition); }}", m.name, s.name));
                }
            }
            out.push("        };".into());
            out.push("        match outcome {".into());
            out.push("            Err((false, reason)) => { self.clone_from(&checkpoint); return Err(DispatchErr::Rejected(reason)); }".into());
            out.push("            Err((true, reason)) => { if let Err(inv) = self.check_invariants() { self.clone_from(&checkpoint); return Err(DispatchErr::InvariantViolated(inv)); } return Err(DispatchErr::RejectedCommitted(reason)); }".into());
            out.push(format!("            Ok(Some(ns)) => {{ ent.state_{} = ns; self.states_visited.insert(format!(\"{}::{{:?}}\", ns)); }}", snake_case(&m.name), m.name));
            out.push(format!("            Ok(None) => {{ self.states_visited.insert(format!(\"{}::{{:?}}\", cur_state)); }}", m.name));
            out.push("        }".into());
            out.push("        for ef in local_fx { self.effects_emitted.insert(format!(\"{:?}\", ef).split('{').next().unwrap_or(\"\").trim().to_string()); self.effects.push(ef); }".into());
            out.push("        if let Err(inv) = self.check_invariants() { self.clone_from(&checkpoint); return Err(DispatchErr::InvariantViolated(inv)); }".into());
            out.push("        Ok(())".into());
        } else {
            out.push("        Err(DispatchErr::InvalidStateTransition)".into());
        }
        out.push("    }\n".into());
    }

    // Event dispatchers
    for ev in &ast.events {
        let target_param = ev.params.iter().find(|p| matches!(&p.ty, TypeExpr::Generic { name, .. } if name == "Id"));
        let matching: Vec<&MachineDecl> = ast.machines.iter().filter(|m| {
            m.states.iter().any(|s| s.edges.iter().any(|e| e.trigger_kind == "event" && e.trigger_name == ev.name))
                || m.any_edges.iter().any(|e| e.trigger_kind == "event" && e.trigger_name == ev.name)
        }).collect();
        out.push(format!("    pub fn dispatch_event_{}<H: Handlers>(&mut self, h: &H, ev: Ev{}) -> Result<(), DispatchErr> {{", snake_case(&ev.name), ev.name));
        if let (Some(m), Some(tp)) = (matching.first(), target_param) {
            let e_decl = ent_map[m.target.as_str()];
            out.push("        let checkpoint = self.clone();".into());
            out.push(format!("        let Some(ent) = self.{}s.get_mut(&ev.{}) else {{ return Ok(()); }};", snake_case(&m.target), tp.name));
            out.push(format!("        let cur_state = ent.state_{};", snake_case(&m.name)));
            out.push("        let mut local_fx = Vec::new();".into());
            out.push("        let next_opt = match cur_state {".into());
            for s in &m.states {
                let edge = if s.terminal { None } else {
                    s.edges.iter().find(|e| e.trigger_kind == "event" && e.trigger_name == ev.name)
                        .or_else(|| m.any_edges.iter().find(|e| e.trigger_kind == "event" && e.trigger_name == ev.name))
                };
                if let Some(edge) = edge {
                    let enum_name = format!("{}_{}_{}_Next", m.name, s.name, ev.name);
                    let fx_name = format!("Fx_{}_{}_{}", m.name, s.name, ev.name);
                    let fn_name = format!("on_{}_{}_{}", snake_case(&m.name), snake_case(&s.name), snake_case(&ev.name));
                    let tx_fields: Vec<String> = e_decl.required.iter().map(|c| format!("{}: &mut ent.{}", snake_case(c), snake_case(c))).collect();
                    out.push(format!("            {}State::{} => {{", m.name, s.name));
                    out.push(format!("                let tx = {}EvTx {{ id: ent.id, {} }};", m.target, tx_fields.join(", ")));
                    out.push(format!("                let mut fx = {} {{ effects: &mut local_fx }};", fx_name));
                    out.push(format!("                match h.{}(tx, &ev, &mut fx) {{", fn_name));
                    for tgt in &edge.targets {
                        if tgt == "same" { out.push(format!("                    {}::Stay => None,", enum_name)); }
                        else { out.push(format!("                    {}::{} => Some({}State::{}),", enum_name, tgt, m.name, tgt)); }
                    }
                    out.push("                }".into());
                    out.push("            }".into());
                } else {
                    out.push(format!("            {}State::{} => return Ok(()),", m.name, s.name));
                }
            }
            out.push("        };".into());
            out.push(format!("        if let Some(ns) = next_opt {{ ent.state_{} = ns; self.states_visited.insert(format!(\"{}::{{:?}}\", ns)); }}", snake_case(&m.name), m.name));
            out.push("        for ef in local_fx { self.effects_emitted.insert(format!(\"{:?}\", ef).split('{').next().unwrap_or(\"\").trim().to_string()); self.effects.push(ef); }".into());
            out.push("        if let Err(inv) = self.check_invariants() { self.clone_from(&checkpoint); return Err(DispatchErr::InvariantViolated(inv)); }".into());
            out.push("        Ok(())".into());
        } else {
            out.push("        Ok(())".into());
        }
        out.push("    }\n".into());
    }

    out.push("    pub fn state_hash(&self) -> u64 {".into());
    out.push("        let s = format!(\"{:?}\", self);".into());
    out.push("        let mut h: u64 = 0xcbf29ce484222325;".into());
    out.push("        for b in s.as_bytes() { h ^= *b as u64; h = h.wrapping_mul(0x100000001b3); }".into());
    out.push("        h".into());
    out.push("    }".into());
    out.push("}\n".into());

    Ok(out.join("\n"))
}
