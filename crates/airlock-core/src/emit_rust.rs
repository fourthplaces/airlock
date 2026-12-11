#![forbid(unsafe_code)]
//! Airlock Hardened Rust Capability Compiler
//! Soundness guarantees enforced by `rustc`:
//!   1. Typed Newtype Entity IDs (`AccountId(u64)`, `SpaceId(u64)`): impossible to mix IDs across entities.
//!   2. Hardened `Secret<T>`: NO Clone, NO PartialEq, NO Display, NO pub expose_for_auth — ONLY constant-time `verify_eq_str`.
//!      Inside handlers, `<Comp>Mut<'a>` exposes `&'a Secret<T>`, so handlers CANNOT overwrite or swap secrets!
//!   3. Un-reassignable Policy Identity Fields (`owner_id`, `holder_id`): `<Comp>Mut<'a>` exposes `&'a str` —
//!      impossible to reassign, `mem::take`, or overwrite inside any handler!
//!   4. Per-edge Scoped Read Views (`Read_<Machine>_<State>_<Trigger><'a>`): handlers can ONLY read the exact
//!      entities listed in that edge's `reads: [...]` clause — never the rest of `World`!
//!   5. Private `World` entity maps, invariant-checked `spawn_*` (returns `Result`), zero `.unwrap()` in policies,
//!      `ReadOnly<'a, Comp>` on `replicated_read` in BOTH `CmdTx` and `EvTx`, and strict identifier/zone validation.

use std::collections::{BTreeMap, BTreeSet};
use crate::ast::*;

pub const VALID_ZONE_TRUSTS: &[&str] = &["untrusted", "authoritative", "internal_peer", "external"];
pub const VALID_AUTH_SCHEMES: &[&str] = &["none", "session", "mtls", "hmac_webhook"];

pub fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn map_rust_type(t: &TypeExpr) -> String {
    match t {
        TypeExpr::Named(n) => match n.as_str() {
            "i8"|"i16"|"i32"|"i64"|"u8"|"u16"|"u32"|"u64"|"bool" => n.clone(),
            "string" => "String".into(),
            other => other.to_string(),
        },
        TypeExpr::Generic { name, args } => match name.as_str() {
            "Id" => match args.first() {
                Some(TypeExpr::Named(en)) => format!("{}Id", en),
                _ => "u64".into(),
            },
            "Option" => format!("Option<{}>", args.first().map(map_rust_type).unwrap_or_else(|| "()".into())),
            "List" => format!("Vec<{}>", args.first().map(map_rust_type).unwrap_or_else(|| "()".into())),
            _ => "()".into(),
        },
    }
}

pub fn is_secret_field(f: &Field) -> bool {
    has_ann(&f.annotations, "secret", None) || has_ann(&f.annotations, "visibility", Some("secret"))
}

pub fn is_immutable_policy_field(f: &Field) -> bool {
    f.name == "owner_id" || f.name == "holder_id"
}

pub fn is_replicated_read(c: &ComponentDecl) -> bool {
    has_ann(&c.annotations, "consistency", Some("replicated_read"))
}

pub fn verify_topology(ast: &TopologyAst) -> Vec<String> {
    let mut errs = Vec::new();

    // 1. Validate network zones (strict trust/auth enums & identifier hygiene — prevents W3 & W7 code injection!)
    let mut zone_names = BTreeSet::new();
    for z in &ast.zones {
        if !is_valid_ident(&z.name) {
            errs.push(format!("G0_INVALID_ZONE_IDENT: Zone '{}' is not a valid identifier", z.name));
        }
        zone_names.insert(z.name.as_str());
        if !VALID_ZONE_TRUSTS.contains(&z.trust.as_str()) {
            errs.push(format!(
                "G0_INVALID_ZONE_TRUST: Zone '{}' has unknown trust '{}' (must be one of {:?})",
                z.name, z.trust, VALID_ZONE_TRUSTS
            ));
        }
        if !VALID_AUTH_SCHEMES.contains(&z.auth.as_str()) {
            errs.push(format!(
                "G0_INVALID_ZONE_AUTH: Zone '{}' has unknown auth '{}' (must be one of {:?})",
                z.name, z.auth, VALID_AUTH_SCHEMES
            ));
        }
    }

    // 2. Reject `@visibility`/`@secret` on plain `struct` type fields (must live in components — closes R5!)
    for t in &ast.types {
        if let TypeDecl::Struct { name, fields } = t {
            for f in fields {
                if is_secret_field(f) || has_ann(&f.annotations, "visibility", None) {
                    errs.push(format!(
                        "G3_SECRET_IN_STRUCT: Field '{}.{}' declares @secret/@visibility inside a plain struct; move sensitive fields to a `component`",
                        name, f.name
                    ));
                }
            }
        }
    }

    // 3. Validate `@zone(...)` annotations on commands & effects (closes W7 code injection!)
    let check_zone_ann = |kind: &str, name: &str, anns: &[Annotation], errs: &mut Vec<String>| {
        if let Some(a) = get_ann(anns, "zone") {
            match a.args.first().and_then(|v| v.as_str()) {
                Some(zn) if is_valid_ident(zn) => {
                    if !zone_names.is_empty() && !zone_names.contains(zn) {
                        errs.push(format!("G0_UNKNOWN_ZONE: {} '{}' references undeclared @zone({})", kind, name, zn));
                    }
                }
                _ => errs.push(format!("G0_INVALID_ZONE_ARG: {} '{}' has invalid @zone(...) argument", kind, name)),
            }
        }
    };
    for c in &ast.commands { check_zone_ann("command", &c.name, &c.annotations, &mut errs); }
    for ef in &ast.effects { check_zone_ann("effect", &ef.name, &ef.annotations, &mut errs); }

    // 4. Default-deny: every command MUST have a `policy command`, AND validate entity/component references (zero panics!)
    let comp_names: BTreeSet<&str> = ast.components.iter().map(|c| c.name.as_str()).collect();
    let ent_names: BTreeSet<&str> = ast.entities.iter().map(|e| e.name.as_str()).collect();
    for e in &ast.entities {
        for c in &e.required {
            if !comp_names.contains(c.as_str()) {
                errs.push(format!("G0_UNKNOWN_COMPONENT: Entity '{}' requires unknown component '{}'", e.name, c));
            }
        }
    }
    let pol_map: BTreeMap<&str, &CommandPolicy> = ast.command_policies.iter().map(|p| (p.command_name.as_str(), p)).collect();
    let cmd_map: BTreeMap<&str, &CommandDecl> = ast.commands.iter().map(|c| (c.name.as_str(), c)).collect();
    for c in &ast.commands {
        if !pol_map.contains_key(c.name.as_str()) {
            errs.push(format!("G1_MISSING_POLICY: Command '{}' has no policy command block (default-deny)", c.name));
        }
    }

    let eff_map: BTreeMap<&str, &EffectDecl> = ast.effects.iter().map(|e| (e.name.as_str(), e)).collect();
    let mut handled_events: BTreeSet<String> = BTreeSet::new();
    let mut emitted_effects: BTreeSet<String> = BTreeSet::new();
    let mut cmd_owner_machine: BTreeMap<String, String> = BTreeMap::new();

    for m in &ast.machines {
        if !ent_names.contains(m.target.as_str()) {
            errs.push(format!("G0_UNKNOWN_ENTITY: Machine '{}' targets unknown entity '{}'", m.name, m.target));
        }
        let s_names: BTreeSet<&str> = m.states.iter().map(|s| s.name.as_str()).collect();
        if !s_names.contains(m.initial.as_str()) {
            errs.push(format!("G2_INVALID_INITIAL: Machine '{}' initial '{}' missing", m.name, m.initial));
        }
        let mut adj: BTreeMap<String, BTreeSet<String>> = m.states.iter().map(|s| (s.name.clone(), BTreeSet::new())).collect();
        let mut check_edge = |from: &str, e: &EdgeDecl| {
            if e.trigger_kind == "command" {
                if let Some(prev_m) = cmd_owner_machine.get(&e.trigger_name) {
                    if prev_m != &m.name {
                        errs.push(format!(
                            "G2_DUPLICATE_CMD_MACHINE: Command '{}' is handled by both '{}' and '{}' (must belong to one machine)",
                            e.trigger_name, prev_m, m.name
                        ));
                    }
                } else {
                    cmd_owner_machine.insert(e.trigger_name.clone(), m.name.clone());
                }
            }
            for r in &e.reads {
                if !ent_names.contains(r.as_str()) {
                    errs.push(format!("G2_UNKNOWN_READ_ENTITY: {}.{} reads unknown entity '{}'", m.name, from, r));
                }
            }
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
                    for nxt in nexts { if vis.insert(nxt.clone()) { q.push(nxt.clone()); } }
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

    // 5. Tie dispatch target STRICTLY to policy target ID (eliminates dispatch-target IDOR like Move(src, dst)!)
    fn collect_cmd_get_params(e: &Expr, target_ent: &str, out: &mut BTreeSet<String>) {
        match e {
            Expr::GetEntity { entity_name, id_expr } if entity_name == target_ent => {
                if let Expr::Member { object, property } = id_expr.as_ref() {
                    if matches!(object.as_ref(), Expr::Ident(id) if id == "cmd") {
                        out.insert(property.clone());
                    }
                }
            }
            Expr::Unary { expr, .. } => collect_cmd_get_params(expr, target_ent, out),
            Expr::Binary { left, right, .. } => {
                collect_cmd_get_params(left, target_ent, out);
                collect_cmd_get_params(right, target_ent, out);
            }
            Expr::Member { object, .. } => collect_cmd_get_params(object, target_ent, out),
            Expr::InState { target_expr, .. } => collect_cmd_get_params(target_expr, target_ent, out),
            _ => {}
        }
    }
    for (cmd_name, m_name) in &cmd_owner_machine {
        let Some(m) = ast.machines.iter().find(|mm| &mm.name == m_name) else { continue; };
        let Some(cmd) = cmd_map.get(cmd_name.as_str()) else { continue; };
        let matching_id_params: Vec<&Param> = cmd.params.iter().filter(|p| {
            matches!(&p.ty, TypeExpr::Generic { name, args } if name == "Id" && matches!(args.first(), Some(TypeExpr::Named(en)) if en == &m.target))
        }).collect();
        if let Some(first_tp) = matching_id_params.first() {
            if let Some(pol) = pol_map.get(cmd_name.as_str()) {
                let mut pol_params = BTreeSet::new();
                collect_cmd_get_params(&pol.allow_expr, &m.target, &mut pol_params);
                if !pol_params.is_empty() && (pol_params.len() > 1 || !pol_params.contains(&first_tp.name)) {
                    errs.push(format!(
                        "G1_POLICY_TARGET_MISMATCH: Command '{}' mutates target param '{}' (Id<{}>), but policy checks {:?} — potential IDOR!",
                        cmd_name, first_tp.name, m.target, pol_params
                    ));
                }
            }
        }
    }
    errs
}

/// Checks if an expression subtree contains `Expr::GetEntity`.
fn contains_get_entity(e: &Expr) -> bool {
    match e {
        Expr::GetEntity { .. } => true,
        Expr::Unary { expr, .. } => contains_get_entity(expr),
        Expr::Binary { left, right, .. } => contains_get_entity(left) || contains_get_entity(right),
        Expr::Member { object, .. } => contains_get_entity(object),
        Expr::InState { target_expr, .. } => contains_get_entity(target_expr),
        Expr::Quantifier { body, .. } => contains_get_entity(body),
        _ => false,
    }
}

/// Emits an expression that is guaranteed PANIC-FREE (zero `.unwrap()`):
/// any `get(E, id).Comp.field` lookup uses `?` inside a local `Option<bool>` closure defaulting to `false`!
fn emit_expr_inner(e: &Expr, enums: &BTreeSet<&str>, comps: &BTreeSet<&str>, fallible_get: bool) -> String {
    match e {
        Expr::Bool(b) => b.to_string(),
        Expr::Int(n) => n.to_string(),
        Expr::Str(s) => format!("String::from({:?})", s),
        Expr::Null => "None".into(),
        Expr::Ident(n) => n.clone(),
        Expr::Unary { op, expr } => format!("({}{})", op, emit_expr_inner(expr, enums, comps, fallible_get)),
        Expr::Binary { op, left, right } => {
            if let (Expr::GetEntity { entity_name, id_expr }, Expr::Null) = (left.as_ref(), right.as_ref()) {
                let is_some = if op == "!=" { "is_some()" } else { "is_none()" };
                return format!("world.{}s.get(&{}).{}", snake_case(entity_name), emit_expr_inner(id_expr, enums, comps, false), is_some);
            }
            // Logical operators stay outside fallible closures so `left || actor.role == Role::Admin`
            // NEVER aborts the right-hand side if `left` references a missing entity!
            if op == "&&" || op == "||" {
                return format!(
                    "({} {} {})",
                    emit_expr_inner(left, enums, comps, false),
                    op,
                    emit_expr_inner(right, enums, comps, false)
                );
            }
            // If a comparison references `get(E, id)`, wrap JUST this atomic comparison in a panic-free Option closure!
            if !fallible_get && (contains_get_entity(left) || contains_get_entity(right)) {
                let l = emit_expr_inner(left, enums, comps, true);
                let r = emit_expr_inner(right, enums, comps, true);
                return format!("(|| -> Option<bool> {{ Some({} {} {}) }})().unwrap_or(false)", l, op, r);
            }
            format!(
                "({} {} {})",
                emit_expr_inner(left, enums, comps, fallible_get),
                op,
                emit_expr_inner(right, enums, comps, fallible_get)
            )
        }
        Expr::Member { object, property } => {
            if let Expr::Ident(n) = object.as_ref() {
                if enums.contains(n.as_str()) {
                    return format!("{}::{}", n, property);
                }
            }
            if let Expr::GetEntity { entity_name, id_expr } = object.as_ref() {
                let p = if comps.contains(property.as_str()) { snake_case(property) } else { property.clone() };
                if fallible_get {
                    return format!("world.{}s.get(&{})?.{}", snake_case(entity_name), emit_expr_inner(id_expr, enums, comps, false), p);
                }
                // Bare boolean member like `get(Space, id).SpaceMeta.is_private` outside a binary comparison
                return format!(
                    "world.{}s.get(&{}).map(|__e| __e.{}).unwrap_or(false)",
                    snake_case(entity_name),
                    emit_expr_inner(id_expr, enums, comps, false),
                    p
                );
            }
            // Handle `get(E, id).Comp.field` when `!fallible_get` (bare boolean member, e.g. `!get(Space, id).SpaceMeta.is_private`)
            if !fallible_get {
                if let Expr::Member { object: inner, property: comp_prop } = object.as_ref() {
                    if let Expr::GetEntity { entity_name, id_expr } = inner.as_ref() {
                        let cp = if comps.contains(comp_prop.as_str()) { snake_case(comp_prop) } else { comp_prop.clone() };
                        return format!(
                            "world.{}s.get(&{}).map(|__e| __e.{}.{}).unwrap_or(false)",
                            snake_case(entity_name),
                            emit_expr_inner(id_expr, enums, comps, false),
                            cp,
                            property
                        );
                    }
                }
            }
            let p = if comps.contains(property.as_str()) { snake_case(property) } else { property.clone() };
            format!("{}.{}", emit_expr_inner(object, enums, comps, fallible_get), p)
        }
        Expr::GetEntity { entity_name, id_expr } => {
            format!("world.{}s.get(&{})", snake_case(entity_name), emit_expr_inner(id_expr, enums, comps, false))
        }
        Expr::InState { target_expr, machine_name, state_name } => {
            if !fallible_get && contains_get_entity(target_expr) {
                return format!(
                    "(|| -> Option<bool> {{ Some({}.state_{} == {}State::{}) }})().unwrap_or(false)",
                    emit_expr_inner(target_expr, enums, comps, true),
                    snake_case(machine_name),
                    machine_name,
                    state_name
                );
            }
            format!("({}.state_{} == {}State::{})", emit_expr_inner(target_expr, enums, comps, fallible_get), snake_case(machine_name), machine_name, state_name)
        }
        Expr::Quantifier { op, bind_var, entity_name, body } => {
            let method = if op == "forall" { "all" } else { "any" };
            format!("world.{}s.values().{}(|{}| {})", snake_case(entity_name), method, bind_var, emit_expr_inner(body, enums, comps, false))
        }
    }
}

fn emit_expr(e: &Expr, enums: &BTreeSet<&str>, comps: &BTreeSet<&str>) -> String {
    emit_expr_inner(e, enums, comps, false)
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
    out.push("// AUTO-GENERATED BY AIRLOCK HARDENED RUST COMPILER — DO NOT EDIT!".into());
    out.push("use std::collections::{BTreeMap, BTreeSet};\n".into());

    // Hardened Secret<T>: NO Clone (only internal snapshot), NO PartialEq, NO Display, NO pub expose!
    out.push("/// Information Flow Control secret wrapper. Cannot be printed, serialized, or directly extracted.".into());
    out.push("/// Handlers receive `&Secret<T>` (immutable) and may ONLY call constant-time `verify_eq_str`.".into());
    out.push("#[derive(Default)]".into());
    out.push("pub struct Secret<T>(T);".into());
    out.push("impl<T> Secret<T> {".into());
    out.push("    pub fn new(v: T) -> Self { Self(v) }".into());
    out.push("    pub(crate) fn clone_for_checkpoint(&self) -> Self where T: Clone { Self(self.0.clone()) }".into());
    out.push("}".into());
    out.push("impl Secret<String> {".into());
    out.push("    /// Constant-time comparison (prevents timing leaks and never exposes the raw secret).".into());
    out.push("    /// NOTE: Store high-entropy hashes/tokens (e.g. salted Argon2/HMAC), not raw low-entropy PINs.".into());
    out.push("    pub fn verify_eq_str(&self, candidate: &str) -> bool {".into());
    out.push("        let a = self.0.as_bytes(); let b = candidate.as_bytes();".into());
    out.push("        let mut diff = (a.len() ^ b.len()) as u8;".into());
    out.push("        let max_len = a.len().max(b.len());".into());
    out.push("        for i in 0..max_len { diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0); }".into());
    out.push("        diff == 0".into());
    out.push("    }".into());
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

    // Typed Newtype Entity IDs (impossible to confuse AccountId vs SpaceId vs LeaseId!)
    for e in &ast.entities {
        let id_ty = format!("{}Id", e.name);
        out.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]".into());
        out.push(format!("pub struct {}(pub u64);", id_ty));
        out.push(format!("impl ClientVisible for {} {{}}", id_ty));
        out.push(format!("impl From<u64> for {} {{ fn from(v: u64) -> Self {{ Self(v) }} }}", id_ty));
    }
    out.push(String::new());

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

    // Components + Per-Field Capability View `<Comp>Mut<'a>`!
    // Closes R1: handlers NEVER get `&mut Comp`; `owner_id`/`holder_id` are `&'a str` and secrets are `&'a Secret<T>`!
    for c in &ast.components {
        let has_secret = c.fields.iter().any(is_secret_field);
        if has_secret {
            out.push("#[derive(Debug, Default)]".into());
        } else {
            out.push("#[derive(Debug, Clone, PartialEq, Eq, Default)]".into());
        }
        out.push(format!("pub struct {} {{", c.name));
        for f in &c.fields {
            let ty = map_rust_type(&f.ty);
            let wrapped = if is_secret_field(f) { format!("Secret<{}>", ty) } else { ty };
            out.push(format!("    pub {}: {},", f.name, wrapped));
        }
        out.push("}".into());
        out.push(format!("impl {} {{", c.name));
        let clones: Vec<String> = c.fields.iter().map(|f| {
            if is_secret_field(f) { format!("{}: self.{}.clone_for_checkpoint()", f.name, f.name) }
            else { format!("{}: self.{}.clone()", f.name, f.name) }
        }).collect();
        out.push(format!("    pub(crate) fn clone_for_checkpoint(&self) -> Self {{ Self {{ {} }} }}", clones.join(", ")));
        out.push("}".into());

        // Per-field mutable capability handle for handlers (owner_id/holder_id/secrets are IMMUTABLE borrows!)
        out.push(format!("/// Field-level capability view for `{}`: `owner_id`/`holder_id` and `@visibility(secret)` fields are immutable borrows.", c.name));
        out.push(format!("pub struct {}Mut<'a> {{", c.name));
        for f in &c.fields {
            let ty = map_rust_type(&f.ty);
            if is_secret_field(f) {
                out.push(format!("    pub {}: &'a Secret<{}>,", f.name, ty));
            } else if is_immutable_policy_field(f) {
                if ty == "String" {
                    out.push(format!("    pub {}: &'a str,", f.name));
                } else {
                    out.push(format!("    pub {}: &'a {},", f.name, ty));
                }
            } else {
                out.push(format!("    pub {}: &'a mut {},", f.name, ty));
            }
        }
        out.push("}".into());
        let mut_inits: Vec<String> = c.fields.iter().map(|f| {
            if is_secret_field(f) {
                format!("{}: &c.{}", f.name, f.name)
            } else if is_immutable_policy_field(f) {
                if map_rust_type(&f.ty) == "String" {
                    format!("{}: c.{}.as_str()", f.name, f.name)
                } else {
                    format!("{}: &c.{}", f.name, f.name)
                }
            } else {
                format!("{}: &mut c.{}", f.name, f.name)
            }
        }).collect();
        out.push(format!("impl<'a> {}Mut<'a> {{ pub(crate) fn new(c: &'a mut {}) -> Self {{ Self {{ {} }} }} }}\n", c.name, c.name, mut_inits.join(", ")));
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
        out.push("#[derive(Debug, Default)]".into());
        out.push(format!("pub struct {} {{", e.name));
        out.push(format!("    pub id: {}Id,", e.name));
        for c in &e.required { out.push(format!("    pub {}: {},", snake_case(c), c)); }
        for m in ast.machines.iter().filter(|m| m.target == e.name) {
            out.push(format!("    pub state_{}: {}State,", snake_case(&m.name), m.name));
        }
        out.push("}".into());
        let mut cfields = vec!["id: self.id".to_string()];
        for c in &e.required { cfields.push(format!("{}: self.{}.clone_for_checkpoint()", snake_case(c), snake_case(c))); }
        for m in ast.machines.iter().filter(|m| m.target == e.name) { cfields.push(format!("state_{}: self.state_{}", snake_case(&m.name), snake_case(&m.name))); }
        out.push(format!("impl {} {{ pub(crate) fn clone_for_checkpoint(&self) -> Self {{ Self {{ {} }} }} }}\n", e.name, cfields.join(", ")));
    }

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

    // Entity Command & Event Tx Handles (BOTH respect `replicated_read` AND use `<Comp>Mut<'a>`!)
    for e in &ast.entities {
        for tx_suffix in ["CmdTx", "EvTx"] {
            out.push(format!("pub struct {}{}<'a> {{", e.name, tx_suffix));
            out.push(format!("    pub id: {}Id,", e.name));
            for c_name in &e.required {
                let comp = comp_map[c_name.as_str()];
                if is_replicated_read(comp) {
                    out.push(format!("    pub {}: ReadOnly<'a, {}>,", snake_case(c_name), c_name));
                } else {
                    out.push(format!("    pub {}: {}Mut<'a>,", snake_case(c_name), c_name));
                }
            }
            out.push("}".into());
        }
        out.push(String::new());
    }

    // Per-edge Next enums, Scoped Fx handles, AND Per-Edge Scoped Read Views (`Read_<M>_<S>_<T><'a>`)!
    // Closes N1: a handler declaring `reads [Lease]` ONLY gets `get_lease(LeaseId)` — cannot read any other entity!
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
            let read_struct = format!("Read_{}_{}_{}", m.name, state_name, edge.trigger_name);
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
            out.push("}".into());

            if !edge.reads.is_empty() {
                out.push(format!("/// Scoped read view for `{}.{}` on `{}` — grants access ONLY to [{}].", m.name, state_name, edge.trigger_name, edge.reads.join(", ")));
                out.push(format!("pub struct {}<'a> {{", read_struct));
                for r_ent in &edge.reads {
                    out.push(format!("    {}s: &'a BTreeMap<{}Id, {}>,", snake_case(r_ent), r_ent, r_ent));
                }
                out.push("}".into());
                out.push(format!("impl<'a> {}<'a> {{", read_struct));
                for r_ent in &edge.reads {
                    let sn = snake_case(r_ent);
                    out.push(format!("    pub fn get_{}(&self, id: {}Id) -> Option<&'a {}> {{ self.{}s.get(&id) }}", sn, r_ent, r_ent, sn));
                }
                out.push("}".into());
            }
            out.push(String::new());

            let fn_name = format!("on_{}_{}_{}", snake_case(&m.name), snake_case(state_name), snake_case(&edge.trigger_name));
            let tx_type = if edge.trigger_kind == "command" { format!("{}CmdTx<'_>", m.target) } else { format!("{}EvTx<'_>", m.target) };
            let in_type = if edge.trigger_kind == "command" { format!("&Cmd{}", edge.trigger_name) } else { format!("&Ev{}", edge.trigger_name) };
            let read_arg = if edge.reads.is_empty() { String::new() } else { format!(", world_read: &{}<'_>", read_struct) };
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

    // World struct — PRIVATE entity maps!
    out.push("/// Encapsulated authoritative state container. Entity maps are PRIVATE;".into());
    out.push("/// all mutations MUST pass through authorized `dispatch_*` methods + invariant checks.".into());
    out.push("#[derive(Debug, Default)]".into());
    out.push("pub struct World {".into());
    out.push("    next_id: u64,".into());
    for e in &ast.entities { out.push(format!("    {}s: BTreeMap<{}Id, {}>,", snake_case(&e.name), e.name, e.name)); }
    out.push("    effects: Vec<Effect>,".into());
    out.push("    states_visited: BTreeSet<String>,".into());
    out.push("    effects_emitted: BTreeSet<String>,".into());
    out.push("}\n".into());

    out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
    out.push("pub enum DispatchErr { Unauthorized, EntityNotFound, InvalidStateTransition, Rejected(String), RejectedCommitted(String), InvariantViolated(&'static str) }\n".into());

    // Panic-safe RAII rollback guard: restores checkpoint automatically if a handler panics during unwinding!
    out.push("struct RollbackGuard<'a> { world: &'a mut World, checkpoint: Option<World> }".into());
    out.push("impl<'a> RollbackGuard<'a> {".into());
    out.push("    fn new(world: &'a mut World) -> Self { let cp = world.checkpoint(); Self { world, checkpoint: Some(cp) } }".into());
    out.push("    fn commit(mut self) { self.checkpoint = None; }".into());
    out.push("}".into());
    out.push("impl<'a> Drop for RollbackGuard<'a> {".into());
    out.push("    fn drop(&mut self) { if let Some(cp) = self.checkpoint.take() { *self.world = cp; } }".into());
    out.push("}\n".into());

    out.push("impl World {".into());
    out.push("    pub fn new() -> Self { Self { next_id: 1, ..Self::default() } }".into());
    out.push("    pub fn effects(&self) -> &[Effect] { &self.effects }".into());
    let mut wclones = vec!["next_id: self.next_id".to_string()];
    for e in &ast.entities {
        let sn = snake_case(&e.name);
        wclones.push(format!("{}s: self.{}s.iter().map(|(&k, v)| (k, v.clone_for_checkpoint())).collect()", sn, sn));
    }
    wclones.push("effects: self.effects.clone()".into());
    wclones.push("states_visited: self.states_visited.clone()".into());
    wclones.push("effects_emitted: self.effects_emitted.clone()".into());
    out.push(format!("    fn checkpoint(&self) -> Self {{ Self {{ {} }} }}\n", wclones.join(", ")));

    // Safe read-only getters (crate-internal `get_*` + invariant-checked `spawn_*` returning Result — closes R2!)
    for e in &ast.entities {
        let sn = snake_case(&e.name);
        let id_ty = format!("{}Id", e.name);
        out.push(format!("    /// Internal raw entity lookup; external API responses MUST use `wire::project_{}_for_actor`.", sn));
        out.push(format!("    pub fn get_{}(&self, id: {}) -> Option<&{}> {{ self.{}s.get(&id) }}", sn, id_ty, e.name, sn));
        let params: Vec<String> = e.required.iter().map(|c| format!("{}: {}", snake_case(c), c)).collect();
        let mut fields = vec!["id".to_string()];
        for c in &e.required { fields.push(snake_case(c)); }
        for m in ast.machines.iter().filter(|m| m.target == e.name) {
            fields.push(format!("state_{}: {}State::{}", snake_case(&m.name), m.name, m.initial));
        }
        out.push(format!("    /// Spawns a new `{}` and rolls back if any safety invariant would be violated.", e.name));
        out.push(format!("    pub fn spawn_{}(&mut self, {}) -> Result<{}, DispatchErr> {{", sn, params.join(", "), id_ty));
        out.push(format!("        let id = {}(self.next_id);", id_ty));
        out.push(format!("        self.{}s.insert(id, {} {{ {} }});", sn, e.name, fields.join(", ")));
        out.push(format!("        if let Err(inv) = self.check_invariants() {{ self.{}s.remove(&id); return Err(DispatchErr::InvariantViolated(inv)); }}", sn));
        out.push("        self.next_id += 1;".into());
        out.push("        Ok(id)".into());
        out.push("    }".into());
    }
    out.push(String::new());

    // World-aware command policies (PANIC-FREE: zero `.unwrap()`!)
    for pol in &ast.command_policies {
        out.push(format!("    pub fn authorize_{}(&self, actor: &Actor, cmd: &Cmd{}) -> bool {{", snake_case(&pol.command_name), pol.command_name));
        out.push("        let world = self;".into());
        out.push(format!("        {}", emit_expr(&pol.allow_expr, &enums, &comps)));
        out.push("    }".into());
    }
    // Explicit Read policies (PANIC-FREE: zero `.unwrap()`!)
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

    // Command dispatchers (target param strictly matches Id<m.target> + panic-safe RAII RollbackGuard!)
    for cmd in &ast.commands {
        let matching: Vec<&MachineDecl> = ast.machines.iter().filter(|m| {
            m.states.iter().any(|s| s.edges.iter().any(|e| e.trigger_kind == "command" && e.trigger_name == cmd.name))
                || m.any_edges.iter().any(|e| e.trigger_kind == "command" && e.trigger_name == cmd.name)
        }).collect();
        let target_param = matching.first().and_then(|m| {
            cmd.params.iter().find(|p| matches!(&p.ty, TypeExpr::Generic { name, args } if name == "Id" && matches!(args.first(), Some(TypeExpr::Named(en)) if en == &m.target)))
        });

        out.push(format!("    pub fn dispatch_{}<H: Handlers>(&mut self, h: &H, actor: &Actor, cmd: Cmd{}) -> Result<(), DispatchErr> {{", snake_case(&cmd.name), cmd.name));
        out.push(format!("        if !self.authorize_{}(actor, &cmd) {{ return Err(DispatchErr::Unauthorized); }}", snake_case(&cmd.name)));
        if let (Some(m), Some(tp)) = (matching.first(), target_param) {
            let e_decl = ent_map[m.target.as_str()];
            out.push("        let guard = RollbackGuard::new(self);".into());
            out.push("        let cp_ref = guard.checkpoint.as_ref().unwrap();".into());
            out.push(format!("        let Some(ent) = guard.world.{}s.get_mut(&cmd.{}) else {{ return Err(DispatchErr::EntityNotFound); }};", snake_case(&m.target), tp.name));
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
                    let read_struct = format!("Read_{}_{}_{}", m.name, s.name, cmd.name);
                    let fn_name = format!("on_{}_{}_{}", snake_case(&m.name), snake_case(&s.name), snake_case(&cmd.name));
                    let tx_fields: Vec<String> = e_decl.required.iter().map(|c_name| {
                        let comp = comp_map[c_name.as_str()];
                        let sn = snake_case(c_name);
                        if is_replicated_read(comp) {
                            format!("{}: ReadOnly::new(&ent.{})", sn, sn)
                        } else {
                            format!("{}: {}Mut::new(&mut ent.{})", sn, c_name, sn)
                        }
                    }).collect();
                    out.push(format!("            {}State::{} => {{", m.name, s.name));
                    out.push(format!("                let tx = {}CmdTx {{ id: ent.id, {} }};", m.target, tx_fields.join(", ")));
                    out.push(format!("                let mut fx = {} {{ effects: &mut local_fx }};", fx_name));
                    let wr_pass = if edge.reads.is_empty() {
                        ""
                    } else {
                        let wr_fields: Vec<String> = edge.reads.iter().map(|r_ent| format!("{}s: &cp_ref.{}s", snake_case(r_ent), snake_case(r_ent))).collect();
                        out.push(format!("                let world_read = {} {{ {} }};", read_struct, wr_fields.join(", ")));
                        ", &world_read"
                    };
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
                    out.push(format!("            {}State::{} => return Err(DispatchErr::InvalidStateTransition),", m.name, s.name));
                }
            }
            out.push("        };".into());
            out.push("        match outcome {".into());
            out.push("            Err((false, reason)) => return Err(DispatchErr::Rejected(reason)),".into());
            out.push("            Err((true, reason)) => { if let Err(inv) = guard.world.check_invariants() { return Err(DispatchErr::InvariantViolated(inv)); } guard.commit(); return Err(DispatchErr::RejectedCommitted(reason)); }".into());
            out.push(format!("            Ok(Some(ns)) => {{ ent.state_{} = ns; guard.world.states_visited.insert(format!(\"{}::{{:?}}\", ns)); }}", snake_case(&m.name), m.name));
            out.push(format!("            Ok(None) => {{ guard.world.states_visited.insert(format!(\"{}::{{:?}}\", cur_state)); }}", m.name));
            out.push("        }".into());
            out.push("        for ef in local_fx { guard.world.effects_emitted.insert(format!(\"{:?}\", ef).split('{').next().unwrap_or(\"\").trim().to_string()); guard.world.effects.push(ef); }".into());
            out.push("        if let Err(inv) = guard.world.check_invariants() { return Err(DispatchErr::InvariantViolated(inv)); }".into());
            out.push("        guard.commit();".into());
            out.push("        Ok(())".into());
        } else {
            out.push("        Err(DispatchErr::InvalidStateTransition)".into());
        }
        out.push("    }\n".into());
    }

    // Event dispatchers (respects `replicated_read` AND `<Comp>Mut<'a>` AND per-edge scoped `reads`!)
    for ev in &ast.events {
        let target_param = ev.params.iter().find(|p| matches!(&p.ty, TypeExpr::Generic { name, .. } if name == "Id"));
        let matching: Vec<&MachineDecl> = ast.machines.iter().filter(|m| {
            m.states.iter().any(|s| s.edges.iter().any(|e| e.trigger_kind == "event" && e.trigger_name == ev.name))
                || m.any_edges.iter().any(|e| e.trigger_kind == "event" && e.trigger_name == ev.name)
        }).collect();
        out.push(format!("    pub fn dispatch_event_{}<H: Handlers>(&mut self, h: &H, ev: Ev{}) -> Result<(), DispatchErr> {{", snake_case(&ev.name), ev.name));
        if let (Some(m), Some(tp)) = (matching.first(), target_param) {
            let e_decl = ent_map[m.target.as_str()];
            out.push("        let checkpoint = self.checkpoint();".into());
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
                    let read_struct = format!("Read_{}_{}_{}", m.name, s.name, ev.name);
                    let fn_name = format!("on_{}_{}_{}", snake_case(&m.name), snake_case(&s.name), snake_case(&ev.name));
                    let tx_fields: Vec<String> = e_decl.required.iter().map(|c_name| {
                        let comp = comp_map[c_name.as_str()];
                        let sn = snake_case(c_name);
                        if is_replicated_read(comp) {
                            format!("{}: ReadOnly::new(&ent.{})", sn, sn)
                        } else {
                            format!("{}: {}Mut::new(&mut ent.{})", sn, c_name, sn)
                        }
                    }).collect();
                    out.push(format!("            {}State::{} => {{", m.name, s.name));
                    out.push(format!("                let tx = {}EvTx {{ id: ent.id, {} }};", m.target, tx_fields.join(", ")));
                    out.push(format!("                let mut fx = {} {{ effects: &mut local_fx }};", fx_name));
                    let wr_pass = if edge.reads.is_empty() {
                        ""
                    } else {
                        let wr_fields: Vec<String> = edge.reads.iter().map(|r_ent| format!("{}s: &checkpoint.{}s", snake_case(r_ent), snake_case(r_ent))).collect();
                        out.push(format!("                let world_read = {} {{ {} }};", read_struct, wr_fields.join(", ")));
                        ", &world_read"
                    };
                    out.push(format!("                match h.{}(tx, &ev, &mut fx{}) {{", fn_name, wr_pass));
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
            out.push("        if let Err(inv) = self.check_invariants() { *self = checkpoint; return Err(DispatchErr::InvariantViolated(inv)); }".into());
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
