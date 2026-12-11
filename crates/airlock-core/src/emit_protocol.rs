#![forbid(unsafe_code)]
//! Airlock Hardened Cross-Network Wire Machine & Dual-Endpoint Protocol Choreography Compiler.
//! Enforces:
//!   - Strict participant identifier & auth scheme validation (no code injection, no silent auth downgrade)
//!   - Deadlock-freedom & reachability proofs at compile time
//!   - Private-field `<Proto>Envelope` + runtime `ProtoAuth` enforcement on every `send`
//!   - Bounded `delivered_ids` deduplication store (`MAX_DELIVERED_IDS`) + timeout recovery

use std::collections::{BTreeMap, BTreeSet};
use crate::ast::*;
use crate::emit_rust::{is_valid_ident, map_rust_type, VALID_AUTH_SCHEMES};
use crate::lockfile::compute_schema_hash;

pub fn verify_protocols(ast: &TopologyAst) -> Vec<String> {
    let mut errs = Vec::new();
    for p in &ast.protocols {
        if !VALID_AUTH_SCHEMES.contains(&p.auth.as_str()) {
            errs.push(format!("P0_INVALID_AUTH: Protocol '{}' has unknown auth '{}' (must be one of {:?})", p.name, p.auth, VALID_AUTH_SCHEMES));
        }
        for part in &p.participants {
            if !is_valid_ident(part) {
                errs.push(format!("P0_INVALID_PARTICIPANT_IDENT: Protocol '{}' participant '{}' is not a valid identifier", p.name, part));
            }
        }
        let parts: BTreeSet<&str> = p.participants.iter().map(|s| s.as_str()).collect();
        let s_names: BTreeSet<&str> = p.states.iter().map(|s| s.name.as_str()).collect();
        if !s_names.contains(p.initial.as_str()) {
            errs.push(format!("P1_INVALID_INITIAL: Protocol '{}' initial '{}' missing", p.name, p.initial));
        }

        let mut fwd: BTreeMap<String, BTreeSet<String>> = p.states.iter().map(|s| (s.name.clone(), BTreeSet::new())).collect();
        let mut rev: BTreeMap<String, BTreeSet<String>> = p.states.iter().map(|s| (s.name.clone(), BTreeSet::new())).collect();

        for s in &p.states {
            if s.terminal && (!s.edges.is_empty() || s.timeout_target.is_some()) {
                errs.push(format!("P2_TERMINAL_HAS_EDGES: Protocol '{}.{}' is terminal but declares edges", p.name, s.name));
            }
            for e in &s.edges {
                if !parts.contains(e.from.as_str()) {
                    errs.push(format!("P3_UNKNOWN_PARTICIPANT: Protocol '{}' sender '{}' not in participants", p.name, e.from));
                }
                if !parts.contains(e.to.as_str()) {
                    errs.push(format!("P3_UNKNOWN_PARTICIPANT: Protocol '{}' receiver '{}' not in participants", p.name, e.to));
                }
                if e.from == e.to {
                    errs.push(format!("P3_SELF_SEND: Protocol '{}' message '{}' sends to itself", p.name, e.msg_name));
                }
                if !s_names.contains(e.target_state.as_str()) {
                    errs.push(format!("P4_UNKNOWN_STATE: Protocol '{}.{}' -> '{}'", p.name, s.name, e.target_state));
                } else {
                    if let Some(set) = fwd.get_mut(&s.name) { set.insert(e.target_state.clone()); }
                    if let Some(set) = rev.get_mut(&e.target_state) { set.insert(s.name.clone()); }
                }
            }
            if let Some(ref tt) = s.timeout_target {
                if !s_names.contains(tt.as_str()) {
                    errs.push(format!("P4_UNKNOWN_TIMEOUT_STATE: Protocol '{}.{}' timeout -> '{}'", p.name, s.name, tt));
                } else {
                    if let Some(set) = fwd.get_mut(&s.name) { set.insert(tt.clone()); }
                    if let Some(set) = rev.get_mut(tt) { set.insert(s.name.clone()); }
                }
            }
        }

        if s_names.contains(p.initial.as_str()) {
            let mut vis = BTreeSet::new();
            let mut q = vec![p.initial.clone()];
            vis.insert(p.initial.clone());
            while let Some(cur) = q.pop() {
                if let Some(nexts) = fwd.get(&cur) {
                    for nxt in nexts { if vis.insert(nxt.clone()) { q.push(nxt.clone()); } }
                }
            }
            for s in &p.states {
                if !vis.contains(&s.name) {
                    errs.push(format!("P5_UNREACHABLE_STATE: Protocol '{}.{}'", p.name, s.name));
                }
            }
        }

        let mut can_finish = BTreeSet::new();
        let mut bq: Vec<String> = p.states.iter().filter(|s| s.terminal).map(|s| s.name.clone()).collect();
        for t in &bq { can_finish.insert(t.clone()); }
        while let Some(cur) = bq.pop() {
            if let Some(prevs) = rev.get(&cur) {
                for prv in prevs { if can_finish.insert(prv.clone()) { bq.push(prv.clone()); } }
            }
        }
        for s in &p.states {
            if !s.terminal && !can_finish.contains(&s.name) {
                errs.push(format!("P6_DEADLOCK_STATE: Protocol '{}.{}' cannot reach any terminal state!", p.name, s.name));
            }
        }
    }
    errs
}

pub fn compile_protocols_rust(ast: &TopologyAst) -> Result<String, String> {
    let errs = verify_protocols(ast);
    if !errs.is_empty() {
        return Err(format!("Protocol verification failed:\n{}", errs.join("\n")));
    }

    let schema_hash = compute_schema_hash(ast);
    let mut out: Vec<String> = Vec::new();
    out.push("// AUTO-GENERATED BY AIRLOCK HARDENED PROTOCOL COMPILER — DO NOT EDIT!".into());
    out.push("use std::collections::BTreeSet;\n".into());

    out.push("pub const MAX_DELIVERED_IDS: usize = 100_000;\n".into());

    out.push("#[derive(Debug, Clone, Copy, PartialEq, Eq)]".into());
    out.push("pub enum ProtoAuth { None, Session, Mtls, HmacWebhook }\n".into());

    out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
    out.push("pub enum ProtoErr {".into());
    out.push("    AuthSchemeMismatch { required: ProtoAuth, got: ProtoAuth },".into());
    out.push("    InvalidState { state: &'static str, msg: &'static str },".into());
    out.push("    WrongSender { expected: &'static str, got: &'static str },".into());
    out.push("    WrongReceiver { expected: &'static str, got: &'static str },".into());
    out.push("    SchemaMismatch { expected: &'static str, got: String },".into());
    out.push("    DuplicateMessage { msg_id: u64 },".into());
    out.push("    ProtocolTerminal,".into());
    out.push("}\n".into());

    out.push("#[derive(Debug, Clone, Copy, PartialEq, Eq)]".into());
    out.push("pub enum DeliverySemantics { AtLeastOnce, OrderedFifo, BestEffort }\n".into());

    for p in &ast.protocols {
        let pn = &p.name;
        let parts_enum: Vec<String> = p.participants.iter().map(|x| pascal_first(x)).collect();
        let states_enum: Vec<String> = p.states.iter().map(|s| s.name.clone()).collect();
        let delivery_variant = match p.delivery.as_str() {
            "ordered_fifo" => "OrderedFifo",
            "best_effort" => "BestEffort",
            _ => "AtLeastOnce",
        };
        let auth_variant = match p.auth.as_str() {
            "mtls" => "Mtls",
            "session" => "Session",
            "hmac_webhook" => "HmacWebhook",
            _ => "None",
        };

        out.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]".into());
        out.push(format!("pub enum {}Participant {{ {} }}", pn, parts_enum.join(", ")));
        out.push(format!("impl {}Participant {{ pub fn name(self) -> &'static str {{ match self {{ {} }} }} }}\n",
            pn,
            p.participants.iter().map(|x| format!("Self::{} => {:?}", pascal_first(x), x)).collect::<Vec<_>>().join(", ")
        ));

        out.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]".into());
        out.push(format!("pub enum {}State {{ {} }}", pn, states_enum.join(", ")));
        let terms: Vec<String> = p.states.iter().filter(|s| s.terminal).map(|s| format!("Self::{}", s.name)).collect();
        out.push(format!("impl {}State {{", pn));
        out.push(format!("    pub fn is_terminal(self) -> bool {{ {} }}", if terms.is_empty() { "false".into() } else { format!("matches!(self, {})", terms.join(" | ")) }));
        out.push(format!("    pub fn name(self) -> &'static str {{ match self {{ {} }} }}",
            p.states.iter().map(|s| format!("Self::{} => {:?}", s.name, s.name)).collect::<Vec<_>>().join(", ")
        ));
        out.push("}\n".into());

        let mut msg_defs: BTreeMap<String, Vec<Param>> = BTreeMap::new();
        for s in &p.states {
            for e in &s.edges {
                msg_defs.entry(e.msg_name.clone()).or_insert_with(|| e.params.clone());
            }
        }
        out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
        out.push(format!("pub enum {}Msg {{", pn));
        for (mn, ps) in &msg_defs {
            let fs: Vec<String> = ps.iter().map(|pp| format!("{}: {}", pp.name, map_rust_type(&pp.ty))).collect();
            out.push(format!("    {} {{ {} }},", mn, fs.join(", ")));
        }
        out.push("}".into());
        out.push(format!("impl {}Msg {{ pub fn name(&self) -> &'static str {{ match self {{ {} }} }} }}\n",
            pn,
            msg_defs.keys().map(|mn| format!("Self::{} {{ .. }} => {:?}", mn, mn)).collect::<Vec<_>>().join(", ")
        ));

        // Encapsulated Wire Envelope (private fields; constructed ONLY by verified wire `send`)
        out.push("#[derive(Debug, Clone, PartialEq, Eq)]".into());
        out.push(format!("pub struct {}Envelope {{", pn));
        out.push("    msg_id: u64,".into());
        out.push(format!("    from: {}Participant,", pn));
        out.push(format!("    to: {}Participant,", pn));
        out.push("    sent_at_s: u64,".into());
        out.push("    schema_hash: String,".into());
        out.push(format!("    msg: {}Msg,", pn));
        out.push("}".into());
        out.push(format!("impl {}Envelope {{", pn));
        out.push("    pub fn msg_id(&self) -> u64 { self.msg_id }".into());
        out.push(format!("    pub fn from(&self) -> {}Participant {{ self.from }}", pn));
        out.push(format!("    pub fn to(&self) -> {}Participant {{ self.to }}", pn));
        out.push("    pub fn sent_at_s(&self) -> u64 { self.sent_at_s }".into());
        out.push(format!("    pub fn msg(&self) -> &{}Msg {{ &self.msg }}", pn));
        out.push(format!("    pub fn into_msg(self) -> {}Msg {{ self.msg }}", pn));
        out.push("}\n".into());

        // Explicit Middle-Island Wire Machine (enforces `REQUIRED_AUTH` + bounded `delivered_ids`)
        out.push("#[derive(Debug, Clone)]".into());
        out.push(format!("pub struct {}Wire {{", pn));
        out.push(format!("    state: {}State,", pn));
        out.push("    pub delivery: DeliverySemantics,".into());
        out.push("    pub timeout_s: u64,".into());
        out.push("    state_entered_at_s: u64,".into());
        out.push("    next_msg_id: u64,".into());
        out.push(format!("    in_flight: Vec<{}Envelope>,", pn));
        out.push("    delivered_ids: BTreeSet<u64>,".into());
        out.push("}\n".into());

        out.push(format!("impl {}Wire {{", pn));
        out.push(format!("    pub const SCHEMA_HASH: &'static str = \"{}\";", schema_hash));
        out.push(format!("    pub const REQUIRED_AUTH: ProtoAuth = ProtoAuth::{};", auth_variant));
        out.push(format!("    pub fn new(now_s: u64) -> Self {{ Self {{ state: {}State::{}, delivery: DeliverySemantics::{}, timeout_s: {}, state_entered_at_s: now_s, next_msg_id: 1, in_flight: Vec::new(), delivered_ids: BTreeSet::new() }} }}", pn, p.initial, delivery_variant, p.timeout_s));
        out.push(format!("    pub fn state(&self) -> {}State {{ self.state }}", pn));
        out.push("    pub fn in_flight_len(&self) -> usize { self.in_flight.len() }".into());
        out.push(format!("    pub fn send(&mut self, verified_auth: ProtoAuth, from: {}Participant, to: {}Participant, msg: {}Msg, now_s: u64) -> Result<u64, ProtoErr> {{", pn, pn, pn));
        out.push("        if Self::REQUIRED_AUTH != ProtoAuth::None && verified_auth != Self::REQUIRED_AUTH {".into());
        out.push("            return Err(ProtoErr::AuthSchemeMismatch { required: Self::REQUIRED_AUTH, got: verified_auth });".into());
        out.push("        }".into());
        out.push("        if self.state.is_terminal() { return Err(ProtoErr::ProtocolTerminal); }".into());
        out.push("        let next_state = match (self.state, &msg) {".into());
        for s in &p.states {
            for e in &s.edges {
                out.push(format!("            ({}State::{}, {}Msg::{} {{ .. }}) => {{", pn, s.name, pn, e.msg_name));
                out.push(format!("                if from != {}Participant::{} {{ return Err(ProtoErr::WrongSender {{ expected: {:?}, got: from.name() }}); }}", pn, pascal_first(&e.from), e.from));
                out.push(format!("                if to != {}Participant::{} {{ return Err(ProtoErr::WrongReceiver {{ expected: {:?}, got: to.name() }}); }}", pn, pascal_first(&e.to), e.to));
                out.push(format!("                {}State::{}", pn, e.target_state));
                out.push("            }".into());
            }
        }
        out.push("            (st, m) => return Err(ProtoErr::InvalidState { state: st.name(), msg: m.name() }),".into());
        out.push("        };".into());
        out.push("        let msg_id = self.next_msg_id; self.next_msg_id += 1;".into());
        out.push(format!("        self.in_flight.push({}Envelope {{ msg_id, from, to, sent_at_s: now_s, schema_hash: Self::SCHEMA_HASH.to_string(), msg }});", pn));
        out.push("        self.state = next_state;".into());
        out.push("        self.state_entered_at_s = now_s;".into());
        out.push("        Ok(msg_id)".into());
        out.push("    }".into());

        out.push(format!("    pub fn deliver_next(&mut self) -> Result<Option<{}Envelope>, ProtoErr> {{", pn));
        out.push("        if self.in_flight.is_empty() { return Ok(None); }".into());
        out.push("        let env = self.in_flight.remove(0);".into());
        out.push("        if env.schema_hash != Self::SCHEMA_HASH { return Err(ProtoErr::SchemaMismatch { expected: Self::SCHEMA_HASH, got: env.schema_hash }); }".into());
        out.push("        if !self.delivered_ids.insert(env.msg_id) { return Err(ProtoErr::DuplicateMessage { msg_id: env.msg_id }); }".into());
        out.push("        while self.delivered_ids.len() > MAX_DELIVERED_IDS { let _ = self.delivered_ids.pop_first(); }".into());
        out.push("        Ok(Some(env))".into());
        out.push("    }".into());

        out.push(format!("    pub fn tick_timeouts(&mut self, now_s: u64) -> Option<{}State> {{", pn));
        out.push("        if now_s.saturating_sub(self.state_entered_at_s) < self.timeout_s { return None; }".into());
        out.push("        let next = match self.state {".into());
        for s in &p.states {
            if let Some(ref tt) = s.timeout_target {
                out.push(format!("            {}State::{} => Some({}State::{}),", pn, s.name, pn, tt));
            }
        }
        out.push("            _ => None,".into());
        out.push("        };".into());
        out.push("        if let Some(ns) = next { self.state = ns; self.state_entered_at_s = now_s; self.in_flight.clear(); }".into());
        out.push("        next".into());
        out.push("    }".into());

        out.push("    pub fn chaos_duplicate_in_flight(&mut self, idx: usize) { if let Some(env) = self.in_flight.get(idx).cloned() { self.in_flight.push(env); } }".into());
        out.push("    pub fn chaos_drop_in_flight(&mut self, idx: usize) { if idx < self.in_flight.len() { self.in_flight.remove(idx); } }".into());
        out.push("    pub fn chaos_reorder_reverse(&mut self) { self.in_flight.reverse(); }".into());
        out.push("}\n".into());

        for part in &p.participants {
            let incoming: Vec<&ProtocolMsgEdge> = p.states.iter().flat_map(|s| s.edges.iter()).filter(|e| &e.to == part).collect();
            if incoming.is_empty() { continue; }
            out.push(format!("pub trait {}_{}Endpoint {{", pn, pascal_first(part)));
            let mut seen = BTreeSet::new();
            for e in incoming {
                if !seen.insert(e.msg_name.as_str()) { continue; }
                let args: Vec<String> = e.params.iter().map(|pp| format!("{}: {}", pp.name, map_rust_type(&pp.ty))).collect();
                let reply_edges: Vec<&ProtocolMsgEdge> = p.states.iter()
                    .find(|s| s.name == e.target_state)
                    .map(|s| s.edges.iter().filter(|re| &re.from == part).collect())
                    .unwrap_or_default();
                if !reply_edges.is_empty() {
                    out.push(format!("    fn on_{}(&mut self, {}) -> {}Msg;", snake_case(&e.msg_name), args.join(", "), pn));
                } else {
                    out.push(format!("    fn on_{}(&mut self, {});", snake_case(&e.msg_name), args.join(", ")));
                }
            }
            out.push("}\n".into());
        }
    }

    Ok(out.join("\n"))
}
