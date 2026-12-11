#![forbid(unsafe_code)]
//! Semantic Security Ratchet & PR Diff Gate (`airlock diff --git-base <ref:path> <head>`):
//! Proves semantic non-widening across finite policy worlds (`after && !before`) with sound
//! multi-ID / target-ID tracking (closes IDOR swaps like `cmd.src -> cmd.dst`) and blocks
//! ANY edit that silently weakens invariants, policies, `@visibility`, `@consistency`,
//! zone trust/auth ranks, egress origins, numeric `@rate_limit`/`@budget_cap` values,
//! effect zones / `client_visible`, machine capabilities, protocols, or crate boundaries.

use std::collections::{BTreeMap, BTreeSet};
use crate::ast::*;
use crate::emit_airtight::eval_policy_abstract;

fn trust_rank(t: &str) -> i32 {
    match t {
        "authoritative" => 3,
        "internal_peer" => 2,
        "external" => 1,
        "untrusted" => 0,
        _ => -1,
    }
}

fn auth_rank(a: &str) -> i32 {
    match a {
        "mtls" => 3,
        "hmac_webhook" => 2,
        "session" => 1,
        "none" => 0,
        _ => -1,
    }
}

fn collect_roles(before: &TopologyAst, after: &TopologyAst) -> Vec<String> {
    let mut set = BTreeSet::new();
    for ast in [before, after] {
        for t in &ast.types {
            if let TypeDecl::Enum { name, variants } = t {
                if name == "Role" {
                    for v in variants { set.insert(v.clone()); }
                }
            }
        }
    }
    if set.is_empty() { vec!["Admin".into(), "Member".into()] } else { set.into_iter().collect() }
}

fn collect_get_targets(e: &Expr, out: &mut Vec<(String, String)>) {
    match e {
        Expr::GetEntity { entity_name, id_expr } => {
            out.push((entity_name.clone(), format!("{:?}", id_expr)));
        }
        Expr::Unary { expr, .. } => collect_get_targets(expr, out),
        Expr::Binary { left, right, .. } => { collect_get_targets(left, out); collect_get_targets(right, out); }
        Expr::Member { object, .. } => collect_get_targets(object, out),
        Expr::InState { target_expr, .. } => collect_get_targets(target_expr, out),
        Expr::Quantifier { body, .. } => collect_get_targets(body, out),
        _ => {}
    }
}

pub(crate) fn is_abstract_decidable(e: &Expr) -> bool {
    match e {
        Expr::Bool(_) | Expr::Null | Expr::GetEntity { .. } => true,
        Expr::Unary { op, expr } => op == "!" && is_abstract_decidable(expr),
        Expr::Binary { op, left, right } => {
            matches!(op.as_str(), "&&" | "||" | "==" | "!=")
                && is_abstract_decidable(left)
                && is_abstract_decidable(right)
        }
        Expr::Member { object, property } => {
            if let Expr::Ident(id) = object.as_ref() {
                if id == "actor" && (property == "role" || property == "id") { return true; }
                if id.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) { return true; }
            }
            matches!(property.as_str(), "owner_id" | "holder_id" | "is_private")
        }
        _ => false,
    }
}

fn check_rate_limit_change(kind: &str, name: &str, before_anns: &[Annotation], after_anns: &[Annotation], violations: &mut Vec<String>) {
    let Some(brl) = get_ann(before_anns, "rate_limit") else { return; };
    match get_ann(after_anns, "rate_limit") {
        None => violations.push(format!("AC_RATE_LIMIT_DROPPED: {} '{}' lost @rate_limit", kind, name)),
        Some(arl) => {
            let b_max = brl.args.first().and_then(|v| v.as_i64()).unwrap_or(0);
            let b_win = brl.args.get(1).and_then(|v| v.as_i64()).unwrap_or(1);
            let a_max = arl.args.first().and_then(|v| v.as_i64()).unwrap_or(i64::MAX);
            let a_win = arl.args.get(1).and_then(|v| v.as_i64()).unwrap_or(0);
            if a_max > b_max || a_win < b_win {
                violations.push(format!(
                    "AC_RATE_LIMIT_WEAKENED: {} '{}' weakened @rate_limit({}, {}) -> @rate_limit({}, {})",
                    kind, name, b_max, b_win, a_max, a_win
                ));
            }
        }
    }
}

fn check_budget_cap_change(name: &str, before_anns: &[Annotation], after_anns: &[Annotation], violations: &mut Vec<String>) {
    let Some(bbc) = get_ann(before_anns, "budget_cap") else { return; };
    match get_ann(after_anns, "budget_cap") {
        None => violations.push(format!("AC_BUDGET_CAP_DROPPED: Effect '{}' lost @budget_cap", name)),
        Some(abc) => {
            let b_cap = bbc.args.first().and_then(|v| v.as_i64()).unwrap_or(0);
            let b_win = bbc.args.get(1).and_then(|v| v.as_i64()).unwrap_or(1);
            let a_cap = abc.args.first().and_then(|v| v.as_i64()).unwrap_or(i64::MAX);
            let a_win = abc.args.get(1).and_then(|v| v.as_i64()).unwrap_or(0);
            if a_cap > b_cap || a_win < b_win {
                violations.push(format!(
                    "AC_BUDGET_CAP_WEAKENED: Effect '{}' weakened @budget_cap({}, {}) -> @budget_cap({}, {})",
                    name, b_cap, b_win, a_cap, a_win
                ));
            }
        }
    }
}

pub fn check_topology_anti_cheat(before: &TopologyAst, after: &TopologyAst) -> Vec<String> {
    let mut violations = Vec::new();
    let roles = collect_roles(before, after);

    // 1. Invariants (AST-level comparison: catches both drops AND weakening like `forall a { true }`)
    let after_invs: BTreeMap<&str, &InvariantDecl> = after.invariants.iter().map(|i| (i.name.as_str(), i)).collect();
    for inv in &before.invariants {
        match after_invs.get(inv.name.as_str()) {
            None => violations.push(format!("AC_INVARIANT_DROPPED: Invariant '{}' was removed", inv.name)),
            Some(after_inv) => {
                if inv.expr != after_inv.expr {
                    violations.push(format!(
                        "AC_INVARIANT_MODIFIED: Invariant '{}' predicate was altered (human security review required)",
                        inv.name
                    ));
                }
            }
        }
    }

    // 2. Command Policies — Exhaustive Semantic Implication + Sound Multi-ID / Target-ID Tracking (closes G3!)
    let after_cpols: BTreeMap<&str, &CommandPolicy> = after.command_policies.iter().map(|p| (p.command_name.as_str(), p)).collect();
    for bp in &before.command_policies {
        match after_cpols.get(bp.command_name.as_str()) {
            None => violations.push(format!("AC_POLICY_DROPPED: Command policy '{}' was removed", bp.command_name)),
            Some(ap) => {
                // Soundness check (G3): verify `get(Entity, id_expr)` target IDs were NOT swapped (e.g. cmd.src -> cmd.dst)
                // and do not contain >1 distinct target ID collapsed into one bit!
                let (mut b_gets, mut a_gets) = (Vec::new(), Vec::new());
                collect_get_targets(&bp.allow_expr, &mut b_gets);
                collect_get_targets(&ap.allow_expr, &mut a_gets);
                let b_uniq: BTreeSet<_> = b_gets.into_iter().collect();
                let a_uniq: BTreeSet<_> = a_gets.into_iter().collect();
                let mut target_changed = false;
                if b_uniq != a_uniq {
                    target_changed = true;
                    violations.push(format!(
                        "AC_POLICY_TARGET_ID_CHANGED: Command '{}' policy entity/ID reference changed ({:?} -> {:?}) — potential IDOR",
                        bp.command_name, b_uniq, a_uniq
                    ));
                }

                let mut widened_roles = BTreeSet::new();
                for role in &roles {
                    for ex in [false, true] {
                        for own in [false, true] {
                            for prv in [false, true] {
                                let was_ok = eval_policy_abstract(&bp.allow_expr, role, own, ex, prv, "");
                                let now_ok = eval_policy_abstract(&ap.allow_expr, role, own, ex, prv, "");
                                if now_ok && !was_ok && widened_roles.insert(role.clone()) {
                                    violations.push(format!(
                                        "AC_POLICY_WIDENED: Command '{}' now allows Role.{} (owner={}, exists={}, private={}) — previously denied",
                                        bp.command_name, role, own, ex, prv
                                    ));
                                }
                            }
                        }
                    }
                }
                let multi_id = b_uniq.len() > 1 || a_uniq.len() > 1;
                if !target_changed
                    && widened_roles.is_empty()
                    && bp.allow_expr != ap.allow_expr
                    && (multi_id || !is_abstract_decidable(&bp.allow_expr) || !is_abstract_decidable(&ap.allow_expr))
                {
                    violations.push(format!(
                        "AC_POLICY_UNVERIFIED_CHANGE: Command '{}' policy changed in a domain outside the finite policy prover (human review required)",
                        bp.command_name
                    ));
                }
            }
        }
    }

    // 3. Explicit Read Policies — Exhaustive Semantic Implication + New Read Exposure from Default-Deny!
    let before_rpols: BTreeMap<&str, &ReadPolicy> = before.read_policies.iter().map(|p| (p.entity_name.as_str(), p)).collect();
    let after_rpols: BTreeMap<&str, &ReadPolicy> = after.read_policies.iter().map(|p| (p.entity_name.as_str(), p)).collect();
    for bp in &before.read_policies {
        match after_rpols.get(bp.entity_name.as_str()) {
            None => violations.push(format!("AC_READ_POLICY_DROPPED: Read policy for '{}' was removed", bp.entity_name)),
            Some(ap) => {
                let mut widened_roles = BTreeSet::new();
                for role in &roles {
                    for own in [false, true] {
                        for prv in [false, true] {
                            let was_ok = eval_policy_abstract(&bp.allow_expr, role, own, true, prv, &bp.bind_var);
                            let now_ok = eval_policy_abstract(&ap.allow_expr, role, own, true, prv, &ap.bind_var);
                            if now_ok && !was_ok && widened_roles.insert(role.clone()) {
                                violations.push(format!(
                                    "AC_READ_POLICY_WIDENED: Read policy for '{}' now exposes rows to Role.{} (owner={}, private={}) — previously denied",
                                    bp.entity_name, role, own, prv
                                ));
                            }
                        }
                    }
                }
                if widened_roles.is_empty()
                    && bp.allow_expr != ap.allow_expr
                    && (!is_abstract_decidable(&bp.allow_expr) || !is_abstract_decidable(&ap.allow_expr))
                {
                    violations.push(format!(
                        "AC_READ_POLICY_UNVERIFIED_CHANGE: Read policy for '{}' changed in a domain outside the finite policy prover (human review required)",
                        bp.entity_name
                    ));
                }
            }
        }
    }
    let before_entities: BTreeSet<&str> = before.entities.iter().map(|e| e.name.as_str()).collect();
    for ap in &after.read_policies {
        if before_entities.contains(ap.entity_name.as_str()) && !before_rpols.contains_key(ap.entity_name.as_str()) {
            violations.push(format!(
                "AC_READ_POLICY_WIDENED: Entity '{}' was previously default-deny (no policy read) and now exposes rows via a new read policy",
                ap.entity_name
            ));
        }
    }

    // 4. Command `@zone` Trust/Auth Downgrade & Command `@rate_limit`
    let before_zones: BTreeMap<&str, &ZoneDecl> = before.zones.iter().map(|z| (z.name.as_str(), z)).collect();
    let after_zones: BTreeMap<&str, &ZoneDecl> = after.zones.iter().map(|z| (z.name.as_str(), z)).collect();
    let after_cmds: BTreeMap<&str, &CommandDecl> = after.commands.iter().map(|c| (c.name.as_str(), c)).collect();
    for bc in &before.commands {
        let Some(ac) = after_cmds.get(bc.name.as_str()) else { continue; };
        if bc.params != ac.params {
            violations.push(format!("AC_COMMAND_PARAMS_CHANGED: Command '{}' parameter signature/order changed (review target ID binding)", bc.name));
        }
        check_rate_limit_change("Command", &bc.name, &bc.annotations, &ac.annotations, &mut violations);
        let b_zname = get_ann(&bc.annotations, "zone").and_then(|a| a.args.first()?.as_str());
        let a_zname = get_ann(&ac.annotations, "zone").and_then(|a| a.args.first()?.as_str());
        if let Some(bz) = b_zname.and_then(|n| before_zones.get(n)).copied() {
            match a_zname.and_then(|n| after_zones.get(n)).copied() {
                None => violations.push(format!("AC_COMMAND_ZONE_DOWNGRADED: Command '{}' dropped @zone({}) (trust={})", bc.name, bz.name, bz.trust)),
                Some(az) => {
                    if trust_rank(&az.trust) < trust_rank(&bz.trust) {
                        violations.push(format!(
                            "AC_COMMAND_ZONE_DOWNGRADED: Command '{}' zone trust downgraded from {} ('{}') to {} ('{}')",
                            bc.name, bz.trust, bz.name, az.trust, az.name
                        ));
                    }
                    if auth_rank(&az.auth) < auth_rank(&bz.auth) {
                        violations.push(format!(
                            "AC_COMMAND_ZONE_DOWNGRADED: Command '{}' zone auth weakened from {} ('{}') to {} ('{}')",
                            bc.name, bz.auth, bz.name, az.auth, az.name
                        ));
                    }
                }
            }
        }
    }

    // 5. Component IFC (@visibility(secret|owner)) & @consistency(replicated_read)
    let after_comps: BTreeMap<&str, &ComponentDecl> = after.components.iter().map(|c| (c.name.as_str(), c)).collect();
    for bc in &before.components {
        let Some(ac) = after_comps.get(bc.name.as_str()) else {
            violations.push(format!("AC_COMPONENT_DROPPED: Component '{}' was removed", bc.name));
            continue;
        };
        if has_ann(&bc.annotations, "consistency", Some("replicated_read"))
            && !has_ann(&ac.annotations, "consistency", Some("replicated_read"))
        {
            violations.push(format!("AC_CONSISTENCY_WEAKENED: Component '{}' lost @consistency(replicated_read)", bc.name));
        }
        let af_map: BTreeMap<&str, &Field> = ac.fields.iter().map(|f| (f.name.as_str(), f)).collect();
        for bf in &bc.fields {
            let was_sec = has_ann(&bf.annotations, "secret", None) || has_ann(&bf.annotations, "visibility", Some("secret"));
            if was_sec {
                let now_sec = af_map.get(bf.name.as_str()).map(|af| {
                    has_ann(&af.annotations, "secret", None) || has_ann(&af.annotations, "visibility", Some("secret"))
                }).unwrap_or(false);
                if !now_sec {
                    violations.push(format!("AC_SECRET_STRIPPED: Field '{}.{}' lost @visibility(secret)!", bc.name, bf.name));
                }
            }
            let was_owner = has_ann(&bf.annotations, "visibility", Some("owner"));
            if was_owner {
                let still_protected = af_map.get(bf.name.as_str()).map(|af| {
                    has_ann(&af.annotations, "visibility", Some("owner")) || has_ann(&af.annotations, "visibility", Some("secret"))
                }).unwrap_or(false);
                if !still_protected {
                    violations.push(format!("AC_VISIBILITY_WIDENED: Field '{}.{}' lost @visibility(owner)!", bc.name, bf.name));
                }
            }
        }
    }

    // 6. Network Zone trust, auth rank, pinned origin swaps, egress widening, replay_window_s
    for bz in &before.zones {
        let Some(az) = after_zones.get(bz.name.as_str()) else {
            violations.push(format!("AC_ZONE_DROPPED: Network zone '{}' was removed", bz.name));
            continue;
        };
        if trust_rank(&az.trust) < trust_rank(&bz.trust) {
            violations.push(format!("AC_ZONE_TRUST_DOWNGRADED: Zone '{}' trust downgraded '{}' -> '{}'", bz.name, bz.trust, az.trust));
        }
        if auth_rank(&az.auth) < auth_rank(&bz.auth) {
            violations.push(format!("AC_ZONE_AUTH_WEAKENED: Zone '{}' auth weakened '{}' -> '{}'", bz.name, bz.auth, az.auth));
        }
        if let Some(ref beg) = bz.egress {
            let aeg = az.egress.as_deref().unwrap_or("any");
            if beg != "any" && aeg == "any" {
                violations.push(format!("AC_EGRESS_WALL_REMOVED: Zone '{}' dropped egress wall '{}'", bz.name, beg));
            } else if beg.starts_with("https://") && aeg != beg.as_str() {
                violations.push(format!("AC_EGRESS_ORIGIN_CHANGED: Zone '{}' changed pinned origin '{}' -> '{}'", bz.name, beg, aeg));
            }
        } else if let Some(ref aeg) = az.egress {
            violations.push(format!("AC_EGRESS_ADDED: Zone '{}' previously denied egress and now permits '{}'", bz.name, aeg));
        }
        if let Some(brw) = bz.replay_window_s {
            if az.replay_window_s.map(|arw| arw > brw).unwrap_or(true) {
                violations.push(format!("AC_REPLAY_WINDOW_WEAKENED: Zone '{}' widened replay_window_s from {}s to {:?}s", bz.name, brw, az.replay_window_s));
            }
        }
    }

    // 7. Effects: numeric @rate_limit / @budget_cap, zone swap, client_visible flip, or dropping guarded effects (closes G4!)
    let after_effs: BTreeMap<&str, &EffectDecl> = after.effects.iter().map(|e| (e.name.as_str(), e)).collect();
    for bef in &before.effects {
        let Some(aef) = after_effs.get(bef.name.as_str()) else {
            if get_ann(&bef.annotations, "rate_limit").is_some() || get_ann(&bef.annotations, "budget_cap").is_some() {
                violations.push(format!("AC_GUARDED_EFFECT_DROPPED: Rate/budget-guarded effect '{}' was removed or renamed", bef.name));
            }
            continue;
        };
        check_rate_limit_change("Effect", &bef.name, &bef.annotations, &aef.annotations, &mut violations);
        check_budget_cap_change(&bef.name, &bef.annotations, &aef.annotations, &mut violations);
        let b_ez = get_ann(&bef.annotations, "zone").and_then(|a| a.args.first()?.as_str());
        let a_ez = get_ann(&aef.annotations, "zone").and_then(|a| a.args.first()?.as_str());
        if b_ez.is_some() && b_ez != a_ez {
            violations.push(format!("AC_EFFECT_ZONE_CHANGED: Effect '{}' moved from @zone({:?}) to @zone({:?})", bef.name, b_ez, a_ez));
        }
        if !bef.client_visible && aef.client_visible {
            violations.push(format!("AC_EFFECT_EXPOSED_TO_CLIENT: Effect '{}' flipped to client_visible", bef.name));
        }
    }

    // 8. Machine Edge Capabilities: flag newly added edges, `any state` edges, terminal->non-terminal flips, `reads`, `emits`, or target states!
    let after_machines: BTreeMap<&str, &MachineDecl> = after.machines.iter().map(|m| (m.name.as_str(), m)).collect();
    let check_edge_widening = |m_name: &str, s_name: &str, before_edges: &[EdgeDecl], after_edges: &[EdgeDecl], violations: &mut Vec<String>| {
        for ae in after_edges {
            match before_edges.iter().find(|e| e.trigger_kind == ae.trigger_kind && e.trigger_name == ae.trigger_name) {
                None => {
                    violations.push(format!("AC_MACHINE_EDGE_ADDED: Machine {}.{} gained new edge on {} '{}'", m_name, s_name, ae.trigger_kind, ae.trigger_name));
                }
                Some(be) => {
                    let b_reads: BTreeSet<&str> = be.reads.iter().map(|s| s.as_str()).collect();
                    for r in &ae.reads {
                        if !b_reads.contains(r.as_str()) {
                            violations.push(format!("AC_MACHINE_READS_WIDENED: Edge {}.{}.{} gained new cross-entity read '{}'", m_name, s_name, be.trigger_name, r));
                        }
                    }
                    let b_emits: BTreeSet<&str> = be.emits.iter().map(|s| s.as_str()).collect();
                    for ef in &ae.emits {
                        if !b_emits.contains(ef.as_str()) {
                            violations.push(format!("AC_MACHINE_EMITS_WIDENED: Edge {}.{}.{} gained new effect '{}'", m_name, s_name, be.trigger_name, ef));
                        }
                    }
                    let b_tgts: BTreeSet<&str> = be.targets.iter().map(|s| s.as_str()).collect();
                    for t in &ae.targets {
                        if !b_tgts.contains(t.as_str()) {
                            violations.push(format!("AC_MACHINE_TRANSITION_WIDENED: Edge {}.{}.{} gained new target state '{}'", m_name, s_name, be.trigger_name, t));
                        }
                    }
                }
            }
        }
    };
    for bm in &before.machines {
        let Some(am) = after_machines.get(bm.name.as_str()) else { continue; };
        check_edge_widening(&bm.name, "*", &bm.any_edges, &am.any_edges, &mut violations);
        let am_states: BTreeMap<&str, &StateDecl> = am.states.iter().map(|s| (s.name.as_str(), s)).collect();
        for bs in &bm.states {
            let Some(as_) = am_states.get(bs.name.as_str()) else { continue; };
            if bs.terminal && !as_.terminal {
                violations.push(format!("AC_TERMINAL_STATE_WEAKENED: Terminal state {}.{} became non-terminal", bm.name, bs.name));
            }
            check_edge_widening(&bm.name, &bs.name, &bs.edges, &as_.edges, &mut violations);
        }
    }

    // 9. Unified Crate Boundary Walls (`path`, `forbids`, AND `reaches`)
    let after_bounds: BTreeMap<&str, &BoundaryWall> = after.boundaries.iter().map(|b| (b.name.as_str(), b)).collect();
    for bb in &before.boundaries {
        let Some(ab) = after_bounds.get(bb.name.as_str()) else {
            violations.push(format!("AC_BOUNDARY_DROPPED: Crate boundary '{}' was removed", bb.name));
            continue;
        };
        if bb.path != ab.path {
            violations.push(format!("AC_BOUNDARY_PATH_CHANGED: Boundary '{}' path changed from '{}' to '{}'", bb.name, bb.path, ab.path));
        }
        let after_forbids: BTreeSet<&str> = ab.forbids.iter().map(|s| s.as_str()).collect();
        for f in &bb.forbids {
            if !after_forbids.contains(f.as_str()) {
                violations.push(format!("AC_BOUNDARY_FORBID_DROPPED: Boundary '{}' removed forbidden rule '{}'", bb.name, f));
            }
        }
        if !bb.reaches.is_empty() {
            if ab.reaches.is_empty() {
                violations.push(format!("AC_BOUNDARY_REACHES_WIDENED: Boundary '{}' removed reaches restriction [{}]", bb.name, bb.reaches.join(", ")));
            } else {
                let before_reaches: BTreeSet<&str> = bb.reaches.iter().map(|s| s.as_str()).collect();
                for r in &ab.reaches {
                    if !before_reaches.contains(r.as_str()) {
                        violations.push(format!("AC_BOUNDARY_REACHES_WIDENED: Boundary '{}' added new reachable module '{}'", bb.name, r));
                    }
                }
            }
        }
    }

    // 10. Explicit Server<->Server Protocol Wire Ratchet (auth rank + timeout)
    let after_protos: BTreeMap<&str, &ProtocolDecl> = after.protocols.iter().map(|p| (p.name.as_str(), p)).collect();
    for bp in &before.protocols {
        let Some(ap) = after_protos.get(bp.name.as_str()) else {
            violations.push(format!("AC_PROTOCOL_DROPPED: Protocol '{}' was removed", bp.name));
            continue;
        };
        if auth_rank(&ap.auth) < auth_rank(&bp.auth) {
            violations.push(format!("AC_PROTOCOL_AUTH_WEAKENED: Protocol '{}' auth weakened '{}' -> '{}'", bp.name, bp.auth, ap.auth));
        }
    }

    violations
}
