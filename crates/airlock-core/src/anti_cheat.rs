#![forbid(unsafe_code)]
//! Prompt #14 Anti-Cheat Semantic Ratchet:
//! Blocks ANY future AI edit that silently weakens invariants, command policies, read policies,
//! @visibility(secret|owner), @consistency(replicated_read), network auth/egress/replay walls,
//! @rate_limit/@budget_cap ceilings, or crate boundary `forbids` walls!

use std::collections::{BTreeMap, BTreeSet};
use crate::ast::*;

pub fn check_topology_anti_cheat(before: &TopologyAst, after: &TopologyAst) -> Vec<String> {
    let mut violations = Vec::new();

    // 1. Invariants
    let after_invs: BTreeSet<&str> = after.invariants.iter().map(|i| i.name.as_str()).collect();
    for inv in &before.invariants {
        if !after_invs.contains(inv.name.as_str()) {
            violations.push(format!("AC_INVARIANT_DROPPED: Invariant '{}' was removed", inv.name));
        }
    }

    // 2. Command policies
    let after_cpols: BTreeMap<&str, &CommandPolicy> = after.command_policies.iter().map(|p| (p.command_name.as_str(), p)).collect();
    for bp in &before.command_policies {
        match after_cpols.get(bp.command_name.as_str()) {
            None => violations.push(format!("AC_POLICY_DROPPED: Command policy '{}' was removed", bp.command_name)),
            Some(ap) => {
                if !matches!(bp.allow_expr, Expr::Bool(true)) && matches!(ap.allow_expr, Expr::Bool(true)) {
                    violations.push(format!("AC_POLICY_WEAKENED: Policy '{}' weakened to allow => true", bp.command_name));
                }
            }
        }
    }

    // 3. Explicit Read policies
    let after_rpols: BTreeMap<&str, &ReadPolicy> = after.read_policies.iter().map(|p| (p.entity_name.as_str(), p)).collect();
    for bp in &before.read_policies {
        match after_rpols.get(bp.entity_name.as_str()) {
            None => violations.push(format!("AC_READ_POLICY_DROPPED: Read policy for '{}' was removed", bp.entity_name)),
            Some(ap) => {
                if !matches!(bp.allow_expr, Expr::Bool(true)) && matches!(ap.allow_expr, Expr::Bool(true)) {
                    violations.push(format!("AC_READ_POLICY_WEAKENED: Read policy for '{}' weakened to allow => true", bp.entity_name));
                }
            }
        }
    }

    // 4. Component IFC (@visibility(secret|owner)) & @consistency(replicated_read)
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

    // 5. Network Zone auth, egress, replay_window_s
    let after_zones: BTreeMap<&str, &ZoneDecl> = after.zones.iter().map(|z| (z.name.as_str(), z)).collect();
    for bz in &before.zones {
        let Some(az) = after_zones.get(bz.name.as_str()) else {
            violations.push(format!("AC_ZONE_DROPPED: Network zone '{}' was removed", bz.name));
            continue;
        };
        if bz.auth != "none" && az.auth == "none" {
            violations.push(format!("AC_ZONE_AUTH_STRIPPED: Zone '{}' dropped auth '{}'", bz.name, bz.auth));
        }
        if let Some(ref beg) = bz.egress {
            if beg != "any" && az.egress.as_deref().unwrap_or("any") == "any" {
                violations.push(format!("AC_EGRESS_WALL_REMOVED: Zone '{}' dropped egress wall '{}'", bz.name, beg));
            }
        }
        if let Some(brw) = bz.replay_window_s {
            if az.replay_window_s.map(|arw| arw > brw * 4).unwrap_or(true) {
                violations.push(format!("AC_REPLAY_WINDOW_WEAKENED: Zone '{}' weakened replay_window_s", bz.name));
            }
        }
    }

    // 6. Effect @rate_limit & @budget_cap
    let after_effs: BTreeMap<&str, &EffectDecl> = after.effects.iter().map(|e| (e.name.as_str(), e)).collect();
    for bef in &before.effects {
        let Some(aef) = after_effs.get(bef.name.as_str()) else { continue; };
        if get_ann(&bef.annotations, "rate_limit").is_some() && get_ann(&aef.annotations, "rate_limit").is_none() {
            violations.push(format!("AC_RATE_LIMIT_DROPPED: Effect '{}' lost @rate_limit", bef.name));
        }
        if get_ann(&bef.annotations, "budget_cap").is_some() && get_ann(&aef.annotations, "budget_cap").is_none() {
            violations.push(format!("AC_BUDGET_CAP_DROPPED: Effect '{}' lost @budget_cap", bef.name));
        }
    }

    // 7. Unified Crate Boundary Walls
    let after_bounds: BTreeMap<&str, &BoundaryWall> = after.boundaries.iter().map(|b| (b.name.as_str(), b)).collect();
    for bb in &before.boundaries {
        let Some(ab) = after_bounds.get(bb.name.as_str()) else {
            violations.push(format!("AC_BOUNDARY_DROPPED: Crate boundary '{}' was removed", bb.name));
            continue;
        };
        let after_forbids: BTreeSet<&str> = ab.forbids.iter().map(|s| s.as_str()).collect();
        for f in &bb.forbids {
            if !after_forbids.contains(f.as_str()) {
                violations.push(format!("AC_BOUNDARY_FORBID_DROPPED: Boundary '{}' removed forbidden rule '{}'", bb.name, f));
            }
        }
    }

    // 8. Explicit Server<->Server Protocol Wire Ratchet
    let after_protos: BTreeMap<&str, &ProtocolDecl> = after.protocols.iter().map(|p| (p.name.as_str(), p)).collect();
    for bp in &before.protocols {
        let Some(ap) = after_protos.get(bp.name.as_str()) else {
            violations.push(format!("AC_PROTOCOL_DROPPED: Protocol '{}' was removed", bp.name));
            continue;
        };
        if bp.auth != "none" && ap.auth == "none" {
            violations.push(format!("AC_PROTOCOL_AUTH_STRIPPED: Protocol '{}' dropped auth '{}'", bp.name, bp.auth));
        }
    }

    violations
}
