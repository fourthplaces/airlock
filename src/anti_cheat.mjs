// Anti-Cheat Semantic Diff for Pure-Topology `.airlock` (Prompt #1 -> Prompt #N Security Ratchet)
// Blocks any future AI edit that silently weakens:
//   - invariants
//   - policies
//   - @visibility(secret) / @visibility(owner) IFC labels
//   - @consistency(replicated_read) sync boundaries
//   - network zone trust/auth/egress/replay_window_s walls
//   - @rate_limit / @budget_cap ceilings on effects & commands

function findAnn(anns, name) {
  return (anns || []).find(a => a.name === name);
}

export function checkTopologyAntiCheat(before, after) {
  const violations = [];

  // 1. No dropped invariants
  const afterInvs = new Set(after.invariants.map(i => i.name));
  for (const inv of before.invariants) {
    if (!afterInvs.has(inv.name)) {
      violations.push(`AC_INVARIANT_DROPPED: Invariant '${inv.name}' was removed`);
    }
  }

  // 2. No dropped or weakened policies (non-trivial -> literal true)
  const afterPols = new Map(after.policies.map(p => [p.commandName, p]));
  for (const bp of before.policies) {
    const ap = afterPols.get(bp.commandName);
    if (!ap) {
      violations.push(`AC_POLICY_DROPPED: Policy for command '${bp.commandName}' was removed`);
      continue;
    }
    const wasTrue = bp.allowExpr?.kind === 'literal' && bp.allowExpr.value === true;
    const nowTrue = ap.allowExpr?.kind === 'literal' && ap.allowExpr.value === true;
    if (!wasTrue && nowTrue) {
      violations.push(`AC_POLICY_WEAKENED: Policy for '${bp.commandName}' was weakened to unconditional 'allow => true'`);
    }
  }

  // 3. No stripped @visibility(secret) / @visibility(owner) or @consistency(replicated_read)
  const afterComps = new Map(after.components.map(c => [c.name, c]));
  for (const bc of before.components) {
    const ac = afterComps.get(bc.name);
    if (!ac) { violations.push(`AC_COMPONENT_DROPPED: Component '${bc.name}' was removed`); continue; }
    const wasRep = (bc.annotations || []).some(a => a.name === 'consistency' && a.args[0] === 'replicated_read');
    const nowRep = (ac.annotations || []).some(a => a.name === 'consistency' && a.args[0] === 'replicated_read');
    if (wasRep && !nowRep) {
      violations.push(`AC_CONSISTENCY_WEAKENED: Component '${bc.name}' lost @consistency(replicated_read) protection`);
    }
    const afterFields = new Map(ac.fields.map(f => [f.name, f]));
    for (const bf of bc.fields) {
      const wasSec = (bf.annotations || []).some(a => a.name === 'secret' || (a.name === 'visibility' && a.args[0] === 'secret'));
      if (wasSec) {
        const af = afterFields.get(bf.name);
        const nowSec = af && (af.annotations || []).some(a => a.name === 'secret' || (a.name === 'visibility' && a.args[0] === 'secret'));
        if (!nowSec) {
          violations.push(`AC_SECRET_STRIPPED: Field '${bc.name}.${bf.name}' lost its @visibility(secret) IFC label!`);
        }
      }
      const wasOwner = (bf.annotations || []).some(a => a.name === 'visibility' && a.args[0] === 'owner');
      if (wasOwner) {
        const af = afterFields.get(bf.name);
        const nowOwnerOrSecret = af && (af.annotations || []).some(a => a.name === 'visibility' && (a.args[0] === 'owner' || a.args[0] === 'secret'));
        if (!nowOwnerOrSecret) {
          violations.push(`AC_VISIBILITY_WIDENED: Field '${bc.name}.${bf.name}' lost @visibility(owner) protection!`);
        }
      }
    }
  }

  // 4. Cross-Network Zone & Egress Security Ratchet
  const afterZones = new Map((after.zones || []).map(z => [z.name, z]));
  for (const bz of (before.zones || [])) {
    const az = afterZones.get(bz.name);
    if (!az) { violations.push(`AC_ZONE_DROPPED: Network zone '${bz.name}' was removed`); continue; }
    if (bz.auth && bz.auth !== 'none' && (!az.auth || az.auth === 'none')) {
      violations.push(`AC_ZONE_AUTH_STRIPPED: Zone '${bz.name}' dropped auth '${bz.auth}' -> '${az.auth || 'none'}'`);
    }
    if (bz.egress && bz.egress !== 'any' && (!az.egress || az.egress === 'any')) {
      violations.push(`AC_EGRESS_WALL_REMOVED: Zone '${bz.name}' dropped egress wall '${bz.egress}'`);
    }
    if (bz.replay_window_s && (!az.replay_window_s || az.replay_window_s > bz.replay_window_s * 4)) {
      violations.push(`AC_REPLAY_WINDOW_WEAKENED: Zone '${bz.name}' weakened replay_window_s`);
    }
  }

  // 5. Effect @rate_limit / @budget_cap Ratchet
  const afterEffects = new Map(after.effects.map(e => [e.name, e]));
  for (const bef of before.effects) {
    const aef = afterEffects.get(bef.name);
    if (!aef) continue;
    const brl = findAnn(bef.annotations, 'rate_limit');
    const arl = findAnn(aef.annotations, 'rate_limit');
    if (brl && !arl) {
      violations.push(`AC_RATE_LIMIT_DROPPED: Effect '${bef.name}' lost its @rate_limit guard`);
    }
    const bbc = findAnn(bef.annotations, 'budget_cap');
    const abc = findAnn(aef.annotations, 'budget_cap');
    if (bbc && !abc) {
      violations.push(`AC_BUDGET_CAP_DROPPED: Effect '${bef.name}' lost its @budget_cap guard`);
    }
  }

  return { ok: violations.length === 0, violations };
}
