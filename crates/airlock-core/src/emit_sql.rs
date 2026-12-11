#![forbid(unsafe_code)]
//! Airlock Hardened Postgres 16 Security Compiler
//! Soundness guarantees:
//!   1. ZERO silent TRUE/FALSE fallback and ZERO silent cross-entity drop: untranslatable, cross-entity,
//!      or multi-ID expressions FAIL compilation loudly.
//!   2. Eliminates Postgres permissive `FOR UPDATE` RLS `OR`-widening: emits SELECT-only RLS on base tables
//!      plus isolated per-command `SECURITY DEFINER SET search_path = pg_catalog, pg_temp` guard functions
//!      with schema-qualified `public.<table>` names and `REVOKE EXECUTE ... FROM PUBLIC`.
//!   3. Views use `WITH (security_invoker = true)` so they never bypass RLS.
//!   4. Consistent default-deny SELECT: `FORCE ROW LEVEL SECURITY` + `FOR SELECT` strictly from `policy read`.

use std::collections::BTreeMap;
use crate::ast::*;
use crate::emit_rust::is_secret_field;

fn pg_type(t: &TypeExpr) -> &'static str {
    match t {
        TypeExpr::Generic { name, .. } if name == "Id" => "BIGINT",
        TypeExpr::Named(n) => match n.as_str() {
            "string" => "TEXT",
            "bool" => "BOOLEAN",
            "u8" => "SMALLINT",
            "u32" | "i32" => "INTEGER",
            "u64" | "i64" => "BIGINT",
            _ => "TEXT",
        },
        _ => "TEXT",
    }
}

pub fn expr_to_sql_check(e: &Expr, bind_var: &str) -> Result<String, String> {
    match e {
        Expr::Int(n) => Ok(n.to_string()),
        Expr::Str(s) => Ok(format!("'{}'", s.replace('\'', "''"))),
        Expr::Bool(b) => Ok(if *b { "TRUE".into() } else { "FALSE".into() }),
        Expr::Null => Ok("NULL".into()),
        Expr::Unary { op, expr } => {
            let inner = expr_to_sql_check(expr, bind_var)?;
            Ok(if op == "!" { format!("NOT ({})", inner) } else { format!("({}{})", op, inner) })
        }
        Expr::Binary { op, left, right } => {
            let sop = match op.as_str() { "&&" => "AND", "||" => "OR", "==" => "=", "!=" => "<>", o => o };
            Ok(format!("({} {} {})", expr_to_sql_check(left, bind_var)?, sop, expr_to_sql_check(right, bind_var)?))
        }
        Expr::InState { machine_name, state_name, .. } => Ok(format!("({}_state = '{}')", snake_case(machine_name), state_name)),
        Expr::Member { object, property } => {
            if let Expr::Member { object: inner, .. } = object.as_ref() {
                if let Expr::Ident(id) = inner.as_ref() {
                    if id == bind_var { return Ok(snake_case(property)); }
                }
            }
            Err(format!("SQL_CHECK_UNSUPPORTED: cannot lower member '.{}' to row-level CHECK", property))
        }
        Expr::Ident(n) => Ok(snake_case(n)),
        other => Err(format!("SQL_CHECK_UNSUPPORTED: cannot lower {:?} to SQL CHECK", other)),
    }
}

fn check_single_target_id(
    target_entity: &str,
    entity_name: &str,
    id_expr: &Expr,
    seen_id: &mut Option<Expr>,
) -> Result<(), String> {
    if entity_name != target_entity {
        return Err(format!(
            "SQL_POLICY_CROSS_ENTITY: policy on '{}' references different entity '{}'",
            target_entity, entity_name
        ));
    }
    match seen_id {
        None => *seen_id = Some(id_expr.clone()),
        Some(prev) if prev != id_expr => {
            return Err(format!(
                "SQL_POLICY_MULTI_ID_UNSUPPORTED: policy on '{}' references multiple distinct IDs ({:?} vs {:?}); single-row guard cannot collapse them",
                target_entity, prev, id_expr
            ));
        }
        _ => {}
    }
    Ok(())
}

fn expr_to_sql_policy(
    e: &Expr,
    target_entity: &str,
    bind_var: &str,
    row_prefix: &str,
    seen_id: &mut Option<Expr>,
) -> Result<String, String> {
    match e {
        Expr::Int(n) => Ok(n.to_string()),
        Expr::Str(s) => Ok(format!("'{}'", s.replace('\'', "''"))),
        Expr::Bool(b) => Ok(if *b { "TRUE".into() } else { "FALSE".into() }),
        Expr::Null => Ok("NULL".into()),
        Expr::Unary { op, expr } => {
            let inner = expr_to_sql_policy(expr, target_entity, bind_var, row_prefix, seen_id)?;
            Ok(if op == "!" { format!("NOT ({})", inner) } else { format!("({}{})", op, inner) })
        }
        Expr::Binary { op, left, right } => {
            // ONLY strip `get(target_entity, same_id) != null && rhs` (already enforced by `IF NOT FOUND THEN RETURN FALSE`).
            // Cross-entity or mismatched-ID null checks MUST fail loudly — never silently dropped!
            if op == "&&" {
                if let Expr::Binary { op: lop, left: ll, right: lr } = left.as_ref() {
                    if lop == "!=" && matches!(lr.as_ref(), Expr::Null) {
                        if let Expr::GetEntity { entity_name, id_expr } = ll.as_ref() {
                            check_single_target_id(target_entity, entity_name, id_expr, seen_id)?;
                            return expr_to_sql_policy(right, target_entity, bind_var, row_prefix, seen_id);
                        }
                    }
                }
            }
            let sop = match op.as_str() { "&&" => "AND", "||" => "OR", "==" => "=", "!=" => "<>", o => o };
            Ok(format!(
                "({} {} {})",
                expr_to_sql_policy(left, target_entity, bind_var, row_prefix, seen_id)?,
                sop,
                expr_to_sql_policy(right, target_entity, bind_var, row_prefix, seen_id)?
            ))
        }
        Expr::InState { target_expr, machine_name, state_name } => {
            match target_expr.as_ref() {
                Expr::Ident(id) if !bind_var.is_empty() && id == bind_var => {}
                Expr::GetEntity { entity_name, id_expr } if bind_var.is_empty() => {
                    check_single_target_id(target_entity, entity_name, id_expr, seen_id)?;
                }
                other => {
                    return Err(format!(
                        "SQL_POLICY_INSTATE_UNSUPPORTED: in_state target {:?} does not match target entity '{}'",
                        other, target_entity
                    ));
                }
            }
            Ok(format!("({}{}_state = '{}')", row_prefix, snake_case(machine_name), state_name))
        }
        Expr::Member { object, property } => {
            if let Expr::Ident(id) = object.as_ref() {
                if id == "actor" {
                    return Ok(format!("current_setting('app.actor_{}', true)", snake_case(property)));
                }
                if id.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                    return Ok(format!("'{}'", property));
                }
            }
            if let Expr::Member { object: inner, .. } = object.as_ref() {
                match inner.as_ref() {
                    Expr::GetEntity { entity_name, id_expr } => {
                        if !bind_var.is_empty() {
                            return Err(format!(
                                "SQL_READ_POLICY_GET_UNSUPPORTED: read policy on '{}' may not call get({}, ...); reference row binding '{}'",
                                target_entity, entity_name, bind_var
                            ));
                        }
                        check_single_target_id(target_entity, entity_name, id_expr, seen_id)?;
                        return Ok(format!("{}{}", row_prefix, snake_case(property)));
                    }
                    Expr::Ident(id) if !bind_var.is_empty() && id == bind_var => {
                        return Ok(format!("{}{}", row_prefix, snake_case(property)));
                    }
                    _ => {}
                }
            }
            Err(format!("SQL_POLICY_UNSUPPORTED: cannot lower member '.{}' on entity '{}'", property, target_entity))
        }
        other => Err(format!("SQL_POLICY_UNSUPPORTED: cannot lower {:?} to SQL policy", other)),
    }
}

pub fn compile_postgres_sql(ast: &TopologyAst, app_name: &str) -> Result<String, String> {
    let comp_map: BTreeMap<&str, &ComponentDecl> = ast.components.iter().map(|c| (c.name.as_str(), c)).collect();

    // Map each command -> its owning machine's target entity (verify_topology rejects commands in >1 machine)
    let mut cmd_target_entity: BTreeMap<&str, &str> = BTreeMap::new();
    for m in &ast.machines {
        for edge in m.any_edges.iter().chain(m.states.iter().flat_map(|s| s.edges.iter())) {
            if edge.trigger_kind == "command" {
                cmd_target_entity.entry(edge.trigger_name.as_str()).or_insert(m.target.as_str());
            }
        }
    }

    let mut lines = vec![
        "-- AUTO-GENERATED BY AIRLOCK (Hardened Postgres 16 Security Schema)".to_string(),
        format!("-- App: {} | Source: {}", app_name, ast.file),
        "-- DEPLOYMENT REQUIREMENTS:".into(),
        "--   1. Connect as a NON-BYPASSRLS application role; grant SELECT on `public.*_safe_api` (never secret columns)".into(),
        "--      and EXECUTE on specific `public.airlock_authorize_*` / mutation procedures.".into(),
        "--   2. Inside each transaction run: `SET LOCAL app.actor_id = ...; SET LOCAL app.actor_role = ...;`.".into(),
        "--   3. Base tables have SELECT-only FORCE RLS (zero permissive write policies -> zero OR-widening).".into(),
        "".into(),
        "BEGIN;".into(),
        "".into(),
    ];

    for ent in &ast.entities {
        let tbl = snake_case(&ent.name);
        let mut cols = vec!["  id BIGINT PRIMARY KEY".to_string()];
        let mut public_cols = vec!["id".to_string()];
        let mut safe_select_exprs = vec!["id".to_string()];
        let mut secret_cols = Vec::new();
        let mut has_owner_col = false;
        for c_name in &ent.required {
            if comp_map[c_name.as_str()].fields.iter().any(|f| f.name == "owner_id") {
                has_owner_col = true;
            }
        }

        for m in ast.machines.iter().filter(|m| m.target == ent.name) {
            let states = m.states.iter().map(|s| format!("'{}'", s.name)).collect::<Vec<_>>().join(", ");
            let col = format!("{}_state", snake_case(&m.name));
            cols.push(format!("  {} TEXT NOT NULL DEFAULT '{}' CHECK ({} IN ({}))", col, m.initial, col, states));
            public_cols.push(col.clone());
            safe_select_exprs.push(col);
        }

        let mut has_owner_vis = false;
        for c_name in &ent.required {
            let comp = comp_map[c_name.as_str()];
            let is_rep = has_ann(&comp.annotations, "consistency", Some("replicated_read"));
            for f in &comp.fields {
                let col = snake_case(&f.name);
                let is_sec = is_secret_field(f);
                let is_owner_vis = has_ann(&f.annotations, "visibility", Some("owner"));
                let tag = if is_sec { " /* @visibility(secret) */" } else if is_owner_vis { " /* @visibility(owner) */" } else if is_rep { " /* @consistency(replicated_read) */" } else { "" };
                cols.push(format!("  {} {} NOT NULL{}", col, pg_type(&f.ty), tag));
                if is_sec {
                    secret_cols.push(col);
                } else {
                    public_cols.push(col.clone());
                    if is_owner_vis && has_owner_col {
                        has_owner_vis = true;
                        safe_select_exprs.push(format!(
                            "CASE WHEN current_setting('app.actor_role', true) = 'Admin' OR current_setting('app.actor_id', true) = owner_id THEN {} ELSE NULL END AS {}",
                            col, col
                        ));
                    } else {
                        safe_select_exprs.push(col);
                    }
                }
            }
        }

        for inv in &ast.invariants {
            if let Expr::Quantifier { op, bind_var, entity_name, body } = &inv.expr {
                if op == "forall" && entity_name == &ent.name {
                    let check_sql = expr_to_sql_check(body, bind_var)?;
                    cols.push(format!("  CONSTRAINT chk_{} CHECK ({})", snake_case(&inv.name), check_sql));
                }
            }
        }

        lines.push(format!("CREATE TABLE public.{} (", tbl));
        lines.push(cols.join(",\n"));
        lines.push(");".into());
        lines.push(String::new());

        if !secret_cols.is_empty() || has_owner_vis {
            lines.push(format!(
                "-- Grant ONLY column-level SELECT ({}) on public.{} (NEVER secret columns [{}]) to your non-BYPASSRLS app role.",
                public_cols.join(", "), tbl, secret_cols.join(", ")
            ));
            lines.push(format!(
                "CREATE VIEW public.{}_safe_api WITH (security_invoker = true) AS SELECT {} FROM public.{};",
                tbl, safe_select_exprs.join(", "), tbl
            ));
            lines.push(String::new());
        }

        // Default-deny RLS for SELECT (consistent with Rust `project_*_for_actor`!)
        lines.push(format!("REVOKE ALL ON public.{} FROM PUBLIC;", tbl));
        lines.push(format!("ALTER TABLE public.{} ENABLE ROW LEVEL SECURITY;", tbl));
        lines.push(format!("ALTER TABLE public.{} FORCE ROW LEVEL SECURITY;", tbl));

        for rp in ast.read_policies.iter().filter(|p| p.entity_name == ent.name) {
            let mut seen_id = None;
            let sql_expr = expr_to_sql_policy(&rp.allow_expr, &ent.name, &rp.bind_var, "", &mut seen_id)?;
            lines.push(format!("CREATE POLICY pol_select_{} ON public.{} FOR SELECT USING ({});", tbl, tbl, sql_expr));
        }
        lines.push(String::new());
    }

    // Per-command isolated SECURITY DEFINER authorization guards:
    //   - `SET search_path = pg_catalog, pg_temp` + schema-qualified `public.<table>` prevents TEMP TABLE hijacking!
    //   - `REVOKE EXECUTE ... FROM PUBLIC` prevents unauthorized row probing!
    for pol in &ast.command_policies {
        let Some(&target_ent) = cmd_target_entity.get(pol.command_name.as_str()) else { continue; };
        let tbl = snake_case(target_ent);
        let fn_name = format!("public.airlock_authorize_{}", snake_case(&pol.command_name));
        let mut seen_id = None;
        let cond_sql = expr_to_sql_policy(&pol.allow_expr, target_ent, "", "r.", &mut seen_id)?;
        lines.push(format!(
            "CREATE OR REPLACE FUNCTION {}(p_id BIGINT) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$\nDECLARE r public.{}%ROWTYPE;\nBEGIN\n  SELECT * INTO r FROM public.{} WHERE id = p_id;\n  IF NOT FOUND THEN RETURN FALSE; END IF;\n  RETURN ({});\nEND;\n$$;",
            fn_name, tbl, tbl, cond_sql
        ));
        lines.push(format!("REVOKE ALL ON FUNCTION {}(BIGINT) FROM PUBLIC;", fn_name));
        lines.push(String::new());
    }

    lines.push("COMMIT;".into());
    Ok(lines.join("\n"))
}
