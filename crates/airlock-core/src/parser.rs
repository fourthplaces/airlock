#![forbid(unsafe_code)]

use crate::ast::*;

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident,
    Str,
    Num,
    Op,
    Punc,
    Eof,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    val: String,
    line: usize,
    col: usize,
}

fn tokenize(src: &str, file: &str) -> Result<Vec<Tok>, String> {
    let bytes = src.as_bytes();
    let mut toks = Vec::new();
    let (mut i, mut line, mut col) = (0usize, 1usize, 1usize);
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch == ' ' || ch == '\t' || ch == '\r' { i += 1; col += 1; continue; }
        if ch == '\n' { i += 1; line += 1; col = 1; continue; }
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; col += 1; }
            continue;
        }
        if ch == '"' {
            let (sl, sc) = (line, col);
            i += 1; col += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    s.push(bytes[i + 1] as char);
                    i += 2; col += 2;
                    continue;
                }
                s.push(bytes[i] as char);
                i += 1; col += 1;
            }
            if i >= bytes.len() { return Err(format!("{}:{}:{}: Unterminated string", file, sl, sc)); }
            i += 1; col += 1;
            toks.push(Tok { kind: TokKind::Str, val: s, line: sl, col: sc });
            continue;
        }
        if ch.is_ascii_digit() {
            let (sl, sc) = (line, col);
            let mut n = String::new();
            while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                n.push(bytes[i] as char);
                i += 1; col += 1;
            }
            toks.push(Tok { kind: TokKind::Num, val: n, line: sl, col: sc });
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let (sl, sc) = (line, col);
            let mut id = String::new();
            while i < bytes.len() && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_') {
                id.push(bytes[i] as char);
                i += 1; col += 1;
            }
            toks.push(Tok { kind: TokKind::Ident, val: id, line: sl, col: sc });
            continue;
        }
        if i + 1 < bytes.len() {
            let two = &src[i..i + 2];
            if matches!(two, "->" | "=>" | "==" | "!=" | "<=" | ">=" | "&&" | "||") {
                toks.push(Tok { kind: TokKind::Op, val: two.to_string(), line, col });
                i += 2; col += 2;
                continue;
            }
        }
        if "{}[]().,:;+-*/%<>!=|@".contains(ch) {
            toks.push(Tok { kind: TokKind::Punc, val: ch.to_string(), line, col });
            i += 1; col += 1;
            continue;
        }
        return Err(format!("{}:{}:{}: Unexpected char '{}'", file, line, col, ch));
    }
    toks.push(Tok { kind: TokKind::Eof, val: String::new(), line, col });
    Ok(toks)
}

pub fn parse_topology(src: &str, file: &str) -> Result<TopologyAst, String> {
    let toks = tokenize(src, file)?;
    let mut p = Parser { toks, pos: 0, file: file.to_string() };
    p.parse_file()
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    file: String,
}

impl Parser {
    fn peek(&self) -> &Tok { &self.toks[self.pos.min(self.toks.len() - 1)] }
    fn next(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos + 1 < self.toks.len() { self.pos += 1; }
        t
    }
    fn at(&self, kind: TokKind, val: &str) -> bool {
        let k = self.peek();
        k.kind == kind && k.val == val
    }
    fn at_kw(&self, kw: &str) -> bool { self.at(TokKind::Ident, kw) }
    fn at_punc(&self, p: &str) -> bool { self.at(TokKind::Punc, p) }
    fn at_op(&self, o: &str) -> bool { self.at(TokKind::Op, o) }
    fn expect(&mut self, kind: TokKind, val: &str) -> Result<Tok, String> {
        let k = self.peek().clone();
        if k.kind == kind && k.val == val { Ok(self.next()) }
        else { Err(format!("{}:{}:{}: Expected '{}', got '{}'", self.file, k.line, k.col, val, k.val)) }
    }
    fn expect_ident(&mut self) -> Result<String, String> {
        let k = self.peek().clone();
        if k.kind == TokKind::Ident { Ok(self.next().val) }
        else { Err(format!("{}:{}:{}: Expected identifier, got '{}'", self.file, k.line, k.col, k.val)) }
    }

    fn parse_annotations(&mut self) -> Result<Vec<Annotation>, String> {
        let mut out = Vec::new();
        while self.at_punc("@") {
            self.next();
            let name = self.expect_ident()?;
            let mut args = Vec::new();
            if self.at_punc("(") {
                self.next();
                while !self.at_punc(")") && self.peek().kind != TokKind::Eof {
                    let k = self.peek().clone();
                    match k.kind {
                        TokKind::Str => { self.next(); args.push(AnnArg::Str(k.val)); }
                        TokKind::Num => { self.next(); args.push(AnnArg::Num(k.val.parse().unwrap_or(0))); }
                        TokKind::Ident => { self.next(); args.push(AnnArg::Ident(k.val)); }
                        _ => return Err(format!("{}:{}:{}: Unexpected annotation arg '{}'", self.file, k.line, k.col, k.val)),
                    }
                    if self.at_punc(",") { self.next(); }
                }
                self.expect(TokKind::Punc, ")")?;
            }
            out.push(Annotation { name, args });
        }
        Ok(out)
    }

    fn parse_file(&mut self) -> Result<TopologyAst, String> {
        let mut ast = TopologyAst { file: self.file.clone(), ..Default::default() };
        while self.peek().kind != TokKind::Eof {
            let mut anns = self.parse_annotations()?;
            if self.at_kw("client_visible") {
                self.next();
                anns.push(Annotation { name: "client_visible".into(), args: vec![] });
            }
            if self.at_kw("runtime") { self.parse_runtime(&mut ast.runtime)?; }
            else if self.at_kw("network") { ast.zones.extend(self.parse_network()?); }
            else if self.at_kw("infra") { self.parse_infra(&mut ast.infra)?; }
            else if self.at_kw("boundary") { ast.boundaries.push(self.parse_boundary()?); }
            else if self.at_kw("type") { ast.types.push(self.parse_type()?); }
            else if self.at_kw("actor") { self.next(); ast.actor_fields = self.parse_field_block()?; }
            else if self.at_kw("component") { ast.components.push(self.parse_component(anns)?); }
            else if self.at_kw("resource") { ast.resources.push(self.parse_component(anns)?); }
            else if self.at_kw("entity") { ast.entities.push(self.parse_entity(anns)?); }
            else if self.at_kw("command") { ast.commands.push(self.parse_command(anns)?); }
            else if self.at_kw("event") { ast.events.push(self.parse_event(anns)?); }
            else if self.at_kw("policy") { self.parse_policy(&mut ast)?; }
            else if self.at_kw("effect") { ast.effects.push(self.parse_effect(anns)?); }
            else if self.at_kw("machine") { ast.machines.push(self.parse_machine()?); }
            else if self.at_kw("protocol") { ast.protocols.push(self.parse_protocol()?); }
            else if self.at_kw("invariant") { ast.invariants.push(self.parse_invariant()?); }
            else {
                let k = self.peek();
                return Err(format!("{}:{}:{}: Unexpected token '{}'", self.file, k.line, k.col, k.val));
            }
        }
        Ok(ast)
    }

    fn parse_runtime(&mut self, rt: &mut RuntimeTargets) -> Result<(), String> {
        self.expect(TokKind::Ident, "runtime")?;
        self.expect(TokKind::Punc, "{")?;
        while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
            let k = self.expect_ident()?;
            self.expect(TokKind::Punc, ":")?;
            let v = self.next().val;
            match k.as_str() {
                "auth" => rt.auth = v,
                "db" => rt.db = v,
                "durability" => rt.durability = v,
                "sync" => rt.sync = v,
                "deploy" => rt.deploy = v,
                "telemetry" => rt.telemetry = v,
                "sandbox" => rt.sandbox = v,
                _ => {}
            }
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, "}")?;
        Ok(())
    }

    fn parse_network(&mut self) -> Result<Vec<ZoneDecl>, String> {
        self.expect(TokKind::Ident, "network")?;
        self.expect(TokKind::Punc, "{")?;
        let mut zones = Vec::new();
        while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
            self.expect(TokKind::Ident, "zone")?;
            let name = self.expect_ident()?;
            self.expect(TokKind::Punc, "{")?;
            let mut z = ZoneDecl { name, trust: "external".into(), auth: "none".into(), egress: None, replay_window_s: None };
            while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                let k = self.expect_ident()?;
                self.expect(TokKind::Punc, ":")?;
                let v = self.next();
                match k.as_str() {
                    "trust" => z.trust = v.val,
                    "auth" => z.auth = v.val,
                    "egress" => z.egress = Some(v.val),
                    "replay_window_s" => z.replay_window_s = v.val.parse().ok(),
                    _ => {}
                }
                if self.at_punc(",") { self.next(); }
            }
            self.expect(TokKind::Punc, "}")?;
            zones.push(z);
        }
        self.expect(TokKind::Punc, "}")?;
        Ok(zones)
    }

    fn parse_infra(&mut self, infra: &mut InfraTopology) -> Result<(), String> {
        self.expect(TokKind::Ident, "infra")?;
        self.expect(TokKind::Punc, "{")?;
        while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
            if self.at_kw("service") {
                self.next();
                let name = self.expect_ident()?;
                self.expect(TokKind::Punc, "{")?;
                let mut svc = InfraService {
                    name, min_replicas: 1, max_replicas: 1, db: None, queue: None, zone: None, auth: "mtls".into()
                };
                while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                    let k = self.expect_ident()?;
                    self.expect(TokKind::Punc, ":")?;
                    match k.as_str() {
                        "min_replicas" => svc.min_replicas = self.next().val.parse().unwrap_or(1),
                        "max_replicas" => svc.max_replicas = self.next().val.parse().unwrap_or(1),
                        "db" => svc.db = Some(self.next().val),
                        "queue" => svc.queue = Some(self.next().val),
                        "zone" => svc.zone = Some(self.next().val),
                        "auth" => svc.auth = self.next().val,
                        _ => { let _ = self.next(); }
                    }
                    if self.at_punc(",") { self.next(); }
                }
                self.expect(TokKind::Punc, "}")?;
                infra.services.push(svc);
            } else if self.at_kw("client") {
                self.next();
                let name = self.expect_ident()?;
                self.expect(TokKind::Punc, "{")?;
                let mut cl = InfraClient { name, targets: vec!["ts".into()], sync: "live_sse".into() };
                while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                    let k = self.expect_ident()?;
                    self.expect(TokKind::Punc, ":")?;
                    match k.as_str() {
                        "targets" => cl.targets = self.parse_str_list()?,
                        "sync" => cl.sync = self.next().val,
                        _ => { let _ = self.next(); }
                    }
                    if self.at_punc(",") { self.next(); }
                }
                self.expect(TokKind::Punc, "}")?;
                infra.clients.push(cl);
            } else if self.at_kw("telemetry") {
                self.next();
                self.expect(TokKind::Punc, ":")?;
                let v = self.next().val;
                infra.otel_enabled = v == "opentelemetry" || v == "otel" || v == "true";
            } else {
                let k = self.peek();
                return Err(format!("{}:{}:{}: Unexpected '{}' in infra", self.file, k.line, k.col, k.val));
            }
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, "}")?;
        Ok(())
    }

    fn parse_str_list(&mut self) -> Result<Vec<String>, String> {
        self.expect(TokKind::Punc, "[")?;
        let mut out = Vec::new();
        while !self.at_punc("]") && self.peek().kind != TokKind::Eof {
            let t = self.next();
            out.push(t.val);
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, "]")?;
        Ok(out)
    }

    fn parse_boundary(&mut self) -> Result<BoundaryWall, String> {
        self.expect(TokKind::Ident, "boundary")?;
        let name = self.expect_ident()?;
        self.expect(TokKind::Punc, "{")?;
        let mut b = BoundaryWall { name, path: "src".into(), reaches: vec![], forbids: vec![] };
        while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
            let k = self.expect_ident()?;
            self.expect(TokKind::Punc, ":")?;
            match k.as_str() {
                "path" => b.path = self.next().val,
                "reaches" => b.reaches = self.parse_str_list()?,
                "forbids" => b.forbids = self.parse_str_list()?,
                _ => { let _ = self.next(); }
            }
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, "}")?;
        Ok(b)
    }

    fn parse_type(&mut self) -> Result<TypeDecl, String> {
        self.expect(TokKind::Ident, "type")?;
        let name = self.expect_ident()?;
        self.expect(TokKind::Punc, "=")?;
        if self.at_kw("enum") {
            self.next();
            self.expect(TokKind::Punc, "{")?;
            let mut variants = Vec::new();
            while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                variants.push(self.expect_ident()?);
                if self.at_punc(",") { self.next(); }
            }
            self.expect(TokKind::Punc, "}")?;
            Ok(TypeDecl::Enum { name, variants })
        } else {
            let fields = self.parse_field_block()?;
            Ok(TypeDecl::Struct { name, fields })
        }
    }

    fn parse_type_expr(&mut self) -> Result<TypeExpr, String> {
        let base = self.expect_ident()?;
        if self.at_punc("<") {
            self.next();
            let mut args = Vec::new();
            while !self.at_punc(">") && self.peek().kind != TokKind::Eof {
                args.push(self.parse_type_expr()?);
                if self.at_punc(",") { self.next(); }
            }
            self.expect(TokKind::Punc, ">")?;
            Ok(TypeExpr::Generic { name: base, args })
        } else {
            Ok(TypeExpr::Named(base))
        }
    }

    fn parse_field_block(&mut self) -> Result<Vec<Field>, String> {
        self.expect(TokKind::Punc, "{")?;
        let mut fields = Vec::new();
        while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
            let annotations = self.parse_annotations()?;
            let name = self.expect_ident()?;
            self.expect(TokKind::Punc, ":")?;
            let ty = self.parse_type_expr()?;
            fields.push(Field { name, ty, annotations });
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, "}")?;
        Ok(fields)
    }

    fn parse_component(&mut self, annotations: Vec<Annotation>) -> Result<ComponentDecl, String> {
        self.next(); // component | resource
        let name = self.expect_ident()?;
        let fields = self.parse_field_block()?;
        Ok(ComponentDecl { name, fields, annotations })
    }

    fn parse_entity(&mut self, annotations: Vec<Annotation>) -> Result<EntityDecl, String> {
        self.expect(TokKind::Ident, "entity")?;
        let name = self.expect_ident()?;
        self.expect(TokKind::Punc, "{")?;
        let (mut required, mut optional) = (Vec::new(), Vec::new());
        while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
            let k = self.expect_ident()?;
            self.expect(TokKind::Punc, ":")?;
            if k == "required" { required = self.parse_str_list()?; }
            else if k == "optional" { optional = self.parse_str_list()?; }
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, "}")?;
        Ok(EntityDecl { name, required, optional, annotations })
    }

    fn parse_param_list(&mut self) -> Result<Vec<Param>, String> {
        self.expect(TokKind::Punc, "(")?;
        let mut params = Vec::new();
        while !self.at_punc(")") && self.peek().kind != TokKind::Eof {
            let name = self.expect_ident()?;
            self.expect(TokKind::Punc, ":")?;
            let ty = self.parse_type_expr()?;
            params.push(Param { name, ty });
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, ")")?;
        Ok(params)
    }

    fn parse_command(&mut self, annotations: Vec<Annotation>) -> Result<CommandDecl, String> {
        self.expect(TokKind::Ident, "command")?;
        let name = self.expect_ident()?;
        let params = self.parse_param_list()?;
        let mut err_type = TypeExpr::Named("string".into());
        if self.at_op("->") {
            self.next();
            let rt = self.parse_type_expr()?;
            if let TypeExpr::Generic { name: g, args } = rt {
                if g == "Result" && args.len() >= 2 { err_type = args[1].clone(); }
            }
        }
        Ok(CommandDecl { name, params, err_type, annotations })
    }

    fn parse_event(&mut self, annotations: Vec<Annotation>) -> Result<EventDecl, String> {
        self.expect(TokKind::Ident, "event")?;
        let name = self.expect_ident()?;
        let params = self.parse_param_list()?;
        Ok(EventDecl { name, params, annotations })
    }

    fn parse_policy(&mut self, ast: &mut TopologyAst) -> Result<(), String> {
        self.expect(TokKind::Ident, "policy")?;
        let kind = self.expect_ident()?;
        if kind == "command" {
            let command_name = self.expect_ident()?;
            self.expect(TokKind::Punc, "{")?;
            let mut authority = "server".to_string();
            let mut allow_expr = Expr::Bool(false);
            while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                let k = self.expect_ident()?;
                if k == "authority" {
                    self.expect(TokKind::Punc, ":")?;
                    authority = self.expect_ident()?;
                } else if k == "allow" {
                    self.expect(TokKind::Punc, "(")?;
                    while !self.at_punc(")") && self.peek().kind != TokKind::Eof { self.next(); }
                    self.expect(TokKind::Punc, ")")?;
                    self.expect(TokKind::Op, "=>")?;
                    allow_expr = self.parse_expr()?;
                }
                if self.at_punc(",") { self.next(); }
            }
            self.expect(TokKind::Punc, "}")?;
            ast.command_policies.push(CommandPolicy { command_name, authority, allow_expr });
            Ok(())
        } else if kind == "read" {
            let entity_name = self.expect_ident()?;
            self.expect(TokKind::Punc, "{")?;
            let mut bind_var = "e".to_string();
            let mut allow_expr = Expr::Bool(false);
            while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                let k = self.expect_ident()?;
                if k == "allow" {
                    self.expect(TokKind::Punc, "(")?;
                    let _actor_param = self.expect_ident()?;
                    if self.at_punc(",") {
                        self.next();
                        bind_var = self.expect_ident()?;
                    }
                    self.expect(TokKind::Punc, ")")?;
                    self.expect(TokKind::Op, "=>")?;
                    allow_expr = self.parse_expr()?;
                }
                if self.at_punc(",") { self.next(); }
            }
            self.expect(TokKind::Punc, "}")?;
            ast.read_policies.push(ReadPolicy { entity_name, bind_var, allow_expr });
            Ok(())
        } else {
            Err(format!("{}: Expected 'command' or 'read' after 'policy', got '{}'", self.file, kind))
        }
    }

    fn parse_effect(&mut self, annotations: Vec<Annotation>) -> Result<EffectDecl, String> {
        self.expect(TokKind::Ident, "effect")?;
        let name = self.expect_ident()?;
        let params = self.parse_param_list()?;
        let mut callback_events = Vec::new();
        if self.at_op("->") {
            self.next();
            if self.at_kw("fire_and_forget") {
                self.next();
            } else if self.at_kw("event") {
                self.next();
                callback_events.push(self.expect_ident()?);
                while self.at_punc("|") {
                    self.next();
                    callback_events.push(self.expect_ident()?);
                }
            }
        }
        let client_visible = has_ann(&annotations, "client_visible", None);
        Ok(EffectDecl { name, params, callback_events, client_visible, annotations })
    }

    fn parse_machine(&mut self) -> Result<MachineDecl, String> {
        self.expect(TokKind::Ident, "machine")?;
        let name = self.expect_ident()?;
        self.expect(TokKind::Ident, "on")?;
        let target = self.expect_ident()?;
        self.expect(TokKind::Punc, "{")?;
        let mut initial = String::new();
        let mut states = Vec::new();
        let mut any_edges = Vec::new();
        while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
            if self.at_kw("initial") {
                self.next(); self.expect(TokKind::Punc, ":")?; initial = self.expect_ident()?;
            } else if self.at_kw("any") {
                self.next(); self.expect(TokKind::Ident, "state")?; self.expect(TokKind::Punc, "{")?;
                while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                    any_edges.push(self.parse_edge()?);
                    if self.at_punc(";") || self.at_punc(",") { self.next(); }
                }
                self.expect(TokKind::Punc, "}")?;
            } else if self.at_kw("terminal") || self.at_kw("state") {
                let terminal = if self.at_kw("terminal") { self.next(); true } else { false };
                self.expect(TokKind::Ident, "state")?;
                let mut names = vec![self.expect_ident()?];
                while self.at_punc("|") { self.next(); names.push(self.expect_ident()?); }
                self.expect(TokKind::Punc, "{")?;
                let mut edges = Vec::new();
                while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                    edges.push(self.parse_edge()?);
                    if self.at_punc(";") || self.at_punc(",") { self.next(); }
                }
                self.expect(TokKind::Punc, "}")?;
                for sn in names { states.push(StateDecl { name: sn, terminal, edges: edges.clone() }); }
            } else {
                let k = self.peek();
                return Err(format!("{}:{}:{}: Unexpected '{}' in machine {}", self.file, k.line, k.col, k.val, name));
            }
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, "}")?;
        Ok(MachineDecl { name, target, initial, states, any_edges })
    }

    fn parse_protocol(&mut self) -> Result<ProtocolDecl, String> {
        self.expect(TokKind::Ident, "protocol")?;
        let name = self.expect_ident()?;
        self.expect(TokKind::Punc, "{")?;
        let mut participants = Vec::new();
        let mut delivery = "at_least_once".to_string();
        let mut auth = "mtls".to_string();
        let mut timeout_s = 30u64;
        let mut initial = String::new();
        let mut states = Vec::new();
        while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
            if self.at_kw("participants") {
                self.next(); self.expect(TokKind::Punc, ":")?; participants = self.parse_str_list()?;
            } else if self.at_kw("delivery") {
                self.next(); self.expect(TokKind::Punc, ":")?; delivery = self.next().val;
            } else if self.at_kw("auth") {
                self.next(); self.expect(TokKind::Punc, ":")?; auth = self.next().val;
            } else if self.at_kw("timeout_s") {
                self.next(); self.expect(TokKind::Punc, ":")?; timeout_s = self.next().val.parse().unwrap_or(30);
            } else if self.at_kw("initial") {
                self.next(); self.expect(TokKind::Punc, ":")?; initial = self.expect_ident()?;
            } else if self.at_kw("terminal") || self.at_kw("state") {
                let terminal = if self.at_kw("terminal") { self.next(); true } else { false };
                self.expect(TokKind::Ident, "state")?;
                let sname = self.expect_ident()?;
                self.expect(TokKind::Punc, "{")?;
                let mut edges = Vec::new();
                let mut timeout_target = None;
                while !self.at_punc("}") && self.peek().kind != TokKind::Eof {
                    if self.at_kw("on") {
                        self.next();
                        self.expect(TokKind::Ident, "timeout")?;
                        self.expect(TokKind::Op, "->")?;
                        timeout_target = Some(self.expect_ident()?);
                    } else {
                        let from = self.expect_ident()?;
                        self.expect(TokKind::Op, "->")?;
                        let to = self.expect_ident()?;
                        self.expect(TokKind::Punc, ":")?;
                        let msg_name = self.expect_ident()?;
                        let params = self.parse_param_list()?;
                        self.expect(TokKind::Op, "->")?;
                        let target_state = self.expect_ident()?;
                        edges.push(ProtocolMsgEdge { from, to, msg_name, params, target_state });
                    }
                    if self.at_punc(";") || self.at_punc(",") { self.next(); }
                }
                self.expect(TokKind::Punc, "}")?;
                states.push(ProtocolStateDecl { name: sname, terminal, edges, timeout_target });
            } else {
                let k = self.peek();
                return Err(format!("{}:{}:{}: Unexpected '{}' in protocol {}", self.file, k.line, k.col, k.val, name));
            }
            if self.at_punc(",") { self.next(); }
        }
        self.expect(TokKind::Punc, "}")?;
        Ok(ProtocolDecl { name, participants, delivery, auth, timeout_s, initial, states })
    }

    fn parse_edge(&mut self) -> Result<EdgeDecl, String> {
        self.expect(TokKind::Ident, "on")?;
        let trigger_kind = self.expect_ident()?;
        let trigger_name = self.expect_ident()?;
        self.expect(TokKind::Op, "->")?;
        let mut targets = vec![self.expect_ident()?];
        while self.at_punc("|") { self.next(); targets.push(self.expect_ident()?); }
        let (mut emits, mut reads, mut writes) = (Vec::new(), Vec::new(), Vec::new());
        while self.at_kw("emits") || self.at_kw("reads") || self.at_kw("writes") {
            let kw = self.expect_ident()?;
            let list = self.parse_str_list()?;
            if kw == "emits" { emits = list; }
            else if kw == "reads" { reads = list; }
            else { writes = list; }
        }
        Ok(EdgeDecl { trigger_kind, trigger_name, targets, emits, reads, writes })
    }

    fn parse_invariant(&mut self) -> Result<InvariantDecl, String> {
        self.expect(TokKind::Ident, "invariant")?;
        let name = self.expect_ident()?;
        self.expect(TokKind::Punc, "{")?;
        let expr = self.parse_expr()?;
        self.expect(TokKind::Punc, "}")?;
        Ok(InvariantDecl { name, expr })
    }

    fn parse_expr(&mut self) -> Result<Expr, String> { self.parse_or() }
    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut l = self.parse_and()?;
        while self.at_op("||") { self.next(); l = Expr::Binary { op: "||".into(), left: Box::new(l), right: Box::new(self.parse_and()?) }; }
        Ok(l)
    }
    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut l = self.parse_eq()?;
        while self.at_op("&&") { self.next(); l = Expr::Binary { op: "&&".into(), left: Box::new(l), right: Box::new(self.parse_eq()?) }; }
        Ok(l)
    }
    fn parse_eq(&mut self) -> Result<Expr, String> {
        let mut l = self.parse_cmp()?;
        while self.at_op("==") || self.at_op("!=") {
            let op = self.next().val;
            l = Expr::Binary { op, left: Box::new(l), right: Box::new(self.parse_cmp()?) };
        }
        Ok(l)
    }
    fn parse_cmp(&mut self) -> Result<Expr, String> {
        let mut l = self.parse_add()?;
        while matches!(self.peek().val.as_str(), "<" | ">" | "<=" | ">=") {
            let op = self.next().val;
            l = Expr::Binary { op, left: Box::new(l), right: Box::new(self.parse_add()?) };
        }
        Ok(l)
    }
    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut l = self.parse_unary()?;
        while self.at_punc("+") || self.at_punc("-") {
            let op = self.next().val;
            l = Expr::Binary { op, left: Box::new(l), right: Box::new(self.parse_unary()?) };
        }
        Ok(l)
    }
    fn parse_unary(&mut self) -> Result<Expr, String> {
        if self.at_punc("!") || self.at_punc("-") {
            let op = self.next().val;
            return Ok(Expr::Unary { op, expr: Box::new(self.parse_unary()?) });
        }
        self.parse_postfix()
    }
    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_primary()?;
        while self.at_punc(".") {
            self.next();
            let property = self.expect_ident()?;
            e = Expr::Member { object: Box::new(e), property };
        }
        Ok(e)
    }
    fn parse_primary(&mut self) -> Result<Expr, String> {
        let t = self.peek().clone();
        match t.kind {
            TokKind::Num => { self.next(); Ok(Expr::Int(t.val.parse().unwrap_or(0))) }
            TokKind::Str => { self.next(); Ok(Expr::Str(t.val)) }
            TokKind::Punc if t.val == "(" => {
                self.next();
                let e = self.parse_expr()?;
                self.expect(TokKind::Punc, ")")?;
                Ok(e)
            }
            TokKind::Ident => match t.val.as_str() {
                "true" => { self.next(); Ok(Expr::Bool(true)) }
                "false" => { self.next(); Ok(Expr::Bool(false)) }
                "null" => { self.next(); Ok(Expr::Null) }
                "get" => {
                    self.next();
                    self.expect(TokKind::Punc, "(")?;
                    let entity_name = self.expect_ident()?;
                    self.expect(TokKind::Punc, ",")?;
                    let id_expr = self.parse_expr()?;
                    self.expect(TokKind::Punc, ")")?;
                    Ok(Expr::GetEntity { entity_name, id_expr: Box::new(id_expr) })
                }
                "in_state" => {
                    self.next();
                    self.expect(TokKind::Punc, "(")?;
                    let target_expr = self.parse_expr()?;
                    self.expect(TokKind::Punc, ",")?;
                    let machine_name = self.expect_ident()?;
                    self.expect(TokKind::Punc, ".")?;
                    let state_name = self.expect_ident()?;
                    self.expect(TokKind::Punc, ")")?;
                    Ok(Expr::InState { target_expr: Box::new(target_expr), machine_name, state_name })
                }
                "forall" | "exists" => {
                    let op = self.next().val;
                    let bind_var = self.expect_ident()?;
                    self.expect(TokKind::Ident, "in")?;
                    let entity_name = self.expect_ident()?;
                    self.expect(TokKind::Punc, "{")?;
                    let body = self.parse_expr()?;
                    self.expect(TokKind::Punc, "}")?;
                    Ok(Expr::Quantifier { op, bind_var, entity_name, body: Box::new(body) })
                }
                _ => { self.next(); Ok(Expr::Ident(t.val)) }
            },
            _ => Err(format!("{}:{}:{}: Unexpected '{}' in expr", self.file, t.line, t.col, t.val)),
        }
    }
}
