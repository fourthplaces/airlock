#![forbid(unsafe_code)]

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    pub name: String,
    pub args: Vec<AnnArg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnArg {
    Ident(String),
    Str(String),
    Num(i64),
}

impl AnnArg {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Ident(s) | Self::Str(s) => Some(s.as_str()),
            Self::Num(_) => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Num(n) => Some(*n),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneDecl {
    pub name: String,
    pub trust: String,           // untrusted | authoritative | internal_peer | external
    pub auth: String,            // session | mtls | hmac_webhook | none
    pub egress: Option<String>,  // "https://..." | public_internet_no_private_ips
    pub replay_window_s: Option<u64>,
}

/// Replaces separate `check-walls.mjs`, `blocks.toml`, and `misuse.md` wall scripts!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryWall {
    pub name: String,
    pub path: String,
    pub reaches: Vec<String>,
    pub forbids: Vec<String>,
}

/// Declarative Cloud & Horizontal Scaling Topology (replaces hand-written Pulumi/Terraform/Compose!)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfraService {
    pub name: String,
    pub min_replicas: u32,
    pub max_replicas: u32,
    pub db: Option<String>,     // postgres | sqlite
    pub queue: Option<String>,  // durable | none
    pub zone: Option<String>,
    pub auth: String,           // mtls | session | none
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfraClient {
    pub name: String,
    pub targets: Vec<String>,   // ts, paperclip, swift
    pub sync: String,           // live_sse | poll
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InfraTopology {
    pub services: Vec<InfraService>,
    pub clients: Vec<InfraClient>,
    pub otel_enabled: bool,
}

/// Pluggable Target Runtime Bindings (Paperclip's `target` pattern applied to the entire cloud!)
/// Lets one `.airlock` topology lean on best-in-class engines with zero handler rewrites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTargets {
    pub auth: String,       // custom_hmac | clerk | supabase | mtls
    pub db: String,         // postgres | sqlite
    pub durability: String, // postgres_journal | restate | temporal
    pub sync: String,       // live_view | sse | electric_sql
    pub deploy: String,     // docker_compose | cloudflare_do | fly | pulumi_aws
    pub telemetry: String,  // otlp | none
    pub sandbox: String,    // wasmtime | none
}

impl Default for RuntimeTargets {
    fn default() -> Self {
        Self {
            auth: "custom_hmac".into(),
            db: "postgres".into(),
            durability: "postgres_journal".into(),
            sync: "live_view".into(),
            deploy: "docker_compose".into(),
            telemetry: "otlp".into(),
            sandbox: "wasmtime".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeDecl {
    Enum { name: String, variants: Vec<String> },
    Struct { name: String, fields: Vec<Field> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeExpr {
    Named(String),
    Generic { name: String, args: Vec<TypeExpr> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ty: TypeExpr,
    pub annotations: Vec<Annotation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentDecl {
    pub name: String,
    pub fields: Vec<Field>,
    pub annotations: Vec<Annotation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityDecl {
    pub name: String,
    pub required: Vec<String>,
    pub optional: Vec<String>,
    pub annotations: Vec<Annotation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub ty: TypeExpr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub err_type: TypeExpr,
    pub annotations: Vec<Annotation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub annotations: Vec<Annotation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPolicy {
    pub command_name: String,
    pub authority: String,
    pub allow_expr: Expr,
}

/// Explicit read-access policy compiled into BOTH `project_*_for_actor` AND Postgres `FOR SELECT` RLS!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPolicy {
    pub entity_name: String,
    pub bind_var: String,
    pub allow_expr: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub callback_events: Vec<String>,
    pub client_visible: bool,
    pub annotations: Vec<Annotation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeDecl {
    pub trigger_kind: String, // "command" | "event"
    pub trigger_name: String,
    pub targets: Vec<String>,
    pub emits: Vec<String>,
    pub reads: Vec<String>,   // Cross-entity read-only views (WorldRead<'_>)!
    pub writes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDecl {
    pub name: String,
    pub terminal: bool,
    pub edges: Vec<EdgeDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineDecl {
    pub name: String,
    pub target: String,
    pub initial: String,
    pub states: Vec<StateDecl>,
    pub any_edges: Vec<EdgeDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvariantDecl {
    pub name: String,
    pub expr: Expr,
}

/// Explicit Server<->Server / Client<->Server Wire Choreography ("the invisible island in the middle").
/// Compiles into: (1) Sender endpoint, (2) Receiver endpoint, and (3) the Explicit Wire Machine
/// (in-flight buffer, delivery semantics, idempotency dedup, timeout transitions, and swappable transport).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolMsgEdge {
    pub from: String,
    pub to: String,
    pub msg_name: String,
    pub params: Vec<Param>,
    pub target_state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolStateDecl {
    pub name: String,
    pub terminal: bool,
    pub edges: Vec<ProtocolMsgEdge>,
    pub timeout_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolDecl {
    pub name: String,
    pub participants: Vec<String>,
    pub delivery: String, // at_least_once | ordered_fifo | best_effort
    pub auth: String,     // mtls | session | hmac_webhook | none
    pub timeout_s: u64,
    pub initial: String,
    pub states: Vec<ProtocolStateDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Bool(bool),
    Int(i64),
    Str(String),
    Null,
    Ident(String),
    Unary { op: String, expr: Box<Expr> },
    Binary { op: String, left: Box<Expr>, right: Box<Expr> },
    Member { object: Box<Expr>, property: String },
    GetEntity { entity_name: String, id_expr: Box<Expr> },
    InState { target_expr: Box<Expr>, machine_name: String, state_name: String },
    Quantifier { op: String, bind_var: String, entity_name: String, body: Box<Expr> },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TopologyAst {
    pub file: String,
    pub runtime: RuntimeTargets,
    pub zones: Vec<ZoneDecl>,
    pub infra: InfraTopology,
    pub boundaries: Vec<BoundaryWall>,
    pub types: Vec<TypeDecl>,
    pub actor_fields: Vec<Field>,
    pub components: Vec<ComponentDecl>,
    pub resources: Vec<ComponentDecl>,
    pub entities: Vec<EntityDecl>,
    pub commands: Vec<CommandDecl>,
    pub events: Vec<EventDecl>,
    pub command_policies: Vec<CommandPolicy>,
    pub read_policies: Vec<ReadPolicy>,
    pub effects: Vec<EffectDecl>,
    pub machines: Vec<MachineDecl>,
    pub protocols: Vec<ProtocolDecl>,
    pub invariants: Vec<InvariantDecl>,
}

pub fn has_ann(anns: &[Annotation], name: &str, arg: Option<&str>) -> bool {
    anns.iter().any(|a| {
        a.name == name && match arg {
            None => true,
            Some(v) => a.args.iter().any(|x| x.as_str() == Some(v)),
        }
    })
}

pub fn get_ann<'a>(anns: &'a [Annotation], name: &str) -> Option<&'a Annotation> {
    anns.iter().find(|a| a.name == name)
}

pub fn snake_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit()) {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

pub fn pascal_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
    }
}
