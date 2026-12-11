#![forbid(unsafe_code)]

#[allow(dead_code, unused_variables, unused_parens, unused_comparisons, non_camel_case_types)]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/airlock/generated.rs"));
}

#[allow(dead_code, unused_variables, non_camel_case_types)]
pub mod wire {
    include!(concat!(env!("OUT_DIR"), "/airlock/wire.rs"));
}

#[allow(dead_code, unused_variables, non_camel_case_types)]
pub mod protocols {
    include!(concat!(env!("OUT_DIR"), "/airlock/protocols.rs"));
}

#[allow(dead_code, unused_variables, non_camel_case_types)]
pub mod durable_otel {
    include!(concat!(env!("OUT_DIR"), "/airlock/durable_otel.rs"));
}

pub mod handlers;
