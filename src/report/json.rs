use std::io::{self, Write};

use serde::Serialize;

use crate::report::ReportPayload;

#[derive(Serialize)]
struct JsonEnvelope<'a, T: Serialize> {
    schema_version: &'static str,
    tool: &'static str,
    version: &'static str,
    command: &'static str,
    data: &'a T,
}

pub fn render_json(payload: ReportPayload<'_>) -> io::Result<()> {
    let serialized = match payload {
        ReportPayload::Scan(r) => serde_json::to_string_pretty(&JsonEnvelope {
            schema_version: "1.0",
            tool: "skillradar",
            version: env!("CARGO_PKG_VERSION"),
            command: "scan",
            data: r,
        }),
        ReportPayload::Budget(r) => serde_json::to_string_pretty(&JsonEnvelope {
            schema_version: "1.0",
            tool: "skillradar",
            version: env!("CARGO_PKG_VERSION"),
            command: "budget",
            data: r,
        }),
        ReportPayload::Collisions(r) => serde_json::to_string_pretty(&JsonEnvelope {
            schema_version: "1.0",
            tool: "skillradar",
            version: env!("CARGO_PKG_VERSION"),
            command: "collisions",
            data: r,
        }),
        ReportPayload::Audit(r) => serde_json::to_string_pretty(&JsonEnvelope {
            schema_version: "1.0",
            tool: "skillradar",
            version: env!("CARGO_PKG_VERSION"),
            command: "audit",
            data: r,
        }),
        ReportPayload::Test(r) => serde_json::to_string_pretty(&JsonEnvelope {
            schema_version: "1.0",
            tool: "skillradar",
            version: env!("CARGO_PKG_VERSION"),
            command: "test",
            data: r,
        }),
    }
    .map_err(io::Error::other)?;

    let mut out = io::stdout().lock();
    writeln!(out, "{serialized}")
}
