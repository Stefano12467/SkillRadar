pub mod json;
pub mod sarif;
pub mod table;

use std::io;

use clap::ValueEnum;
use serde::Serialize;

use crate::budget::BudgetReport;
use crate::collisions::CollisionReport;
use crate::security::{AuditReport, PortabilityMatrix};
use crate::tester::TriggerTestReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Table,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanSkillSummary {
    pub name: String,
    pub path: String,
    pub origin: String,
    pub source: String,
    pub metadata_tokens: usize,
    pub body_tokens: usize,
    pub findings_critical: usize,
    pub findings_high: usize,
    pub findings_medium: usize,
    pub findings_low: usize,
    pub portability: PortabilityMatrix,
    pub health: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub scanned_skills: usize,
    pub skills: Vec<ScanSkillSummary>,
    pub budget: BudgetReport,
    pub collisions: CollisionReport,
    pub audit: AuditReport,
}

pub enum ReportPayload<'a> {
    Scan(&'a ScanReport),
    Budget(&'a BudgetReport),
    Collisions(&'a CollisionReport),
    Audit(&'a AuditReport),
    Test(&'a TriggerTestReport),
}

pub fn render_report(
    payload: ReportPayload<'_>,
    format: OutputFormat,
    use_color: bool,
) -> io::Result<()> {
    match format {
        OutputFormat::Table => table::render_table(payload, use_color),
        OutputFormat::Json => json::render_json(payload),
        OutputFormat::Sarif => sarif::render_sarif(payload),
    }
}
