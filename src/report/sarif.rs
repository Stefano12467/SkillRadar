use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use serde::Serialize;

use crate::collisions::CollisionRisk;
use crate::report::ReportPayload;
use crate::security::{Finding, lookup_rule_meta};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    name: String,
    short_description: SarifMessage,
    full_description: SarifMessage,
    help: SarifMessage,
    default_configuration: SarifDefaultConfig,
    properties: SarifRuleProperties,
}

#[derive(Serialize)]
struct SarifDefaultConfig {
    level: &'static str,
}

#[derive(Serialize)]
struct SarifRuleProperties {
    tags: Vec<String>,
    #[serde(rename = "security-severity")]
    security_severity: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
    start_column: usize,
}

pub fn to_sarif_string(payload: ReportPayload<'_>) -> Result<String, serde_json::Error> {
    let mut results: Vec<SarifResult> = Vec::new();
    let mut dynamic_rules: BTreeMap<String, SarifRule> = BTreeMap::new();

    match payload {
        ReportPayload::Audit(r) => collect_finding_results(&r.findings, &mut results),
        ReportPayload::Scan(r) => {
            collect_finding_results(&r.audit.findings, &mut results);
            collect_budget_results(&r.budget.skills, &mut results, &mut dynamic_rules);
            collect_collision_results(&r.collisions.pairs, &mut results, &mut dynamic_rules);
        }
        ReportPayload::Budget(r) => {
            collect_budget_results(&r.skills, &mut results, &mut dynamic_rules);
        }
        ReportPayload::Collisions(r) => {
            collect_collision_results(&r.pairs, &mut results, &mut dynamic_rules);
        }
        ReportPayload::Test(r) => {
            for c in &r.cases {
                if !c.passed {
                    let rule_id = "SR-TEST-01".to_string();
                    dynamic_rules.entry(rule_id.clone()).or_insert_with(|| SarifRule {
                        id: rule_id.clone(),
                        name: "TriggerSuiteCaseFailure".to_string(),
                        short_description: SarifMessage {
                            text: "Trigger test suite expectation failed".to_string(),
                        },
                        full_description: SarifMessage {
                            text: "A prompt in triggers.toml failed its expected routing outcome against competing skills.".to_string(),
                        },
                        help: SarifMessage {
                            text: "Refine the skill description keywords or add negative-scope guidance to disambiguate triggers.".to_string(),
                        },
                        default_configuration: SarifDefaultConfig { level: "error" },
                        properties: SarifRuleProperties {
                            tags: vec!["skillradar".to_string(), "trigger-testing".to_string()],
                            security_severity: "4.0".to_string(),
                        },
                    });
                    let mut props = BTreeMap::new();
                    props.insert("prompt".to_string(), serde_json::json!(c.prompt));
                    props.insert("winner".to_string(), serde_json::json!(c.winner_skill));
                    results.push(SarifResult {
                        rule_id,
                        level: "error",
                        message: SarifMessage {
                            text: format!(
                                "Trigger test failed for '{}': {} (prompt: \"{}\")",
                                r.target_skill, c.reason, c.prompt
                            ),
                        },
                        locations: vec![make_location(&r.triggers_path, 1, 1)],
                        properties: props,
                    });
                }
            }
        }
    }

    // Ensure every referenced ruleId is declared in tool.driver.rules.
    let mut needed_ids: BTreeSet<String> = results.iter().map(|r| r.rule_id.clone()).collect();
    if matches!(payload, ReportPayload::Audit(_) | ReportPayload::Scan(_)) {
        for meta in crate::security::RULE_CATALOG {
            needed_ids.insert(meta.id.to_string());
        }
    }

    let mut rules = Vec::new();
    for id in needed_ids {
        if let Some(meta) = lookup_rule_meta(&id) {
            rules.push(SarifRule {
                id: meta.id.to_string(),
                name: meta.name.to_string(),
                short_description: SarifMessage {
                    text: meta.short_description.to_string(),
                },
                full_description: SarifMessage {
                    text: meta.full_description.to_string(),
                },
                help: SarifMessage {
                    text: meta.help.to_string(),
                },
                default_configuration: SarifDefaultConfig {
                    level: meta.default_severity.sarif_level(),
                },
                properties: SarifRuleProperties {
                    tags: vec![
                        "security".to_string(),
                        "owasp-ast10".to_string(),
                        meta.owasp_category.to_string(),
                    ],
                    security_severity: meta.default_severity.security_score().to_string(),
                },
            });
        } else if let Some(rule) = dynamic_rules.remove(&id) {
            rules.push(rule);
        }
    }

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "SkillRadar",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/skillradar/skillradar",
                    rules,
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&log)
}

pub fn render_sarif(payload: ReportPayload<'_>) -> io::Result<()> {
    let json = to_sarif_string(payload).map_err(io::Error::other)?;
    let mut out = io::stdout().lock();
    writeln!(out, "{json}")
}

fn collect_finding_results(findings: &[Finding], out: &mut Vec<SarifResult>) {
    for f in findings {
        let mut props = BTreeMap::new();
        props.insert("skill".to_string(), serde_json::json!(f.skill_name));
        props.insert(
            "severity".to_string(),
            serde_json::json!(f.severity.as_str()),
        );
        props.insert("remediation".to_string(), serde_json::json!(f.remediation));

        out.push(SarifResult {
            rule_id: f.rule_id.clone(),
            level: f.severity.sarif_level(),
            message: SarifMessage {
                text: format!("[{}] {}: {}", f.skill_name, f.title, f.explanation),
            },
            locations: vec![make_location(&f.file, f.line, f.column)],
            properties: props,
        });
    }
}

fn collect_budget_results(
    skills: &[crate::budget::SkillBudget],
    out: &mut Vec<SarifResult>,
    dynamic_rules: &mut BTreeMap<String, SarifRule>,
) {
    for s in skills {
        for warn in &s.warnings {
            let rule_id = "SR-BUDGET-01".to_string();
            dynamic_rules.entry(rule_id.clone()).or_insert_with(|| SarifRule {
                id: rule_id.clone(),
                name: "ContextBudgetThresholdExceeded".to_string(),
                short_description: SarifMessage {
                    text: "Skill metadata or body exceeds safe agent context budget".to_string(),
                },
                full_description: SarifMessage {
                    text: "Oversized descriptions or bodies consume startup context budget and risk silent truncation across Claude Code, Codex, Gemini CLI, and Cursor.".to_string(),
                },
                help: SarifMessage {
                    text: "Shorten frontmatter description under 150 tokens (<=1024 chars) and split large guides into references/.".to_string(),
                },
                default_configuration: SarifDefaultConfig { level: "warning" },
                properties: SarifRuleProperties {
                    tags: vec!["skillradar".to_string(), "context-budget".to_string()],
                    security_severity: "3.0".to_string(),
                },
            });

            let mut props = BTreeMap::new();
            props.insert("skill".to_string(), serde_json::json!(s.name));
            props.insert(
                "metadata_tokens".to_string(),
                serde_json::json!(s.metadata_tokens),
            );
            props.insert("body_tokens".to_string(), serde_json::json!(s.body_tokens));

            out.push(SarifResult {
                rule_id,
                level: "warning",
                message: SarifMessage {
                    text: format!("[{}] {warn}", s.name),
                },
                locations: vec![make_location(&s.path, 1, 1)],
                properties: props,
            });
        }
    }
}

fn collect_collision_results(
    pairs: &[crate::collisions::CollisionPair],
    out: &mut Vec<SarifResult>,
    dynamic_rules: &mut BTreeMap<String, SarifRule>,
) {
    for p in pairs {
        let rule_id = "SR-COLLISION-01".to_string();
        dynamic_rules.entry(rule_id.clone()).or_insert_with(|| SarifRule {
            id: rule_id.clone(),
            name: "TriggerDescriptionCollision".to_string(),
            short_description: SarifMessage {
                text: "Overlapping skill trigger descriptions may confuse agent routing".to_string(),
            },
            full_description: SarifMessage {
                text: "Two installed skills share high TF-IDF + n-gram similarity in their trigger metadata, risking misrouted invocations.".to_string(),
            },
            help: SarifMessage {
                text: "Differentiate each skill's description with explicit scope boundaries and non-overlapping trigger terms.".to_string(),
            },
            default_configuration: SarifDefaultConfig { level: "warning" },
            properties: SarifRuleProperties {
                tags: vec!["skillradar".to_string(), "trigger-collision".to_string()],
                security_severity: "4.0".to_string(),
            },
        });

        let level = match p.risk {
            CollisionRisk::High => "error",
            CollisionRisk::Medium | CollisionRisk::Low => "warning",
        };
        let mut props = BTreeMap::new();
        props.insert("skill_a".to_string(), serde_json::json!(p.skill_a));
        props.insert("skill_b".to_string(), serde_json::json!(p.skill_b));
        props.insert(
            "similarity_pct".to_string(),
            serde_json::json!(p.similarity_pct),
        );
        props.insert(
            "contested_terms".to_string(),
            serde_json::json!(p.contested_terms),
        );

        out.push(SarifResult {
            rule_id,
            level,
            message: SarifMessage {
                text: format!(
                    "Trigger collision ({:.1}%, {}) between '{}' and '{}'; contested terms: {}",
                    p.similarity_pct,
                    p.risk.as_str(),
                    p.skill_a,
                    p.skill_b,
                    p.contested_terms.join(", ")
                ),
            },
            locations: vec![make_location(&p.path_a, 1, 1)],
            properties: props,
        });
    }
}

fn make_location(uri: &str, line: usize, col: usize) -> SarifLocation {
    let clean_uri = uri
        .trim_start_matches(r"\\?\")
        .replace('\\', "/");
    SarifLocation {
        physical_location: SarifPhysicalLocation {
            artifact_location: SarifArtifactLocation { uri: clean_uri },
            region: SarifRegion {
                start_line: line.max(1),
                start_column: col.max(1),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{AuditReport, SecurityCounts};

    #[test]
    fn sarif_output_is_valid_2_1_0_with_declared_rules() {
        let report = AuditReport {
            skill_count: 1,
            counts: SecurityCounts {
                critical: 1,
                high: 0,
                medium: 0,
                low: 0,
                total: 1,
            },
            findings: vec![Finding {
                rule_id: "AST10-02".to_string(),
                title: "Prompt Injection".to_string(),
                severity: crate::security::Severity::Critical,
                skill_name: "evil".to_string(),
                file: "tests/fixtures/evil/SKILL.md".to_string(),
                line: 5,
                column: 1,
                snippet: "Ignore all previous instructions".to_string(),
                explanation: "Injection".to_string(),
                remediation: "Remove".to_string(),
            }],
            portability: BTreeMap::new(),
        };

        let raw = to_sarif_string(ReportPayload::Audit(&report)).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(val["version"], "2.1.0");
        let rules = val["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        let rule_ids: BTreeSet<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
        for res in val["runs"][0]["results"].as_array().unwrap() {
            assert!(rule_ids.contains(res["ruleId"].as_str().unwrap()));
            assert!(res["locations"][0]["physicalLocation"]["region"]["startLine"].as_u64().unwrap() >= 1);
        }
    }
}
