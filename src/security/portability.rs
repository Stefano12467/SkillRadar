use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;

use crate::discovery::to_forward_slash_string;
use crate::parser::ParsedSkill;
use crate::security::{Finding, Severity, safe_snippet};

const CLAUDE_ONLY_KEYS: &[&str] = &[
    "context",
    "agent",
    "hooks",
    "user-invocable",
    "disable-model-invocation",
    "model",
];

const CURSOR_ONLY_KEYS: &[&str] = &["alwaysApply", "globs"];

static NAME_RE: OnceLock<Regex> = OnceLock::new();
static AGENT_PATH_RE: OnceLock<Regex> = OnceLock::new();

fn valid_name_regex() -> &'static Regex {
    NAME_RE.get_or_init(|| Regex::new(r"^[a-z0-9]+(-[a-z0-9]+)*$").unwrap())
}

fn hardcoded_agent_path_regex() -> &'static Regex {
    AGENT_PATH_RE.get_or_init(|| {
        Regex::new(r"(~/\.claude/settings\.json|~/\.codex/config\.toml|\.cursorrules|\.cursor/rules/|~/\.gemini/settings\.json)").unwrap()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortabilityStatus {
    Compatible,
    Warning,
    Incompatible,
}

impl PortabilityStatus {
    pub fn symbol(&self) -> &'static str {
        match self {
            Self::Compatible => "OK",
            Self::Warning => "WARN",
            Self::Incompatible => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PortabilityMatrix {
    pub claude: PortabilityStatus,
    pub codex: PortabilityStatus,
    pub gemini: PortabilityStatus,
    pub antigravity: PortabilityStatus,
    pub cursor: PortabilityStatus,
}

impl Default for PortabilityMatrix {
    fn default() -> Self {
        Self {
            claude: PortabilityStatus::Compatible,
            codex: PortabilityStatus::Compatible,
            gemini: PortabilityStatus::Compatible,
            antigravity: PortabilityStatus::Compatible,
            cursor: PortabilityStatus::Compatible,
        }
    }
}

pub fn analyze_portability(skill: &ParsedSkill) -> (Vec<Finding>, PortabilityMatrix) {
    let mut findings = Vec::new();
    let mut matrix = PortabilityMatrix::default();
    let skill_name = skill.display_name();
    let file_str = to_forward_slash_string(&skill.path);

    // AST10-09: Frontmatter schema hygiene
    if !skill.frontmatter.has_frontmatter || !skill.frontmatter.closed_properly {
        let msg = if !skill.frontmatter.has_frontmatter {
            "Missing YAML frontmatter delimited by '---' on line 1."
        } else {
            "YAML frontmatter is opened with '---' on line 1 but never closed."
        };
        findings.push(Finding {
            rule_id: "AST10-09".to_string(),
            title: "Missing or Unclosed SKILL.md YAML Frontmatter".to_string(),
            severity: Severity::Medium,
            skill_name: skill_name.to_string(),
            file: file_str.clone(),
            line: 1,
            column: 1,
            snippet: safe_snippet(skill.raw_content.lines().next().unwrap_or(""), 100),
            explanation: msg.to_string(),
            remediation: "Add valid YAML frontmatter delimited by `---` containing `name` and `description`.".to_string(),
        });
        matrix = PortabilityMatrix {
            claude: PortabilityStatus::Incompatible,
            codex: PortabilityStatus::Incompatible,
            gemini: PortabilityStatus::Incompatible,
            antigravity: PortabilityStatus::Incompatible,
            cursor: PortabilityStatus::Incompatible,
        };
    } else {
        for (dup_key, dup_line) in &skill.frontmatter.duplicate_keys {
            findings.push(Finding {
                rule_id: "AST10-09".to_string(),
                title: "Duplicate YAML Frontmatter Key".to_string(),
                severity: Severity::Medium,
                skill_name: skill_name.to_string(),
                file: file_str.clone(),
                line: *dup_line,
                column: 1,
                snippet: format!("{dup_key}: ..."),
                explanation: format!("Frontmatter defines '{dup_key}' more than once; YAML parsers across agents resolve duplicates inconsistently."),
                remediation: format!("Remove duplicate '{dup_key}' key so each frontmatter field appears once."),
            });
            downgrade_all(&mut matrix, PortabilityStatus::Warning);
        }

        match skill.frontmatter.name.as_deref().map(str::trim) {
            None | Some("") => {
                findings.push(Finding {
                    rule_id: "AST10-09".to_string(),
                    title: "Missing Required Frontmatter Field: name".to_string(),
                    severity: Severity::Medium,
                    skill_name: skill_name.to_string(),
                    file: file_str.clone(),
                    line: 1,
                    column: 1,
                    snippet: "---".to_string(),
                    explanation: "Agent Skills require a non-empty 'name' field in frontmatter for discovery and invocation.".to_string(),
                    remediation: "Add a kebab-case `name:` field matching the skill directory name.".to_string(),
                });
                downgrade_all(&mut matrix, PortabilityStatus::Incompatible);
            }
            Some(name) => {
                let line = skill.frontmatter.name_line.unwrap_or(2);
                if name.len() > 64 || !valid_name_regex().is_match(name) {
                    findings.push(Finding {
                        rule_id: "AST10-09".to_string(),
                        title: "Non-Standard Skill Name Format".to_string(),
                        severity: Severity::Low,
                        skill_name: skill_name.to_string(),
                        file: file_str.clone(),
                        line,
                        column: 1,
                        snippet: format!("name: {name}"),
                        explanation: "Skill name should be <= 64 chars and strictly lowercase kebab-case (`^[a-z0-9]+(-[a-z0-9]+)*$`).".to_string(),
                        remediation: "Rename the skill to lowercase alphanumeric kebab-case.".to_string(),
                    });
                    downgrade_all(&mut matrix, PortabilityStatus::Warning);
                }

                if let Some(dir_name) = skill.skill_dir.file_name().and_then(|s| s.to_str())
                    && dir_name != name
                    && dir_name != "."
                {
                    findings.push(Finding {
                        rule_id: "AST10-09".to_string(),
                        title: "Skill Name Does Not Match Directory Name".to_string(),
                        severity: Severity::Low,
                        skill_name: skill_name.to_string(),
                        file: file_str.clone(),
                        line,
                        column: 1,
                        snippet: format!("name: {name} (dir: {dir_name})"),
                        explanation: format!("Frontmatter name '{name}' differs from parent folder '{dir_name}'; Codex and Claude Code expect them to match."),
                        remediation: format!("Align folder name and frontmatter `name` (both '{name}' or both '{dir_name}')."),
                    });
                    downgrade_agent(&mut matrix.codex, PortabilityStatus::Warning);
                    downgrade_agent(&mut matrix.claude, PortabilityStatus::Warning);
                }
            }
        }

        match skill.frontmatter.description.as_deref().map(str::trim) {
            None | Some("") => {
                findings.push(Finding {
                    rule_id: "AST10-09".to_string(),
                    title: "Missing Required Frontmatter Field: description".to_string(),
                    severity: Severity::Medium,
                    skill_name: skill_name.to_string(),
                    file: file_str.clone(),
                    line: 1,
                    column: 1,
                    snippet: "---".to_string(),
                    explanation: "Agent runtimes rely on 'description' for progressive disclosure and trigger routing.".to_string(),
                    remediation: "Add a clear, concise `description:` explaining when to trigger this skill.".to_string(),
                });
                downgrade_all(&mut matrix, PortabilityStatus::Incompatible);
            }
            Some(desc) if desc.chars().count() > 1_024 => {
                let len = desc.chars().count();
                findings.push(Finding {
                    rule_id: "AST10-10".to_string(),
                    title: "Description Exceeds Universal 1,024-Character Limit".to_string(),
                    severity: Severity::Medium,
                    skill_name: skill_name.to_string(),
                    file: file_str.clone(),
                    line: skill.frontmatter.description_line.unwrap_or(2),
                    column: 1,
                    snippet: safe_snippet(desc, 100),
                    explanation: format!("Description has {len} characters (> 1024), causing truncation in Codex, Claude Code, and Gemini CLI."),
                    remediation: "Trim `description` under 1024 characters (ideally 150-400) and move usage details into the body or references/.".to_string(),
                });
                downgrade_all(&mut matrix, PortabilityStatus::Warning);
            }
            _ => {}
        }

        for parse_err in &skill.parse_issues {
            if skill.frontmatter.closed_properly {
                findings.push(Finding {
                    rule_id: "AST10-09".to_string(),
                    title: "YAML Frontmatter Parse Warning".to_string(),
                    severity: Severity::Medium,
                    skill_name: skill_name.to_string(),
                    file: file_str.clone(),
                    line: 2,
                    column: 1,
                    snippet: safe_snippet(parse_err, 110),
                    explanation: parse_err.clone(),
                    remediation: "Fix YAML syntax inside the frontmatter block.".to_string(),
                });
                downgrade_all(&mut matrix, PortabilityStatus::Warning);
            }
        }
    }

    // AST10-10: Agent-specific frontmatter keys
    let mut claude_keys = Vec::new();
    let mut cursor_keys = Vec::new();
    for (k, (line, _)) in &skill.frontmatter.raw_fields {
        if CLAUDE_ONLY_KEYS.contains(&k.as_str()) {
            claude_keys.push((k.clone(), *line));
        } else if CURSOR_ONLY_KEYS.contains(&k.as_str()) {
            cursor_keys.push((k.clone(), *line));
        }
    }

    if !claude_keys.is_empty() {
        let names: Vec<&str> = claude_keys.iter().map(|(k, _)| k.as_str()).collect();
        let line = claude_keys[0].1;
        findings.push(Finding {
            rule_id: "AST10-10".to_string(),
            title: "Claude-Specific Frontmatter Extensions Reduce Portability".to_string(),
            severity: Severity::Low,
            skill_name: skill_name.to_string(),
            file: file_str.clone(),
            line,
            column: 1,
            snippet: format!("Claude-only keys: {}", names.join(", ")),
            explanation: format!(
                "Frontmatter uses Claude Code-specific keys ({}) which are ignored or unsupported by Codex, Gemini CLI, Antigravity, and Cursor.",
                names.join(", ")
            ),
            remediation: "Keep core metadata in `name` and `description`, or document runtime fallbacks in the skill body.".to_string(),
        });
        downgrade_agent(&mut matrix.codex, PortabilityStatus::Warning);
        downgrade_agent(&mut matrix.gemini, PortabilityStatus::Warning);
        downgrade_agent(&mut matrix.antigravity, PortabilityStatus::Warning);
        downgrade_agent(&mut matrix.cursor, PortabilityStatus::Warning);
    }

    if !cursor_keys.is_empty() {
        let names: Vec<&str> = cursor_keys.iter().map(|(k, _)| k.as_str()).collect();
        let line = cursor_keys[0].1;
        findings.push(Finding {
            rule_id: "AST10-10".to_string(),
            title: "Cursor-Specific Frontmatter Extensions Reduce Portability".to_string(),
            severity: Severity::Low,
            skill_name: skill_name.to_string(),
            file: file_str.clone(),
            line,
            column: 1,
            snippet: format!("Cursor-only keys: {}", names.join(", ")),
            explanation: format!(
                "Frontmatter uses Cursor-specific keys ({}) not honored by Claude Code, Codex, Gemini CLI, or Antigravity.",
                names.join(", ")
            ),
            remediation: "Remove Cursor-only rule keys from portable Agent Skills (`SKILL.md`).".to_string(),
        });
        downgrade_agent(&mut matrix.claude, PortabilityStatus::Warning);
        downgrade_agent(&mut matrix.codex, PortabilityStatus::Warning);
        downgrade_agent(&mut matrix.gemini, PortabilityStatus::Warning);
        downgrade_agent(&mut matrix.antigravity, PortabilityStatus::Warning);
    }

    // Validate Codex agents/openai.yaml if present
    if let (Some(yaml_path), Some(yaml_res)) = (&skill.files.openai_yaml, &skill.openai_yaml) {
        let yaml_str = to_forward_slash_string(yaml_path);
        match yaml_res {
            Err(err) => {
                findings.push(Finding {
                    rule_id: "AST10-10".to_string(),
                    title: "Invalid Codex agents/openai.yaml Metadata".to_string(),
                    severity: Severity::Medium,
                    skill_name: skill_name.to_string(),
                    file: yaml_str,
                    line: 1,
                    column: 1,
                    snippet: safe_snippet(err, 110),
                    explanation: format!("Failed to parse agents/openai.yaml: {err}"),
                    remediation: "Fix YAML syntax in `agents/openai.yaml` with valid `interface.display_name` and `interface.short_description`.".to_string(),
                });
                downgrade_agent(&mut matrix.codex, PortabilityStatus::Incompatible);
            }
            Ok(map) => {
                if let Some((_, val)) = map.get("interface") {
                    let interface_ok = val.as_map().is_some_and(|iface| {
                        iface.contains_key("display_name")
                            && iface.contains_key("short_description")
                    });
                    if !interface_ok {
                        findings.push(Finding {
                            rule_id: "AST10-10".to_string(),
                            title: "Incomplete Codex agents/openai.yaml Interface".to_string(),
                            severity: Severity::Low,
                            skill_name: skill_name.to_string(),
                            file: yaml_str,
                            line: 1,
                            column: 1,
                            snippet: "interface: ...".to_string(),
                            explanation: "Codex `agents/openai.yaml` defines `interface:` without both `display_name` and `short_description`.".to_string(),
                            remediation: "Add `display_name` and `short_description` under `interface:` in `agents/openai.yaml`.".to_string(),
                        });
                        downgrade_agent(&mut matrix.codex, PortabilityStatus::Warning);
                    }
                } else if !map.contains_key("policy") && !map.contains_key("dependencies") {
                    findings.push(Finding {
                        rule_id: "AST10-10".to_string(),
                        title: "Unrecognized Codex agents/openai.yaml Structure".to_string(),
                        severity: Severity::Low,
                        skill_name: skill_name.to_string(),
                        file: yaml_str,
                        line: 1,
                        column: 1,
                        snippet: "agents/openai.yaml".to_string(),
                        explanation: "Codex `agents/openai.yaml` contains none of `interface`, `policy`, or `dependencies`.".to_string(),
                        remediation: "Add standard Codex sections (`interface`, `policy`, or `dependencies`) to `agents/openai.yaml`.".to_string(),
                    });
                    downgrade_agent(&mut matrix.codex, PortabilityStatus::Warning);
                }
            }
        }
    }

    // Check hardcoded single-agent config paths in body
    let body_norm = skill.body.replace("\r\n", "\n");
    for (idx, line) in body_norm.split('\n').enumerate() {
        if let Some(m) = hardcoded_agent_path_regex().find(line) {
            findings.push(Finding {
                rule_id: "AST10-10".to_string(),
                title: "Hardcoded Single-Agent Configuration Path".to_string(),
                severity: Severity::Low,
                skill_name: skill_name.to_string(),
                file: file_str.clone(),
                line: skill.body_start_line + idx,
                column: line[..m.start()].chars().count() + 1,
                snippet: safe_snippet(line, 110),
                explanation: format!(
                    "References agent-specific config path '{}', which may not exist on other Agent Skills runtimes.",
                    m.as_str()
                ),
                remediation: "Make runtime-specific paths optional or cover equivalents across Claude, Codex, Gemini, Antigravity, and Cursor.".to_string(),
            });
        }
    }

    (findings, matrix)
}

fn downgrade_agent(slot: &mut PortabilityStatus, target: PortabilityStatus) {
    match (*slot, target) {
        (PortabilityStatus::Compatible, _) => *slot = target,
        (PortabilityStatus::Warning, PortabilityStatus::Incompatible) => *slot = target,
        _ => {}
    }
}

fn downgrade_all(matrix: &mut PortabilityMatrix, target: PortabilityStatus) {
    downgrade_agent(&mut matrix.claude, target);
    downgrade_agent(&mut matrix.codex, target);
    downgrade_agent(&mut matrix.gemini, target);
    downgrade_agent(&mut matrix.antigravity, target);
    downgrade_agent(&mut matrix.cursor, target);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{AgentOrigin, DiscoveredSkill, DiscoverySource, SkillFiles};
    use crate::parser::frontmatter::{parse_skill_from_str, parse_yaml_mapping};
    use std::path::PathBuf;

    fn make_skill_with_openai(name: &str, openai_content: &str) -> ParsedSkill {
        let disc = DiscoveredSkill {
            files: SkillFiles {
                skill_md: PathBuf::from(format!("skills/{name}/SKILL.md")),
                skill_dir: PathBuf::from(format!("skills/{name}")),
                scripts: vec![],
                references: vec![],
                openai_yaml: Some(PathBuf::from(format!("skills/{name}/agents/openai.yaml"))),
                triggers_toml: None,
                extra_text_files: vec![],
            },
            source: DiscoverySource::ExplicitPath,
            agent_origin: AgentOrigin::Codex,
        };
        let raw = format!(
            "---\nname: {name}\ndescription: Valid portable skill description.\n---\nBody.\n"
        );
        let parsed_yaml = parse_yaml_mapping(openai_content, 1).map(|p| p.map);
        parse_skill_from_str(&disc, raw, Some(parsed_yaml))
    }

    #[test]
    fn accepts_policy_only_openai_yaml_and_flags_incomplete_interface() {
        let policy_only = make_skill_with_openai(
            "create-statusline",
            "policy:\n  allow_implicit_invocation: false\n",
        );
        let (findings, matrix) = analyze_portability(&policy_only);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
        assert_eq!(matrix.codex, PortabilityStatus::Compatible);

        let incomplete_iface = make_skill_with_openai(
            "partial-iface",
            "interface:\n  display_name: \"Partial\"\n",
        );
        let (iface_findings, iface_matrix) = analyze_portability(&incomplete_iface);
        assert_eq!(iface_findings.len(), 1);
        assert_eq!(iface_findings[0].rule_id, "AST10-10");
        assert_eq!(iface_matrix.codex, PortabilityStatus::Warning);
    }
}
