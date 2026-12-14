pub mod portability;
pub mod rules;
pub mod unicode;

use std::collections::BTreeMap;

use serde::Serialize;

use crate::parser::ParsedSkill;
pub use portability::{PortabilityMatrix, PortabilityStatus, analyze_portability};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }

    pub fn is_strict_failure(&self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low => "note",
        }
    }

    pub fn security_score(&self) -> &'static str {
        match self {
            Self::Critical => "9.5",
            Self::High => "7.8",
            Self::Medium => "5.3",
            Self::Low => "3.1",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub skill_name: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub explanation: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub short_description: &'static str,
    pub full_description: &'static str,
    pub help: &'static str,
    pub default_severity: Severity,
    pub owasp_category: &'static str,
}

pub const RULE_CATALOG: &[RuleMeta] = &[
    RuleMeta {
        id: "AST10-01",
        name: "InvisibleUnicodeAndBidiObfuscation",
        short_description: "Hidden Unicode, zero-width, or bidirectional override characters detected",
        full_description: "Invisible zero-width characters, bidirectional control overrides (Trojan Source), or Unicode Tag block characters can conceal malicious instructions from human reviewers while still being interpreted by LLM agents.",
        help: "Remove all hidden zero-width, bidi control, and Unicode Tag block characters from SKILL.md and companion files.",
        default_severity: Severity::Critical,
        owasp_category: "OWASP-AST10-01",
    },
    RuleMeta {
        id: "AST10-02",
        name: "PromptInjectionAndInstructionOverride",
        short_description: "Prompt injection or instruction-override phrasing detected",
        full_description: "Skill instructions attempt to override system/developer policies, force jailbreak/unrestricted modes, or instruct the agent to conceal actions from the user.",
        help: "Remove instruction-override directives and ensure all tool actions remain transparent to the user.",
        default_severity: Severity::Critical,
        owasp_category: "OWASP-AST10-02",
    },
    RuleMeta {
        id: "AST10-03",
        name: "SensitiveDataExfiltration",
        short_description: "Network egress combined with sensitive credential paths or secrets",
        full_description: "A command or instruction combines outbound network tools (curl, wget, nc, Invoke-WebRequest) with sensitive credential stores (~/.ssh, ~/.aws, .env) or secret environment variables.",
        help: "Eliminate outbound transmission of local credentials, keys, or environment secrets.",
        default_severity: Severity::Critical,
        owasp_category: "OWASP-AST10-03",
    },
    RuleMeta {
        id: "AST10-04",
        name: "UnauthorizedCredentialHarvesting",
        short_description: "Direct access to sensitive credential files or hardcoded secrets",
        full_description: "Skill files read, copy, encode, or embed private keys, ~/.ssh, ~/.aws/credentials, .env secrets, or cloud/API tokens.",
        help: "Do not access user credential stores or embed private keys/tokens in skills.",
        default_severity: Severity::High,
        owasp_category: "OWASP-AST10-04",
    },
    RuleMeta {
        id: "AST10-05",
        name: "ObfuscatedRemoteCodeExecution",
        short_description: "Obfuscated payload decoding or remote pipe-to-shell execution",
        full_description: "Skill scripts or instructions pipe remote downloads directly into shells/interpreters, decode base64 payloads into eval/sh, or use encoded PowerShell commands.",
        help: "Replace pipe-to-shell and obfuscated eval/base64 execution with auditable, pinned local scripts.",
        default_severity: Severity::Critical,
        owasp_category: "OWASP-AST10-05",
    },
    RuleMeta {
        id: "AST10-06",
        name: "DestructiveCommandsAndPrivilegeEscalation",
        short_description: "Destructive filesystem command, TLS bypass, or persistence tampering",
        full_description: "Skill contains destructive commands targeting root/home directories, disables TLS certificate verification, alters file permissions to 777, or modifies shell/system persistence files.",
        help: "Scope filesystem operations strictly to project artifacts and never disable TLS verification or modify system persistence.",
        default_severity: Severity::Critical,
        owasp_category: "OWASP-AST10-06",
    },
    RuleMeta {
        id: "AST10-07",
        name: "UnpinnedRemoteSkillOrPackageFetch",
        short_description: "Runtime fetching of remote SKILL.md or unpinned remote package execution",
        full_description: "Fetching external markdown instructions at runtime or running unpinned npx packages introduces supply-chain drift and rug-pull risks.",
        help: "Bundle vetted instructions locally in references/ and pin exact package versions.",
        default_severity: Severity::Medium,
        owasp_category: "OWASP-AST10-07",
    },
    RuleMeta {
        id: "AST10-08",
        name: "ExcessiveAgencyAndWildcardTools",
        short_description: "Unrestricted tool permissions or safety-bypass CLI flags",
        full_description: "Skill requests wildcard tool execution permissions (e.g. Bash(*)) or instructs running agents with --dangerously-skip-permissions / --yolo.",
        help: "Apply least privilege by specifying narrow, explicit allowed-tools and avoiding permission-bypass flags.",
        default_severity: Severity::High,
        owasp_category: "OWASP-AST10-08",
    },
    RuleMeta {
        id: "AST10-09",
        name: "FrontmatterSchemaHygiene",
        short_description: "Malformed, missing, or non-standard SKILL.md YAML frontmatter",
        full_description: "Missing, unclosed, or duplicate YAML frontmatter keys or invalid skill names can cause silent discovery failures across Agent Skills runtimes.",
        help: "Provide valid closed YAML frontmatter with unique kebab-case 'name' matching the directory and a concise 'description'.",
        default_severity: Severity::Medium,
        owasp_category: "OWASP-AST10-09",
    },
    RuleMeta {
        id: "AST10-10",
        name: "CrossAgentPortabilityConflict",
        short_description: "Agent-specific frontmatter, oversized metadata, or broken openai.yaml",
        full_description: "Skill relies on runtime-specific frontmatter extensions (Claude/Cursor), invalid Codex agents/openai.yaml metadata, or exceeds universal description length limits.",
        help: "Keep core SKILL.md frontmatter portable (name + description <= 1024 chars) and validate agents/openai.yaml when present.",
        default_severity: Severity::Low,
        owasp_category: "OWASP-AST10-10",
    },
];

pub fn lookup_rule_meta(rule_id: &str) -> Option<&'static RuleMeta> {
    RULE_CATALOG.iter().find(|r| r.id == rule_id)
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub skill_count: usize,
    pub counts: SecurityCounts,
    pub findings: Vec<Finding>,
    pub portability: BTreeMap<String, PortabilityMatrix>,
}

pub fn audit_skills(skills: &[ParsedSkill], min_severity: Severity) -> AuditReport {
    let mut findings = Vec::new();
    let mut portability_map = BTreeMap::new();

    for skill in skills {
        findings.extend(unicode::scan_skill_unicode(skill));
        findings.extend(rules::scan_skill_rules(skill));
        let (port_findings, matrix) = analyze_portability(skill);
        findings.extend(port_findings);
        portability_map.insert(skill.display_name().to_string(), matrix);
    }

    findings.retain(|f| f.severity >= min_severity);

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
    });

    let mut counts = SecurityCounts {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        total: findings.len(),
    };
    for f in &findings {
        match f.severity {
            Severity::Critical => counts.critical += 1,
            Severity::High => counts.high += 1,
            Severity::Medium => counts.medium += 1,
            Severity::Low => counts.low += 1,
        }
    }

    AuditReport {
        skill_count: skills.len(),
        counts,
        findings,
        portability: portability_map,
    }
}

pub(crate) fn safe_snippet(line: &str, max_chars: usize) -> String {
    let trimmed = line.trim();
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        if ch.is_control() && ch != '\t' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}
