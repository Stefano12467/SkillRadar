use serde::Serialize;

use crate::discovery::to_forward_slash_string;
use crate::parser::ParsedSkill;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    Claude,
    Codex,
    Gemini,
    Cursor,
}

impl AgentKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::Cursor => "cursor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetStatus {
    Ok,
    Warn,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillBudget {
    pub name: String,
    pub path: String,
    pub name_tokens: usize,
    pub description_tokens: usize,
    pub metadata_tokens: usize,
    pub frontmatter_tokens: usize,
    pub body_tokens: usize,
    pub total_tokens: usize,
    pub description_chars: usize,
    pub body_lines: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentBudgetAlert {
    pub agent: AgentKind,
    pub status: BudgetStatus,
    pub startup_tokens: usize,
    pub warn_limit: usize,
    pub critical_limit: usize,
    pub utilization_pct: f64,
    pub offending_skills: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BudgetOptions {
    pub max_startup_tokens: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BudgetReport {
    pub skill_count: usize,
    pub total_metadata_tokens: usize,
    pub total_frontmatter_tokens: usize,
    pub total_body_tokens: usize,
    pub total_tokens: usize,
    pub custom_max_startup_tokens: Option<usize>,
    pub threshold_note: String,
    pub skills: Vec<SkillBudget>,
    pub agent_alerts: Vec<AgentBudgetAlert>,
}

struct AgentThresholds {
    agent: AgentKind,
    startup_warn: usize,
    startup_critical: usize,
    desc_tokens_warn: usize,
    desc_tokens_critical: usize,
    desc_chars_critical: usize,
}

const AGENT_THRESHOLDS: &[AgentThresholds] = &[
    AgentThresholds {
        agent: AgentKind::Claude,
        startup_warn: 2_500,
        startup_critical: 3_800,
        desc_tokens_warn: 150,
        desc_tokens_critical: 256,
        desc_chars_critical: 1_024,
    },
    AgentThresholds {
        agent: AgentKind::Codex,
        startup_warn: 2_000,
        startup_critical: 3_000,
        desc_tokens_warn: 150,
        desc_tokens_critical: 256,
        desc_chars_critical: 1_024,
    },
    AgentThresholds {
        agent: AgentKind::Gemini,
        startup_warn: 2_500,
        startup_critical: 4_000,
        desc_tokens_warn: 160,
        desc_tokens_critical: 256,
        desc_chars_critical: 1_024,
    },
    AgentThresholds {
        agent: AgentKind::Cursor,
        startup_warn: 1_500,
        startup_critical: 2_500,
        desc_tokens_warn: 120,
        desc_tokens_critical: 200,
        desc_chars_critical: 800,
    },
];

/// Deterministic offline BPE-calibrated token estimator for English/code/Markdown.
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }

    let mut tokens = 0usize;
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == ' ' || ch == '\t' || ch == '\r' {
            continue;
        }
        if ch == '\n' {
            let mut nl_count = 1usize;
            while chars.peek().is_some_and(|c| *c == '\n' || *c == '\r' || *c == ' ') {
                let next = chars.next().expect("peeked");
                if next == '\n' {
                    nl_count += 1;
                }
            }
            if nl_count >= 2 {
                tokens += 1;
            }
            continue;
        }

        if is_cjk(ch) {
            tokens += 1;
            continue;
        }

        if ch.is_ascii_alphabetic() {
            let mut len = 1usize;
            while chars.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
                chars.next();
                len += 1;
            }
            tokens += if len <= 8 {
                1
            } else if len <= 14 {
                2
            } else {
                len.div_ceil(5)
            };
            continue;
        }

        if ch.is_alphabetic() {
            let mut len = 1usize;
            while chars.peek().is_some_and(|c| c.is_alphabetic() && !is_cjk(*c)) {
                chars.next();
                len += 1;
            }
            tokens += len.div_ceil(3);
            continue;
        }

        if ch.is_ascii_digit() {
            let mut len = 1usize;
            while chars.peek().is_some_and(|c| c.is_ascii_digit()) {
                chars.next();
                len += 1;
            }
            tokens += len.div_ceil(3);
            continue;
        }

        // Collapse runs of identical punctuation (e.g., "---", "===", "###") into 1 token.
        while chars.peek().is_some_and(|c| *c == ch) {
            chars.next();
        }
        tokens += 1;
    }

    tokens
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch as u32,
        0x4E00..=0x9FFF
            | 0x3400..=0x4DBF
            | 0x3040..=0x309F
            | 0x30A0..=0x30FF
            | 0xAC00..=0xD7AF
    )
}

pub fn analyze_budget(skills: &[ParsedSkill]) -> BudgetReport {
    analyze_budget_with_options(skills, BudgetOptions::default())
}

pub fn analyze_budget_with_options(skills: &[ParsedSkill], opts: BudgetOptions) -> BudgetReport {
    let mut skill_budgets = Vec::with_capacity(skills.len());
    let mut total_metadata_tokens = 0usize;
    let mut total_frontmatter_tokens = 0usize;
    let mut total_body_tokens = 0usize;

    for skill in skills {
        let name = skill.display_name().to_string();
        let desc = skill.description_text();
        let name_tokens = estimate_tokens(&name);
        let description_tokens = estimate_tokens(desc);
        let metadata_tokens = name_tokens + description_tokens;
        let frontmatter_tokens = estimate_tokens(&skill.frontmatter_raw);
        let body_tokens = estimate_tokens(&skill.body);
        let total_tokens = frontmatter_tokens.max(metadata_tokens) + body_tokens;
        let description_chars = desc.chars().count();
        let body_lines = if skill.body.is_empty() {
            0
        } else {
            skill.body.lines().count()
        };

        let mut warnings = Vec::new();
        if description_tokens > 256 || description_chars > 1_024 {
            warnings.push(format!(
                "Description exceeds universal safe limit ({description_tokens} tok / {description_chars} chars > 256 tok / 1024 chars); Claude/Codex/Gemini may truncate"
            ));
        } else if description_tokens > 150 {
            warnings.push(format!(
                "Heavy description ({description_tokens} tok); consider tightening under 150 tokens"
            ));
        }

        if body_lines > 500 {
            warnings.push(format!(
                "Body has {body_lines} lines (>500); move details into references/"
            ));
        }
        if body_tokens > 4_000 {
            warnings.push(format!(
                "Body uses {body_tokens} tokens (>4000); progressive loading cost is high"
            ));
        }

        total_metadata_tokens += metadata_tokens;
        total_frontmatter_tokens += frontmatter_tokens;
        total_body_tokens += body_tokens;

        skill_budgets.push(SkillBudget {
            name,
            path: to_forward_slash_string(&skill.path),
            name_tokens,
            description_tokens,
            metadata_tokens,
            frontmatter_tokens,
            body_tokens,
            total_tokens,
            description_chars,
            body_lines,
            warnings,
        });
    }

    skill_budgets.sort_by(|a, b| {
        b.metadata_tokens
            .cmp(&a.metadata_tokens)
            .then_with(|| b.body_tokens.cmp(&a.body_tokens))
            .then_with(|| a.name.cmp(&b.name))
    });

    let agent_alerts = AGENT_THRESHOLDS
        .iter()
        .map(|cfg| evaluate_agent_budget(cfg, total_metadata_tokens, &skill_budgets, opts))
        .collect();

    let threshold_note = match opts.max_startup_tokens {
        Some(limit) => format!(
            "Using custom startup metadata threshold of {limit} tokens via --max-startup-tokens."
        ),
        None => "Default per-agent limits are recommended heuristic estimates (not official vendor quotas); override with --max-startup-tokens <N>.".to_string(),
    };

    BudgetReport {
        skill_count: skill_budgets.len(),
        total_metadata_tokens,
        total_frontmatter_tokens,
        total_body_tokens,
        total_tokens: total_frontmatter_tokens + total_body_tokens,
        custom_max_startup_tokens: opts.max_startup_tokens,
        threshold_note,
        skills: skill_budgets,
        agent_alerts,
    }
}

fn evaluate_agent_budget(
    cfg: &AgentThresholds,
    startup_tokens: usize,
    skills: &[SkillBudget],
    opts: BudgetOptions,
) -> AgentBudgetAlert {
    let mut offending = Vec::new();
    let mut has_per_skill_critical = false;
    let mut has_per_skill_warn = false;

    for s in skills {
        if s.description_tokens > cfg.desc_tokens_critical
            || s.description_chars > cfg.desc_chars_critical
        {
            has_per_skill_critical = true;
            offending.push(format!(
                "{} (desc {} tok / {} chars)",
                s.name, s.description_tokens, s.description_chars
            ));
        } else if s.description_tokens > cfg.desc_tokens_warn {
            has_per_skill_warn = true;
            offending.push(format!(
                "{} (desc {} tok / {} chars)",
                s.name, s.description_tokens, s.description_chars
            ));
        }
    }

    let (startup_warn, startup_critical, mode_label) = match opts.max_startup_tokens {
        Some(limit) => {
            let warn = ((limit as f64 * 0.75).round() as usize).max(1).min(limit);
            (warn, limit, "custom --max-startup-tokens")
        }
        None => (cfg.startup_warn, cfg.startup_critical, "heuristic estimate"),
    };

    let status = if startup_tokens >= startup_critical || has_per_skill_critical {
        BudgetStatus::Critical
    } else if startup_tokens >= startup_warn || has_per_skill_warn {
        BudgetStatus::Warn
    } else {
        BudgetStatus::Ok
    };

    let utilization_pct = ((startup_tokens as f64 / startup_critical as f64) * 100.0 * 10.0)
        .round()
        / 10.0;

    let message = match status {
        BudgetStatus::Ok => format!(
            "Startup metadata {} / {} tok ({:.1}%) — within {} budget ({mode_label})",
            startup_tokens,
            startup_critical,
            utilization_pct,
            cfg.agent.as_str()
        ),
        BudgetStatus::Warn => format!(
            "Startup metadata {} / {} tok ({:.1}%) — approaching {} threshold ({} tok warn; {mode_label})",
            startup_tokens,
            startup_critical,
            utilization_pct,
            cfg.agent.as_str(),
            startup_warn
        ),
        BudgetStatus::Critical => format!(
            "Truncation risk for {}: startup {} / {} tok ({:.1}%) or oversized skill description ({mode_label})",
            cfg.agent.as_str(),
            startup_tokens,
            startup_critical,
            utilization_pct
        ),
    };

    AgentBudgetAlert {
        agent: cfg.agent,
        status,
        startup_tokens,
        warn_limit: startup_warn,
        critical_limit: startup_critical,
        utilization_pct,
        offending_skills: offending,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{AgentOrigin, DiscoveredSkill, DiscoverySource, SkillFiles};
    use crate::parser::frontmatter::parse_skill_from_str;
    use std::path::PathBuf;

    fn make_skill(name: &str, desc: &str, body_lines: usize) -> ParsedSkill {
        let body = (0..body_lines)
            .map(|i| format!("Line {i}: actionable workflow step with concrete command."))
            .collect::<Vec<_>>()
            .join("\n");
        let raw = format!("---\nname: {name}\ndescription: \"{desc}\"\n---\n{body}\n");
        let disc = DiscoveredSkill {
            files: SkillFiles {
                skill_md: PathBuf::from(format!("skills/{name}/SKILL.md")),
                skill_dir: PathBuf::from(format!("skills/{name}")),
                scripts: vec![],
                references: vec![],
                openai_yaml: None,
                triggers_toml: None,
                extra_text_files: vec![],
            },
            source: DiscoverySource::ExplicitPath,
            agent_origin: AgentOrigin::Custom,
        };
        parse_skill_from_str(&disc, raw, None)
    }

    #[test]
    fn estimator_produces_consistent_non_zero_counts() {
        assert_eq!(estimate_tokens(""), 0);
        let sample = "Analyze skill context budgets, detect TF-IDF trigger collisions, and audit OWASP AST10 security issues.";
        let t = estimate_tokens(sample);
        assert!((15..=32).contains(&t), "unexpected token count: {t}");
    }

    #[test]
    fn flags_obese_frontmatter_and_orders_heaviest_first() {
        let small = make_skill("small-skill", "Compact helper for formatting Rust files.", 20);
        let huge_desc = "Manage enterprise cloud deployments, Kubernetes clusters, Terraform state, Docker builds, database migrations, incident response, security auditing, cost optimization, observability dashboards, CI pipelines, release notes, and compliance checks ".repeat(9);
        let obese = make_skill("obese-skill", &huge_desc, 550);

        let report = analyze_budget(&[small, obese]);
        assert_eq!(report.skills[0].name, "obese-skill");
        assert!(!report.skills[0].warnings.is_empty());
        assert!(report
            .agent_alerts
            .iter()
            .all(|a| a.status == BudgetStatus::Critical));
    }

    #[test]
    fn large_body_with_compact_metadata_does_not_trigger_startup_alert() {
        let large_body = make_skill("deep-guide", "Compact trigger description.", 550);
        let report = analyze_budget(&[large_body]);
        assert!(
            !report.skills[0].warnings.is_empty(),
            "per-skill body warning should still be recorded"
        );
        assert!(
            report.agent_alerts.iter().all(|a| a.status == BudgetStatus::Ok),
            "startup agent alerts must stay Ok when metadata is small: {:?}",
            report.agent_alerts
        );
    }

    #[test]
    fn custom_max_startup_tokens_overrides_heuristic_limits() {
        let s1 = make_skill(
            "alpha-helper",
            "Generates structured release notes and changelogs from git commit messages.",
            10,
        );
        let s2 = make_skill(
            "beta-helper",
            "Formats SQL migrations and checks PostgreSQL schema diffs locally.",
            10,
        );
        let strict_rep = analyze_budget_with_options(
            &[s1.clone(), s2.clone()],
            BudgetOptions {
                max_startup_tokens: Some(15),
            },
        );
        assert!(
            strict_rep
                .agent_alerts
                .iter()
                .all(|a| a.status == BudgetStatus::Critical && a.critical_limit == 15)
        );

        let relaxed_rep = analyze_budget_with_options(
            &[s1, s2],
            BudgetOptions {
                max_startup_tokens: Some(500),
            },
        );
        assert!(
            relaxed_rep
                .agent_alerts
                .iter()
                .all(|a| a.status == BudgetStatus::Ok && a.critical_limit == 500)
        );
    }
}
