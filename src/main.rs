use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use skillradar::budget::{BudgetOptions, analyze_budget_with_options};
use skillradar::collisions::{DEFAULT_COLLISION_THRESHOLD, analyze_collisions};
use skillradar::discovery::{DiscoveryOptions, discover_skills, to_forward_slash_string};
use skillradar::parser::{ParsedSkill, parse_skill};
use skillradar::report::{OutputFormat, ReportPayload, ScanReport, ScanSkillSummary, render_report};
use skillradar::security::{Severity, audit_skills};
use skillradar::tester::run_trigger_tests;

#[derive(Debug, Parser)]
#[command(
    name = "skillradar",
    version,
    about = "Offline context budget analyzer, trigger collision detector, and OWASP AST10 security auditor for Agent Skills (SKILL.md)."
)]
struct Cli {
    /// Output format across all subcommands
    #[arg(long, value_enum, global = true, default_value_t = OutputFormat::Table)]
    format: OutputFormat,

    /// Disable ANSI colors in table output
    #[arg(long, global = true)]
    no_color: bool,

    /// Skip scanning user-global directories (~/.claude, ~/.codex, ~/.gemini, ~/.cursor, ~/.agents)
    #[arg(long, global = true)]
    no_global: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SeverityArg {
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Auto-discover skills and display health, startup token budget, portability, and security summary
    Scan {
        /// Optional path to a skill file, skill directory, or workspace folder
        path: Option<PathBuf>,
        /// Override heuristic startup metadata token limit across all agents
        #[arg(long)]
        max_startup_tokens: Option<usize>,
    },
    /// Break down frontmatter and body tokens per skill and alert on agent truncation limits
    Budget {
        /// Optional path to scan
        path: Option<PathBuf>,
        /// Override heuristic startup metadata token limit across all agents
        #[arg(long)]
        max_startup_tokens: Option<usize>,
    },
    /// Detect overlapping skill descriptions using TF-IDF + n-gram similarity
    Collisions {
        /// Optional path to scan
        path: Option<PathBuf>,
        /// Minimum similarity threshold (0.0 - 1.0)
        #[arg(long, default_value_t = DEFAULT_COLLISION_THRESHOLD)]
        threshold: f64,
    },
    /// Run OWASP Agentic Skills Top 10 (AST10) static security and portability rules
    Audit {
        /// Optional path to scan
        path: Option<PathBuf>,
        /// Exit with non-zero code (2) when HIGH or CRITICAL findings exist
        #[arg(long)]
        strict: bool,
        /// Minimum severity to include in output
        #[arg(long, value_enum, default_value_t = SeverityArg::Low)]
        min_severity: SeverityArg,
    },
    /// Evaluate a local triggers.toml test suite against discovered skills without API calls
    Test {
        /// Path to skill directory, SKILL.md, or triggers.toml
        skill_path: PathBuf,
        /// Optional root folder of competing skills
        #[arg(long)]
        skills_dir: Option<PathBuf>,
        /// Override minimum trigger score threshold
        #[arg(long)]
        min_score: Option<f64>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let use_color = !cli.no_color && std::env::var_os("NO_COLOR").is_none();
    let opts = DiscoveryOptions {
        include_global: !cli.no_global,
    };

    match run(cli.command, cli.format, use_color, &opts) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("skillradar error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(
    command: Commands,
    format: OutputFormat,
    use_color: bool,
    opts: &DiscoveryOptions,
) -> anyhow::Result<ExitCode> {
    match command {
        Commands::Scan {
            path,
            max_startup_tokens,
        } => {
            validate_max_startup_tokens(max_startup_tokens)?;
            let skills = load_skills(path.as_deref(), opts)?;
            let budget = analyze_budget_with_options(
                &skills,
                BudgetOptions { max_startup_tokens },
            );
            let collisions = analyze_collisions(&skills, DEFAULT_COLLISION_THRESHOLD);
            let audit = audit_skills(&skills, Severity::Low);

            let mut summaries = Vec::with_capacity(skills.len());
            for skill in &skills {
                let name = skill.display_name().to_string();
                let b = budget
                    .skills
                    .iter()
                    .find(|sb| sb.path == to_forward_slash_string(&skill.path));
                let metadata_tokens = b.map(|x| x.metadata_tokens).unwrap_or(0);
                let body_tokens = b.map(|x| x.body_tokens).unwrap_or(0);

                let file_prefix = format!("{}/", to_forward_slash_string(&skill.skill_dir).trim_end_matches('/'));
                let skill_md_str = to_forward_slash_string(&skill.path);
                let skill_findings: Vec<_> = audit
                    .findings
                    .iter()
                    .filter(|f| {
                        f.skill_name == name && (f.file == skill_md_str || f.file.starts_with(&file_prefix))
                    })
                    .collect();

                let c = skill_findings
                    .iter()
                    .filter(|f| f.severity == Severity::Critical)
                    .count();
                let h = skill_findings
                    .iter()
                    .filter(|f| f.severity == Severity::High)
                    .count();
                let m = skill_findings
                    .iter()
                    .filter(|f| f.severity == Severity::Medium)
                    .count();
                let l = skill_findings
                    .iter()
                    .filter(|f| f.severity == Severity::Low)
                    .count();

                let health = if c > 0 || h > 0 {
                    "FAIL".to_string()
                } else if m > 0 || b.is_some_and(|x| !x.warnings.is_empty()) {
                    "WARN".to_string()
                } else {
                    "PASS".to_string()
                };

                let portability = audit
                    .portability
                    .get(&name)
                    .cloned()
                    .unwrap_or_default();

                summaries.push(ScanSkillSummary {
                    name,
                    path: to_forward_slash_string(&skill.path),
                    origin: skill.agent_origin.as_str().to_string(),
                    source: format!("{:?}", skill.source),
                    metadata_tokens,
                    body_tokens,
                    findings_critical: c,
                    findings_high: h,
                    findings_medium: m,
                    findings_low: l,
                    portability,
                    health,
                });
            }

            let report = ScanReport {
                scanned_skills: skills.len(),
                skills: summaries,
                budget,
                collisions,
                audit,
            };
            render_report(ReportPayload::Scan(&report), format, use_color)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Budget {
            path,
            max_startup_tokens,
        } => {
            validate_max_startup_tokens(max_startup_tokens)?;
            let skills = load_skills(path.as_deref(), opts)?;
            let report = analyze_budget_with_options(
                &skills,
                BudgetOptions { max_startup_tokens },
            );
            render_report(ReportPayload::Budget(&report), format, use_color)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Collisions { path, threshold } => {
            if !(0.0..=1.0).contains(&threshold) {
                anyhow::bail!("--threshold must be between 0.0 and 1.0 (got {threshold})");
            }
            let skills = load_skills(path.as_deref(), opts)?;
            let report = analyze_collisions(&skills, threshold);
            render_report(ReportPayload::Collisions(&report), format, use_color)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Audit {
            path,
            strict,
            min_severity,
        } => {
            let skills = load_skills(path.as_deref(), opts)?;
            let report = audit_skills(&skills, min_severity.into());
            let has_strict_failure = report
                .findings
                .iter()
                .any(|f| f.severity.is_strict_failure());
            render_report(ReportPayload::Audit(&report), format, use_color)?;
            if strict && has_strict_failure {
                Ok(ExitCode::from(2))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Test {
            skill_path,
            skills_dir,
            min_score,
        } => {
            let report = run_trigger_tests(&skill_path, skills_dir.as_deref(), min_score)?;
            let failed = report.failed_cases > 0;
            render_report(ReportPayload::Test(&report), format, use_color)?;
            if failed {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}

fn validate_max_startup_tokens(val: Option<usize>) -> anyhow::Result<()> {
    if val == Some(0) {
        anyhow::bail!("--max-startup-tokens must be greater than 0");
    }
    Ok(())
}

fn load_skills(path: Option<&std::path::Path>, opts: &DiscoveryOptions) -> anyhow::Result<Vec<ParsedSkill>> {
    let discovered = discover_skills(path, opts)?;
    let mut parsed = Vec::with_capacity(discovered.len());
    for d in &discovered {
        parsed.push(parse_skill(d)?);
    }
    Ok(parsed)
}
