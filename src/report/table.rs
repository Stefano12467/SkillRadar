use std::io::{self, IsTerminal, StdoutLock, Write};

use unicode_width::UnicodeWidthStr;

use crate::budget::{BudgetReport, BudgetStatus};
use crate::collisions::{CollisionReport, CollisionRisk};
use crate::report::{ReportPayload, ScanReport};
use crate::security::{AuditReport, PortabilityStatus, Severity};
use crate::tester::TriggerTestReport;

#[derive(Clone, Copy)]
enum Color {
    Cyan,
    Green,
    Yellow,
    Red,
}

impl Color {
    fn ansi_bold(self) -> &'static str {
        match self {
            Self::Cyan => "\x1b[1;36m",
            Self::Green => "\x1b[1;32m",
            Self::Yellow => "\x1b[1;33m",
            Self::Red => "\x1b[1;31m",
        }
    }
}

struct TermWriter<'a> {
    out: StdoutLock<'a>,
    color: bool,
}

impl<'a> TermWriter<'a> {
    fn new(use_color: bool) -> Self {
        let out = io::stdout().lock();
        let color = use_color && out.is_terminal();
        Self { out, color }
    }

    fn write_bold(&mut self, text: &str) -> io::Result<()> {
        if self.color {
            write!(self.out, "\x1b[1m{text}\x1b[0m")
        } else {
            write!(self.out, "{text}")
        }
    }

    fn write_colored(&mut self, color: Color, text: &str) -> io::Result<()> {
        if self.color {
            write!(self.out, "{}{text}\x1b[0m", color.ansi_bold())
        } else {
            write!(self.out, "{text}")
        }
    }
}

pub fn render_table(payload: ReportPayload<'_>, use_color: bool) -> io::Result<()> {
    let mut w = TermWriter::new(use_color);
    match payload {
        ReportPayload::Scan(r) => render_scan(&mut w, r),
        ReportPayload::Budget(r) => render_budget(&mut w, r),
        ReportPayload::Collisions(r) => render_collisions(&mut w, r),
        ReportPayload::Audit(r) => render_audit(&mut w, r),
        ReportPayload::Test(r) => render_test(&mut w, r),
    }
}

fn render_scan(w: &mut TermWriter<'_>, r: &ScanReport) -> io::Result<()> {
    w.write_colored(Color::Cyan, "=== SkillRadar Scan Summary ===")?;
    writeln!(w.out)?;
    writeln!(
        w.out,
        "Discovered: {} skill(s) | Startup metadata: {} tok | Total tokens: {} tok | Collisions: {} | Security findings: {} (C:{} H:{} M:{} L:{})\n",
        r.scanned_skills,
        r.budget.total_metadata_tokens,
        r.budget.total_tokens,
        r.collisions.pairs.len(),
        r.audit.counts.total,
        r.audit.counts.critical,
        r.audit.counts.high,
        r.audit.counts.medium,
        r.audit.counts.low,
    )?;

    if r.skills.is_empty() {
        writeln!(w.out, "No SKILL.md files found.")?;
        return Ok(());
    }

    let headers = [
        "Skill",
        "Origin",
        "MetaTok",
        "BodyTok",
        "Health",
        "Portability (Cl/Cx/Gm/Ag/Cu)",
    ];
    let rows: Vec<Vec<String>> = r
        .skills
        .iter()
        .map(|s| {
            let port = format!(
                "{}/{}/{}/{}/{}",
                short_port(s.portability.claude),
                short_port(s.portability.codex),
                short_port(s.portability.gemini),
                short_port(s.portability.antigravity),
                short_port(s.portability.cursor),
            );
            vec![
                truncate_str(&s.name, 28),
                s.origin.clone(),
                s.metadata_tokens.to_string(),
                s.body_tokens.to_string(),
                s.health.clone(),
                port,
            ]
        })
        .collect();

    print_table(w, &headers, &rows)?;
    writeln!(w.out)?;
    render_agent_alerts_section(w, &r.budget)?;

    if !r.collisions.pairs.is_empty() {
        writeln!(w.out)?;
        w.write_bold("Trigger Collisions:")?;
        writeln!(w.out)?;
        for p in &r.collisions.pairs {
            writeln!(
                w.out,
                "  - [{}] {} <-> {}: {:.1}% ({})",
                p.risk.as_str(),
                p.skill_a,
                p.skill_b,
                p.similarity_pct,
                p.contested_terms.join(", ")
            )?;
        }
    }

    if !r.audit.findings.is_empty() {
        writeln!(w.out)?;
        w.write_bold("Top Security & Portability Findings:")?;
        writeln!(w.out)?;
        for f in r.audit.findings.iter().take(12) {
            write_severity_tag(w, f.severity)?;
            writeln!(
                w.out,
                " {} [{}] {}:{} — {}",
                f.rule_id, f.skill_name, f.file, f.line, f.title
            )?;
        }
        if r.audit.findings.len() > 12 {
            writeln!(
                w.out,
                "  ... and {} more finding(s). Run `skillradar audit` for full details.",
                r.audit.findings.len() - 12
            )?;
        }
    }

    Ok(())
}

fn render_budget(w: &mut TermWriter<'_>, r: &BudgetReport) -> io::Result<()> {
    w.write_colored(Color::Cyan, "=== SkillRadar Context Budget Report ===")?;
    writeln!(w.out)?;
    writeln!(
        w.out,
        "Skills: {} | Startup metadata (name+desc): {} tok | Frontmatter: {} tok | Body: {} tok | Combined: {} tok\n",
        r.skill_count,
        r.total_metadata_tokens,
        r.total_frontmatter_tokens,
        r.total_body_tokens,
        r.total_tokens,
    )?;

    if !r.skills.is_empty() {
        let headers = [
            "Skill",
            "NameTok",
            "DescTok",
            "MetaTok",
            "BodyTok",
            "Lines",
            "DescChars",
            "Status",
        ];
        let rows: Vec<Vec<String>> = r
            .skills
            .iter()
            .map(|s| {
                let status = if s.warnings.is_empty() { "OK" } else { "WARN" };
                vec![
                    truncate_str(&s.name, 28),
                    s.name_tokens.to_string(),
                    s.description_tokens.to_string(),
                    s.metadata_tokens.to_string(),
                    s.body_tokens.to_string(),
                    s.body_lines.to_string(),
                    s.description_chars.to_string(),
                    status.to_string(),
                ]
            })
            .collect();
        print_table(w, &headers, &rows)?;
    }

    writeln!(w.out)?;
    render_agent_alerts_section(w, r)?;

    let warned: Vec<_> = r.skills.iter().filter(|s| !s.warnings.is_empty()).collect();
    if !warned.is_empty() {
        writeln!(w.out)?;
        w.write_bold("Per-Skill Warnings:")?;
        writeln!(w.out)?;
        for s in warned {
            for warn in &s.warnings {
                w.write_colored(Color::Yellow, "  [WARN]")?;
                writeln!(w.out, " {}: {}", s.name, warn)?;
            }
        }
    }

    Ok(())
}

fn render_agent_alerts_section(w: &mut TermWriter<'_>, r: &BudgetReport) -> io::Result<()> {
    let header = match r.custom_max_startup_tokens {
        Some(limit) => format!(
            "Agent Startup Truncation Thresholds (custom limit: {limit} tok via --max-startup-tokens):"
        ),
        None => "Agent Startup Truncation Thresholds (recommended heuristic estimates; configurable via --max-startup-tokens):".to_string(),
    };
    w.write_bold(&header)?;
    writeln!(w.out)?;
    for a in &r.agent_alerts {
        match a.status {
            BudgetStatus::Ok => w.write_colored(Color::Green, "  [OK]  ")?,
            BudgetStatus::Warn => w.write_colored(Color::Yellow, "  [WARN]")?,
            BudgetStatus::Critical => w.write_colored(Color::Red, "  [CRIT]")?,
        }
        writeln!(w.out, " {:<7} {}", a.agent.as_str(), a.message)?;
        if !a.offending_skills.is_empty() {
            const MAX_INLINE: usize = 5;
            let summary = if a.offending_skills.len() > MAX_INLINE {
                format!(
                    "{}; ... (+{} more)",
                    a.offending_skills[..MAX_INLINE].join("; "),
                    a.offending_skills.len() - MAX_INLINE
                )
            } else {
                a.offending_skills.join("; ")
            };
            writeln!(w.out, "           Offending: {summary}")?;
        }
    }
    Ok(())
}

fn render_collisions(w: &mut TermWriter<'_>, r: &CollisionReport) -> io::Result<()> {
    w.write_colored(Color::Cyan, "=== SkillRadar Trigger Collision Analysis ===")?;
    writeln!(w.out)?;
    writeln!(
        w.out,
        "Analyzed {} skill(s) | Similarity threshold: {:.0}% | Colliding pairs: {}\n",
        r.skill_count,
        r.threshold * 100.0,
        r.pairs.len()
    )?;

    if r.pairs.is_empty() {
        w.write_colored(Color::Green, "[OK]")?;
        writeln!(w.out, " No overlapping trigger descriptions above threshold.")?;
        return Ok(());
    }

    let headers = ["Risk", "Similarity", "Skill A", "Skill B", "Contested Terms"];
    let rows: Vec<Vec<String>> = r
        .pairs
        .iter()
        .map(|p| {
            vec![
                p.risk.as_str().to_string(),
                format!("{:.1}%", p.similarity_pct),
                truncate_str(&p.skill_a, 24),
                truncate_str(&p.skill_b, 24),
                truncate_str(&p.contested_terms.join(", "), 48),
            ]
        })
        .collect();
    print_table(w, &headers, &rows)?;

    writeln!(w.out)?;
    for p in &r.pairs {
        let color = match p.risk {
            CollisionRisk::High => Color::Red,
            CollisionRisk::Medium => Color::Yellow,
            CollisionRisk::Low => Color::Cyan,
        };
        w.write_colored(color, &format!("[{}]", p.risk.as_str()))?;
        writeln!(
            w.out,
            " {} <-> {} ({:.1}%)",
            p.skill_a, p.skill_b, p.similarity_pct
        )?;
        writeln!(w.out, "       A: {}", p.path_a)?;
        writeln!(w.out, "       B: {}", p.path_b)?;
        writeln!(w.out, "       Terms: {}", p.contested_terms.join(", "))?;
    }

    Ok(())
}

fn render_audit(w: &mut TermWriter<'_>, r: &AuditReport) -> io::Result<()> {
    w.write_colored(Color::Cyan, "=== SkillRadar OWASP AST10 Security & Portability Audit ===")?;
    writeln!(w.out)?;
    writeln!(
        w.out,
        "Audited {} skill(s) | Total findings: {} (CRITICAL: {}, HIGH: {}, MEDIUM: {}, LOW: {})\n",
        r.skill_count,
        r.counts.total,
        r.counts.critical,
        r.counts.high,
        r.counts.medium,
        r.counts.low,
    )?;

    if r.findings.is_empty() {
        w.write_colored(Color::Green, "[PASS]")?;
        writeln!(w.out, " 0 security or portability findings detected.")?;
        return Ok(());
    }

    for f in &r.findings {
        write_severity_tag(w, f.severity)?;
        writeln!(
            w.out,
            " {} | {} | {}:{}:{}",
            f.rule_id, f.skill_name, f.file, f.line, f.column
        )?;
        writeln!(w.out, "         Title: {}", f.title)?;
        if !f.snippet.is_empty() {
            writeln!(w.out, "         Match: {}", f.snippet)?;
        }
        writeln!(w.out, "         Why:   {}", f.explanation)?;
        writeln!(w.out, "         Fix:   {}", f.remediation)?;
    }

    Ok(())
}

fn render_test(w: &mut TermWriter<'_>, r: &TriggerTestReport) -> io::Result<()> {
    w.write_colored(Color::Cyan, "=== SkillRadar Trigger Evaluation ===")?;
    writeln!(w.out)?;
    writeln!(
        w.out,
        "Target: {} | Suite: {} | Competing skills: {} | Min score: {:.2} | Passed: {}/{}\n",
        r.target_skill,
        r.triggers_path,
        r.competing_skills,
        r.min_score,
        r.passed_cases,
        r.total_cases
    )?;

    for c in &r.cases {
        if c.passed {
            w.write_colored(Color::Green, "[PASS]")?;
        } else {
            w.write_colored(Color::Red, "[FAIL]")?;
        }
        let kind = if c.expected_trigger {
            "should_trigger    "
        } else {
            "should_not_trigger"
        };
        writeln!(w.out, " [{kind}] \"{}\"", c.prompt)?;
        writeln!(
            w.out,
            "         Rank: #{} ({:.3}) | Winner: {} ({:.3}) | {}",
            c.target_rank, c.target_score, c.winner_skill, c.winner_score, c.reason
        )?;
        if !c.matched_terms.is_empty() {
            writeln!(w.out, "         Terms: {}", c.matched_terms.join(", "))?;
        }
    }

    Ok(())
}

fn short_port(status: PortabilityStatus) -> &'static str {
    status.symbol()
}

fn write_severity_tag(w: &mut TermWriter<'_>, sev: Severity) -> io::Result<()> {
    let (color, label) = match sev {
        Severity::Critical => (Color::Red, "[CRITICAL]"),
        Severity::High => (Color::Red, "[HIGH]    "),
        Severity::Medium => (Color::Yellow, "[MEDIUM]  "),
        Severity::Low => (Color::Cyan, "[LOW]     "),
    };
    w.write_colored(color, label)
}

fn print_table(w: &mut TermWriter<'_>, headers: &[&str], rows: &[Vec<String>]) -> io::Result<()> {
    let mut widths: Vec<usize> = headers.iter().map(|h| UnicodeWidthStr::width(*h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(UnicodeWidthStr::width(cell.as_str()));
            }
        }
    }

    for (i, h) in headers.iter().enumerate() {
        let pad = widths[i].saturating_sub(UnicodeWidthStr::width(*h));
        if i > 0 {
            write!(w.out, "  ")?;
        }
        write!(w.out, "{h}{}", " ".repeat(pad))?;
    }
    writeln!(w.out)?;

    for (i, width) in widths.iter().enumerate() {
        if i > 0 {
            write!(w.out, "  ")?;
        }
        write!(w.out, "{}", "-".repeat(*width))?;
    }
    writeln!(w.out)?;

    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            let pad = widths[i].saturating_sub(UnicodeWidthStr::width(cell.as_str()));
            if i > 0 {
                write!(w.out, "  ")?;
            }
            write!(w.out, "{cell}{}", " ".repeat(pad))?;
        }
        writeln!(w.out)?;
    }
    Ok(())
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = s.chars().take(keep).collect();
    format!("{prefix}...")
}
