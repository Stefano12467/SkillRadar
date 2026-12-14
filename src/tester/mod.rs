use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use thiserror::Error;

use crate::collisions::TriggerIndex;
use crate::discovery::{DiscoveryOptions, discover_skills, to_forward_slash_string};
use crate::parser::{ParsedSkill, parse_skill, parse_triggers_toml};

const DEFAULT_MIN_SCORE: f64 = 0.12;

#[derive(Debug, Error)]
pub enum TesterError {
    #[error("path does not exist: {0}")]
    PathNotFound(String),
    #[error("no triggers.toml found at {0}")]
    TriggersNotFound(String),
    #[error("failed to read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse triggers.toml ({path}): {message}")]
    InvalidToml { path: String, message: String },
    #[error("target SKILL.md not found for {0}")]
    TargetSkillNotFound(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct TriggerCaseResult {
    pub prompt: String,
    pub expected_trigger: bool,
    pub passed: bool,
    pub target_skill: String,
    pub target_score: f64,
    pub target_rank: usize,
    pub winner_skill: String,
    pub winner_score: f64,
    pub matched_terms: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TriggerTestReport {
    pub target_skill: String,
    pub triggers_path: String,
    pub competing_skills: usize,
    pub min_score: f64,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub failed_cases: usize,
    pub cases: Vec<TriggerCaseResult>,
}

pub fn run_trigger_tests(
    target: &Path,
    skills_dir: Option<&Path>,
    min_score_override: Option<f64>,
) -> Result<TriggerTestReport, TesterError> {
    if !target.exists() {
        return Err(TesterError::PathNotFound(target.display().to_string()));
    }

    let (skill_dir, triggers_path, target_skill_md) = resolve_target_paths(target)?;
    let toml_raw = fs::read_to_string(&triggers_path).map_err(|e| TesterError::Io {
        path: triggers_path.display().to_string(),
        source: e,
    })?;
    let suite = parse_triggers_toml(&toml_raw).map_err(|message| TesterError::InvalidToml {
        path: triggers_path.display().to_string(),
        message,
    })?;

    let target_discovered = discover_skills(
        Some(&target_skill_md),
        &DiscoveryOptions {
            include_global: false,
        },
    )
    .map_err(|e| TesterError::TargetSkillNotFound(e.to_string()))?;
    let target_parsed = target_discovered
        .first()
        .map(parse_skill)
        .transpose()
        .map_err(|e| TesterError::Io {
            path: target_skill_md.display().to_string(),
            source: e,
        })?
        .ok_or_else(|| TesterError::TargetSkillNotFound(target_skill_md.display().to_string()))?;

    let target_name = suite
        .skill
        .clone()
        .unwrap_or_else(|| target_parsed.display_name().to_string());

    let pool_root: Option<PathBuf> = skills_dir
        .map(Path::to_path_buf)
        .or_else(|| skill_dir.parent().map(Path::to_path_buf));

    let mut pool: Vec<ParsedSkill> = Vec::new();
    if let Some(root) = pool_root
        && root.exists()
        && let Ok(discovered) = discover_skills(
            Some(&root),
            &DiscoveryOptions {
                include_global: false,
            },
        )
    {
        for d in discovered {
            if let Ok(parsed) = parse_skill(&d) {
                pool.push(parsed);
            }
        }
    }

    if !pool.iter().any(|s| s.path == target_parsed.path) {
        pool.push(target_parsed);
    }

    let index = TriggerIndex::build(&pool);
    let min_score = min_score_override
        .or(suite.min_score)
        .unwrap_or(DEFAULT_MIN_SCORE);

    let mut cases = Vec::new();
    for prompt in &suite.should_trigger {
        cases.push(evaluate_case(&index, &target_name, prompt, true, min_score));
    }
    for prompt in &suite.should_not_trigger {
        cases.push(evaluate_case(&index, &target_name, prompt, false, min_score));
    }

    let total_cases = cases.len();
    let passed_cases = cases.iter().filter(|c| c.passed).count();
    let failed_cases = total_cases - passed_cases;

    Ok(TriggerTestReport {
        target_skill: target_name,
        triggers_path: to_forward_slash_string(&triggers_path),
        competing_skills: pool.len(),
        min_score,
        total_cases,
        passed_cases,
        failed_cases,
        cases,
    })
}

fn evaluate_case(
    index: &TriggerIndex,
    target_name: &str,
    prompt: &str,
    expected_trigger: bool,
    min_score: f64,
) -> TriggerCaseResult {
    let ranked = index.score_prompt(prompt);
    let winner = ranked.first();
    let second = ranked.get(1);
    let target_pos = ranked
        .iter()
        .position(|m| m.skill_name.eq_ignore_ascii_case(target_name));

    let (target_rank, target_score, matched_terms) = match target_pos {
        Some(idx) => (
            idx + 1,
            ranked[idx].score,
            ranked[idx].matched_terms.clone(),
        ),
        None => (ranked.len() + 1, 0.0, Vec::new()),
    };

    let (winner_skill, winner_score) = match winner {
        Some(w) => (w.skill_name.clone(), w.score),
        None => (String::from("<none>"), 0.0),
    };

    let strictly_ahead = match second {
        Some(s) => target_score > s.score,
        None => true,
    };

    let would_trigger = target_rank == 1 && strictly_ahead && target_score >= min_score;
    let passed = if expected_trigger {
        would_trigger
    } else {
        !would_trigger
    };

    let reason = if passed {
        if expected_trigger {
            format!("Ranked #1 with score {target_score:.3} (>= {min_score:.2})")
        } else if target_rank != 1 {
            format!("Correctly did not win (ranked #{target_rank}; winner '{winner_skill}' at {winner_score:.3})")
        } else {
            format!("Correctly suppressed below min_score ({target_score:.3} < {min_score:.2})")
        }
    } else if expected_trigger {
        if target_rank != 1 {
            format!("Lost to '{winner_skill}' ({winner_score:.3} vs {target_score:.3})")
        } else if !strictly_ahead {
            format!("Tied at #1 ({target_score:.3}) with another skill")
        } else {
            format!("Score {target_score:.3} below min_score {min_score:.2}")
        }
    } else {
        format!("False-positive trigger at #1 with score {target_score:.3}")
    };

    TriggerCaseResult {
        prompt: prompt.to_string(),
        expected_trigger,
        passed,
        target_skill: target_name.to_string(),
        target_score,
        target_rank,
        winner_skill,
        winner_score,
        matched_terms,
        reason,
    }
}

fn resolve_target_paths(target: &Path) -> Result<(PathBuf, PathBuf, PathBuf), TesterError> {
    if target.is_file() {
        let name = target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let dir = target
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        if name.eq_ignore_ascii_case("triggers.toml") {
            let skill_md = dir.join("SKILL.md");
            if !skill_md.is_file() {
                return Err(TesterError::TargetSkillNotFound(skill_md.display().to_string()));
            }
            return Ok((dir, target.to_path_buf(), skill_md));
        }
        let triggers = dir.join("triggers.toml");
        if !triggers.is_file() {
            return Err(TesterError::TriggersNotFound(triggers.display().to_string()));
        }
        return Ok((dir, triggers, target.to_path_buf()));
    }

    let triggers = target.join("triggers.toml");
    if !triggers.is_file() {
        return Err(TesterError::TriggersNotFound(triggers.display().to_string()));
    }
    let skill_md = target.join("SKILL.md");
    if !skill_md.is_file() {
        return Err(TesterError::TargetSkillNotFound(skill_md.display().to_string()));
    }
    Ok((target.to_path_buf(), triggers, skill_md))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn evaluates_should_trigger_and_should_not_trigger_cases() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("skillradar_test_{nanos}"));
        let a_dir = root.join("rust-changelog-helper");
        let b_dir = root.join("kube-deploy-helper");
        fs::create_dir_all(&a_dir).unwrap();
        fs::create_dir_all(&b_dir).unwrap();

        fs::write(
            a_dir.join("SKILL.md"),
            "---\nname: rust-changelog-helper\ndescription: Generate Rust release changelogs and semver notes from git commit history.\n---\nBody\n",
        )
        .unwrap();
        fs::write(
            b_dir.join("SKILL.md"),
            "---\nname: kube-deploy-helper\ndescription: Deploy Kubernetes manifests and Helm charts to production clusters.\n---\nBody\n",
        )
        .unwrap();
        fs::write(
            a_dir.join("triggers.toml"),
            r#"
should_trigger = [
  "Create a Rust release changelog from recent git commits",
  "Summarize semver release notes for my Rust crate",
]
should_not_trigger = [
  "Deploy Helm charts to Kubernetes production",
  "Bake chocolate chip cookies",
]
"#,
        )
        .unwrap();

        let report = run_trigger_tests(&a_dir, Some(&root), None).unwrap();
        assert_eq!(report.total_cases, 4);
        assert_eq!(report.passed_cases, 4, "cases: {:?}", report.cases);
        assert_eq!(report.failed_cases, 0);

        let _ = fs::remove_dir_all(&root);
    }
}
