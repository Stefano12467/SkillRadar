use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use thiserror::Error;

const MAX_WALK_DEPTH: usize = 12;
const MAX_EXTRA_TEXT_BYTES: u64 = 1024 * 1024;

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
];

const PROJECT_SKILL_DIRS: &[(&str, AgentOrigin)] = &[
    (".claude/skills", AgentOrigin::Claude),
    (".agents/skills", AgentOrigin::AgentsStandard),
    (".agent/skills", AgentOrigin::AgentsStandard),
    (".codex/skills", AgentOrigin::Codex),
    (".gemini/skills", AgentOrigin::Gemini),
    (".cursor/skills", AgentOrigin::Cursor),
    ("skills", AgentOrigin::Custom),
];

const GLOBAL_SKILL_DIRS: &[(&str, AgentOrigin)] = &[
    (".claude/skills", AgentOrigin::Claude),
    (".agents/skills", AgentOrigin::AgentsStandard),
    (".codex/skills", AgentOrigin::Codex),
    (".gemini/skills", AgentOrigin::Gemini),
    (".cursor/skills", AgentOrigin::Cursor),
];

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("path does not exist: {0}")]
    PathNotFound(String),
    #[error("failed to read directory {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryOptions {
    pub include_global: bool,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            include_global: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    ExplicitPath,
    Project,
    UserGlobal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentOrigin {
    Claude,
    AgentsStandard,
    Codex,
    Gemini,
    Cursor,
    Custom,
}

impl AgentOrigin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::AgentsStandard => "agents",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::Cursor => "cursor",
            Self::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillFiles {
    pub skill_md: PathBuf,
    pub skill_dir: PathBuf,
    pub scripts: Vec<PathBuf>,
    pub references: Vec<PathBuf>,
    pub openai_yaml: Option<PathBuf>,
    pub triggers_toml: Option<PathBuf>,
    pub extra_text_files: Vec<PathBuf>,
}

impl SkillFiles {
    /// Returns all scannable text files belonging to this skill in deterministic order.
    pub fn all_scannable_files(&self) -> Vec<PathBuf> {
        let mut all = Vec::new();
        all.push(self.skill_md.clone());
        all.extend(self.scripts.iter().cloned());
        all.extend(self.references.iter().cloned());
        if let Some(p) = &self.openai_yaml {
            all.push(p.clone());
        }
        all.extend(self.extra_text_files.iter().cloned());
        all
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredSkill {
    pub files: SkillFiles,
    pub source: DiscoverySource,
    pub agent_origin: AgentOrigin,
}

/// Strip Windows verbatim path prefix (`\\?\`) for clean display and consistent deduplication.
pub fn normalize_display_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{stripped}"))
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

/// Format path with forward slashes for portable reporting and SARIF URIs,
/// making paths inside the current working directory repo-relative and paths
/// inside `$HOME` shortened to `~/...`.
pub fn to_forward_slash_string(path: &Path) -> String {
    let cwd = std::env::current_dir().ok();
    let home = home_dir();
    relativize_path_with_bases(path, cwd.as_deref(), home.as_deref())
}

pub fn relativize_path_with_bases(
    path: &Path,
    cwd: Option<&Path>,
    home: Option<&Path>,
) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let norm_path = normalize_forward(&resolved);

    if let Some(base) = cwd {
        let base_res = fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
        let norm_base = normalize_forward(&base_res);
        if let Some(rel) = strip_base_prefix(&norm_path, &norm_base) {
            return if rel.is_empty() {
                ".".to_string()
            } else {
                rel.to_string()
            };
        }
    }

    if let Some(base) = home {
        let base_res = fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
        let norm_base = normalize_forward(&base_res);
        if let Some(rel) = strip_base_prefix(&norm_path, &norm_base) {
            return if rel.is_empty() {
                "~".to_string()
            } else {
                format!("~/{rel}")
            };
        }
    }

    norm_path
}

fn normalize_forward(path: &Path) -> String {
    normalize_display_path(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn strip_base_prefix<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    let base_clean = base.trim_end_matches('/');
    if base_clean.is_empty() {
        return None;
    }
    let matches_exact = if cfg!(windows) {
        path.eq_ignore_ascii_case(base_clean)
    } else {
        path == base_clean
    };
    if matches_exact {
        return Some("");
    }
    let prefix_len = base_clean.len();
    if path.len() > prefix_len && path.as_bytes()[prefix_len] == b'/' {
        let head = &path[..prefix_len];
        let matches_head = if cfg!(windows) {
            head.eq_ignore_ascii_case(base_clean)
        } else {
            head == base_clean
        };
        if matches_head {
            return Some(&path[prefix_len + 1..]);
        }
    }
    None
}

pub fn discover_skills(
    path: Option<&Path>,
    opts: &DiscoveryOptions,
) -> Result<Vec<DiscoveredSkill>, DiscoveryError> {
    let mut results = Vec::new();
    let mut seen_canonical: HashSet<PathBuf> = HashSet::new();

    match path {
        Some(target) => {
            if !target.exists() {
                return Err(DiscoveryError::PathNotFound(
                    normalize_display_path(target).display().to_string(),
                ));
            }
            if target.is_file() {
                let skill_dir = target
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                let origin = infer_origin_from_path(target);
                register_skill(
                    target,
                    &skill_dir,
                    DiscoverySource::ExplicitPath,
                    origin,
                    &mut seen_canonical,
                    &mut results,
                )?;
            } else {
                let mut skill_mds = Vec::new();
                let mut visited_dirs = HashSet::new();
                walk_for_skill_md(target, 0, &mut visited_dirs, &mut skill_mds)?;
                for skill_md in skill_mds {
                    let skill_dir = skill_md
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| target.to_path_buf());
                    let origin = infer_origin_from_path(&skill_md);
                    register_skill(
                        &skill_md,
                        &skill_dir,
                        DiscoverySource::ExplicitPath,
                        origin,
                        &mut seen_canonical,
                        &mut results,
                    )?;
                }
            }
        }
        None => {
            let cwd = std::env::current_dir().map_err(|e| DiscoveryError::Io {
                path: ".".to_string(),
                source: e,
            })?;
            discover_in_base_dirs(&cwd, PROJECT_SKILL_DIRS, DiscoverySource::Project, &mut seen_canonical, &mut results)?;

            if opts.include_global
                && let Some(home) = home_dir()
            {
                discover_in_base_dirs(
                    &home,
                    GLOBAL_SKILL_DIRS,
                    DiscoverySource::UserGlobal,
                    &mut seen_canonical,
                    &mut results,
                )?;
            }
        }
    }

    results.sort_by(|a, b| a.files.skill_md.cmp(&b.files.skill_md));
    Ok(results)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

fn discover_in_base_dirs(
    base: &Path,
    rel_dirs: &[(&str, AgentOrigin)],
    source: DiscoverySource,
    seen_canonical: &mut HashSet<PathBuf>,
    results: &mut Vec<DiscoveredSkill>,
) -> Result<(), DiscoveryError> {
    for (rel, origin) in rel_dirs {
        let dir = base.join(rel);
        if dir.is_dir() {
            let mut skill_mds = Vec::new();
            let mut visited_dirs = HashSet::new();
            walk_for_skill_md(&dir, 0, &mut visited_dirs, &mut skill_mds)?;
            for skill_md in skill_mds {
                let skill_dir = skill_md
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| dir.clone());
                register_skill(
                    &skill_md,
                    &skill_dir,
                    source,
                    *origin,
                    seen_canonical,
                    results,
                )?;
            }
        }
    }
    Ok(())
}

fn register_skill(
    skill_md: &Path,
    skill_dir: &Path,
    source: DiscoverySource,
    agent_origin: AgentOrigin,
    seen_canonical: &mut HashSet<PathBuf>,
    results: &mut Vec<DiscoveredSkill>,
) -> Result<(), DiscoveryError> {
    let canonical = fs::canonicalize(skill_md).unwrap_or_else(|_| skill_md.to_path_buf());
    let normalized = normalize_display_path(&canonical);
    if !seen_canonical.insert(normalized.clone()) {
        return Ok(());
    }

    let norm_dir = normalize_display_path(
        &fs::canonicalize(skill_dir).unwrap_or_else(|_| skill_dir.to_path_buf()),
    );
    let files = collect_skill_files(&normalized, &norm_dir)?;
    results.push(DiscoveredSkill {
        files,
        source,
        agent_origin,
    });
    Ok(())
}

fn walk_for_skill_md(
    dir: &Path,
    depth: usize,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<(), DiscoveryError> {
    if depth > MAX_WALK_DEPTH {
        return Ok(());
    }
    let canonical = match fs::canonicalize(dir) {
        Ok(p) => normalize_display_path(&p),
        Err(_) => dir.to_path_buf(),
    };
    if !visited_dirs.insert(canonical) {
        return Ok(());
    }

    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(err) => {
            return Err(DiscoveryError::Io {
                path: normalize_display_path(dir).display().to_string(),
                source: err,
            });
        }
    };

    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };

        if file_type.is_dir() {
            if !SKIP_DIRS.contains(&name.as_ref()) {
                subdirs.push(path);
            }
        } else if file_type.is_symlink() {
            if path.is_dir() && !SKIP_DIRS.contains(&name.as_ref()) {
                subdirs.push(path);
            } else if path.is_file() && name.eq_ignore_ascii_case("SKILL.md") {
                out.push(path);
            }
        } else if name.eq_ignore_ascii_case("SKILL.md") {
            out.push(path);
        }
    }

    subdirs.sort();
    for subdir in subdirs {
        walk_for_skill_md(&subdir, depth + 1, visited_dirs, out)?;
    }

    Ok(())
}

fn collect_skill_files(skill_md: &Path, skill_dir: &Path) -> Result<SkillFiles, DiscoveryError> {
    let mut scripts = Vec::new();
    let mut references = Vec::new();
    let mut extra_text_files = Vec::new();
    let mut openai_yaml = None;
    let mut triggers_toml = None;

    let scripts_dir = skill_dir.join("scripts");
    if scripts_dir.is_dir() {
        collect_files_recursive(&scripts_dir, 0, &mut HashSet::new(), &mut scripts)?;
    }

    let refs_dir = skill_dir.join("references");
    if refs_dir.is_dir() {
        collect_files_recursive(&refs_dir, 0, &mut HashSet::new(), &mut references)?;
    }

    let candidate_openai = skill_dir.join("agents").join("openai.yaml");
    if candidate_openai.is_file() {
        openai_yaml = Some(candidate_openai);
    }

    let candidate_triggers = skill_dir.join("triggers.toml");
    if candidate_triggers.is_file() {
        triggers_toml = Some(candidate_triggers);
    }

    // Collect other small text files directly or under non-standard subdirs (excluding scripts/, references/, agents/openai.yaml, triggers.toml, SKILL.md)
    let mut all_dir_files = Vec::new();
    collect_files_recursive(skill_dir, 0, &mut HashSet::new(), &mut all_dir_files)?;

    let known: HashSet<PathBuf> = std::iter::once(skill_md.to_path_buf())
        .chain(scripts.iter().cloned())
        .chain(references.iter().cloned())
        .chain(openai_yaml.iter().cloned())
        .chain(triggers_toml.iter().cloned())
        .collect();

    for file in all_dir_files {
        if known.contains(&file) {
            continue;
        }
        if is_likely_text_file(&file)
            && let Ok(meta) = fs::metadata(&file)
            && meta.len() <= MAX_EXTRA_TEXT_BYTES
        {
            extra_text_files.push(file);
        }
    }

    scripts.sort();
    references.sort();
    extra_text_files.sort();

    Ok(SkillFiles {
        skill_md: skill_md.to_path_buf(),
        skill_dir: skill_dir.to_path_buf(),
        scripts,
        references,
        openai_yaml,
        triggers_toml,
        extra_text_files,
    })
}

fn collect_files_recursive(
    dir: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<(), DiscoveryError> {
    if depth > MAX_WALK_DEPTH {
        return Ok(());
    }
    let canonical = fs::canonicalize(dir)
        .map(|p| normalize_display_path(&p))
        .unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(canonical) {
        return Ok(());
    }

    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(err) => {
            return Err(DiscoveryError::Io {
                path: normalize_display_path(dir).display().to_string(),
                source: err,
            });
        }
    };

    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if !SKIP_DIRS.contains(&name) {
                collect_files_recursive(&path, depth + 1, visited, out)?;
            }
        } else if path.is_file() {
            out.push(normalize_display_path(&path));
        }
    }

    Ok(())
}

fn is_likely_text_file(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "md" | "txt"
            | "yaml"
            | "yml"
            | "json"
            | "toml"
            | "sh"
            | "bash"
            | "zsh"
            | "ps1"
            | "psm1"
            | "bat"
            | "cmd"
            | "py"
            | "js"
            | "ts"
            | "mjs"
            | "cjs"
            | "rb"
            | "pl"
            | "rs"
    )
}

fn infer_origin_from_path(path: &Path) -> AgentOrigin {
    let lower = to_forward_slash_string(path).to_ascii_lowercase();
    if lower.contains("/.claude/") {
        AgentOrigin::Claude
    } else if lower.contains("/.codex/") {
        AgentOrigin::Codex
    } else if lower.contains("/.gemini/") {
        AgentOrigin::Gemini
    } else if lower.contains("/.cursor/") {
        AgentOrigin::Cursor
    } else if lower.contains("/.agents/") || lower.contains("/.agent/") {
        AgentOrigin::AgentsStandard
    } else {
        AgentOrigin::Custom
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("skillradar_disc_{label}_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn discovers_skills_and_companion_files() {
        let root = make_temp_dir("basic");
        let skill_dir = root.join(".claude").join("skills").join("alpha-skill");
        fs::create_dir_all(skill_dir.join("scripts")).unwrap();
        fs::create_dir_all(skill_dir.join("references")).unwrap();
        fs::create_dir_all(skill_dir.join("agents")).unwrap();

        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: alpha-skill\ndescription: Test skill\n---\nBody\n",
        )
        .unwrap();
        fs::write(skill_dir.join("scripts").join("run.sh"), "echo ok\n").unwrap();
        fs::write(skill_dir.join("references").join("guide.md"), "# Guide\n").unwrap();
        fs::write(
            skill_dir.join("agents").join("openai.yaml"),
            "interface:\n  display_name: Alpha\n",
        )
        .unwrap();
        fs::write(
            skill_dir.join("triggers.toml"),
            "should_trigger = [\"run alpha\"]\n",
        )
        .unwrap();

        let found = discover_skills(
            Some(&root),
            &DiscoveryOptions {
                include_global: false,
            },
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].agent_origin, AgentOrigin::Claude);
        assert_eq!(found[0].files.scripts.len(), 1);
        assert_eq!(found[0].files.references.len(), 1);
        assert!(found[0].files.openai_yaml.is_some());
        assert!(found[0].files.triggers_toml.is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn skips_heavy_ignored_directories() {
        let root = make_temp_dir("skip");
        let nm = root.join("node_modules").join("pkg");
        fs::create_dir_all(&nm).unwrap();
        fs::write(nm.join("SKILL.md"), "---\nname: ignored\n---\n").unwrap();

        let valid = root.join("my-skill");
        fs::create_dir_all(&valid).unwrap();
        fs::write(valid.join("SKILL.md"), "---\nname: valid\ndescription: ok\n---\n").unwrap();

        let found = discover_skills(
            Some(&root),
            &DiscoveryOptions {
                include_global: false,
            },
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].files.skill_md.ends_with("my-skill\\SKILL.md") || found[0].files.skill_md.ends_with("my-skill/SKILL.md"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn errors_on_missing_path() {
        let missing = PathBuf::from("C:\\nonexistent_skillradar_path_12345");
        let err = discover_skills(Some(&missing), &DiscoveryOptions::default()).unwrap_err();
        assert!(matches!(err, DiscoveryError::PathNotFound(_)));
    }

    #[test]
    fn relativizes_cwd_and_home_paths_with_forward_slashes() {
        let cwd = Path::new(r"C:\Work\skillradar");
        let home = Path::new(r"C:\Profiles\alice");

        let in_repo = Path::new(r"\\?\C:\Work\skillradar\tests\fixtures\healthy-skill\SKILL.md");
        assert_eq!(
            relativize_path_with_bases(in_repo, Some(cwd), Some(home)),
            "tests/fixtures/healthy-skill/SKILL.md"
        );

        let in_home = Path::new(r"C:\Profiles\alice\.claude\skills\demo\SKILL.md");
        assert_eq!(
            relativize_path_with_bases(in_home, Some(cwd), Some(home)),
            "~/.claude/skills/demo/SKILL.md"
        );

        let external = Path::new(r"D:\Shared\skills\tool\SKILL.md");
        assert_eq!(
            relativize_path_with_bases(external, Some(cwd), Some(home)),
            "D:/Shared/skills/tool/SKILL.md"
        );
    }
}
