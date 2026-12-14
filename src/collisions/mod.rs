use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::discovery::to_forward_slash_string;
use crate::parser::ParsedSkill;

pub const DEFAULT_COLLISION_THRESHOLD: f64 = 0.30;

const STOPWORDS: &[&str] = &[
    // English
    "a", "an", "and", "are", "as", "at", "be", "been", "by", "can", "do", "does", "for", "from",
    "get", "has", "have", "help", "helps", "how", "if", "in", "into", "is", "it", "its", "may",
    "more", "most", "need", "needs", "not", "of", "on", "or", "our", "out", "run", "runs", "should",
    "skill", "skills", "such", "than", "that", "the", "their", "them", "then", "there", "these",
    "they", "this", "to", "tool", "tools", "use", "used", "using", "user", "users", "via", "was",
    "were", "what", "when", "where", "which", "who", "will", "with", "would", "you", "your",
    // Spanish
    "al", "como", "con", "cuando", "de", "del", "el", "ella", "en", "entre", "es", "esta", "este",
    "esto", "la", "las", "lo", "los", "mas", "para", "pero", "por", "que", "se", "sin", "sobre",
    "su", "sus", "un", "una", "uno", "unos", "usuario", "usuarios", "y",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CollisionRisk {
    High,
    Medium,
    Low,
}

impl CollisionRisk {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CollisionPair {
    pub skill_a: String,
    pub skill_b: String,
    pub path_a: String,
    pub path_b: String,
    pub similarity: f64,
    pub similarity_pct: f64,
    pub risk: CollisionRisk,
    pub contested_terms: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CollisionReport {
    pub skill_count: usize,
    pub threshold: f64,
    pub pairs: Vec<CollisionPair>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PromptMatch {
    pub skill_name: String,
    pub path: String,
    pub score: f64,
    pub matched_terms: Vec<String>,
}

#[derive(Debug, Clone)]
struct SkillDoc {
    name: String,
    path: String,
    name_stems: HashSet<String>,
    word_vec: HashMap<String, f64>,
    char_vec: HashMap<String, f64>,
    surface_forms: HashMap<String, String>,
}

/// Shared TF-IDF + word n-gram + char 4-gram index used by both `collisions` and `test`.
pub struct TriggerIndex {
    docs: Vec<SkillDoc>,
    word_idf: HashMap<String, f64>,
    char_idf: HashMap<String, f64>,
}

impl TriggerIndex {
    pub fn build(skills: &[ParsedSkill]) -> Self {
        let n = skills.len().max(1) as f64;
        let mut raw_word_tfs: Vec<HashMap<String, f64>> = Vec::with_capacity(skills.len());
        let mut raw_char_tfs: Vec<HashMap<String, f64>> = Vec::with_capacity(skills.len());
        let mut surface_maps: Vec<HashMap<String, String>> = Vec::with_capacity(skills.len());
        let mut name_stem_sets: Vec<HashSet<String>> = Vec::with_capacity(skills.len());
        let mut word_df: HashMap<String, usize> = HashMap::new();
        let mut char_df: HashMap<String, usize> = HashMap::new();

        for skill in skills {
            let name = skill.display_name();
            let desc = skill.description_text();
            let fallback_body: String = if desc.trim().is_empty() {
                skill.body.chars().take(300).collect()
            } else {
                String::new()
            };
            let name_clean = name.replace(['-', '_'], " ");
            let combined = if desc.trim().is_empty() {
                format!("{name_clean} {fallback_body}")
            } else {
                format!("{name_clean} {desc}")
            };

            let name_stems: HashSet<String> = extract_word_stems(&name_clean)
                .into_iter()
                .map(|(stem, _)| stem)
                .collect();
            name_stem_sets.push(name_stems);

            let (w_tf, surfaces) = build_word_tf(&combined);
            let c_tf = build_char_ngram_tf(&combined, 4);

            for term in w_tf.keys() {
                *word_df.entry(term.clone()).or_insert(0) += 1;
            }
            for gram in c_tf.keys() {
                *char_df.entry(gram.clone()).or_insert(0) += 1;
            }

            raw_word_tfs.push(w_tf);
            raw_char_tfs.push(c_tf);
            surface_maps.push(surfaces);
        }

        // Smooth IDF avoids collapse to 0 when only 2 skills exist in a small repo.
        let word_idf: HashMap<String, f64> = word_df
            .into_iter()
            .map(|(term, df)| (term, ((n + 1.0) / (df as f64 + 1.0)).ln() + 1.0))
            .collect();
        let char_idf: HashMap<String, f64> = char_df
            .into_iter()
            .map(|(gram, df)| (gram, ((n + 1.0) / (df as f64 + 1.0)).ln() + 1.0))
            .collect();

        let mut docs = Vec::with_capacity(skills.len());
        for (idx, skill) in skills.iter().enumerate() {
            let word_vec = normalize_tfidf(&raw_word_tfs[idx], &word_idf);
            let char_vec = normalize_tfidf(&raw_char_tfs[idx], &char_idf);
            docs.push(SkillDoc {
                name: skill.display_name().to_string(),
                path: to_forward_slash_string(&skill.path),
                name_stems: std::mem::take(&mut name_stem_sets[idx]),
                word_vec,
                char_vec,
                surface_forms: std::mem::take(&mut surface_maps[idx]),
            });
        }

        Self {
            docs,
            word_idf,
            char_idf,
        }
    }

    pub fn score_prompt(&self, prompt: &str) -> Vec<PromptMatch> {
        let (prompt_w_tf, prompt_surfaces) = build_word_tf(prompt);
        let prompt_c_tf = build_char_ngram_tf(prompt, 4);
        let prompt_stems: HashSet<String> = extract_word_stems(prompt)
            .into_iter()
            .map(|(stem, _)| stem)
            .collect();

        let prompt_w_vec = normalize_tfidf_with_default(&prompt_w_tf, &self.word_idf, 1.0);
        let prompt_c_vec = normalize_tfidf_with_default(&prompt_c_tf, &self.char_idf, 1.0);

        let mut matches = Vec::with_capacity(self.docs.len());
        for doc in &self.docs {
            let w_sim = cosine_similarity(&prompt_w_vec, &doc.word_vec);
            let c_sim = cosine_similarity(&prompt_c_vec, &doc.char_vec);
            let name_overlap = if doc.name_stems.is_empty() {
                0.0
            } else {
                let hits = prompt_stems
                    .iter()
                    .filter(|s| doc.name_stems.contains(*s))
                    .count();
                (hits as f64 / doc.name_stems.len() as f64).min(1.0)
            };

            let score = (0.72 * w_sim + 0.28 * c_sim + 0.12 * name_overlap).min(1.0);
            let matched_terms = top_shared_terms(
                &prompt_w_vec,
                &doc.word_vec,
                &prompt_surfaces,
                &doc.surface_forms,
                6,
            );

            matches.push(PromptMatch {
                skill_name: doc.name.clone(),
                path: doc.path.clone(),
                score: round4(score),
                matched_terms,
            });
        }

        matches.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.skill_name.cmp(&b.skill_name))
        });
        matches
    }

    pub fn detect_collisions(&self, threshold: f64) -> Vec<CollisionPair> {
        let mut pairs = Vec::new();
        for i in 0..self.docs.len() {
            for j in (i + 1)..self.docs.len() {
                let a = &self.docs[i];
                let b = &self.docs[j];

                if a.name.eq_ignore_ascii_case(&b.name) {
                    pairs.push(CollisionPair {
                        skill_a: a.name.clone(),
                        skill_b: b.name.clone(),
                        path_a: a.path.clone(),
                        path_b: b.path.clone(),
                        similarity: 1.0,
                        similarity_pct: 100.0,
                        risk: CollisionRisk::High,
                        contested_terms: vec![format!("duplicate-name:{}", a.name)],
                    });
                    continue;
                }

                let w_sim = cosine_similarity(&a.word_vec, &b.word_vec);
                let c_sim = cosine_similarity(&a.char_vec, &b.char_vec);
                let sim = (0.65 * w_sim + 0.35 * c_sim).min(1.0);

                if sim >= threshold {
                    let contested_terms = top_shared_terms(
                        &a.word_vec,
                        &b.word_vec,
                        &a.surface_forms,
                        &b.surface_forms,
                        8,
                    );
                    let risk = if sim >= 0.55 {
                        CollisionRisk::High
                    } else if sim >= 0.35 {
                        CollisionRisk::Medium
                    } else {
                        CollisionRisk::Low
                    };

                    pairs.push(CollisionPair {
                        skill_a: a.name.clone(),
                        skill_b: b.name.clone(),
                        path_a: a.path.clone(),
                        path_b: b.path.clone(),
                        similarity: round4(sim),
                        similarity_pct: (sim * 1000.0).round() / 10.0,
                        risk,
                        contested_terms,
                    });
                }
            }
        }

        pairs.sort_by(|x, y| {
            y.similarity
                .total_cmp(&x.similarity)
                .then_with(|| x.skill_a.cmp(&y.skill_a))
                .then_with(|| x.skill_b.cmp(&y.skill_b))
        });
        pairs
    }
}

pub fn analyze_collisions(skills: &[ParsedSkill], threshold: f64) -> CollisionReport {
    let index = TriggerIndex::build(skills);
    let pairs = index.detect_collisions(threshold);
    CollisionReport {
        skill_count: skills.len(),
        threshold,
        pairs,
    }
}

fn extract_word_stems(text: &str) -> Vec<(String, String)> {
    let stopwords: HashSet<&'static str> = STOPWORDS.iter().copied().collect();
    let mut out = Vec::new();
    let mut current = String::new();

    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            push_if_meaningful(&mut current, &stopwords, &mut out);
        }
    }
    if !current.is_empty() {
        push_if_meaningful(&mut current, &stopwords, &mut out);
    }
    out
}

fn push_if_meaningful(
    buf: &mut String,
    stopwords: &HashSet<&'static str>,
    out: &mut Vec<(String, String)>,
) {
    let raw = std::mem::take(buf);
    if raw.chars().count() < 2 || stopwords.contains(raw.as_str()) {
        return;
    }
    let stem = stem_token(&raw);
    out.push((stem, raw));
}

fn stem_token(tok: &str) -> String {
    if !tok.is_ascii() || tok.len() <= 4 {
        return tok.to_string();
    }
    let suffixes = [
        "ations", "ation", "ments", "ment", "ings", "ing", "iers", "ies", "ied", "ers", "es", "ed",
        "s",
    ];
    for suf in suffixes {
        if let Some(base) = tok.strip_suffix(suf)
            && base.len() >= 4
        {
            if suf == "ies" || suf == "ied" {
                return format!("{base}y");
            }
            return base.to_string();
        }
    }
    tok.to_string()
}

fn build_word_tf(text: &str) -> (HashMap<String, f64>, HashMap<String, String>) {
    let tokens = extract_word_stems(text);
    let mut counts: HashMap<String, f64> = HashMap::new();
    let mut surfaces: HashMap<String, String> = HashMap::new();

    for (i, (stem, surface)) in tokens.iter().enumerate() {
        *counts.entry(stem.clone()).or_insert(0.0) += 1.0;
        surfaces.entry(stem.clone()).or_insert_with(|| surface.clone());

        if i + 1 < tokens.len() {
            let (next_stem, next_surface) = &tokens[i + 1];
            let bigram_key = format!("{stem} {next_stem}");
            *counts.entry(bigram_key.clone()).or_insert(0.0) += 1.0;
            surfaces
                .entry(bigram_key)
                .or_insert_with(|| format!("{surface} {next_surface}"));
        }
    }

    let tf = counts
        .into_iter()
        .map(|(k, c)| {
            let base = 1.0 + c.ln();
            let weight = if k.contains(' ') { 0.55 } else { 1.0 };
            (k, weight * base)
        })
        .collect();
    (tf, surfaces)
}

fn build_char_ngram_tf(text: &str, n: usize) -> HashMap<String, f64> {
    let words = extract_word_stems(text);
    let joined: String = words
        .iter()
        .map(|(_, s)| s.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let chars: Vec<char> = joined.chars().collect();
    let mut counts: HashMap<String, f64> = HashMap::new();

    if chars.len() >= n {
        for win in chars.windows(n) {
            let gram: String = win.iter().collect();
            *counts.entry(gram).or_insert(0.0) += 1.0;
        }
    }

    counts
        .into_iter()
        .map(|(k, c)| (k, 1.0 + c.ln()))
        .collect()
}

fn normalize_tfidf(tf: &HashMap<String, f64>, idf: &HashMap<String, f64>) -> HashMap<String, f64> {
    normalize_tfidf_with_default(tf, idf, 0.0)
}

fn normalize_tfidf_with_default(
    tf: &HashMap<String, f64>,
    idf: &HashMap<String, f64>,
    default_idf: f64,
) -> HashMap<String, f64> {
    let mut vec: HashMap<String, f64> = tf
        .iter()
        .map(|(k, v)| {
            let w = v * idf.get(k).copied().unwrap_or(default_idf);
            (k.clone(), w)
        })
        .collect();

    let norm = vec.values().map(|v| v * v).sum::<f64>().sqrt();
    if norm > 0.0 {
        for v in vec.values_mut() {
            *v /= norm;
        }
    }
    vec
}

fn cosine_similarity(a: &HashMap<String, f64>, b: &HashMap<String, f64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut dot = 0.0;
    for (k, v) in small {
        if let Some(other) = large.get(k) {
            dot += v * other;
        }
    }
    dot.clamp(0.0, 1.0)
}

fn top_shared_terms(
    vec_a: &HashMap<String, f64>,
    vec_b: &HashMap<String, f64>,
    surf_a: &HashMap<String, String>,
    surf_b: &HashMap<String, String>,
    limit: usize,
) -> Vec<String> {
    let mut scored: Vec<(f64, String)> = Vec::new();
    for (term, wa) in vec_a {
        if let Some(wb) = vec_b.get(term) {
            let display = surf_a
                .get(term)
                .or_else(|| surf_b.get(term))
                .cloned()
                .unwrap_or_else(|| term.clone());
            scored.push((wa * wb, display));
        }
    }
    scored.sort_by(|x, y| y.0.total_cmp(&x.0).then_with(|| x.1.cmp(&y.1)));

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, term) in scored {
        if seen.insert(term.clone()) {
            out.push(term);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

fn round4(val: f64) -> f64 {
    (val * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{AgentOrigin, DiscoveredSkill, DiscoverySource, SkillFiles};
    use crate::parser::frontmatter::parse_skill_from_str;
    use std::path::PathBuf;

    fn make_skill(name: &str, desc: &str) -> ParsedSkill {
        let raw = format!("---\nname: {name}\ndescription: \"{desc}\"\n---\nBody.\n");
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
    fn detects_overlapping_kubernetes_skills_and_ignores_unrelated() {
        let k8s_a = make_skill(
            "k8s-deploy-manager",
            "Deploy microservices to Kubernetes clusters using Helm charts, rolling updates, and production rollbacks.",
        );
        let k8s_b = make_skill(
            "kube-release-deployer",
            "Automate Kubernetes cluster deployments with Helm charts, rolling releases, and production rollback verification.",
        );
        let sql = make_skill(
            "postgres-query-tuner",
            "Analyze PostgreSQL EXPLAIN ANALYZE execution plans and suggest missing B-tree indexes.",
        );

        let report = analyze_collisions(&[k8s_a, k8s_b, sql], DEFAULT_COLLISION_THRESHOLD);
        assert_eq!(report.pairs.len(), 1);
        assert!(
            report.pairs[0].similarity >= 0.35,
            "got similarity {} with terms {:?}",
            report.pairs[0].similarity,
            report.pairs[0].contested_terms
        );
        assert!(!report.pairs[0].contested_terms.is_empty());
    }
}
