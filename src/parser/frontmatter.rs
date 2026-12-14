use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use serde::Serialize;

use crate::discovery::{AgentOrigin, DiscoveredSkill, DiscoverySource, SkillFiles};

pub type YamlMapping = BTreeMap<String, (usize, YamlValue)>;

pub struct ParsedYamlMapping {
    pub map: YamlMapping,
    pub duplicate_keys: Vec<(String, usize)>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum YamlValue {
    Scalar(String),
    List(Vec<String>),
    Map(BTreeMap<String, YamlValue>),
}

impl YamlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Scalar(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[String]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&BTreeMap<String, YamlValue>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SkillFrontmatter {
    pub has_frontmatter: bool,
    pub closed_properly: bool,
    pub has_bom: bool,
    pub name: Option<String>,
    pub name_line: Option<usize>,
    pub description: Option<String>,
    pub description_line: Option<usize>,
    pub license: Option<String>,
    pub compatibility: Option<String>,
    pub allowed_tools: Vec<String>,
    pub raw_fields: YamlMapping,
    pub duplicate_keys: Vec<(String, usize)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedSkill {
    pub id: String,
    pub path: PathBuf,
    pub skill_dir: PathBuf,
    pub source: DiscoverySource,
    pub agent_origin: AgentOrigin,
    pub frontmatter: SkillFrontmatter,
    pub frontmatter_raw: String,
    pub body: String,
    pub body_start_line: usize,
    pub raw_content: String,
    pub files: SkillFiles,
    pub openai_yaml: Option<Result<YamlMapping, String>>,
    pub parse_issues: Vec<String>,
}

impl ParsedSkill {
    pub fn display_name(&self) -> &str {
        self.frontmatter
            .name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.id)
    }

    pub fn description_text(&self) -> &str {
        self.frontmatter.description.as_deref().unwrap_or("")
    }
}

pub fn parse_skill(discovered: &DiscoveredSkill) -> std::io::Result<ParsedSkill> {
    let raw_bytes = fs::read(&discovered.files.skill_md)?;
    let raw_content = String::from_utf8_lossy(&raw_bytes).into_owned();
    let openai_yaml = discovered.files.openai_yaml.as_ref().map(|p| {
        fs::read_to_string(p)
            .map_err(|e| format!("failed to read {}: {e}", p.display()))
            .and_then(|txt| parse_yaml_mapping(&txt, 1).map(|parsed| parsed.map))
    });

    Ok(parse_skill_from_str(
        discovered,
        raw_content,
        openai_yaml,
    ))
}

pub fn parse_skill_from_str(
    discovered: &DiscoveredSkill,
    raw_content: String,
    openai_yaml: Option<Result<YamlMapping, String>>,
) -> ParsedSkill {
    let has_bom = raw_content.starts_with('\u{FEFF}');
    let normalized = raw_content
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&raw_content)
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut frontmatter = SkillFrontmatter {
        has_bom,
        ..Default::default()
    };
    let mut parse_issues = Vec::new();
    let mut frontmatter_raw = String::new();
    let mut body = normalized.clone();
    let mut body_start_line = 1;

    if !lines.is_empty() && lines[0].trim_end() == "---" {
        frontmatter.has_frontmatter = true;
        let mut close_idx = None;
        for (idx, line) in lines.iter().enumerate().skip(1) {
            let trimmed_end = line.trim_end();
            if trimmed_end == "---" || trimmed_end == "..." {
                close_idx = Some(idx);
                break;
            }
        }

        if let Some(end_idx) = close_idx {
            frontmatter.closed_properly = true;
            let yaml_lines = &lines[1..end_idx];
            frontmatter_raw = yaml_lines.join("\n");
            let parsed_yaml = match parse_yaml_mapping(&frontmatter_raw, 2) {
                Ok(v) => v,
                Err(e) => {
                    parse_issues.push(e);
                    ParsedYamlMapping {
                        map: BTreeMap::new(),
                        duplicate_keys: Vec::new(),
                        issues: Vec::new(),
                    }
                }
            };
            parse_issues.extend(parsed_yaml.issues);
            frontmatter.duplicate_keys = parsed_yaml.duplicate_keys;
            populate_frontmatter_fields(&mut frontmatter, parsed_yaml.map);

            body_start_line = end_idx + 2;
            if end_idx + 1 < lines.len() {
                body = lines[end_idx + 1..].join("\n");
            } else {
                body = String::new();
            }
        } else {
            frontmatter.closed_properly = false;
            parse_issues.push("YAML frontmatter starts with '---' on line 1 but has no closing '---' delimiter".to_string());
        }
    } else {
        parse_issues.push("Missing YAML frontmatter delimited by '---' at top of SKILL.md".to_string());
    }

    let dir_name = discovered
        .files
        .skill_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown-skill")
        .to_string();

    let id = frontmatter
        .name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or(dir_name);

    ParsedSkill {
        id,
        path: discovered.files.skill_md.clone(),
        skill_dir: discovered.files.skill_dir.clone(),
        source: discovered.source,
        agent_origin: discovered.agent_origin,
        frontmatter,
        frontmatter_raw,
        body,
        body_start_line,
        raw_content,
        files: discovered.files.clone(),
        openai_yaml,
        parse_issues,
    }
}

fn populate_frontmatter_fields(
    fm: &mut SkillFrontmatter,
    fields: BTreeMap<String, (usize, YamlValue)>,
) {
    if let Some((line, val)) = fields.get("name") {
        fm.name = val.as_str().map(|s| s.trim().to_string());
        fm.name_line = Some(*line);
    }
    if let Some((line, val)) = fields.get("description") {
        fm.description = val.as_str().map(|s| s.trim().to_string());
        fm.description_line = Some(*line);
    }
    if let Some((_, val)) = fields.get("license") {
        fm.license = val.as_str().map(|s| s.trim().to_string());
    }
    if let Some((_, val)) = fields.get("compatibility") {
        fm.compatibility = val.as_str().map(|s| s.trim().to_string());
    }
    if let Some((_, val)) = fields.get("allowed-tools") {
        match val {
            YamlValue::List(items) => fm.allowed_tools = items.clone(),
            YamlValue::Scalar(s) => {
                fm.allowed_tools = split_allowed_tools(s);
            }
            YamlValue::Map(_) => {}
        }
    }
    fm.raw_fields = fields;
}

fn split_allowed_tools(raw: &str) -> Vec<String> {
    if raw.contains(',') {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    } else {
        raw.split_whitespace().map(ToString::to_string).collect()
    }
}

pub fn parse_yaml_mapping(input: &str, start_line: usize) -> Result<ParsedYamlMapping, String> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let normalized = clean.replace("\r\n", "\n").replace('\r', "\n");
    let owned: Vec<String> = normalized.split('\n').map(ToString::to_string).collect();
    let (parsed, _) = parse_mapping_block(&owned, 0, 0, start_line)?;
    Ok(parsed)
}

fn parse_mapping_block(
    lines: &[String],
    mut idx: usize,
    base_indent: usize,
    start_line: usize,
) -> Result<(ParsedYamlMapping, usize), String> {
    let mut map: BTreeMap<String, (usize, YamlValue)> = BTreeMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut dups: Vec<(String, usize)> = Vec::new();
    let mut issues: Vec<String> = Vec::new();

    while idx < lines.len() {
        let raw_line = &lines[idx];
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }

        let indent = count_leading_spaces(raw_line);
        if indent < base_indent {
            break;
        }
        if indent > base_indent {
            return Err(format!(
                "unexpected indentation on line {}",
                start_line + idx
            ));
        }

        if raw_line.contains('\t') && raw_line.starts_with('\t') {
            return Err(format!(
                "tabs are invalid for YAML indentation on line {}",
                start_line + idx
            ));
        }

        let line_no = start_line + idx;
        let content = raw_line[indent..].trim_end();
        let Some((key, rest)) = split_yaml_key_value(content) else {
            return Err(format!(
                "invalid YAML key-value syntax on line {line_no}: '{trimmed}'"
            ));
        };

        if !seen.insert(key.clone()) {
            dups.push((key.clone(), line_no));
        }

        let rest_clean = strip_inline_yaml_comment(rest).trim();
        idx += 1;

        let value = if let Some((folded, chomp, explicit_indent)) = parse_block_scalar_header(rest_clean) {
            let (text, next_idx) =
                collect_block_scalar(lines, idx, base_indent, folded, chomp, explicit_indent);
            idx = next_idx;
            YamlValue::Scalar(text)
        } else if rest_clean.is_empty() {
            // Look ahead to see if next non-empty line is indented list, indented map, or scalar continuation.
            let next_non_empty = find_next_non_empty(lines, idx);
            if let Some(n_idx) = next_non_empty {
                let next_indent = count_leading_spaces(&lines[n_idx]);
                let next_trimmed = lines[n_idx].trim();
                if next_indent > base_indent
                    || (next_indent == base_indent
                        && (next_trimmed.starts_with("- ")
                            || next_trimmed.starts_with("-\t")
                            || next_trimmed == "-"))
                {
                    if next_trimmed.starts_with("- ")
                        || next_trimmed.starts_with("-\t")
                        || next_trimmed == "-"
                    {
                        let (items, next_idx) = collect_block_list(lines, n_idx, next_indent);
                        idx = next_idx;
                        YamlValue::List(items)
                    } else if split_yaml_key_value(lines[n_idx][next_indent..].trim_end()).is_some() {
                        let (mut nested, next_idx) =
                            parse_mapping_block(lines, n_idx, next_indent, start_line)?;
                        issues.append(&mut nested.issues);
                        idx = next_idx;
                        let flattened: BTreeMap<String, YamlValue> =
                            nested.map.into_iter().map(|(k, (_, v))| (k, v)).collect();
                        YamlValue::Map(flattened)
                    } else {
                        let (text, next_idx) =
                            collect_plain_multiline(lines, n_idx, base_indent, String::new());
                        idx = next_idx;
                        YamlValue::Scalar(text)
                    }
                } else {
                    YamlValue::Scalar(String::new())
                }
            } else {
                YamlValue::Scalar(String::new())
            }
        } else if rest_clean.starts_with('[') && rest_clean.ends_with(']') {
            YamlValue::List(parse_flow_list(rest_clean))
        } else {
            let unquoted = unquote_yaml_scalar(rest_clean);
            if !is_quoted(rest_clean) {
                // Check for plain multiline scalar continuation
                let (combined, next_idx) =
                    collect_plain_multiline(lines, idx, base_indent, unquoted);
                idx = next_idx;
                YamlValue::Scalar(combined)
            } else {
                YamlValue::Scalar(unquoted)
            }
        };

        map.insert(key, (line_no, value));
    }

    Ok((
        ParsedYamlMapping {
            map,
            duplicate_keys: dups,
            issues,
        },
        idx,
    ))
}

#[derive(Clone, Copy)]
enum Chomp {
    Clip,
    Strip,
    Keep,
}

fn parse_block_scalar_header(s: &str) -> Option<(bool, Chomp, Option<usize>)> {
    let mut chars = s.chars();
    let first = chars.next()?;
    let folded = match first {
        '|' => false,
        '>' => true,
        _ => return None,
    };
    let mut chomp = Chomp::Clip;
    let mut has_chomp = false;
    let mut explicit_indent: Option<usize> = None;

    for ch in chars {
        match ch {
            '-' if !has_chomp => {
                chomp = Chomp::Strip;
                has_chomp = true;
            }
            '+' if !has_chomp => {
                chomp = Chomp::Keep;
                has_chomp = true;
            }
            '1'..='9' if explicit_indent.is_none() => {
                explicit_indent = ch.to_digit(10).map(|d| d as usize);
            }
            _ => return None,
        }
    }
    Some((folded, chomp, explicit_indent))
}

fn find_next_non_empty(lines: &[String], mut idx: usize) -> Option<usize> {
    while idx < lines.len() {
        let t = lines[idx].trim();
        if !t.is_empty() && !t.starts_with('#') {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn collect_block_scalar(
    lines: &[String],
    mut idx: usize,
    parent_indent: usize,
    folded: bool,
    chomp: Chomp,
    explicit_indent: Option<usize>,
) -> (String, usize) {
    let mut block_indent: Option<usize> = explicit_indent.map(|offset| parent_indent + offset);
    let mut collected: Vec<String> = Vec::new();

    while idx < lines.len() {
        let line = &lines[idx];
        if line.trim().is_empty() {
            collected.push(String::new());
            idx += 1;
            continue;
        }
        let indent = count_leading_spaces(line);
        if indent <= parent_indent {
            break;
        }
        let bi = *block_indent.get_or_insert(indent);
        if indent < bi {
            break;
        }
        collected.push(line[bi..].to_string());
        idx += 1;
    }

    let had_content = collected.iter().any(|l| !l.is_empty());
    let mut trailing_newlines = 0usize;
    while collected.last().is_some_and(|l| l.is_empty()) {
        collected.pop();
        trailing_newlines += 1;
    }

    let mut joined = if folded {
        let mut out = String::new();
        for (i, line) in collected.iter().enumerate() {
            if i > 0 {
                if line.is_empty() || collected[i - 1].is_empty() {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            out.push_str(line);
        }
        out
    } else {
        collected.join("\n")
    };

    match chomp {
        Chomp::Strip => {}
        Chomp::Clip => {
            if had_content {
                joined.push('\n');
            }
        }
        Chomp::Keep => {
            if had_content || trailing_newlines > 0 {
                joined.push('\n');
                for _ in 0..trailing_newlines {
                    joined.push('\n');
                }
            }
        }
    }

    (joined, idx)
}

fn collect_block_list(lines: &[String], mut idx: usize, list_indent: usize) -> (Vec<String>, usize) {
    let mut items = Vec::new();
    while idx < lines.len() {
        let line = &lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        let indent = count_leading_spaces(line);
        if indent < list_indent {
            break;
        }
        let rest = line[indent..].trim_start();
        if let Some(after_dash) = rest.strip_prefix("- ").or_else(|| rest.strip_prefix("-\t")) {
            let item_clean = strip_inline_yaml_comment(after_dash).trim();
            let mut item_val = unquote_yaml_scalar(item_clean);
            let quoted = is_quoted(item_clean);
            idx += 1;
            if !quoted {
                while idx < lines.len() {
                    let cont = &lines[idx];
                    let cont_trimmed = cont.trim();
                    if cont_trimmed.is_empty() || cont_trimmed.starts_with('#') {
                        break;
                    }
                    let cont_indent = count_leading_spaces(cont);
                    if cont_indent <= list_indent
                        || cont[cont_indent..].starts_with("- ")
                        || cont[cont_indent..].starts_with("-\t")
                        || cont[cont_indent..] == *"-"
                        || split_yaml_key_value(cont[cont_indent..].trim_end()).is_some()
                    {
                        break;
                    }
                    let part = strip_inline_yaml_comment(cont_trimmed).trim();
                    if !part.is_empty() {
                        if !item_val.is_empty() {
                            item_val.push(' ');
                        }
                        item_val.push_str(part);
                    }
                    idx += 1;
                }
            }
            items.push(item_val);
        } else if rest == "-" {
            items.push(String::new());
            idx += 1;
        } else {
            break;
        }
    }
    (items, idx)
}

fn collect_plain_multiline(
    lines: &[String],
    mut idx: usize,
    parent_indent: usize,
    initial: String,
) -> (String, usize) {
    let mut parts = Vec::new();
    if !initial.is_empty() {
        parts.push(initial);
    }
    while idx < lines.len() {
        let line = &lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        let indent = count_leading_spaces(line);
        if indent <= parent_indent {
            break;
        }
        if split_yaml_key_value(line[indent..].trim_end()).is_some() || trimmed.starts_with("- ") {
            break;
        }
        let clean = strip_inline_yaml_comment(trimmed).trim();
        if !clean.is_empty() {
            parts.push(clean.to_string());
        }
        idx += 1;
    }
    (parts.join(" "), idx)
}

fn parse_flow_list(raw: &str) -> Vec<String> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some('"') if ch == '\\' => {
                current.push(ch);
                if let Some(esc) = chars.next() {
                    current.push(esc);
                }
            }
            Some('\'') if ch == '\'' && chars.peek() == Some(&'\'') => {
                current.push(ch);
                if let Some(esc) = chars.next() {
                    current.push(esc);
                }
            }
            Some(q) if ch == q => {
                quote = None;
                current.push(ch);
            }
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            None if ch == ',' => {
                let item = unquote_yaml_scalar(current.trim());
                if !item.is_empty() {
                    items.push(item);
                }
                current.clear();
            }
            None => current.push(ch),
        }
    }
    let last = unquote_yaml_scalar(current.trim());
    if !last.is_empty() {
        items.push(last);
    }
    items
}

fn split_yaml_key_value(line: &str) -> Option<(String, &str)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            continue;
        }
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == ':' => {
                let after = &line[idx + 1..];
                if after.is_empty() || after.starts_with(' ') || after.starts_with('\t') {
                    let key = unquote_yaml_scalar(line[..idx].trim());
                    if key.is_empty() || key.starts_with('-') {
                        return None;
                    }
                    return Some((key, after));
                }
            }
            None => {}
        }
    }
    None
}

fn strip_inline_yaml_comment(s: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut prev_space = true;
    let mut escaped = false;
    let mut iter = s.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if escaped {
            escaped = false;
            prev_space = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            prev_space = false;
            continue;
        }
        if quote == Some('\'') && ch == '\'' && iter.peek().is_some_and(|(_, next)| *next == '\'') {
            iter.next();
            prev_space = false;
            continue;
        }
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '#' && prev_space => return &s[..idx],
            None => {}
        }
        prev_space = ch.is_whitespace();
    }
    s
}

fn is_quoted(s: &str) -> bool {
    (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
}

fn unquote_yaml_scalar(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\'') => out.push('\''),
                    Some('/') => out.push('/'),
                    Some('\\') => out.push('\\'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        if hex.len() == 4
                            && let Ok(code) = u32::from_str_radix(&hex, 16)
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                            continue;
                        }
                        out.push_str("\\u");
                        out.push_str(&hex);
                    }
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else {
        trimmed.to_string()
    }
}

fn count_leading_spaces(s: &str) -> usize {
    s.chars().take_while(|c| *c == ' ').count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{AgentOrigin, DiscoverySource, SkillFiles};

    fn dummy_discovered() -> DiscoveredSkill {
        DiscoveredSkill {
            files: SkillFiles {
                skill_md: PathBuf::from("skills/demo-skill/SKILL.md"),
                skill_dir: PathBuf::from("skills/demo-skill"),
                scripts: vec![],
                references: vec![],
                openai_yaml: None,
                triggers_toml: None,
                extra_text_files: vec![],
            },
            source: DiscoverySource::ExplicitPath,
            agent_origin: AgentOrigin::Custom,
        }
    }

    #[test]
    fn parses_folded_frontmatter_and_body_line_numbers() {
        let raw = "\u{FEFF}---\r\nname: demo-skill\r\ndescription: >-\r\n  First line of description\r\n  and second line.\r\nallowed-tools: [Read, Grep]\r\n---\r\n# Title\r\nBody line.\r\n";
        let parsed = parse_skill_from_str(&dummy_discovered(), raw.to_string(), None);
        assert!(parsed.frontmatter.has_frontmatter);
        assert!(parsed.frontmatter.closed_properly);
        assert!(parsed.frontmatter.has_bom);
        assert_eq!(parsed.frontmatter.name.as_deref(), Some("demo-skill"));
        assert_eq!(parsed.frontmatter.name_line, Some(2));
        assert_eq!(
            parsed.frontmatter.description.as_deref(),
            Some("First line of description and second line.")
        );
        assert_eq!(parsed.frontmatter.allowed_tools, vec!["Read", "Grep"]);
        assert_eq!(parsed.body_start_line, 8);
        assert!(parsed.parse_issues.is_empty());
    }

    #[test]
    fn tracks_duplicate_keys_and_unclosed_frontmatter() {
        let raw = "---\nname: one\nname: two\n# no closing delimiter\n";
        let parsed = parse_skill_from_str(&dummy_discovered(), raw.to_string(), None);
        assert!(parsed.frontmatter.has_frontmatter);
        assert!(!parsed.frontmatter.closed_properly);
        assert!(!parsed.parse_issues.is_empty());

        let dup_raw = "---\nname: one\nname: two\ndescription: ok\n---\nBody\n";
        let dup_parsed = parse_skill_from_str(&dummy_discovered(), dup_raw.to_string(), None);
        assert_eq!(dup_parsed.frontmatter.duplicate_keys, vec![("name".to_string(), 3)]);
    }

    #[test]
    fn parses_literal_and_folded_blocks_with_indented_dashes_and_hashes() {
        let raw = "\u{FEFF}---\n# Header comment\nname: \"demo-skill\" # inline comment\ndescription: |\n  Line one with C# and # literal hash.\n  ---\n  Line after indented separator.\n\n  Second paragraph.\ncompatibility: >-\n  Works on Claude Code,\n  Codex, and Gemini.\n---\n# Body\n";
        let parsed = parse_skill_from_str(&dummy_discovered(), raw.to_string(), None);
        assert!(parsed.frontmatter.has_bom);
        assert!(parsed.frontmatter.closed_properly);
        assert!(parsed.parse_issues.is_empty(), "{:?}", parsed.parse_issues);
        assert_eq!(parsed.frontmatter.name.as_deref(), Some("demo-skill"));
        assert_eq!(
            parsed.frontmatter.description.as_deref(),
            Some("Line one with C# and # literal hash.\n---\nLine after indented separator.\n\nSecond paragraph.")
        );
        assert_eq!(
            parsed.frontmatter.compatibility.as_deref(),
            Some("Works on Claude Code, Codex, and Gemini.")
        );
    }

    #[test]
    fn parses_block_lists_escaped_quotes_comments_and_bom_mapping() {
        let raw = "---\nname: quoted-skill\ndescription: \"Handles \\\"quoted\\\" text \\u2014 C# & 'single''s'\" # trailing\nallowed-tools:\n  # list comment\n  - \"Bash(git \\\"status\\\")\" # comment\n  - Read\n  - Grep\n    --line-number\n---\nBody\n";
        let parsed = parse_skill_from_str(&dummy_discovered(), raw.to_string(), None);
        assert!(parsed.parse_issues.is_empty(), "{:?}", parsed.parse_issues);
        assert_eq!(
            parsed.frontmatter.description.as_deref(),
            Some("Handles \"quoted\" text \u{2014} C# & 'single''s'")
        );
        assert_eq!(
            parsed.frontmatter.allowed_tools,
            vec!["Bash(git \"status\")", "Read", "Grep --line-number"]
        );

        let flow_raw = "---\nname: flow-skill\ndescription: 'It''s #1 and kept intact'\nallowed-tools: [\"Bash(git \\\"log\\\")\", \"Read\"]\n---\n";
        let flow_parsed = parse_skill_from_str(&dummy_discovered(), flow_raw.to_string(), None);
        assert_eq!(
            flow_parsed.frontmatter.description.as_deref(),
            Some("It's #1 and kept intact")
        );
        assert_eq!(
            flow_parsed.frontmatter.allowed_tools,
            vec!["Bash(git \"log\")", "Read"]
        );

        let bom_yaml = "\u{FEFF}interface:\r\n  display_name: \"Demo \\\"Skill\\\"\"\r\n  short_description: \"Line 1\"\r\n";
        let mapped = parse_yaml_mapping(bom_yaml, 1).unwrap();
        let iface = mapped.map.get("interface").unwrap().1.as_map().unwrap();
        assert_eq!(
            iface.get("display_name").and_then(|v| v.as_str()),
            Some("Demo \"Skill\"")
        );
    }
}
