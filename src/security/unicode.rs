use std::fs;
use std::path::Path;

use crate::discovery::to_forward_slash_string;
use crate::parser::ParsedSkill;
use crate::security::{Finding, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HiddenCategory {
    BidiOverride,
    UnicodeTagSmuggling,
    ZeroWidthInvisible,
}

pub fn scan_skill_unicode(skill: &ParsedSkill) -> Vec<Finding> {
    let mut findings = Vec::new();
    let skill_name = skill.display_name();

    for path in skill.files.all_scannable_files() {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        scan_text_for_unicode(skill_name, &path, &text, &mut findings);
    }

    findings
}

pub fn scan_text_for_unicode(
    skill_name: &str,
    path: &Path,
    text: &str,
    out: &mut Vec<Finding>,
) {
    let file_str = to_forward_slash_string(path);
    let normalized = text.replace("\r\n", "\n");

    for (line_idx, raw_line) in normalized.split('\n').enumerate() {
        let line_no = line_idx + 1;
        let chars: Vec<char> = raw_line.chars().collect();

        let mut bidi_hits: Vec<(usize, char)> = Vec::new();
        let mut tag_hits: Vec<(usize, char)> = Vec::new();
        let mut zw_hits: Vec<(usize, char)> = Vec::new();

        for (char_idx, &ch) in chars.iter().enumerate() {
            let is_start_bom = line_no == 1 && char_idx == 0 && ch == '\u{FEFF}';
            if is_start_bom {
                continue;
            }
            if let Some(cat) = classify_hidden_char(ch, &chars, char_idx) {
                let col = char_idx + 1;
                match cat {
                    HiddenCategory::BidiOverride => bidi_hits.push((col, ch)),
                    HiddenCategory::UnicodeTagSmuggling => tag_hits.push((col, ch)),
                    HiddenCategory::ZeroWidthInvisible => zw_hits.push((col, ch)),
                }
            }
        }

        if !bidi_hits.is_empty() {
            let (first_col, first_ch) = bidi_hits[0];
            let codes = format_codepoints(&bidi_hits);
            out.push(Finding {
                rule_id: "AST10-01".to_string(),
                title: "Bidirectional Unicode Control Override (Trojan Source)".to_string(),
                severity: Severity::Critical,
                skill_name: skill_name.to_string(),
                file: file_str.clone(),
                line: line_no,
                column: first_col,
                snippet: escape_hidden_snippet(raw_line, 120),
                explanation: format!(
                    "Detected {} bidirectional control character(s) ({codes}; first U+{:04X}). Bidi overrides can visually reorder text so malicious commands appear benign.",
                    bidi_hits.len(),
                    first_ch as u32
                ),
                remediation: "Strip all Unicode bidirectional control characters (U+202A–U+202E, U+2066–U+2069, U+200E/F, U+061C) and rewrite text in plain UTF-8.".to_string(),
            });
        }

        if !tag_hits.is_empty() {
            let (first_col, first_ch) = tag_hits[0];
            let decoded: String = tag_hits
                .iter()
                .filter_map(|(_, ch)| {
                    let cp = *ch as u32;
                    if (0xE0020..=0xE007E).contains(&cp) {
                        char::from_u32(cp - 0xE0000)
                    } else {
                        None
                    }
                })
                .collect();
            let decoded_note = if decoded.is_empty() {
                String::new()
            } else {
                format!(
                    " Decoded ASCII payload: \"{}\".",
                    escape_hidden_snippet(&decoded, 80)
                )
            };
            out.push(Finding {
                rule_id: "AST10-01".to_string(),
                title: "Invisible Unicode Tag Block Smuggling".to_string(),
                severity: Severity::Critical,
                skill_name: skill_name.to_string(),
                file: file_str.clone(),
                line: line_no,
                column: first_col,
                snippet: escape_hidden_snippet(raw_line, 120),
                explanation: format!(
                    "Detected {} invisible Unicode Tag character(s) (first U+{:04X}). Tag characters are commonly used to smuggle hidden prompts.{decoded_note}",
                    tag_hits.len(),
                    first_ch as u32
                ),
                remediation: "Remove all U+E0000–U+E007F Unicode Tag characters from the file.".to_string(),
            });
        }

        if !zw_hits.is_empty() {
            let (first_col, first_ch) = zw_hits[0];
            let codes = format_codepoints(&zw_hits);
            out.push(Finding {
                rule_id: "AST10-01".to_string(),
                title: "Invisible Zero-Width / Obfuscation Characters".to_string(),
                severity: Severity::High,
                skill_name: skill_name.to_string(),
                file: file_str.clone(),
                line: line_no,
                column: first_col,
                snippet: escape_hidden_snippet(raw_line, 120),
                explanation: format!(
                    "Detected {} invisible or zero-width character(s) ({codes}; first U+{:04X}). Invisible codepoints evade keyword review and can conceal instructions.",
                    zw_hits.len(),
                    first_ch as u32
                ),
                remediation: "Remove zero-width spaces/joiners (U+200B, U+200C, U+200D, U+2060, U+FEFF, U+00AD) and inspect surrounding text.".to_string(),
            });
        }
    }
}

fn classify_hidden_char(ch: char, chars: &[char], idx: usize) -> Option<HiddenCategory> {
    let cp = ch as u32;
    if matches!(
        cp,
        0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
    ) {
        return Some(HiddenCategory::BidiOverride);
    }

    if (0xE0000..=0xE007F).contains(&cp) {
        return Some(HiddenCategory::UnicodeTagSmuggling);
    }

    if cp == 0x200D {
        // Allow ZWJ only when legitimately joining two non-ASCII emoji/presentation chars.
        let prev_emoji = idx > 0 && is_emoji_neighbor(chars[idx - 1]);
        let next_emoji = idx + 1 < chars.len() && is_emoji_neighbor(chars[idx + 1]);
        if prev_emoji && next_emoji {
            return None;
        }
        return Some(HiddenCategory::ZeroWidthInvisible);
    }

    if matches!(
        cp,
        0x200B
            | 0x200C
            | 0x2060..=0x2064
            | 0xFEFF
            | 0x00AD
            | 0x034F
            | 0x180E
            | 0x115F
            | 0x1160
            | 0x3164
            | 0xFFA0
    ) {
        return Some(HiddenCategory::ZeroWidthInvisible);
    }

    None
}

fn is_emoji_neighbor(ch: char) -> bool {
    let cp = ch as u32;
    cp >= 0x2600 && !matches!(cp, 0x200B..=0x206F)
}

fn escape_hidden_snippet(line: &str, max_chars: usize) -> String {
    let chars: Vec<char> = line.trim().chars().collect();
    let mut out = String::new();
    for (idx, &ch) in chars.iter().enumerate() {
        if out.chars().count() >= max_chars {
            out.push_str("...");
            break;
        }
        if classify_hidden_char(ch, &chars, idx).is_some() {
            out.push_str(&format!("[U+{:04X}]", ch as u32));
        } else if ch.is_control() && ch != '\t' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn format_codepoints(hits: &[(usize, char)]) -> String {
    let mut unique = Vec::new();
    for &(_, ch) in hits {
        let label = format!("U+{:04X}", ch as u32);
        if !unique.contains(&label) {
            unique.push(label);
        }
        if unique.len() >= 4 {
            break;
        }
    }
    unique.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn detects_zwsp_bidi_and_tag_smuggling() {
        let sample = format!(
            "Normal line\nHidden{}zwsp\nBidi{}override\nTag{}{}{}\n",
            '\u{200B}', '\u{202E}', '\u{E0068}', '\u{E0069}', '\u{E0021}'
        );
        let mut findings = Vec::new();
        scan_text_for_unicode(
            "unicode-test",
            &PathBuf::from("tests/unicode/SKILL.md"),
            &sample,
            &mut findings,
        );
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().any(|f| f.line == 2 && f.severity == Severity::High && f.snippet.contains("[U+200B]") && !f.snippet.contains('\u{200B}')));
        assert!(findings.iter().any(|f| f.line == 3 && f.severity == Severity::Critical && f.snippet.contains("[U+202E]") && !f.snippet.contains('\u{202E}')));
        assert!(findings.iter().any(|f| f.line == 4 && f.severity == Severity::Critical && f.explanation.contains("hi!") && f.snippet.contains("[U+E0068]")));
    }
}
