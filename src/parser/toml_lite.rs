use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct TriggerSuite {
    pub skill: Option<String>,
    pub min_score: Option<f64>,
    pub should_trigger: Vec<String>,
    pub should_not_trigger: Vec<String>,
}

#[derive(Debug, Clone)]
enum TomlVal {
    Str(String),
    Bool(bool),
    Float(f64),
    Array(Vec<TomlVal>),
}

pub fn parse_triggers_toml(input: &str) -> Result<TriggerSuite, String> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut parser = Parser::new(clean);
    let mut suite = TriggerSuite::default();
    let mut current_section = Section::Root;
    let mut current_case_prompt: Option<String> = None;
    let mut current_case_expect: Option<bool> = None;

    loop {
        parser.skip_ws_and_comments();
        if parser.is_eof() {
            break;
        }

        if parser.peek() == Some('[') {
            if let Some(prompt) = current_case_prompt.take() {
                let expect = current_case_expect.take().unwrap_or(true);
                push_case(&mut suite, prompt, expect);
            }
            if parser.starts_with("[[") {
                parser.advance(2);
                let name = parser.read_until(']')?;
                parser.expect_char(']')?;
                parser.expect_char(']')?;
                let sec = name.trim();
                current_section = if sec == "cases" || sec == "case" {
                    Section::CaseArray
                } else {
                    Section::Other
                };
            } else {
                parser.advance(1);
                let name = parser.read_until(']')?;
                parser.expect_char(']')?;
                let sec = name.trim();
                current_section = match sec {
                    "triggers" => Section::Triggers,
                    _ => Section::Other,
                };
            }
            parser.expect_line_end_or_eof()?;
            continue;
        }

        let key = parser.read_key()?;
        parser.skip_inline_ws();
        parser.expect_char('=')?;
        parser.skip_inline_ws();
        let val = parser.read_value()?;
        parser.expect_line_end_or_eof()?;

        match (&current_section, key.as_str()) {
            (Section::Root | Section::Triggers, "skill") => {
                if let TomlVal::Str(s) = val {
                    suite.skill = Some(s);
                } else {
                    return Err("'skill' must be a string".to_string());
                }
            }
            (Section::Root | Section::Triggers, "min_score") => match val {
                TomlVal::Float(f) => suite.min_score = Some(f),
                _ => return Err("'min_score' must be a number".to_string()),
            },
            (Section::Root | Section::Triggers, "should_trigger") => {
                suite.should_trigger.extend(extract_string_array(&key, val)?);
            }
            (Section::Root | Section::Triggers, "should_not_trigger") => {
                suite
                    .should_not_trigger
                    .extend(extract_string_array(&key, val)?);
            }
            (Section::CaseArray, "prompt") => {
                if let TomlVal::Str(s) = val {
                    current_case_prompt = Some(s);
                } else {
                    return Err("'cases.prompt' must be a string".to_string());
                }
            }
            (Section::CaseArray, "expect_trigger" | "should_trigger") => {
                if let TomlVal::Bool(b) = val {
                    current_case_expect = Some(b);
                } else {
                    return Err("'cases.expect_trigger' must be a boolean".to_string());
                }
            }
            _ => {}
        }
    }

    if let Some(prompt) = current_case_prompt.take() {
        let expect = current_case_expect.take().unwrap_or(true);
        push_case(&mut suite, prompt, expect);
    }

    Ok(suite)
}

fn push_case(suite: &mut TriggerSuite, prompt: String, expect_trigger: bool) {
    if expect_trigger {
        suite.should_trigger.push(prompt);
    } else {
        suite.should_not_trigger.push(prompt);
    }
}

fn extract_string_array(key: &str, val: TomlVal) -> Result<Vec<String>, String> {
    match val {
        TomlVal::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    TomlVal::Str(s) => out.push(s),
                    _ => return Err(format!("all items in '{key}' must be strings")),
                }
            }
            Ok(out)
        }
        _ => Err(format!("'{key}' must be an array of strings")),
    }
}

enum Section {
    Root,
    Triggers,
    CaseArray,
    Other,
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0, line: 1 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    fn advance(&mut self, bytes: usize) {
        let slice = &self.src[self.pos..self.pos + bytes];
        self.line += slice.bytes().filter(|b| *b == b'\n').count();
        self.pos += bytes;
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.advance(ch.len_utf8());
        Some(ch)
    }

    fn skip_inline_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if ch == ' ' || ch == '\t' {
                self.advance(1);
            } else {
                break;
            }
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(ch) = self.peek() {
                if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
                    self.advance(ch.len_utf8());
                } else {
                    break;
                }
            }
            if self.peek() == Some('#') {
                while let Some(ch) = self.next_char() {
                    if ch == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn expect_char(&mut self, expected: char) -> Result<(), String> {
        match self.next_char() {
            Some(ch) if ch == expected => Ok(()),
            Some(other) => Err(format!(
                "line {}: expected '{expected}', found '{other}'",
                self.line
            )),
            None => Err(format!("line {}: expected '{expected}', found EOF", self.line)),
        }
    }

    fn expect_line_end_or_eof(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        if self.peek() == Some('#') {
            while let Some(ch) = self.next_char() {
                if ch == '\n' {
                    return Ok(());
                }
            }
            return Ok(());
        }
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.advance(1);
                Ok(())
            }
            Some('\r') => {
                self.advance(1);
                if self.peek() == Some('\n') {
                    self.advance(1);
                }
                Ok(())
            }
            Some(other) => Err(format!(
                "line {}: unexpected trailing character '{other}'",
                self.line
            )),
        }
    }

    fn read_until(&mut self, stop: char) -> Result<String, String> {
        let mut out = String::new();
        while let Some(ch) = self.peek() {
            if ch == stop {
                return Ok(out);
            }
            if ch == '\n' {
                return Err(format!("line {}: unexpected newline before '{stop}'", self.line));
            }
            out.push(ch);
            self.advance(ch.len_utf8());
        }
        Err(format!("line {}: unexpected EOF before '{stop}'", self.line))
    }

    fn read_key(&mut self) -> Result<String, String> {
        match self.peek() {
            Some('"') => self.read_basic_string(),
            Some('\'') => self.read_literal_string(),
            _ => {
                let mut key = String::new();
                while let Some(ch) = self.peek() {
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                        key.push(ch);
                        self.advance(1);
                    } else {
                        break;
                    }
                }
                if key.is_empty() {
                    Err(format!("line {}: expected TOML key", self.line))
                } else {
                    Ok(key)
                }
            }
        }
    }

    fn read_value(&mut self) -> Result<TomlVal, String> {
        self.skip_ws_and_comments();
        if self.starts_with("\"\"\"") {
            Ok(TomlVal::Str(self.read_multiline_basic_string()?))
        } else if self.starts_with("'''") {
            Ok(TomlVal::Str(self.read_multiline_literal_string()?))
        } else if self.peek() == Some('"') {
            Ok(TomlVal::Str(self.read_basic_string()?))
        } else if self.peek() == Some('\'') {
            Ok(TomlVal::Str(self.read_literal_string()?))
        } else if self.peek() == Some('[') {
            self.read_array()
        } else if self.starts_with("true") && is_boundary(self.rest().chars().nth(4)) {
            self.advance(4);
            Ok(TomlVal::Bool(true))
        } else if self.starts_with("false") && is_boundary(self.rest().chars().nth(5)) {
            self.advance(5);
            Ok(TomlVal::Bool(false))
        } else {
            self.read_number()
        }
    }

    fn read_basic_string(&mut self) -> Result<String, String> {
        self.expect_char('"')?;
        let mut out = String::new();
        while let Some(ch) = self.next_char() {
            match ch {
                '"' => return Ok(out),
                '\\' => out.push(self.read_escape()?),
                '\n' | '\r' => {
                    return Err(format!("line {}: unclosed basic string", self.line));
                }
                c => out.push(c),
            }
        }
        Err(format!("line {}: EOF inside basic string", self.line))
    }

    fn read_literal_string(&mut self) -> Result<String, String> {
        self.expect_char('\'')?;
        let mut out = String::new();
        while let Some(ch) = self.next_char() {
            match ch {
                '\'' => return Ok(out),
                '\n' | '\r' => {
                    return Err(format!("line {}: unclosed literal string", self.line));
                }
                c => out.push(c),
            }
        }
        Err(format!("line {}: EOF inside literal string", self.line))
    }

    fn read_multiline_basic_string(&mut self) -> Result<String, String> {
        self.advance(3);
        if self.peek() == Some('\r') {
            self.advance(1);
        }
        if self.peek() == Some('\n') {
            self.advance(1);
        }
        let mut out = String::new();
        while !self.is_eof() {
            if self.starts_with("\"\"\"") {
                self.advance(3);
                return Ok(out);
            }
            match self.next_char() {
                Some('\\') => out.push(self.read_escape()?),
                Some(c) => out.push(c),
                None => break,
            }
        }
        Err(format!(
            "line {}: unclosed multiline basic string",
            self.line
        ))
    }

    fn read_multiline_literal_string(&mut self) -> Result<String, String> {
        self.advance(3);
        if self.peek() == Some('\r') {
            self.advance(1);
        }
        if self.peek() == Some('\n') {
            self.advance(1);
        }
        let mut out = String::new();
        while !self.is_eof() {
            if self.starts_with("'''") {
                self.advance(3);
                return Ok(out);
            }
            if let Some(c) = self.next_char() {
                out.push(c);
            }
        }
        Err(format!(
            "line {}: unclosed multiline literal string",
            self.line
        ))
    }

    fn read_escape(&mut self) -> Result<char, String> {
        match self.next_char() {
            Some('n') => Ok('\n'),
            Some('r') => Ok('\r'),
            Some('t') => Ok('\t'),
            Some('\\') => Ok('\\'),
            Some('"') => Ok('"'),
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    hex.push(self.next_char().ok_or("invalid \\u escape")?);
                }
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| format!("invalid \\u escape '\\u{hex}'"))?;
                char::from_u32(code).ok_or_else(|| "invalid unicode scalar".to_string())
            }
            Some(other) => Err(format!("line {}: unsupported escape '\\{other}'", self.line)),
            None => Err("EOF after escape".to_string()),
        }
    }

    fn read_array(&mut self) -> Result<TomlVal, String> {
        self.expect_char('[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(']') {
                self.advance(1);
                return Ok(TomlVal::Array(items));
            }
            items.push(self.read_value()?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(',') => {
                    self.advance(1);
                }
                Some(']') => {
                    self.advance(1);
                    return Ok(TomlVal::Array(items));
                }
                _ => {
                    return Err(format!(
                        "line {}: expected ',' or ']' in TOML array",
                        self.line
                    ));
                }
            }
        }
    }

    fn read_number(&mut self) -> Result<TomlVal, String> {
        let mut raw = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() || matches!(ch, '.' | '+' | '-' | '_') {
                if ch != '_' {
                    raw.push(ch);
                }
                self.advance(1);
            } else {
                break;
            }
        }
        raw.parse::<f64>()
            .map(TomlVal::Float)
            .map_err(|_| format!("line {}: invalid TOML value '{raw}'", self.line))
    }
}

fn is_boundary(ch: Option<char>) -> bool {
    matches!(
        ch,
        None | Some(' ' | '\t' | '\r' | '\n' | ',' | ']' | '#')
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiline_arrays_and_comments() {
        let raw = r#"
# Trigger suite
skill = "rust-changelog-helper"
min_score = 0.15

should_trigger = [
  "Generate a release changelog from recent git commits", # inline comment
  "Summarize commits since v1.0.0 into CHANGELOG.md",
]

should_not_trigger = [
  "Deploy kubernetes helm charts to staging",
  'Fix CSS flexbox layout in React',
]
"#;
        let suite = parse_triggers_toml(raw).unwrap();
        assert_eq!(suite.skill.as_deref(), Some("rust-changelog-helper"));
        assert_eq!(suite.min_score, Some(0.15));
        assert_eq!(suite.should_trigger.len(), 2);
        assert_eq!(suite.should_not_trigger.len(), 2);
    }

    #[test]
    fn parses_cases_array_of_tables() {
        let raw = r#"
[[cases]]
prompt = "Write release notes"
expect_trigger = true

[[cases]]
prompt = "Delete kubernetes pod"
expect_trigger = false
"#;
        let suite = parse_triggers_toml(raw).unwrap();
        assert_eq!(suite.should_trigger, vec!["Write release notes"]);
        assert_eq!(suite.should_not_trigger, vec!["Delete kubernetes pod"]);
    }
}
