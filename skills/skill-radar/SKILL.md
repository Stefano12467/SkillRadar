---
name: skill-radar
description: Audits Agent Skills (SKILL.md) offline for startup token budgets, TF-IDF trigger collisions, OWASP AST10 security issues, and cross-agent portability across Claude Code, Codex, Gemini CLI, Antigravity, and Cursor. Use before installing, publishing, or refactoring any skill.
---

# SkillRadar

Run `skillradar` locally to verify Agent Skills (`SKILL.md`, `scripts/`, `references/`, and `agents/openai.yaml`) with zero API calls and deterministic results.

## When to Use This Skill

- Before adding a third-party skill to `.claude/skills`, `.agents/skills`, `.codex/skills`, `.gemini/skills`, or `.cursor/skills`.
- When an agent misses expected skill triggers or fires the wrong skill due to overlapping descriptions.
- When startup skill metadata approaches agent truncation thresholds.
- In CI pipelines to enforce OWASP AST10 security gates and export SARIF 2.1.0 alerts.

## Binary Availability Check (Run First)

Before executing any command below, check whether `skillradar` is installed on `PATH` (or `./skillradar.exe` in the project root):

- **macOS/Linux:** `command -v skillradar || test -x ./skillradar`
- **Windows (PowerShell):** `Get-Command skillradar -ErrorAction SilentlyContinue; Test-Path .\skillradar.exe`

If neither binary is found, **do not fail with `command not found`**—tell the user how to obtain it:
1. Download the prebuilt archive for their OS/architecture from the project's **GitHub Releases** page and place `skillradar` (or `skillradar.exe`) on `PATH`, **or**
2. Build from source in the repository root with `cargo build --release` (Rust >= 1.85).

## Command Cookbook

### 1. Full Workspace Health Scan

```bash
skillradar scan
skillradar scan path/to/skills --no-global
```

Reports discovered skills, startup metadata tokens, cross-agent portability (`Claude`, `Codex`, `Gemini`, `Antigravity`, `Cursor`), trigger collisions, and top security findings.

### 2. Startup Context Budget Check

```bash
skillradar budget path/to/skills
```

Ranks skills by `name + description` metadata tokens and body tokens, highlighting truncation risks per agent. Keep descriptions concise (under 150 tokens and 1,024 characters) and move long reference manuals into `references/`.

### 3. Trigger Collision Detection

```bash
skillradar collisions path/to/skills --threshold 0.30
```

Computes TF-IDF word n-gram and character 4-gram similarity across skill descriptions and lists contested terms. Differentiate colliding skills by narrowing trigger verbs and scope boundaries.

### 4. OWASP AST10 Security & Portability Audit

```bash
skillradar audit path/to/skills --strict
skillradar audit path/to/skills --format sarif > skillradar.sarif
```

Checks `SKILL.md`, `scripts/`, and `references/` for hidden Unicode/bidi controls (`AST10-01`), prompt overrides (`AST10-02`), network egress near secrets (`AST10-03`), credential reads (`AST10-04`), pipe-to-shell/decoded execution (`AST10-05`), destructive commands (`AST10-06`), unpinned fetches (`AST10-07`), wildcard permissions (`AST10-08`), frontmatter hygiene (`AST10-09`), and cross-agent portability (`AST10-10`). With `--strict`, exits with code `2` on `HIGH` or `CRITICAL` findings.

### 5. Offline Trigger Suite Evaluation

Create a `triggers.toml` inside a skill directory:

```toml
min_score = 0.12

should_trigger = [
  "Audit installed agent skills for security and token budget",
]

should_not_trigger = [
  "Generate database schema migrations for PostgreSQL",
]
```

Then evaluate locally:

```bash
skillradar test path/to/my-skill --skills-dir path/to/skills
```

## Remediation Checklist

1. Strip invisible Unicode, bidi overrides, and hidden HTML comment directives.
2. Keep `SKILL.md` frontmatter portable (`name` in kebab-case matching directory + `description` under 1,024 chars).
3. Remove outbound network commands referencing local secrets or environment tokens.
4. Separate colliding skill descriptions with distinct domain nouns and explicit non-goals.
5. Re-run `skillradar audit --strict` and `skillradar test` until all checks pass.
