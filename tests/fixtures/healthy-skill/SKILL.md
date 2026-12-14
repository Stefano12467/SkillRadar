---
name: healthy-skill
description: Generates concise Rust crate changelogs and semantic version release notes from local git commit history. Use when preparing a crate release or summarizing git tags.
license: MIT
---

# Rust Changelog Helper

Summarize commits between git tags into a clean Markdown `CHANGELOG.md`.

## Steps

1. Inspect commits since the last tag with `git log --oneline`.
2. Group changes under `Added`, `Changed`, and `Fixed` headings.
3. Verify formatting against [references/format.md](references/format.md).
