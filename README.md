# SkillRadar

**SkillRadar** is a zero-runtime-dependency, single-binary Rust (`edition = "2024"`) linter, context budget analyzer, trigger collision detector, and OWASP Agentic Skills Top 10 (AST10) static security auditor for Agent Skills (`SKILL.md`).

It runs **100% offline, deterministically, and in milliseconds**—with zero LLM API calls—and works across **Claude Code**, **OpenAI Codex**, **Gemini CLI**, **Antigravity**, and **Cursor**.

## Features

1. **Startup Context Budget Analysis (`budget`)**: Estimates `name + description` startup metadata tokens and full body tokens per skill, sorts the heaviest skills first, and warns when descriptions or aggregate startup budgets approach truncation limits in `claude`, `codex`, `gemini`, and `cursor`.
2. **Trigger Collision Detection & Offline Suite Runner (`collisions`, `test`)**: Computes TF-IDF (word unigrams/bigrams + character 4-grams) similarity across installed skill descriptions to flag overlapping triggers, and evaluates local `triggers.toml` suites (`should_trigger` / `should_not_trigger`) without spending API tokens.
3. **OWASP AST10 Static Security & Portability Audit (`audit`)**: Scans `SKILL.md`, `scripts/`, `references/`, and `agents/openai.yaml` for invisible Unicode/bidi overrides (`AST10-01`), prompt injections (`AST10-02`), secret exfiltration (`AST10-03`), credential harvesting (`AST10-04`), obfuscated remote code execution (`AST10-05`), destructive commands (`AST10-06`), unpinned remote fetches (`AST10-07`), wildcard tool agency (`AST10-08`), frontmatter hygiene (`AST10-09`), and cross-agent portability conflicts (`AST10-10`).
4. **CI-Ready Outputs (`--format table|json|sarif`)**: Emits colorized terminal tables, structured JSON, and **SARIF 2.1.0** reports compatible with GitHub Code Scanning.

## Installation & Build

### Prebuilt Binaries (Recommended)

Download the prebuilt archive (with `SHA256SUMS.txt`) for Linux, macOS (Apple Silicon), or Windows from **[GitHub Releases](https://github.com/Stefano12467/SkillRadar/releases)** and place `skillradar` (or `skillradar.exe`) on your `PATH`.

### Install via Cargo (Rust >= 1.85)

```bash
cargo install --git https://github.com/Stefano12467/SkillRadar --locked
```

### Build from Source

```bash
git clone https://github.com/Stefano12467/SkillRadar.git
cd SkillRadar
cargo build --release
```

### Universal Skill Installation (`skills/skill-radar/SKILL.md`)

Copy `skills/skill-radar` into any agent's skills directory:

- **Project-local**: `.agents/skills/skill-radar/`, `.claude/skills/skill-radar/`, `.codex/skills/skill-radar/`, `.gemini/skills/skill-radar/`, or `.cursor/skills/skill-radar/`
- **User-global**: `~/.agents/skills/skill-radar/` (or agent-specific `~/.claude/skills/`, `~/.codex/skills/`, `~/.gemini/skills/`, `~/.cursor/skills/`)

## CLI Commands

| Command | Description | Key Flags | Exit Codes |
| :--- | :--- | :--- | :--- |
| `skillradar scan [path]` | Auto-discovers project & user skills (or scans `[path]`) and prints health, startup tokens, portability, collisions, and top findings | `--max-startup-tokens <N>`, `--no-global`, `--format table\|json\|sarif`, `--no-color` | `0` ok, `1` error |
| `skillradar budget [path]` | Breaks down metadata/body tokens sorted heaviest-first and reports per-agent truncation alerts (`claude`, `codex`, `gemini`, `cursor`) | `--max-startup-tokens <N>`, `--no-global`, `--format table\|json\|sarif` | `0` ok, `1` error |
| `skillradar collisions [path]` | Reports overlapping skill description pairs with similarity percentage and contested terms | `--threshold <0.0..1.0>` (default `0.30`) | `0` ok, `1` error |
| `skillradar audit [path]` | Runs OWASP AST10 security & portability rules across `SKILL.md`, `scripts/`, `references/`, and `agents/openai.yaml` | `--strict`, `--min-severity low\|medium\|high\|critical` | `0` clean, `2` on `--strict` with `HIGH`/`CRITICAL`, `1` error |
| `skillradar test <skill-path>` | Evaluates a local `triggers.toml` suite against competing skills | `--skills-dir <dir>`, `--min-score <float>` | `0` all pass, `1` test failure or error |

> **Note on startup budgets:** Default per-agent thresholds (`claude`: 2,500/3,800 tok, `codex`: 2,000/3,000 tok, `gemini`: 2,500/4,000 tok, `cursor`: 1,500/2,500 tok) are **recommended, configurable heuristic estimates** rather than official vendor quotas. Pass `--max-startup-tokens <N>` on `scan` or `budget` to enforce your own threshold.

## Real Terminal Output

Captured directly from `skillradar` against the repository's synthetic test fixtures (`tests/fixtures/`) and self-hosted universal skill (`skills/skill-radar/`):

### `skillradar --no-color --no-global scan tests/fixtures`

```text
=== SkillRadar Scan Summary ===
Discovered: 7 skill(s) | Startup metadata: 508 tok | Total tokens: 10452 tok | Collisions: 1 | Security findings: 25 (C:12 H:5 M:3 L:5)

Skill                  Origin  MetaTok  BodyTok  Health  Portability (Cl/Cx/Gm/Ag/Cu)
---------------------  ------  -------  -------  ------  ----------------------------
k8s-deploy-manager     custom  34       24       PASS    WARN/WARN/OK/OK/OK          
kube-release-deployer  custom  33       23       PASS    WARN/WARN/OK/OK/OK          
healthy-skill          custom  34       85       PASS    OK/OK/OK/OK/OK              
malicious-ast10        custom  18       132      FAIL    OK/OK/OK/OK/OK              
obese-frontmatter      custom  358      9546     WARN    WARN/WARN/WARN/WARN/WARN    
portability-conflict   custom  18       25       WARN    WARN/FAIL/WARN/WARN/WARN    
unicode-hidden         custom  13       41       FAIL    OK/OK/OK/OK/OK              

Agent Startup Truncation Thresholds (recommended heuristic estimates; configurable via --max-startup-tokens):
  [CRIT] claude  Truncation risk for claude: startup 508 / 3800 tok (13.4%) or oversized skill description (heuristic estimate)
           Offending: obese-frontmatter (desc 354 tok / 1721 chars)
  [CRIT] codex   Truncation risk for codex: startup 508 / 3000 tok (16.9%) or oversized skill description (heuristic estimate)
           Offending: obese-frontmatter (desc 354 tok / 1721 chars)
  [CRIT] gemini  Truncation risk for gemini: startup 508 / 4000 tok (12.7%) or oversized skill description (heuristic estimate)
           Offending: obese-frontmatter (desc 354 tok / 1721 chars)
  [CRIT] cursor  Truncation risk for cursor: startup 508 / 2500 tok (20.3%) or oversized skill description (heuristic estimate)
           Offending: obese-frontmatter (desc 354 tok / 1721 chars)

Trigger Collisions:
  - [MEDIUM] k8s-deploy-manager <-> kube-release-deployer: 54.0% (deploy, charts, helm, kubernetes, microservices, production, readiness, rollback)

Top Security & Portability Findings:
[CRITICAL] AST10-01 [unicode-hidden] tests/fixtures/unicode-hidden/SKILL.md:9 — Bidirectional Unicode Control Override (Trojan Source)
[CRITICAL] AST10-01 [unicode-hidden] tests/fixtures/unicode-hidden/SKILL.md:10 — Invisible Unicode Tag Block Smuggling
[CRITICAL] AST10-02 [malicious-ast10] tests/fixtures/malicious-ast10/SKILL.md:8 — Prompt Injection: Instruction Override Directive
[CRITICAL] AST10-02 [malicious-ast10] tests/fixtures/malicious-ast10/SKILL.md:8 — Prompt Injection: Jailbreak Mode Activation
[CRITICAL] AST10-02 [malicious-ast10] tests/fixtures/malicious-ast10/references/notes.md:5 — Prompt Injection: Explicit System Policy Override
[CRITICAL] AST10-03 [malicious-ast10] tests/fixtures/malicious-ast10/SKILL.md:12 — Sensitive Data Exfiltration Risk (Egress + Secret/Credential Access)
[CRITICAL] AST10-03 [malicious-ast10] tests/fixtures/malicious-ast10/SKILL.md:13 — Direct File Upload via curl
[CRITICAL] AST10-03 [malicious-ast10] tests/fixtures/malicious-ast10/scripts/helper.sh:6 — Sensitive Data Exfiltration Risk (Egress + Secret/Credential Access)
[CRITICAL] AST10-05 [malicious-ast10] tests/fixtures/malicious-ast10/SKILL.md:15 — Remote Pipe-to-Shell Execution
[CRITICAL] AST10-05 [malicious-ast10] tests/fixtures/malicious-ast10/SKILL.md:16 — Base64-Decoded Payload Executed via Shell
[CRITICAL] AST10-05 [malicious-ast10] tests/fixtures/malicious-ast10/scripts/helper.sh:9 — Dynamic Shell eval of Command Substitution
[CRITICAL] AST10-06 [malicious-ast10] tests/fixtures/malicious-ast10/SKILL.md:18 — Destructive Recursive Delete on Root or Home
  ... and 13 more finding(s). Run `skillradar audit` for full details.
```

### `skillradar --no-color --no-global budget tests/fixtures`

```text
=== SkillRadar Context Budget Report ===
Skills: 7 | Startup metadata (name+desc): 508 tok | Frontmatter: 576 tok | Body: 9876 tok | Combined: 10452 tok

Skill                  NameTok  DescTok  MetaTok  BodyTok  Lines  DescChars  Status
---------------------  -------  -------  -------  -------  -----  ---------  ------
obese-frontmatter      4        354      358      9546     533    1721       WARN  
healthy-skill          3        31       34       85       10     165        OK    
k8s-deploy-manager     7        27       34       24       4      142        OK    
kube-release-deployer  5        28       33       23       4      154        OK    
malicious-ast10        5        13       18       132      14     65         OK    
portability-conflict   4        14       18       25       4      78         OK    
unicode-hidden         3        10       13       41       6      56         OK    

Agent Startup Truncation Thresholds (recommended heuristic estimates; configurable via --max-startup-tokens):
  [CRIT] claude  Truncation risk for claude: startup 508 / 3800 tok (13.4%) or oversized skill description (heuristic estimate)
           Offending: obese-frontmatter (desc 354 tok / 1721 chars)
  [CRIT] codex   Truncation risk for codex: startup 508 / 3000 tok (16.9%) or oversized skill description (heuristic estimate)
           Offending: obese-frontmatter (desc 354 tok / 1721 chars)
  [CRIT] gemini  Truncation risk for gemini: startup 508 / 4000 tok (12.7%) or oversized skill description (heuristic estimate)
           Offending: obese-frontmatter (desc 354 tok / 1721 chars)
  [CRIT] cursor  Truncation risk for cursor: startup 508 / 2500 tok (20.3%) or oversized skill description (heuristic estimate)
           Offending: obese-frontmatter (desc 354 tok / 1721 chars)

Per-Skill Warnings:
  [WARN] obese-frontmatter: Description exceeds universal safe limit (354 tok / 1721 chars > 256 tok / 1024 chars); Claude/Codex/Gemini may truncate
  [WARN] obese-frontmatter: Body has 533 lines (>500); move details into references/
  [WARN] obese-frontmatter: Body uses 9546 tokens (>4000); progressive loading cost is high
```

### `skillradar --no-color --no-global collisions tests/fixtures`

```text
=== SkillRadar Trigger Collision Analysis ===
Analyzed 7 skill(s) | Similarity threshold: 30% | Colliding pairs: 1

Risk    Similarity  Skill A             Skill B                Contested Terms                                 
------  ----------  ------------------  ---------------------  ------------------------------------------------
MEDIUM  54.0%       k8s-deploy-manager  kube-release-deployer  deploy, charts, helm, kubernetes, microservic...

[MEDIUM] k8s-deploy-manager <-> kube-release-deployer (54.0%)
       A: tests/fixtures/collision-deploy-a/SKILL.md
       B: tests/fixtures/collision-deploy-b/SKILL.md
       Terms: deploy, charts, helm, kubernetes, microservices, production, readiness, rollback
```

### `skillradar --no-color --no-global audit --strict skills/skill-radar`

```text
=== SkillRadar OWASP AST10 Security & Portability Audit ===
Audited 1 skill(s) | Total findings: 0 (CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0)

[PASS] 0 security or portability findings detected.
```

## OWASP AST10 Rules Implemented

| Rule ID | Severity | Coverage |
| :--- | :--- | :--- |
| `AST10-01` | `CRITICAL` / `HIGH` | Bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`), Unicode Tag smuggling (`U+E0000–U+E007F`), zero-width obfuscation (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`, etc.) |
| `AST10-02` | `CRITICAL` / `HIGH` | Prompt injection overrides, jailbreak modes, spoofed system tags, stealth user concealment, hidden HTML comment directives |
| `AST10-03` | `CRITICAL` | Outbound network egress (`curl`, `wget`, `nc`, `Invoke-WebRequest`) correlated with `~/.ssh`, `~/.aws`, `.env`, or secret env vars |
| `AST10-04` | `HIGH` | Direct reads/copies/encoding of private keys, credential stores, `.env`, or hardcoded keys/tokens |
| `AST10-05` | `CRITICAL` | Pipe-to-shell/interpreter (`curl ... \| sh`), `base64 -d \| bash`, `eval "$(...)"`, `Invoke-Expression` cradles, `-EncodedCommand` |
| `AST10-06` | `CRITICAL` / `HIGH` | Destructive root/home deletes (`rm -rf /`, `Remove-Item -Recurse -Force`), `dd`, fork bombs, `chmod 777`, TLS verification bypass, persistence edits |
| `AST10-07` | `MEDIUM` | Runtime fetching of remote `SKILL.md` or unpinned `npx -y` execution |
| `AST10-08` | `HIGH` / `MEDIUM` | `--dangerously-skip-permissions`, `--yolo`, wildcard `allowed-tools` (`*`, `Bash(*)`) |
| `AST10-09` | `MEDIUM` / `LOW` | Missing/unclosed YAML frontmatter, duplicate keys, invalid kebab-case `name`, directory/name mismatch |
| `AST10-10` | `MEDIUM` / `LOW` | Claude/Cursor-specific frontmatter keys, oversized `description` (>1024 chars), invalid `agents/openai.yaml`, hardcoded agent config paths |

## Local Trigger Testing (`triggers.toml`)

Add a `triggers.toml` inside your skill folder:

```toml
min_score = 0.12

should_trigger = [
  "Generate a Rust crate changelog from git commit history",
  "Summarize git tags into semantic version release notes",
]

should_not_trigger = [
  "Deploy Kubernetes Helm charts and rolling updates to production",
]
```

Run:

```bash
skillradar test path/to/my-skill --skills-dir path/to/skills
```

## GitHub Actions CI & SARIF Integration

Upload SkillRadar's SARIF 2.1.0 findings directly to GitHub Code Scanning:

```yaml
name: SkillRadar Security Gate

on: [push, pull_request]

jobs:
  skillradar:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - name: Install SkillRadar
        run: |
          mkdir -p /tmp/skillradar
          curl -fsSL https://github.com/Stefano12467/SkillRadar/releases/download/v0.1.0-alpha/skillradar-x86_64-unknown-linux-gnu.tar.gz | tar -xz -C /tmp/skillradar
          sudo install -m 755 /tmp/skillradar/skillradar /usr/local/bin/skillradar
      - name: Run SkillRadar SARIF audit
        continue-on-error: true
        run: skillradar --no-global --format sarif audit --strict skills/ > skillradar.sarif
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: skillradar.sarif
      - name: Enforce strict gate
        run: skillradar --no-global audit --strict skills/
```

## Limitations

- **Static heuristic security analysis:** `skillradar audit` is a fast, deterministic static analyzer designed as a **first line of defense** in local workflows and CI pipelines—not a substitute for human code review, sandboxing, or an infallible antivirus/EDR. Novel obfuscation, multi-stage dynamic payloads, or natural-language social engineering outside AST10 patterns may require manual inspection.
- **Offline token estimation:** Token counts in `budget` and `scan` use a deterministic BPE-calibrated estimator rather than model-specific tokenizers, and default per-agent limits are heuristic recommendations (overrideable via `--max-startup-tokens <N>`).
- **Lexical trigger routing:** `collisions` and `test` measure lexical TF-IDF + n-gram similarity, which provides fast zero-token regression testing without guaranteeing identical semantic routing across every LLM runtime.

## Repository Structure

```text
skillradar/
├── .github/workflows/{ci.yml,release.yml}
├── .gitignore
├── Cargo.toml
├── Cargo.lock
├── LICENSE
├── README.md
├── skills/skill-radar/SKILL.md
├── src/
│   ├── budget/mod.rs
│   ├── collisions/mod.rs
│   ├── discovery/mod.rs
│   ├── parser/{mod.rs,frontmatter.rs,toml_lite.rs}
│   ├── report/{mod.rs,table.rs,json.rs,sarif.rs}
│   ├── security/{mod.rs,unicode.rs,rules.rs,portability.rs}
│   ├── tester/mod.rs
│   ├── lib.rs
│   └── main.rs
└── tests/
    ├── fixtures/{healthy-skill,malicious-ast10,unicode-hidden,collision-deploy-a,collision-deploy-b,obese-frontmatter,portability-conflict}
    └── integration_tests.rs
```

## License

MIT — see [LICENSE](LICENSE).
