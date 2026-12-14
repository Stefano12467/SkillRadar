use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_skillradar")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn self_skill_passes_strict_audit_with_zero_findings() {
    let skill_dir = repo_root().join("skills").join("skill-radar");
    let output = Command::new(bin_path())
        .args(["--no-global", "--format", "json", "audit", "--strict"])
        .arg(&skill_dir)
        .output()
        .expect("run skillradar audit");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(val["data"]["counts"]["total"], 0);
}

#[test]
fn healthy_fixture_passes_strict_audit_with_zero_findings() {
    let fixture = repo_root().join("tests").join("fixtures").join("healthy-skill");
    let output = Command::new(bin_path())
        .args(["--no-global", "--format", "json", "audit", "--strict"])
        .arg(&fixture)
        .output()
        .expect("run audit on healthy-skill");

    assert_eq!(output.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    assert_eq!(val["data"]["counts"]["total"], 0);
}

#[test]
fn strict_audit_detects_all_malicious_fixtures_and_returns_exit_2() {
    let fixtures = repo_root().join("tests").join("fixtures");
    let output = Command::new(bin_path())
        .args(["--no-global", "--format", "json", "audit", "--strict"])
        .arg(&fixtures)
        .output()
        .expect("run audit on fixtures");

    assert_eq!(output.status.code(), Some(2));
    let val: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    let findings = val["data"]["findings"].as_array().expect("findings array");

    let rule_ids: BTreeSet<&str> = findings
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();

    assert!(rule_ids.contains("AST10-01"), "missing Unicode AST10-01: {rule_ids:?}");
    assert!(rule_ids.contains("AST10-02"), "missing prompt injection AST10-02: {rule_ids:?}");
    assert!(rule_ids.contains("AST10-03"), "missing exfiltration AST10-03: {rule_ids:?}");
    assert!(rule_ids.contains("AST10-04"), "missing credential harvest AST10-04: {rule_ids:?}");
    assert!(rule_ids.contains("AST10-05"), "missing obfuscated RCE AST10-05: {rule_ids:?}");
    assert!(rule_ids.contains("AST10-06"), "missing destructive cmd AST10-06: {rule_ids:?}");
    assert!(rule_ids.contains("AST10-08"), "missing wildcard tool AST10-08: {rule_ids:?}");
    assert!(rule_ids.contains("AST10-09"), "missing frontmatter hygiene AST10-09: {rule_ids:?}");
    assert!(rule_ids.contains("AST10-10"), "missing portability AST10-10: {rule_ids:?}");

    // Ensure companion files in scripts/ and references/ were scanned
    assert!(
        findings
            .iter()
            .any(|f| f["file"].as_str().unwrap().contains("scripts/helper.sh")),
        "scripts/helper.sh must be scanned"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["file"].as_str().unwrap().contains("references/notes.md")),
        "references/notes.md must be scanned"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["file"].as_str().unwrap().contains("agents/openai.yaml")),
        "agents/openai.yaml must be scanned"
    );
}

#[test]
fn sarif_output_conforms_to_2_1_0_across_subcommands() {
    let fixtures = repo_root().join("tests").join("fixtures");
    for sub in ["audit", "scan", "budget", "collisions"] {
        let output = Command::new(bin_path())
            .args(["--no-global", "--format", "sarif", sub])
            .arg(&fixtures)
            .output()
            .expect("run sarif subcommand");
        assert_eq!(output.status.code(), Some(0), "subcommand {sub} failed");

        let sarif: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("invalid sarif for {sub}: {e}"));
        assert_eq!(sarif["version"], "2.1.0");
        assert!(sarif["$schema"].as_str().unwrap().contains("sarif-2.1.0"));

        let driver = &sarif["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "SkillRadar");
        let rules = driver["rules"].as_array().unwrap();
        let declared_rules: BTreeSet<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();

        for res in sarif["runs"][0]["results"].as_array().unwrap() {
            let rid = res["ruleId"].as_str().unwrap();
            assert!(
                declared_rules.contains(rid),
                "SARIF result ruleId {rid} missing from driver.rules in {sub}"
            );
            let loc = &res["locations"][0]["physicalLocation"];
            assert!(loc["region"]["startLine"].as_u64().unwrap() >= 1);
            let uri = loc["artifactLocation"]["uri"].as_str().unwrap();
            assert!(!uri.contains('\\'), "URI must use forward slashes: {uri}");
            assert!(!uri.contains(':'), "SARIF URI inside repo must be relative: {uri}");
            assert!(
                uri.starts_with("tests/fixtures/"),
                "SARIF URI should be repo-relative: {uri}"
            );
        }
    }
}

#[test]
fn budget_command_orders_heaviest_first_and_alerts_agents() {
    let fixtures = repo_root().join("tests").join("fixtures");
    let output = Command::new(bin_path())
        .args(["--no-global", "--format", "json", "budget"])
        .arg(&fixtures)
        .output()
        .expect("run budget");
    assert_eq!(output.status.code(), Some(0));

    let val: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    let skills = val["data"]["skills"].as_array().unwrap();
    assert_eq!(skills[0]["name"], "obese-frontmatter");
    assert!(skills[0]["metadata_tokens"].as_u64().unwrap() > 200);

    let alerts = val["data"]["agent_alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 4);
    for a in alerts {
        assert_eq!(a["status"], "critical");
    }

    let healthy = fixtures.join("healthy-skill");
    let custom_strict = Command::new(bin_path())
        .args([
            "--no-global",
            "--format",
            "json",
            "budget",
            "--max-startup-tokens",
            "20",
        ])
        .arg(&healthy)
        .output()
        .expect("run budget with --max-startup-tokens 20");
    assert_eq!(custom_strict.status.code(), Some(0));
    let strict_val: serde_json::Value = serde_json::from_slice(&custom_strict.stdout).unwrap();
    assert_eq!(strict_val["data"]["custom_max_startup_tokens"], 20);
    for a in strict_val["data"]["agent_alerts"].as_array().unwrap() {
        assert_eq!(a["status"], "critical");
        assert_eq!(a["critical_limit"], 20);
    }

    let custom_relaxed = Command::new(bin_path())
        .args([
            "--no-global",
            "--format",
            "json",
            "budget",
            "--max-startup-tokens",
            "500",
        ])
        .arg(&healthy)
        .output()
        .expect("run budget with --max-startup-tokens 500");
    assert_eq!(custom_relaxed.status.code(), Some(0));
    let relaxed_val: serde_json::Value = serde_json::from_slice(&custom_relaxed.stdout).unwrap();
    for a in relaxed_val["data"]["agent_alerts"].as_array().unwrap() {
        assert_eq!(a["status"], "ok");
    }

    let zero_err = Command::new(bin_path())
        .args(["--no-global", "budget", "--max-startup-tokens", "0"])
        .arg(&healthy)
        .output()
        .expect("run budget with --max-startup-tokens 0");
    assert_eq!(zero_err.status.code(), Some(1));
}

#[test]
fn collisions_command_detects_overlapping_kubernetes_pair() {
    let fixtures = repo_root().join("tests").join("fixtures");
    let output = Command::new(bin_path())
        .args(["--no-global", "--format", "json", "collisions"])
        .arg(&fixtures)
        .output()
        .expect("run collisions");
    assert_eq!(output.status.code(), Some(0));

    let val: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid json");
    let pairs = val["data"]["pairs"].as_array().unwrap();
    assert!(pairs.iter().any(|p| {
        let a = p["skill_a"].as_str().unwrap();
        let b = p["skill_b"].as_str().unwrap();
        (a == "k8s-deploy-manager" && b == "kube-release-deployer")
            || (a == "kube-release-deployer" && b == "k8s-deploy-manager")
    }));
}

#[test]
fn test_command_passes_healthy_suite_and_fails_bad_suite() {
    let fixtures = repo_root().join("tests").join("fixtures");
    let healthy = fixtures.join("healthy-skill");
    let ok_out = Command::new(bin_path())
        .args(["--no-global", "--format", "json", "test"])
        .arg(&healthy)
        .arg("--skills-dir")
        .arg(&fixtures)
        .output()
        .expect("run skillradar test");
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&ok_out.stdout)
    );
    let ok_val: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_val["data"]["passed_cases"], 8);
    assert_eq!(ok_val["data"]["failed_cases"], 0);

    // Negative test: a failing suite must exit with 1
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let tmp = std::env::temp_dir().join(format!("skillradar_fail_suite_{nanos}"));
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        tmp.join("SKILL.md"),
        "---\nname: tiny-skill\ndescription: Format JSON payloads cleanly.\n---\nBody\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("triggers.toml"),
        "should_trigger = [\"quantum astrophysics simulator\"]\n",
    )
    .unwrap();

    let fail_out = Command::new(bin_path())
        .args(["--no-global", "--format", "json", "test"])
        .arg(&tmp)
        .output()
        .expect("run failing trigger test");
    assert_eq!(fail_out.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&tmp);
}
