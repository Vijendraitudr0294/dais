//! T46: Verification tests for DAIS Agent Skills (`dais-agent-safety` and `dais-test-runner`)
//! against the real `dais --help` CLI output.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root should resolve")
}

fn parse_yaml_frontmatter(content: &str) -> Result<(String, String), String> {
    let normalized = content.replace("\r\n", "\n");
    let mut lines = normalized.lines();
    if lines.next() != Some("---") {
        return Err("missing opening '---' frontmatter delimiter".to_string());
    }

    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut closed = false;

    for line in lines {
        if line == "---" {
            closed = true;
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            let val = value.trim().trim_matches('"').trim_matches('\'').trim();
            match key.trim() {
                "name" => name = Some(val.to_string()),
                "description" => description = Some(val.to_string()),
                _ => {}
            }
        } else {
            return Err(format!("invalid frontmatter line: {line}"));
        }
    }

    if !closed {
        return Err("missing closing '---' frontmatter delimiter".to_string());
    }

    let name = name
        .filter(|s| !s.is_empty())
        .ok_or("missing non-empty 'name'")?;
    let description = description
        .filter(|s| !s.is_empty())
        .ok_or("missing non-empty 'description'")?;

    Ok((name, description))
}

fn extract_dais_subcommands(markdown: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let tokens: Vec<&str> = markdown
        .split(|c: char| c.is_whitespace() || c == '`')
        .filter(|t| !t.is_empty())
        .collect();

    for window in tokens.windows(2) {
        if window[0] == "dais" {
            let candidate =
                window[1].trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            if !candidate.is_empty()
                && !window[1].starts_with('-')
                && !window[1].starts_with('<')
                && candidate
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                found.insert(candidate.to_string());
            }
        }
    }
    found
}

fn parse_help_commands(help_stdout: &str) -> BTreeSet<String> {
    let mut commands = BTreeSet::new();
    let mut in_commands = false;

    for line in help_stdout.lines() {
        let trimmed = line.trim();
        if trimmed == "COMMANDS:" {
            in_commands = true;
            continue;
        }
        if in_commands {
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.ends_with(':') && !line.starts_with(' ') {
                break;
            }
            if let Some(cmd) = trimmed.split_whitespace().next() {
                commands.insert(cmd.to_string());
            }
        }
    }
    commands
}

#[test]
fn t46_skills_have_valid_frontmatter_and_required_commands() {
    let root = workspace_root();

    let safety_path = root.join("skills/dais-agent-safety/SKILL.md");
    let safety_content = fs::read_to_string(&safety_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", safety_path.display()));
    let (safety_name, safety_desc) = parse_yaml_frontmatter(&safety_content)
        .expect("dais-agent-safety frontmatter should be valid");
    assert_eq!(safety_name, "dais-agent-safety");
    assert!(!safety_desc.is_empty());

    let runner_path = root.join("skills/dais-test-runner/SKILL.md");
    let runner_content = fs::read_to_string(&runner_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", runner_path.display()));
    let (runner_name, runner_desc) = parse_yaml_frontmatter(&runner_content)
        .expect("dais-test-runner frontmatter should be valid");
    assert_eq!(runner_name, "dais-test-runner");
    assert!(!runner_desc.is_empty());

    let required = ["history", "approve", "reject", "undo", "verify"];
    let safety_cmds = extract_dais_subcommands(&safety_content);
    let runner_cmds = extract_dais_subcommands(&runner_content);

    for req in required {
        assert!(
            safety_cmds.contains(req),
            "dais-agent-safety/SKILL.md must reference `dais {req}`"
        );
        assert!(
            runner_cmds.contains(req),
            "dais-test-runner/SKILL.md must reference `dais {req}`"
        );
    }
}

#[test]
fn t46_all_skill_subcommands_exist_in_dais_cli_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_dais"))
        .arg("--help")
        .output()
        .expect("failed to execute dais --help");

    assert!(
        output.status.success(),
        "dais --help exited with status {}",
        output.status
    );

    let stdout =
        String::from_utf8(output.stdout).expect("dais --help output should be valid UTF-8");
    let cli_commands = parse_help_commands(&stdout);
    assert!(
        !cli_commands.is_empty(),
        "expected COMMANDS section in dais --help output:\n{stdout}"
    );

    let root = workspace_root();
    let safety_content = fs::read_to_string(root.join("skills/dais-agent-safety/SKILL.md"))
        .expect("failed to read skills/dais-agent-safety/SKILL.md");
    let safety_cmds = extract_dais_subcommands(&safety_content);
    assert!(
        !safety_cmds.is_empty(),
        "expected at least one `dais <subcommand>` in skills/dais-agent-safety/SKILL.md"
    );

    for cmd in &safety_cmds {
        assert!(
            cli_commands.contains(cmd),
            "subcommand `dais {cmd}` referenced in skills/dais-agent-safety/SKILL.md is missing from `dais --help` ({cli_commands:?})"
        );
    }

    let runner_content = fs::read_to_string(root.join("skills/dais-test-runner/SKILL.md"))
        .expect("failed to read skills/dais-test-runner/SKILL.md");
    let runner_cmds = extract_dais_subcommands(&runner_content);
    for cmd in &runner_cmds {
        assert!(
            cli_commands.contains(cmd),
            "subcommand `dais {cmd}` referenced in skills/dais-test-runner/SKILL.md is missing from `dais --help` ({cli_commands:?})"
        );
    }
}
