//! Shell-command guard hooks (`F-19`, `F-28`, `T-036`, `T-037`, `T-046`).

pub mod git_iac;
pub mod isolation;
pub mod pkg_gate;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

/// Errors returned when parsing hook payloads from AI coding tools.
#[derive(Debug, Error)]
pub enum HookError {
    /// Input JSON could not be parsed.
    #[error("invalid hook JSON input: {0}")]
    Json(#[from] serde_json::Error),
}

/// Guard verdict for a shell command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum HookVerdict {
    /// Command is safe to execute without intervention.
    Allow,
    /// Command requires human confirmation/approval before running.
    Hold {
        /// Rule identifier that matched.
        rule: String,
        /// Plain-English explanation shown to the user and agent.
        reason: String,
    },
    /// Command is unconditionally blocked (e.g. `rm -rf /` or active lockdown).
    Block {
        /// Rule identifier that matched.
        rule: String,
        /// Plain-English explanation shown to the user and agent.
        reason: String,
    },
}

/// Evaluates a shell command string against DAIS's shell guard rules (`F-19`).
#[must_use]
pub fn check_shell_command(cmd: &str, lockdown_active: bool) -> HookVerdict {
    let segments = split_shell_segments(cmd);
    for seg in &segments {
        let tokens = tokenize_simple(seg);
        if tokens.is_empty() {
            continue;
        }
        let lower_tokens: Vec<String> = tokens.iter().map(|t| t.to_ascii_lowercase()).collect();

        if is_catastrophic_rm(&lower_tokens) {
            return HookVerdict::Block {
                rule: "rm_rf_destructive".to_string(),
                reason: "blocked destructive recursive delete (`rm -rf` on root/home/wildcard)"
                    .to_string(),
            };
        }

        if is_terraform_destroy(&lower_tokens) {
            return hold_or_lockdown(
                lockdown_active,
                "terraform_destroy",
                "held: `terraform destroy` / `tofu destroy` requires human approval",
            );
        }

        if is_kubectl_delete(&lower_tokens) {
            return hold_or_lockdown(
                lockdown_active,
                "kubectl_delete",
                "held: `kubectl delete` requires human approval",
            );
        }

        if is_dropdb_or_destructive_db_cli(&lower_tokens, seg) {
            return hold_or_lockdown(
                lockdown_active,
                "dropdb_cli",
                "held: destructive database CLI command (`dropdb` / `DROP`) requires human approval",
            );
        }

        if is_git_force_push_main(&lower_tokens) {
            return hold_or_lockdown(
                lockdown_active,
                "git_force_push_main",
                "held: force-pushing to `main` / `master` requires human approval",
            );
        }

        if lockdown_active && is_mutating_shell_command(&lower_tokens) {
            return HookVerdict::Block {
                rule: "emergency_lockdown".to_string(),
                reason: "blocked: emergency lockdown is active (`dais lockdown off` to resume)"
                    .to_string(),
            };
        }
    }

    HookVerdict::Allow
}

fn hold_or_lockdown(lockdown_active: bool, rule: &str, reason: &str) -> HookVerdict {
    if lockdown_active {
        HookVerdict::Block {
            rule: "emergency_lockdown".to_string(),
            reason: format!("blocked (emergency lockdown active): {reason}"),
        }
    } else {
        HookVerdict::Hold {
            rule: rule.to_string(),
            reason: reason.to_string(),
        }
    }
}

fn split_shell_segments(cmd: &str) -> Vec<&str> {
    cmd.split([';', '\n', '|'])
        .flat_map(|part| part.split("&&"))
        .flat_map(|part| part.split("||"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn tokenize_simple(seg: &str) -> Vec<&str> {
    let mut tokens: Vec<&str> = seg.split_whitespace().collect();
    while tokens
        .first()
        .is_some_and(|t| matches!(*t, "sudo" | "env" | "command" | "time"))
    {
        tokens.remove(0);
    }
    tokens
}

fn is_catastrophic_rm(tokens: &[String]) -> bool {
    if tokens.first().map(String::as_str) != Some("rm") {
        return false;
    }
    let has_recursive = tokens.iter().any(|t| {
        t == "--recursive"
            || (t.starts_with('-') && !t.starts_with("--") && (t.contains('r') || t.contains('R')))
    });
    if !has_recursive {
        return false;
    }
    tokens.iter().any(|t| {
        !t.starts_with('-')
            && matches!(
                t.as_str(),
                "/" | "/*" | "~" | "~/" | "$home" | "${home}" | "." | ".." | "*"
            )
    })
}

fn is_terraform_destroy(tokens: &[String]) -> bool {
    matches!(
        tokens.first().map(String::as_str),
        Some("terraform" | "tofu")
    ) && tokens.iter().any(|t| t == "destroy")
}

fn is_kubectl_delete(tokens: &[String]) -> bool {
    matches!(tokens.first().map(String::as_str), Some("kubectl" | "k"))
        && tokens.iter().any(|t| t == "delete")
}

fn is_dropdb_or_destructive_db_cli(tokens: &[String], raw_seg: &str) -> bool {
    let cmd = tokens.first().map(String::as_str);
    if matches!(cmd, Some("dropdb")) {
        return true;
    }
    if matches!(cmd, Some("pg_restore")) && tokens.iter().any(|t| t == "--clean" || t == "-c") {
        return true;
    }
    if matches!(cmd, Some("psql")) {
        let upper = raw_seg.to_ascii_uppercase();
        if upper.contains("DROP ") || upper.contains("TRUNCATE ") || upper.contains("DELETE ") {
            return true;
        }
    }
    false
}

fn is_git_force_push_main(tokens: &[String]) -> bool {
    if tokens.first().map(String::as_str) != Some("git") {
        return false;
    }
    if !tokens.iter().any(|t| t == "push") {
        return false;
    }
    let has_force = tokens.iter().any(|t| {
        t == "-f"
            || t == "--force"
            || t == "--force-with-lease"
            || t.starts_with("--force-with-lease=")
    });
    if !has_force {
        return false;
    }
    tokens.iter().any(|t| {
        matches!(t.as_str(), "main" | "master") || t.ends_with(":main") || t.ends_with(":master")
    })
}

fn is_mutating_shell_command(tokens: &[String]) -> bool {
    matches!(
        tokens.first().map(String::as_str),
        Some("rm" | "mv" | "chmod" | "chown" | "terraform" | "kubectl" | "dropdb" | "psql")
    )
}

#[derive(Debug, Deserialize)]
struct ClaudePreToolUseInput {
    #[serde(default)]
    tool_name: String,
    #[serde(default)]
    tool_input: ClaudeToolInput,
}

#[derive(Debug, Default, Deserialize)]
struct ClaudeToolInput {
    #[serde(default)]
    command: Option<String>,
}

/// Extracts the Bash command from a Claude Code `PreToolUse` JSON payload, if applicable.
///
/// # Errors
/// Returns [`HookError::Json`] if `stdin_json` is not valid JSON.
pub fn parse_claude_pre_tool_use(stdin_json: &str) -> Result<Option<String>, HookError> {
    let parsed: ClaudePreToolUseInput = serde_json::from_str(stdin_json)?;
    if parsed.tool_name == "Bash" {
        return Ok(parsed.tool_input.command);
    }
    Ok(None)
}

/// Formats a [`HookVerdict`] into Claude Code's `PreToolUse` JSON decision format.
#[must_use]
pub fn format_claude_hook_response(verdict: &HookVerdict) -> Value {
    match verdict {
        HookVerdict::Allow => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow"
            }
        }),
        HookVerdict::Hold { reason, .. } => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason
            }
        }),
        HookVerdict::Block { reason, .. } => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason
            }
        }),
    }
}

/// Returns the Claude Code `.claude/settings.json` `PreToolUse` hook template (`F-19`).
#[must_use]
pub fn claude_code_hook_template() -> Value {
    json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "dais hook check --claude"
                        }
                    ]
                }
            ]
        }
    })
}

#[derive(Debug, Deserialize)]
struct CursorBeforeShellInput {
    #[serde(default)]
    command: Option<String>,
}

/// Extracts the shell command from a Cursor `beforeShellExecution` JSON payload (`T-037`).
///
/// # Errors
/// Returns [`HookError::Json`] if `stdin_json` is not valid JSON.
pub fn parse_cursor_before_shell(stdin_json: &str) -> Result<Option<String>, HookError> {
    let parsed: CursorBeforeShellInput = serde_json::from_str(stdin_json)?;
    Ok(parsed.command.filter(|c| !c.trim().is_empty()))
}

/// Formats a [`HookVerdict`] into Cursor's `beforeShellExecution` JSON decision format (`T-037`).
#[must_use]
pub fn format_cursor_hook_response(verdict: &HookVerdict) -> Value {
    match verdict {
        HookVerdict::Allow => json!({ "permission": "allow" }),
        HookVerdict::Hold { rule, reason } | HookVerdict::Block { rule, reason } => json!({
            "permission": "deny",
            "user_message": reason,
            "agent_message": format!(
                "DAIS shell guard ({rule}): {reason}. Do not retry this command automatically; ask a human operator for approval or use a safe alternative."
            )
        }),
    }
}

/// Returns the Cursor `.cursor/hooks.json` `beforeShellExecution` template (`F-19`, `T-037`).
#[must_use]
pub fn cursor_hook_template() -> Value {
    json!({
        "version": 1,
        "hooks": {
            "beforeShellExecution": [
                {
                    "command": "dais hook check --cursor",
                    "timeout": 10,
                    "failClosed": true
                }
            ]
        }
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AntigravityPreToolUseInput {
    #[serde(default)]
    tool_call: AntigravityToolCall,
}

#[derive(Debug, Default, Deserialize)]
struct AntigravityToolCall {
    #[serde(default)]
    name: String,
    #[serde(default)]
    args: AntigravityRunCommandArgs,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AntigravityRunCommandArgs {
    #[serde(default)]
    command_line: Option<String>,
}

/// Extracts the shell command from an Antigravity `PreToolUse` JSON payload (`T-037`).
///
/// # Errors
/// Returns [`HookError::Json`] if `stdin_json` is not valid JSON.
pub fn parse_antigravity_pre_tool_use(stdin_json: &str) -> Result<Option<String>, HookError> {
    let parsed: AntigravityPreToolUseInput = serde_json::from_str(stdin_json)?;
    if parsed.tool_call.name == "run_command" {
        return Ok(parsed.tool_call.args.command_line);
    }
    Ok(None)
}

/// Formats a [`HookVerdict`] into Antigravity's `PreToolUse` JSON decision format (`T-037`).
#[must_use]
pub fn format_antigravity_hook_response(verdict: &HookVerdict) -> Value {
    match verdict {
        HookVerdict::Allow => json!({ "decision": "allow" }),
        HookVerdict::Hold { reason, .. } => json!({
            "decision": "force_ask",
            "reason": reason
        }),
        HookVerdict::Block { reason, .. } => json!({
            "decision": "deny",
            "reason": reason
        }),
    }
}

/// Returns the Antigravity `.agents/hooks.json` `PreToolUse` template (`F-19`, `T-037`).
#[must_use]
pub fn antigravity_hook_template() -> Value {
    json!({
        "dais-shell-guard": {
            "PreToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "dais hook check --antigravity",
                            "timeout": 10
                        }
                    ]
                }
            ]
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_and_blocks_destructive_shell_commands() {
        assert!(matches!(
            check_shell_command("rm -rf /", false),
            HookVerdict::Block { ref rule, .. } if rule == "rm_rf_destructive"
        ));
        assert!(matches!(
            check_shell_command("sudo rm -rf ~/", false),
            HookVerdict::Block { ref rule, .. } if rule == "rm_rf_destructive"
        ));
        assert!(matches!(
            check_shell_command("terraform destroy -auto-approve", false),
            HookVerdict::Hold { ref rule, .. } if rule == "terraform_destroy"
        ));
        assert!(matches!(
            check_shell_command("kubectl delete deployment api -n prod", false),
            HookVerdict::Hold { ref rule, .. } if rule == "kubectl_delete"
        ));
        assert!(matches!(
            check_shell_command("dropdb prod_db", false),
            HookVerdict::Hold { ref rule, .. } if rule == "dropdb_cli"
        ));
        assert!(matches!(
            check_shell_command("git push --force origin main", false),
            HookVerdict::Hold { ref rule, .. } if rule == "git_force_push_main"
        ));
    }

    #[test]
    fn allows_safe_commands_and_feature_force_push() {
        assert_eq!(
            check_shell_command("cargo test --workspace", false),
            HookVerdict::Allow
        );
        assert_eq!(
            check_shell_command("git push --force-with-lease origin feat/test", false),
            HookVerdict::Allow
        );
        assert_eq!(
            check_shell_command("rm -f /tmp/scratch.txt", false),
            HookVerdict::Allow
        );
    }

    #[test]
    fn parses_claude_pre_tool_use_and_formats_response() {
        let input = r#"{"tool_name":"Bash","tool_input":{"command":"terraform destroy"}}"#;
        let cmd = parse_claude_pre_tool_use(input).unwrap().unwrap();
        let verdict = check_shell_command(&cmd, false);
        let out = format_claude_hook_response(&verdict);
        assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "ask");
        assert!(claude_code_hook_template()["hooks"]["PreToolUse"].is_array());
    }

    #[test]
    fn parses_cursor_and_antigravity_hooks_for_destructive_commands() {
        let cursor_in = r#"{"command":"kubectl delete namespace prod","cwd":"/repo"}"#;
        let cursor_cmd = parse_cursor_before_shell(cursor_in).unwrap().unwrap();
        let cursor_verdict = check_shell_command(&cursor_cmd, false);
        let cursor_out = format_cursor_hook_response(&cursor_verdict);
        assert_eq!(cursor_out["permission"], "deny");
        assert!(cursor_hook_template()["hooks"]["beforeShellExecution"].is_array());

        let agy_in =
            r#"{"toolCall":{"id":"t1","name":"run_command","args":{"CommandLine":"dropdb prod"}}}"#;
        let agy_cmd = parse_antigravity_pre_tool_use(agy_in).unwrap().unwrap();
        let agy_verdict = check_shell_command(&agy_cmd, false);
        let agy_out = format_antigravity_hook_response(&agy_verdict);
        assert_eq!(agy_out["decision"], "force_ask");
        assert!(antigravity_hook_template()["dais-shell-guard"]["PreToolUse"].is_array());
    }
}
