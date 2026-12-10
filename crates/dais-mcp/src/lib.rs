//! Read-only / request-only MCP server over stdio (`F-22`, `T-038`).
//!
//! Security boundary (`AGENTS.md` §6.4): DAIS's MCP server MUST ONLY expose
//! `request_approval`, `check_status`, `why_blocked`, and `list_recent_actions`.
//! It MUST NEVER expose tools that approve, undo, kill, lock down, or change policy.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use dais_approvals::{load_request_from_dir, ApprovalQueue, ApprovalStatus, NewApprovalRequest};
use dais_classify::{classify_sql, summarize_sql};
use dais_core::DecisionAction;
use dais_policy::{PolicyEngine, PolicyInput};
use dais_receipts::parse_receipts_jsonl;
use dais_receipts::shipper::hash_sql_normalized;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

pub mod gateway;

pub use gateway::{
    ArgumentRule, AuthorizedMcpCall, GatewayError, McpCallCredential, McpCallRequest,
    McpEnforcementGateway, McpGatewayPolicy, McpServerPin, ObservedToolDefinition, TaintSource,
    TaintedText, TaintedToolMetadata, ToolSchemaPin, ValidatedMcpResponse,
};

/// Allowed MCP tool names (strictly request/read-only per `AGENTS.md` §6.4).
pub const ALLOWED_TOOLS: [&str; 4] = [
    "request_approval",
    "check_status",
    "why_blocked",
    "list_recent_actions",
];

/// Errors from MCP server handling.
#[derive(Debug, Error)]
pub enum McpError {
    /// I/O error on stdio.
    #[error("MCP stdio I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON error.
    #[error("MCP JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration / state for [`McpServer`].
pub struct McpState {
    /// Approval queue used by `request_approval` and `check_status`.
    pub queue: Arc<ApprovalQueue>,
    /// Optional disk directory for reading/writing approval requests across processes.
    pub queue_dir: Option<PathBuf>,
    /// Optional compiled policy engine for `why_blocked`.
    pub policy_engine: Option<PolicyEngine>,
    /// Environment name reported by `why_blocked`.
    pub env_name: String,
    /// Whether the environment is production.
    pub env_is_production: bool,
    /// Optional JSONL receipt log path for `list_recent_actions`.
    pub receipts_path: Option<PathBuf>,
}

impl std::fmt::Debug for McpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpState")
            .field("queue_dir", &self.queue_dir)
            .field("env_name", &self.env_name)
            .finish_non_exhaustive()
    }
}

impl Default for McpState {
    fn default() -> Self {
        Self {
            queue: Arc::new(ApprovalQueue::default()),
            queue_dir: None,
            policy_engine: None,
            env_name: "production".to_string(),
            env_is_production: true,
            receipts_path: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

/// Returns the list of MCP tool definitions exposed by DAIS.
#[must_use]
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "request_approval",
            "description": "Request human approval for a held SQL statement. Generates a deterministic summary from parsed SQL; never approves it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": { "type": "string" },
                    "actor_id": { "type": "string" },
                    "env_name": { "type": "string" }
                },
                "required": ["sql"]
            }
        }),
        json!({
            "name": "check_status",
            "description": "Check whether a pending approval request is still pending, approved, rejected, or timed out.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "approval_id": { "type": "string" }
                },
                "required": ["approval_id"]
            }
        }),
        json!({
            "name": "why_blocked",
            "description": "Explain why a SQL statement is blocked or held under DAIS policy.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": { "type": "string" },
                    "actor_id": { "type": "string" }
                },
                "required": ["sql"]
            }
        }),
        json!({
            "name": "list_recent_actions",
            "description": "List recent DAIS decisions and receipts (metadata, counts, and hashes only; no row values).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }
        }),
    ]
}

/// Handles a single JSON-RPC request line and returns `Some(response_json)` (or `None` for notifications).
pub async fn handle_jsonrpc_request(state: &McpState, raw_line: &str) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(raw_line) {
        Ok(r) => r,
        Err(err) => {
            let resp = JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(json!({ "code": -32700, "message": format!("Parse error: {err}") })),
            };
            return serde_json::to_string(&resp).ok();
        }
    };

    // Notifications (no id) do not receive a JSON-RPC response.
    let id = req.id?;

    let (result, error) = match req.method.as_str() {
        "initialize" => (
            Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "dais-mcp", "version": "0.1.0" }
            })),
            None,
        ),
        "ping" => (Some(json!({})), None),
        "tools/list" => (Some(json!({ "tools": tool_definitions() })), None),
        "tools/call" => match dispatch_tool_call(state, &req.params).await {
            Ok(val) => (
                Some(json!({
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string())
                    }]
                })),
                None,
            ),
            Err((code, msg)) => (None, Some(json!({ "code": code, "message": msg }))),
        },
        other => (
            None,
            Some(json!({ "code": -32601, "message": format!("Method not found: {other}") })),
        ),
    };

    let resp = JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result,
        error,
    };
    serde_json::to_string(&resp).ok()
}

async fn dispatch_tool_call(state: &McpState, params: &Value) -> Result<Value, (i32, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing tool 'name'".to_string()))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "request_approval" => tool_request_approval(state, &args).await,
        "check_status" => tool_check_status(state, &args).await,
        "why_blocked" => tool_why_blocked(state, &args),
        "list_recent_actions" => tool_list_recent_actions(state, &args).await,
        other => Err((
            -32602,
            format!("unknown or disallowed tool '{other}'; DAIS MCP only exposes request_approval, check_status, why_blocked, list_recent_actions"),
        )),
    }
}

async fn tool_request_approval(state: &McpState, args: &Value) -> Result<Value, (i32, String)> {
    let sql = args
        .get("sql")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "request_approval requires 'sql'".to_string()))?;
    let actor_id = args
        .get("actor_id")
        .and_then(Value::as_str)
        .unwrap_or("mcp-agent")
        .to_string();
    let env_name = args
        .get("env_name")
        .and_then(Value::as_str)
        .unwrap_or(&state.env_name)
        .to_string();

    let classified = classify_sql(sql).map_err(|e| (-32602, e.to_string()))?;
    let tables = classified
        .first()
        .map(|s| s.tables.clone())
        .unwrap_or_default();
    let summary = summarize_sql(sql, None)
        .map_err(|e| (-32602, e.to_string()))?
        .into_iter()
        .next()
        .unwrap_or_else(|| "Executes SQL statement".to_string());

    let req = state
        .queue
        .submit(
            NewApprovalRequest {
                actor_id,
                env_name,
                rule: "agent_requested".to_string(),
                summary: summary.clone(),
                estimated_rows: None,
                tables,
                sql_hash: hash_sql_normalized(sql),
            },
            Duration::from_secs(300),
        )
        .await
        .map_err(|e| (-32000, e.to_string()))?;

    Ok(json!({
        "approval_id": req.id,
        "status": "pending",
        "summary": summary
    }))
}

async fn tool_check_status(state: &McpState, args: &Value) -> Result<Value, (i32, String)> {
    let id = args
        .get("approval_id")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "check_status requires 'approval_id'".to_string()))?;

    let req = if let Some(found) = state.queue.get(id).await {
        Some(found)
    } else if let Some(dir) = &state.queue_dir {
        load_request_from_dir(dir, id).ok()
    } else {
        None
    };

    let Some(req) = req else {
        return Err((-32004, format!("approval request '{id}' not found")));
    };

    let status_val = match &req.status {
        ApprovalStatus::Pending => json!({ "status": "pending" }),
        ApprovalStatus::Approved {
            approver,
            resolved_at,
        } => json!({
            "status": "approved",
            "approver": approver,
            "resolved_at": resolved_at
        }),
        ApprovalStatus::Rejected {
            actor,
            reason,
            resolved_at,
        } => json!({
            "status": "rejected",
            "actor": actor,
            "reason": reason,
            "resolved_at": resolved_at
        }),
        ApprovalStatus::TimedOut { resolved_at } => json!({
            "status": "timed_out",
            "resolved_at": resolved_at
        }),
    };

    Ok(json!({
        "approval_id": req.id,
        "summary": req.summary,
        "resolution": status_val
    }))
}

fn tool_why_blocked(state: &McpState, args: &Value) -> Result<Value, (i32, String)> {
    let sql = args
        .get("sql")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "why_blocked requires 'sql'".to_string()))?;
    let actor_id = args
        .get("actor_id")
        .and_then(Value::as_str)
        .unwrap_or("mcp-agent");

    let stmts = classify_sql(sql).map_err(|e| (-32602, e.to_string()))?;
    let summary = summarize_sql(sql, None)
        .map_err(|e| (-32602, e.to_string()))?
        .into_iter()
        .next()
        .unwrap_or_else(|| "Executes SQL statement".to_string());

    if let (Some(engine), Some(stmt)) = (&state.policy_engine, stmts.first()) {
        let dec = engine
            .evaluate(&PolicyInput {
                actor_id,
                is_agent: true,
                agent_write_allowed: true,
                env_name: &state.env_name,
                env_is_production: state.env_is_production,
                statement: stmt,
                estimated_rows: None,
            })
            .map_err(|e| (-32000, e.to_string()))?;
        let action_str = match dec.action {
            DecisionAction::Allow => "allow",
            DecisionAction::Block => "block",
            DecisionAction::Hold => "hold",
            DecisionAction::Quarantine => "quarantine",
        };
        return Ok(json!({
            "action": action_str,
            "rule": dec.rule,
            "reason": dec.reason,
            "summary": summary
        }));
    }

    Ok(json!({
        "action": "unknown",
        "rule": null,
        "reason": "No policy engine loaded; inspect DAIS proxy logs or .dais.yaml",
        "summary": summary
    }))
}

async fn tool_list_recent_actions(state: &McpState, args: &Value) -> Result<Value, (i32, String)> {
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .min(100) as usize;

    if let Some(path) = &state.receipts_path {
        if path.exists() {
            let contents = fs::read_to_string(path).map_err(|e| (-32000, e.to_string()))?;
            let receipts = parse_receipts_jsonl(&contents).map_err(|e| (-32000, e.to_string()))?;
            let recent: Vec<Value> = receipts
                .into_iter()
                .rev()
                .take(limit)
                .map(|r| {
                    json!({
                        "id": r.id,
                        "ts": r.ts,
                        "kind": r.action.kind,
                        "tables": r.action.tables,
                        "rows": r.action.rows,
                        "result": r.decision.result,
                        "rule": r.decision.rule
                    })
                })
                .collect();
            return Ok(json!({ "actions": recent }));
        }
    }

    let pending: Vec<Value> = state
        .queue
        .list_pending()
        .await
        .into_iter()
        .take(limit)
        .map(|r| {
            json!({
                "id": r.id,
                "ts": r.created_at,
                "summary": r.summary,
                "tables": r.tables,
                "result": "pending",
                "rule": r.rule
            })
        })
        .collect();
    Ok(json!({ "actions": pending }))
}

/// Runs the MCP stdio server loop until EOF on stdin.
///
/// # Errors
/// Returns [`McpError::Io`] if reading stdin or writing stdout fails.
pub async fn run_stdio_server(state: Arc<McpState>) -> Result<(), McpError> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_jsonrpc_request(&state, trimmed).await {
            stdout.write_all(resp.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

/// Returns the `.mcp.json` / Claude Code & Cursor MCP server configuration snippet (`F-22`).
#[must_use]
pub fn mcp_config_template() -> Value {
    json!({
        "mcpServers": {
            "dais": {
                "command": "dais",
                "args": ["mcp"]
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn exposes_only_the_four_allowed_tools_and_no_privileged_tools() {
        let defs = tool_definitions();
        let names: BTreeSet<&str> = defs
            .iter()
            .filter_map(|d| d.get("name").and_then(Value::as_str))
            .collect();

        let expected: BTreeSet<&str> = ALLOWED_TOOLS.into_iter().collect();
        assert_eq!(names, expected);

        for forbidden in [
            "approve",
            "reject",
            "undo",
            "kill",
            "lockdown",
            "update_policy",
            "change_policy",
        ] {
            assert!(
                !names.contains(forbidden),
                "forbidden tool exposed: {forbidden}"
            );
        }
    }

    #[tokio::test]
    async fn mcp_roundtrip_initialize_list_request_and_check_status() {
        let state = McpState::default();

        let init = handle_jsonrpc_request(
            &state,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .await
        .unwrap();
        assert!(init.contains("dais-mcp"));

        let list =
            handle_jsonrpc_request(&state, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
                .await
                .unwrap();
        assert!(list.contains("request_approval"));
        assert!(list.contains("why_blocked"));

        let req_resp = handle_jsonrpc_request(
            &state,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"request_approval","arguments":{"sql":"DELETE FROM customers WHERE city = 'Pune';","actor_id":"claude-code"}}}"#,
        )
        .await
        .unwrap();
        let req_val: Value = serde_json::from_str(&req_resp).unwrap();
        let text = req_val["result"]["content"][0]["text"].as_str().unwrap();
        let inner: Value = serde_json::from_str(text).unwrap();
        let approval_id = inner["approval_id"].as_str().unwrap().to_string();
        assert_eq!(inner["status"], "pending");
        assert!(inner["summary"].as_str().unwrap().contains("customers"));

        let status_call = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "check_status", "arguments": { "approval_id": approval_id } }
        }))
        .unwrap();
        let status_resp = handle_jsonrpc_request(&state, &status_call).await.unwrap();
        assert!(status_resp.contains("pending"));

        // Attempting to call a privileged/unknown tool fails cleanly.
        let bad_resp = handle_jsonrpc_request(
            &state,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"approve","arguments":{}}}"#,
        )
        .await
        .unwrap();
        assert!(bad_resp.contains("error"));
    }
}
