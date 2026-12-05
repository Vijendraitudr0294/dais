//! Slack webhook notifications and HMAC-SHA256 signed interactive callbacks (`F-17`, `T-034`).

use std::fmt::Write as _;

use hmac::{Hmac, Mac as _};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use thiserror::Error;

use crate::{ApprovalError, ApprovalQueue, ApprovalRequest};

type HmacSha256 = Hmac<Sha256>;

/// Maximum age/skew (seconds) allowed for `X-Slack-Request-Timestamp` (Slack 5-minute window).
pub const SLACK_TIMESTAMP_WINDOW_SECS: i64 = 300;

/// Action ID for the Slack Approve button.
pub const SLACK_ACTION_APPROVE: &str = "dais_approve";
/// Action ID for the Slack Reject button.
pub const SLACK_ACTION_REJECT: &str = "dais_reject";

/// Errors from Slack webhook posting or callback signature verification.
#[derive(Debug, Error)]
pub enum SlackError {
    /// Missing or invalid `X-Slack-Request-Timestamp`.
    #[error("invalid or expired Slack request timestamp: {0}")]
    InvalidTimestamp(String),

    /// Signature header did not match the HMAC-SHA256 of the request body.
    #[error("forged or invalid Slack signature")]
    InvalidSignature,

    /// Callback payload could not be parsed.
    #[error("malformed Slack interaction payload: {0}")]
    MalformedPayload(String),

    /// Unsupported or missing action in Slack callback.
    #[error("unsupported Slack action '{0}'")]
    UnsupportedAction(String),

    /// Approval queue rejected the operation.
    #[error("approval queue error: {0}")]
    Approval(#[from] ApprovalError),

    /// HTTP request to Slack webhook failed.
    #[error("Slack webhook request failed: {0}")]
    Http(String),
}

/// Builds a Slack Block Kit message with Approve and Reject buttons for `req`.
#[must_use]
pub fn build_slack_approval_payload(req: &ApprovalRequest) -> Value {
    json!({
        "text": format!("DAIS approval required ({}) — {}", req.env_name, req.summary),
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": format!("DAIS Approval Required [{}]", req.env_name)
                }
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!(
                        "*Summary:* {}\n*Actor:* `{}`  |  *Rule:* `{}`  |  *Request:* `{}`",
                        req.summary, req.actor_id, req.rule, req.id
                    )
                }
            },
            {
                "type": "actions",
                "block_id": format!("dais_approval_{}", req.id),
                "elements": [
                    {
                        "type": "button",
                        "text": { "type": "plain_text", "text": "Approve" },
                        "style": "primary",
                        "action_id": SLACK_ACTION_APPROVE,
                        "value": req.id
                    },
                    {
                        "type": "button",
                        "text": { "type": "plain_text", "text": "Reject" },
                        "style": "danger",
                        "action_id": SLACK_ACTION_REJECT,
                        "value": req.id
                    }
                ]
            }
        ]
    })
}

/// Posts an interactive approval request message to a Slack incoming webhook URL.
///
/// # Errors
/// Returns [`SlackError::Http`] if the request fails or Slack returns a non-success status.
pub async fn post_slack_webhook(
    webhook_url: &str,
    req: &ApprovalRequest,
) -> Result<(), SlackError> {
    let payload = build_slack_approval_payload(req);
    let client = reqwest::Client::new();
    let resp = client
        .post(webhook_url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| SlackError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(SlackError::Http(format!(
            "Slack webhook returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

/// Computes the Slack `v0=<hex>` signature for a timestamp and raw request body.
///
/// # Errors
/// Returns [`SlackError::InvalidSignature`] if HMAC key initialisation fails.
pub fn compute_slack_signature(
    signing_secret: &str,
    timestamp: &str,
    raw_body: &[u8],
) -> Result<String, SlackError> {
    let mut mac = HmacSha256::new_from_slice(signing_secret.as_bytes())
        .map_err(|_| SlackError::InvalidSignature)?;
    mac.update(b"v0:");
    mac.update(timestamp.as_bytes());
    mac.update(b":");
    mac.update(raw_body);
    let tag = mac.finalize().into_bytes();
    let mut out = String::with_capacity(3 + tag.len() * 2);
    out.push_str("v0=");
    for b in tag {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Verifies `X-Slack-Request-Timestamp` and `X-Slack-Signature` (`v0=...`) in constant time.
///
/// # Errors
/// Returns [`SlackError::InvalidTimestamp`] if expired/skewed, or [`SlackError::InvalidSignature`] if forged.
pub fn verify_slack_signature(
    signing_secret: &str,
    timestamp_header: &str,
    signature_header: &str,
    raw_body: &[u8],
    now_unix: i64,
) -> Result<(), SlackError> {
    let ts: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| SlackError::InvalidTimestamp(timestamp_header.to_string()))?;
    if (now_unix - ts).abs() > SLACK_TIMESTAMP_WINDOW_SECS {
        return Err(SlackError::InvalidTimestamp(format!(
            "timestamp {ts} outside +/-{SLACK_TIMESTAMP_WINDOW_SECS}s window"
        )));
    }

    let expected = compute_slack_signature(signing_secret, timestamp_header.trim(), raw_body)?;
    let actual = signature_header.trim();
    if expected.len() != actual.len()
        || expected.as_bytes().ct_eq(actual.as_bytes()).unwrap_u8() != 1
    {
        return Err(SlackError::InvalidSignature);
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct SlackInteractionPayload {
    user: SlackUser,
    actions: Vec<SlackAction>,
}

#[derive(Debug, Deserialize)]
struct SlackUser {
    username: Option<String>,
    id: String,
}

#[derive(Debug, Deserialize)]
struct SlackAction {
    action_id: String,
    value: String,
}

/// Verifies a signed Slack interactive button callback and resolves the corresponding [`ApprovalRequest`].
///
/// # Errors
/// Returns [`SlackError`] if signature verification fails, payload is malformed, or queue resolution fails.
pub async fn handle_slack_interaction_callback(
    queue: &ApprovalQueue,
    signing_secret: &str,
    timestamp_header: &str,
    signature_header: &str,
    raw_body: &[u8],
    now_unix: i64,
) -> Result<ApprovalRequest, SlackError> {
    verify_slack_signature(
        signing_secret,
        timestamp_header,
        signature_header,
        raw_body,
        now_unix,
    )?;

    let json_str = extract_payload_json(raw_body)?;
    let parsed: SlackInteractionPayload =
        serde_json::from_str(&json_str).map_err(|e| SlackError::MalformedPayload(e.to_string()))?;
    let action = parsed
        .actions
        .first()
        .ok_or_else(|| SlackError::MalformedPayload("missing actions[0]".to_string()))?;
    let actor = parsed
        .user
        .username
        .filter(|s| !s.is_empty())
        .unwrap_or(parsed.user.id);

    match action.action_id.as_str() {
        SLACK_ACTION_APPROVE => Ok(queue.approve(&action.value, &actor).await?),
        SLACK_ACTION_REJECT => Ok(queue
            .reject(&action.value, &actor, "rejected via Slack")
            .await?),
        other => Err(SlackError::UnsupportedAction(other.to_string())),
    }
}

fn extract_payload_json(raw_body: &[u8]) -> Result<String, SlackError> {
    let text = std::str::from_utf8(raw_body)
        .map_err(|e| SlackError::MalformedPayload(e.to_string()))?
        .trim();
    if text.starts_with('{') {
        return Ok(text.to_string());
    }
    for pair in text.split('&') {
        if let Some(encoded) = pair.strip_prefix("payload=") {
            return percent_decode(encoded);
        }
    }
    Err(SlackError::MalformedPayload(
        "expected JSON object or form-encoded payload=...".to_string(),
    ))
}

fn percent_decode(input: &str) -> Result<String, SlackError> {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => {
                bytes.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < raw.len() => {
                let hex = std::str::from_utf8(&raw[i + 1..i + 3])
                    .map_err(|e| SlackError::MalformedPayload(e.to_string()))?;
                let byte = u8::from_str_radix(hex, 16)
                    .map_err(|e| SlackError::MalformedPayload(e.to_string()))?;
                bytes.push(byte);
                i += 3;
            }
            b => {
                bytes.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(bytes).map_err(|e| SlackError::MalformedPayload(e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::NewApprovalRequest;

    fn sample_req() -> NewApprovalRequest {
        NewApprovalRequest {
            actor_id: "cursor-42".into(),
            env_name: "production".into(),
            rule: "mass_write".into(),
            summary: "Deletes 12,403 rows from `customers` where `city = 'Pune'`".into(),
            estimated_rows: Some(12_403),
            tables: vec!["customers".into()],
            sql_hash: "sha256:abc".into(),
        }
    }

    #[tokio::test]
    async fn slack_approve_and_reject_callbacks_verify_signature_and_reject_forgeries() {
        let queue = ApprovalQueue::default();
        let req1 = queue
            .submit(sample_req(), Duration::from_secs(60))
            .await
            .unwrap();
        let req2 = queue
            .submit(sample_req(), Duration::from_secs(60))
            .await
            .unwrap();

        let payload = build_slack_approval_payload(&req1);
        assert!(payload["blocks"][2]["elements"].is_array());

        let secret = "test-slack-signing-secret-only";
        let now = 1_765_000_100_i64;
        let ts = now.to_string();

        // Approve req1 via signed JSON callback.
        let body1 = serde_json::to_vec(&json!({
            "user": { "id": "U123", "username": "alice" },
            "actions": [{ "action_id": SLACK_ACTION_APPROVE, "value": req1.id }]
        }))
        .unwrap();
        let sig1 = compute_slack_signature(secret, &ts, &body1).unwrap();
        let approved = handle_slack_interaction_callback(&queue, secret, &ts, &sig1, &body1, now)
            .await
            .unwrap();
        assert!(matches!(
            approved.status,
            crate::ApprovalStatus::Approved { ref approver, .. } if approver == "alice"
        ));

        // Reject req2 via signed form-urlencoded callback (`payload=...`).
        let raw_json2 = serde_json::to_string(&json!({
            "user": { "id": "U456", "username": "bob" },
            "actions": [{ "action_id": SLACK_ACTION_REJECT, "value": req2.id }]
        }))
        .unwrap();
        let form_body2 = format!("payload={}", raw_json2.replace(' ', "+"));
        let sig2 = compute_slack_signature(secret, &ts, form_body2.as_bytes()).unwrap();
        let rejected = handle_slack_interaction_callback(
            &queue,
            secret,
            &ts,
            &sig2,
            form_body2.as_bytes(),
            now,
        )
        .await
        .unwrap();
        assert!(matches!(
            rejected.status,
            crate::ApprovalStatus::Rejected { ref actor, .. } if actor == "bob"
        ));

        // Forged signature must be rejected.
        let forged_err = handle_slack_interaction_callback(
            &queue,
            secret,
            &ts,
            "v0=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            &body1,
            now,
        )
        .await
        .unwrap_err();
        assert!(matches!(forged_err, SlackError::InvalidSignature));

        // Expired timestamp must be rejected.
        let expired_err =
            handle_slack_interaction_callback(&queue, secret, &ts, &sig1, &body1, now + 900)
                .await
                .unwrap_err();
        assert!(matches!(expired_err, SlackError::InvalidTimestamp(_)));
    }
}
