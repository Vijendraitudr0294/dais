//! Transaction-scoped session tagging (`SET LOCAL dais.*`) for triggers and poolers (F-11).

use bytes::{BufMut, BytesMut};

use crate::wire::WireFrame;

/// Session tags injected via `SET LOCAL` inside each forwarded write transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTags {
    /// Unique proxy session ID (`dais.session`).
    pub session_id: String,
    /// Agent or actor identifier (`dais.agent`).
    pub agent_id: String,
    /// Decision identifier for the current statement (`dais.decision`).
    pub decision_id: String,
}

/// Escape a string for safe inclusion inside a PostgreSQL single-quoted literal.
pub fn escape_sql_literal(value: &str) -> String {
    value.replace('\0', "").replace('\'', "''")
}

/// Build the `SET LOCAL` SQL statement for `tags`.
pub fn build_set_local_sql(tags: &SessionTags) -> String {
    format!(
        "SET LOCAL dais.session = '{}'; SET LOCAL dais.agent = '{}'; SET LOCAL dais.decision = '{}';",
        escape_sql_literal(&tags.session_id),
        escape_sql_literal(&tags.agent_id),
        escape_sql_literal(&tags.decision_id),
    )
}

/// Build a Simple Query (`'Q'`) wire frame for `sql`.
pub fn build_query_frame(sql: &str) -> WireFrame {
    let mut buf = BytesMut::with_capacity(sql.len() + 1);
    buf.put_slice(sql.as_bytes());
    buf.put_u8(0);
    WireFrame {
        tag: b'Q',
        payload: buf.freeze(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_quotes_and_nuls_in_session_tags() {
        let tags = SessionTags {
            session_id: "S123'DROP".into(),
            agent_id: "cursor\0-42".into(),
            decision_id: "dec_1".into(),
        };
        let sql = build_set_local_sql(&tags);
        assert_eq!(
            sql,
            "SET LOCAL dais.session = 'S123''DROP'; SET LOCAL dais.agent = 'cursor-42'; SET LOCAL dais.decision = 'dec_1';"
        );
    }
}
