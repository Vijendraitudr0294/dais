//! Tenant-isolated digital asset security graph for CBOM and reachability analysis.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::QuantumStatus;

/// Errors returned when mutating or querying a [`SecurityGraph`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GraphError {
    /// Input validation failed (empty identifier, invalid node kind, etc.).
    #[error("invalid security graph input: {0}")]
    Validation(String),

    /// Attempted to insert a node with an ID that already exists in the tenant.
    #[error("node '{node_id}' already exists in tenant '{tenant_id}'")]
    DuplicateNode {
        /// Tenant identifier.
        tenant_id: String,
        /// Conflicting node identifier.
        node_id: String,
    },

    /// Referenced node does not exist in the specified tenant.
    #[error("node '{node_id}' was not found in tenant '{tenant_id}'")]
    NodeNotFound {
        /// Tenant identifier.
        tenant_id: String,
        /// Missing node identifier.
        node_id: String,
    },

    /// Query or edge attempted to reference a node belonging to another tenant.
    #[error("cross-tenant access denied: tenant '{requested_tenant_id}' cannot access node '{target_node_id}'")]
    CrossTenantAccess {
        /// Tenant that issued the request.
        requested_tenant_id: String,
        /// Node belonging to a different tenant.
        target_node_id: String,
    },

    /// Rejected node or edge metadata that appears to contain secret material.
    #[error("secret-like material rejected in field '{field}'")]
    SecretRejected {
        /// Field or metadata key where secret-like content was detected.
        field: String,
    },
}

/// Classification of a node in the digital asset security graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetNodeKind {
    /// A compute workload, microservice, or AI agent runtime.
    Workload,
    /// A human, service account, or agent identity.
    Identity,
    /// An authorization capability, role, or privilege grant.
    Permission,
    /// A protected data store, API, secret store, or infrastructure resource.
    Resource,
    /// A software library, crate, package, or external service dependency.
    Dependency,
    /// A cryptographic algorithm, protocol, or key usage asset.
    Cryptography,
    /// A governance or access-control policy (e.g. Cedar policy).
    Policy,
    /// A backup, snapshot, or vault recovery point.
    RecoveryPoint,
    /// An audit log, receipt, or attestation artifact.
    Evidence,
}

impl AssetNodeKind {
    /// Returns a stable lowercase label for serialization and reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workload => "workload",
            Self::Identity => "identity",
            Self::Permission => "permission",
            Self::Resource => "resource",
            Self::Dependency => "dependency",
            Self::Cryptography => "cryptography",
            Self::Policy => "policy",
            Self::RecoveryPoint => "recovery_point",
            Self::Evidence => "evidence",
        }
    }
}

/// Confidence level associated with an observed relationship edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeConfidence {
    /// Directly observed or cryptographically attested relationship.
    Verified,
    /// Derived via static analysis, heuristics, or transitive inference.
    Inferred,
    /// Confidence could not be established.
    Unknown,
}

impl EdgeConfidence {
    /// Returns a stable lowercase label for serialization and reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Inferred => "inferred",
            Self::Unknown => "unknown",
        }
    }
}

/// A single node in the tenant-isolated security graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetNode {
    /// Unique node identifier within the tenant's graph.
    pub id: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Semantic kind of this asset node.
    pub kind: AssetNodeKind,
    /// Human-readable asset name (must not contain secrets).
    pub name: String,
    /// Optional post-quantum readiness status (primarily for `Cryptography` nodes).
    pub quantum_status: Option<QuantumStatus>,
    /// Non-secret structured attributes for the node.
    pub metadata: BTreeMap<String, String>,
}

impl AssetNode {
    /// Creates a new [`AssetNode`] with no quantum status or extra metadata.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        tenant_id: impl Into<String>,
        kind: AssetNodeKind,
        name: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            tenant_id: tenant_id.into(),
            kind,
            name: name.into(),
            quantum_status: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Attaches a [`QuantumStatus`] to this node.
    #[must_use]
    pub const fn with_quantum_status(mut self, status: QuantumStatus) -> Self {
        self.quantum_status = Some(status);
        self
    }

    /// Inserts a non-secret metadata key/value pair.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    fn is_classical_crypto(&self) -> bool {
        if self.kind != AssetNodeKind::Cryptography {
            return false;
        }
        if let Some(status) = self.quantum_status {
            return matches!(status, QuantumStatus::Vulnerable | QuantumStatus::Weakened);
        }
        if let Some(status_label) = self.metadata.get("quantum_status") {
            let normalized = status_label.trim().to_ascii_lowercase();
            return normalized == "vulnerable" || normalized == "weakened";
        }
        self.metadata
            .get("classical")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    }
}

/// A directed relationship edge between two nodes in the same tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEdge {
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Source node identifier.
    pub from_node_id: String,
    /// Target node identifier.
    pub to_node_id: String,
    /// Relationship label (e.g. `"uses"`, `"grants"`, `"reaches"`).
    pub relation: String,
    /// Discovery source or scanner that produced this edge.
    pub provenance: String,
    /// Confidence level of this observation.
    pub confidence: EdgeConfidence,
    /// Unix epoch timestamp (seconds) when this edge was last observed.
    pub observed_at_epoch_secs: u64,
    /// Duration (seconds) after `observed_at_epoch_secs` before the edge is considered stale.
    pub stale_after_secs: u64,
}

impl AssetEdge {
    /// Returns `true` if this edge is stale at `now_epoch_secs`.
    #[must_use]
    pub const fn is_stale_at(&self, now_epoch_secs: u64) -> bool {
        now_epoch_secs
            >= self
                .observed_at_epoch_secs
                .saturating_add(self.stale_after_secs)
    }
}

/// An edge flagged during staleness and confidence auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlaggedEdge {
    /// The flagged edge.
    pub edge: AssetEdge,
    /// Whether the edge has exceeded its freshness window.
    pub is_stale: bool,
    /// Whether the edge has [`EdgeConfidence::Unknown`].
    pub is_unknown_confidence: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TenantPartition {
    nodes: BTreeMap<String, AssetNode>,
    edges: Vec<AssetEdge>,
    outgoing: BTreeMap<String, Vec<usize>>,
    incoming: BTreeMap<String, Vec<usize>>,
}

/// Tenant-isolated digital asset security graph.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityGraph {
    tenants: BTreeMap<String, TenantPartition>,
}

impl SecurityGraph {
    /// Creates an empty [`SecurityGraph`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a validated [`AssetNode`] into its tenant's isolated partition.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Validation`] if identifiers or names are blank,
    /// [`GraphError::SecretRejected`] if secret-like material is detected, or
    /// [`GraphError::DuplicateNode`] if `node.id` already exists in `node.tenant_id`.
    pub fn add_node(&mut self, node: AssetNode) -> Result<(), GraphError> {
        validate_non_empty(&node.tenant_id, "tenant_id")?;
        validate_non_empty(&node.id, "node.id")?;
        validate_non_empty(&node.name, "node.name")?;

        if contains_secret_value(&node.name) {
            return Err(GraphError::SecretRejected {
                field: "node.name".to_string(),
            });
        }
        for (key, value) in &node.metadata {
            if is_secret_key(key) || contains_secret_value(value) {
                return Err(GraphError::SecretRejected {
                    field: format!("node.metadata.{key}"),
                });
            }
        }

        let partition = self.tenants.entry(node.tenant_id.clone()).or_default();
        if partition.nodes.contains_key(&node.id) {
            return Err(GraphError::DuplicateNode {
                tenant_id: node.tenant_id,
                node_id: node.id,
            });
        }
        partition.nodes.insert(node.id.clone(), node);
        Ok(())
    }

    /// Inserts a validated [`AssetEdge`] into its tenant's isolated partition.
    ///
    /// Both endpoints must already exist in the same tenant. Cross-tenant edges
    /// are rejected with [`GraphError::CrossTenantAccess`].
    ///
    /// # Errors
    ///
    /// Returns [`GraphError`] if validation fails, secret-like content is found,
    /// an endpoint is missing, or an endpoint belongs to another tenant.
    pub fn add_edge(&mut self, edge: AssetEdge) -> Result<(), GraphError> {
        validate_non_empty(&edge.tenant_id, "tenant_id")?;
        validate_non_empty(&edge.from_node_id, "from_node_id")?;
        validate_non_empty(&edge.to_node_id, "to_node_id")?;
        validate_non_empty(&edge.relation, "relation")?;
        validate_non_empty(&edge.provenance, "provenance")?;

        if contains_secret_value(&edge.relation) {
            return Err(GraphError::SecretRejected {
                field: "edge.relation".to_string(),
            });
        }
        if contains_secret_value(&edge.provenance) {
            return Err(GraphError::SecretRejected {
                field: "edge.provenance".to_string(),
            });
        }

        self.ensure_node_in_tenant(&edge.tenant_id, &edge.from_node_id)?;
        self.ensure_node_in_tenant(&edge.tenant_id, &edge.to_node_id)?;

        let partition = self.tenants.entry(edge.tenant_id.clone()).or_default();
        let edge_idx = partition.edges.len();
        partition
            .outgoing
            .entry(edge.from_node_id.clone())
            .or_default()
            .push(edge_idx);
        partition
            .incoming
            .entry(edge.to_node_id.clone())
            .or_default()
            .push(edge_idx);
        partition.edges.push(edge);
        Ok(())
    }

    /// Looks up a node within `tenant_id`, rejecting cross-tenant access.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Validation`] if `tenant_id` or `node_id` is empty,
    /// [`GraphError::CrossTenantAccess`] if `node_id` belongs to another tenant,
    /// or [`GraphError::NodeNotFound`] if the node does not exist.
    pub fn get_node(&self, tenant_id: &str, node_id: &str) -> Result<&AssetNode, GraphError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(node_id, "node_id")?;
        self.ensure_node_in_tenant(tenant_id, node_id)?;
        self.tenants
            .get(tenant_id)
            .and_then(|p| p.nodes.get(node_id))
            .ok_or_else(|| GraphError::NodeNotFound {
                tenant_id: tenant_id.to_string(),
                node_id: node_id.to_string(),
            })
    }

    /// Returns the number of nodes in `tenant_id`'s partition.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Validation`] if `tenant_id` is empty.
    pub fn tenant_node_count(&self, tenant_id: &str) -> Result<usize, GraphError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        Ok(self.tenants.get(tenant_id).map_or(0, |p| p.nodes.len()))
    }

    /// Returns the number of edges in `tenant_id`'s partition.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Validation`] if `tenant_id` is empty.
    pub fn tenant_edge_count(&self, tenant_id: &str) -> Result<usize, GraphError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        Ok(self.tenants.get(tenant_id).map_or(0, |p| p.edges.len()))
    }

    /// Finds all agent/workload nodes (`Identity` or `Workload`) in `tenant_id`
    /// that can reach `resource_node_id` via directed paths.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Validation`] if inputs are blank or `resource_node_id`
    /// is not an [`AssetNodeKind::Resource`], [`GraphError::CrossTenantAccess`]
    /// if `resource_node_id` belongs to another tenant, or
    /// [`GraphError::NodeNotFound`] if `resource_node_id` does not exist.
    pub fn agents_reaching_resource(
        &self,
        tenant_id: &str,
        resource_node_id: &str,
    ) -> Result<Vec<AssetNode>, GraphError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        validate_non_empty(resource_node_id, "resource_node_id")?;
        self.ensure_node_in_tenant(tenant_id, resource_node_id)?;

        let Some(partition) = self.tenants.get(tenant_id) else {
            return Err(GraphError::NodeNotFound {
                tenant_id: tenant_id.to_string(),
                node_id: resource_node_id.to_string(),
            });
        };

        let Some(target) = partition.nodes.get(resource_node_id) else {
            return Err(GraphError::NodeNotFound {
                tenant_id: tenant_id.to_string(),
                node_id: resource_node_id.to_string(),
            });
        };

        if target.kind != AssetNodeKind::Resource {
            return Err(GraphError::Validation(format!(
                "node '{resource_node_id}' is '{}', expected 'resource'",
                target.kind.as_str()
            )));
        }

        let reachable = reverse_reachable_nodes(partition, [resource_node_id]);
        let mut agents: Vec<AssetNode> = reachable
            .into_iter()
            .filter(|id| id != resource_node_id)
            .filter_map(|id| partition.nodes.get(&id))
            .filter(|node| matches!(node.kind, AssetNodeKind::Identity | AssetNodeKind::Workload))
            .cloned()
            .collect();
        agents.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(agents)
    }

    /// Returns all [`AssetNodeKind::Workload`] services in `tenant_id` that
    /// directly or transitively depend on classical (quantum-vulnerable or
    /// quantum-weakened) [`AssetNodeKind::Cryptography`] nodes.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Validation`] if `tenant_id` is empty.
    pub fn services_using_classical_crypto(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<AssetNode>, GraphError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let Some(partition) = self.tenants.get(tenant_id) else {
            return Ok(Vec::new());
        };

        let classical_crypto_ids: Vec<&str> = partition
            .nodes
            .values()
            .filter(|node| node.is_classical_crypto())
            .map(|node| node.id.as_str())
            .collect();

        if classical_crypto_ids.is_empty() {
            return Ok(Vec::new());
        }

        let reachable = reverse_reachable_nodes(partition, classical_crypto_ids);
        let mut services: Vec<AssetNode> = reachable
            .into_iter()
            .filter_map(|id| partition.nodes.get(&id))
            .filter(|node| node.kind == AssetNodeKind::Workload)
            .cloned()
            .collect();
        services.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(services)
    }

    /// Flags all edges in `tenant_id` that are stale at `now_epoch_secs` or
    /// have [`EdgeConfidence::Unknown`].
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::Validation`] if `tenant_id` is empty.
    pub fn flag_stale_and_unknown_edges(
        &self,
        tenant_id: &str,
        now_epoch_secs: u64,
    ) -> Result<Vec<FlaggedEdge>, GraphError> {
        validate_non_empty(tenant_id, "tenant_id")?;
        let Some(partition) = self.tenants.get(tenant_id) else {
            return Ok(Vec::new());
        };

        let mut flagged: Vec<FlaggedEdge> = partition
            .edges
            .iter()
            .filter_map(|edge| {
                let is_stale = edge.is_stale_at(now_epoch_secs);
                let is_unknown_confidence = edge.confidence == EdgeConfidence::Unknown;
                if is_stale || is_unknown_confidence {
                    Some(FlaggedEdge {
                        edge: edge.clone(),
                        is_stale,
                        is_unknown_confidence,
                    })
                } else {
                    None
                }
            })
            .collect();

        flagged.sort_by(|a, b| {
            (
                &a.edge.from_node_id,
                &a.edge.to_node_id,
                &a.edge.relation,
                &a.edge.provenance,
            )
                .cmp(&(
                    &b.edge.from_node_id,
                    &b.edge.to_node_id,
                    &b.edge.relation,
                    &b.edge.provenance,
                ))
        });

        Ok(flagged)
    }

    fn ensure_node_in_tenant(&self, tenant_id: &str, node_id: &str) -> Result<(), GraphError> {
        if let Some(partition) = self.tenants.get(tenant_id) {
            if partition.nodes.contains_key(node_id) {
                return Ok(());
            }
        }

        for (other_tenant, partition) in &self.tenants {
            if other_tenant != tenant_id && partition.nodes.contains_key(node_id) {
                return Err(GraphError::CrossTenantAccess {
                    requested_tenant_id: tenant_id.to_string(),
                    target_node_id: node_id.to_string(),
                });
            }
        }

        Err(GraphError::NodeNotFound {
            tenant_id: tenant_id.to_string(),
            node_id: node_id.to_string(),
        })
    }
}

fn reverse_reachable_nodes<'a>(
    partition: &TenantPartition,
    seeds: impl IntoIterator<Item = &'a str>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();

    for seed in seeds {
        if visited.insert(seed.to_string()) {
            queue.push_back(seed.to_string());
        }
    }

    while let Some(current) = queue.pop_front() {
        let Some(incoming_indices) = partition.incoming.get(&current) else {
            continue;
        };
        for &edge_idx in incoming_indices {
            let Some(edge) = partition.edges.get(edge_idx) else {
                continue;
            };
            if visited.insert(edge.from_node_id.clone()) {
                queue.push_back(edge.from_node_id.clone());
            }
        }
    }

    visited
}

fn validate_non_empty(value: &str, field: &str) -> Result<(), GraphError> {
    if value.trim().is_empty() {
        return Err(GraphError::Validation(format!("{field} must not be empty")));
    }
    Ok(())
}

fn is_secret_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase();
    const SECRET_TOKENS: &[&str] = &[
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "private_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "session_token",
        "bearer",
        "credential",
        "signing_key",
        "encryption_key",
        "master_key",
    ];
    SECRET_TOKENS.iter().any(|token| normalized.contains(token))
}

fn contains_secret_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.contains("-----BEGIN") && trimmed.contains("PRIVATE KEY-----") {
        return true;
    }
    const SECRET_PREFIXES: &[&str] = &["sk_live_", "sk_test_", "ghp_", "gho_", "AKIA", "ASIA"];
    SECRET_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(
        tenant: &str,
        from: &str,
        to: &str,
        relation: &str,
        confidence: EdgeConfidence,
        observed_at: u64,
        stale_after: u64,
    ) -> AssetEdge {
        AssetEdge {
            tenant_id: tenant.to_string(),
            from_node_id: from.to_string(),
            to_node_id: to.to_string(),
            relation: relation.to_string(),
            provenance: "test-scanner".to_string(),
            confidence,
            observed_at_epoch_secs: observed_at,
            stale_after_secs: stale_after,
        }
    }

    #[test]
    fn all_node_kinds_and_confidences_serialize_as_snake_case() {
        let kinds = [
            (AssetNodeKind::Workload, "workload"),
            (AssetNodeKind::Identity, "identity"),
            (AssetNodeKind::Permission, "permission"),
            (AssetNodeKind::Resource, "resource"),
            (AssetNodeKind::Dependency, "dependency"),
            (AssetNodeKind::Cryptography, "cryptography"),
            (AssetNodeKind::Policy, "policy"),
            (AssetNodeKind::RecoveryPoint, "recovery_point"),
            (AssetNodeKind::Evidence, "evidence"),
        ];
        for (kind, expected) in kinds {
            assert_eq!(kind.as_str(), expected);
            let json = serde_json::to_string(&kind).expect("serialize kind");
            assert_eq!(json, format!("\"{expected}\""));
        }

        let confidences = [
            (EdgeConfidence::Verified, "verified"),
            (EdgeConfidence::Inferred, "inferred"),
            (EdgeConfidence::Unknown, "unknown"),
        ];
        for (conf, expected) in confidences {
            assert_eq!(conf.as_str(), expected);
            let json = serde_json::to_string(&conf).expect("serialize confidence");
            assert_eq!(json, format!("\"{expected}\""));
        }
    }

    #[test]
    fn agents_reaching_resource_traverses_multi_hop_within_tenant() {
        let mut graph = SecurityGraph::new();
        let t = "tenant-alpha";

        graph
            .add_node(AssetNode::new(
                "agent-1",
                t,
                AssetNodeKind::Identity,
                "billing-agent",
            ))
            .expect("add agent-1");
        graph
            .add_node(AssetNode::new(
                "svc-1",
                t,
                AssetNodeKind::Workload,
                "checkout-worker",
            ))
            .expect("add svc-1");
        graph
            .add_node(AssetNode::new(
                "perm-1",
                t,
                AssetNodeKind::Permission,
                "db:write",
            ))
            .expect("add perm-1");
        graph
            .add_node(AssetNode::new(
                "db-prod",
                t,
                AssetNodeKind::Resource,
                "orders-postgres",
            ))
            .expect("add db-prod");
        graph
            .add_node(AssetNode::new(
                "agent-unrelated",
                t,
                AssetNodeKind::Identity,
                "readonly-reporter",
            ))
            .expect("add unrelated agent");

        // agent-1 -> perm-1 -> db-prod, and svc-1 -> agent-1
        graph
            .add_edge(edge(
                t,
                "svc-1",
                "agent-1",
                "assumes",
                EdgeConfidence::Verified,
                100,
                3600,
            ))
            .expect("edge svc->agent");
        graph
            .add_edge(edge(
                t,
                "agent-1",
                "perm-1",
                "granted",
                EdgeConfidence::Verified,
                100,
                3600,
            ))
            .expect("edge agent->perm");
        graph
            .add_edge(edge(
                t,
                "perm-1",
                "db-prod",
                "reaches",
                EdgeConfidence::Inferred,
                100,
                3600,
            ))
            .expect("edge perm->db");

        let reaching = graph
            .agents_reaching_resource(t, "db-prod")
            .expect("query agents reaching resource");
        let ids: Vec<&str> = reaching.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["agent-1", "svc-1"]);
    }

    #[test]
    fn agents_reaching_resource_rejects_non_resource_target() {
        let mut graph = SecurityGraph::new();
        graph
            .add_node(AssetNode::new(
                "agent-1",
                "tenant-a",
                AssetNodeKind::Identity,
                "agent",
            ))
            .expect("add node");

        let err = graph
            .agents_reaching_resource("tenant-a", "agent-1")
            .expect_err("non-resource target must fail");
        assert!(matches!(err, GraphError::Validation(_)));
    }

    #[test]
    fn services_using_classical_crypto_finds_direct_and_transitive_workloads() {
        let mut graph = SecurityGraph::new();
        let t = "tenant-crypto";

        graph
            .add_node(AssetNode::new(
                "svc-direct",
                t,
                AssetNodeKind::Workload,
                "auth-gateway",
            ))
            .expect("svc-direct");
        graph
            .add_node(AssetNode::new(
                "svc-transitive",
                t,
                AssetNodeKind::Workload,
                "payment-api",
            ))
            .expect("svc-transitive");
        graph
            .add_node(AssetNode::new(
                "svc-safe",
                t,
                AssetNodeKind::Workload,
                "pq-vault",
            ))
            .expect("svc-safe");
        graph
            .add_node(AssetNode::new(
                "dep-tls",
                t,
                AssetNodeKind::Dependency,
                "legacy-tls-lib",
            ))
            .expect("dep-tls");
        graph
            .add_node(
                AssetNode::new("crypto-rsa", t, AssetNodeKind::Cryptography, "RSA-2048")
                    .with_quantum_status(QuantumStatus::Vulnerable),
            )
            .expect("crypto-rsa");
        graph
            .add_node(
                AssetNode::new(
                    "crypto-aes128",
                    t,
                    AssetNodeKind::Cryptography,
                    "AES-128-GCM",
                )
                .with_quantum_status(QuantumStatus::Weakened),
            )
            .expect("crypto-aes128");
        graph
            .add_node(
                AssetNode::new(
                    "crypto-mlkem",
                    t,
                    AssetNodeKind::Cryptography,
                    "X25519MLKEM768",
                )
                .with_quantum_status(QuantumStatus::Hybrid),
            )
            .expect("crypto-mlkem");

        graph
            .add_edge(edge(
                t,
                "svc-direct",
                "crypto-rsa",
                "uses",
                EdgeConfidence::Verified,
                500,
                3600,
            ))
            .expect("svc-direct->rsa");
        graph
            .add_edge(edge(
                t,
                "svc-transitive",
                "dep-tls",
                "depends_on",
                EdgeConfidence::Verified,
                500,
                3600,
            ))
            .expect("svc-transitive->dep");
        graph
            .add_edge(edge(
                t,
                "dep-tls",
                "crypto-aes128",
                "uses",
                EdgeConfidence::Inferred,
                500,
                3600,
            ))
            .expect("dep->aes128");
        graph
            .add_edge(edge(
                t,
                "svc-safe",
                "crypto-mlkem",
                "uses",
                EdgeConfidence::Verified,
                500,
                3600,
            ))
            .expect("svc-safe->mlkem");

        let services = graph
            .services_using_classical_crypto(t)
            .expect("query classical crypto services");
        let ids: Vec<&str> = services.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["svc-direct", "svc-transitive"]);
    }

    #[test]
    fn flag_stale_and_unknown_edges_detects_both_conditions() {
        let mut graph = SecurityGraph::new();
        let t = "tenant-audit";

        for id in ["n1", "n2", "n3", "n4"] {
            graph
                .add_node(AssetNode::new(id, t, AssetNodeKind::Workload, id))
                .expect("add node");
        }

        // Fresh & verified -> should NOT be flagged at t=150
        graph
            .add_edge(edge(
                t,
                "n1",
                "n2",
                "calls",
                EdgeConfidence::Verified,
                100,
                100,
            ))
            .expect("fresh verified");
        // Stale & verified (100 + 40 <= 150) -> flagged as stale
        graph
            .add_edge(edge(
                t,
                "n2",
                "n3",
                "calls",
                EdgeConfidence::Verified,
                100,
                40,
            ))
            .expect("stale verified");
        // Fresh & unknown -> flagged as unknown
        graph
            .add_edge(edge(
                t,
                "n3",
                "n4",
                "calls",
                EdgeConfidence::Unknown,
                120,
                100,
            ))
            .expect("fresh unknown");
        // Stale & unknown -> flagged as both
        graph
            .add_edge(edge(
                t,
                "n4",
                "n1",
                "calls",
                EdgeConfidence::Unknown,
                10,
                50,
            ))
            .expect("stale unknown");

        let flagged = graph
            .flag_stale_and_unknown_edges(t, 150)
            .expect("flag edges");
        assert_eq!(flagged.len(), 3);

        assert_eq!(flagged[0].edge.from_node_id, "n2");
        assert!(flagged[0].is_stale);
        assert!(!flagged[0].is_unknown_confidence);

        assert_eq!(flagged[1].edge.from_node_id, "n3");
        assert!(!flagged[1].is_stale);
        assert!(flagged[1].is_unknown_confidence);

        assert_eq!(flagged[2].edge.from_node_id, "n4");
        assert!(flagged[2].is_stale);
        assert!(flagged[2].is_unknown_confidence);
    }

    #[test]
    fn cross_tenant_edges_and_queries_are_rejected() {
        let mut graph = SecurityGraph::new();

        graph
            .add_node(AssetNode::new(
                "agent-a",
                "tenant-a",
                AssetNodeKind::Identity,
                "agent-a",
            ))
            .expect("add agent-a");
        graph
            .add_node(AssetNode::new(
                "res-b",
                "tenant-b",
                AssetNodeKind::Resource,
                "secret-db",
            ))
            .expect("add res-b");

        // Cross-tenant edge rejected
        let cross_edge = edge(
            "tenant-a",
            "agent-a",
            "res-b",
            "reaches",
            EdgeConfidence::Verified,
            100,
            60,
        );
        let edge_err = graph
            .add_edge(cross_edge)
            .expect_err("cross-tenant edge must be rejected");
        assert!(matches!(
            edge_err,
            GraphError::CrossTenantAccess {
                ref requested_tenant_id,
                ref target_node_id
            } if requested_tenant_id == "tenant-a" && target_node_id == "res-b"
        ));

        // Cross-tenant get_node rejected
        let get_err = graph
            .get_node("tenant-a", "res-b")
            .expect_err("cross-tenant get_node must be rejected");
        assert!(matches!(get_err, GraphError::CrossTenantAccess { .. }));

        // Cross-tenant agents_reaching_resource rejected
        let query_err = graph
            .agents_reaching_resource("tenant-a", "res-b")
            .expect_err("cross-tenant reachability query must be rejected");
        assert!(matches!(query_err, GraphError::CrossTenantAccess { .. }));

        assert_eq!(graph.tenant_node_count("tenant-a").expect("count a"), 1);
        assert_eq!(graph.tenant_node_count("tenant-b").expect("count b"), 1);
        assert_eq!(graph.tenant_edge_count("tenant-a").expect("edges a"), 0);
    }

    #[test]
    fn secret_like_metadata_and_values_are_rejected() {
        let mut graph = SecurityGraph::new();

        let bad_key = AssetNode::new("n1", "t1", AssetNodeKind::Workload, "api")
            .with_metadata("api_key", "not-allowed");
        assert!(matches!(
            graph.add_node(bad_key),
            Err(GraphError::SecretRejected { .. })
        ));

        let bad_pem = AssetNode::new("n2", "t1", AssetNodeKind::Cryptography, "key")
            .with_metadata("material", "-----BEGIN RSA PRIVATE KEY-----");
        assert!(matches!(
            graph.add_node(bad_pem),
            Err(GraphError::SecretRejected { .. })
        ));

        let bad_name = AssetNode::new("n3", "t1", AssetNodeKind::Workload, "sk_live_12345");
        assert!(matches!(
            graph.add_node(bad_name),
            Err(GraphError::SecretRejected { .. })
        ));

        // Non-secret crypto metadata is allowed
        let ok_node = AssetNode::new("n4", "t1", AssetNodeKind::Cryptography, "RSA-2048")
            .with_metadata("key_size_bits", "2048")
            .with_quantum_status(QuantumStatus::Vulnerable);
        assert!(graph.add_node(ok_node).is_ok());
    }

    #[test]
    fn duplicate_node_and_empty_tenant_are_rejected() {
        let mut graph = SecurityGraph::new();
        graph
            .add_node(AssetNode::new("n1", "t1", AssetNodeKind::Policy, "p1"))
            .expect("first insert");

        let dup = graph.add_node(AssetNode::new("n1", "t1", AssetNodeKind::Policy, "p1-dup"));
        assert!(matches!(dup, Err(GraphError::DuplicateNode { .. })));

        assert!(matches!(
            graph.tenant_node_count("   "),
            Err(GraphError::Validation(_))
        ));
        assert!(matches!(
            graph.services_using_classical_crypto(""),
            Err(GraphError::Validation(_))
        ));
    }

    #[test]
    fn serde_roundtrip_preserves_security_graph() {
        let mut graph = SecurityGraph::new();
        graph
            .add_node(
                AssetNode::new("rec-1", "t1", AssetNodeKind::RecoveryPoint, "snap-01")
                    .with_metadata("vault", "s3-lock"),
            )
            .expect("add recovery point");
        graph
            .add_node(AssetNode::new(
                "ev-1",
                "t1",
                AssetNodeKind::Evidence,
                "receipt-01",
            ))
            .expect("add evidence");
        graph
            .add_edge(edge(
                "t1",
                "rec-1",
                "ev-1",
                "attested_by",
                EdgeConfidence::Verified,
                1_700_000_000,
                86_400,
            ))
            .expect("add edge");

        let encoded = serde_json::to_string(&graph).expect("serialize graph");
        let decoded: SecurityGraph = serde_json::from_str(&encoded).expect("deserialize graph");
        assert_eq!(graph, decoded);
    }
}
