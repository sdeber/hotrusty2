//! HTTP fan-out to validator peers.
//!
//! Posts JSON to `<peer>/hotrusty2/rest/blockchain/<command>` for every peer and
//! collects [`NodeResult`]s.  A transport abstraction ([`Transport`]) keeps the
//! RPC layer testable without live peers; the default [`HttpTransport`] uses
//! `reqwest`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::data::{BlockProposal, BlockProposalResult, QuorumCertificate, RoutingTableEntry, ViewTimeout, Vote};
use crate::error::{BlockChainError, Result, RpcErrorType};

/// The outcome of a single peer call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    HttpResponse,
    SendError,
}

/// The result of a single peer call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeResult {
    pub url: String,
    pub outcome: Outcome,
    pub successful: bool,
    pub status_code: Option<i32>,
    pub response_body: Option<String>,
    pub error_type: Option<String>,
    pub error: Option<String>,
    pub duration_in_ms: i64,
}

impl NodeResult {
    /// Build a successful HTTP result.
    pub fn http_response(url: impl Into<String>, status_code: i32, body: impl Into<String>, duration_ms: i64) -> Self {
        let successful = (200..300).contains(&status_code);
        NodeResult {
            url: url.into(),
            outcome: Outcome::HttpResponse,
            successful,
            status_code: Some(status_code),
            response_body: Some(body.into()),
            error_type: None,
            error: None,
            duration_in_ms: duration_ms,
        }
    }

    /// Build a send-error result.
    pub fn send_error(url: impl Into<String>, error_type: impl Into<String>, error: impl Into<String>, duration_ms: i64) -> Self {
        NodeResult {
            url: url.into(),
            outcome: Outcome::SendError,
            successful: false,
            status_code: None,
            response_body: None,
            error_type: Some(error_type.into()),
            error: Some(error.into()),
            duration_in_ms: duration_ms,
        }
    }

    /// Whether the call succeeded.
    pub fn successful(&self) -> bool {
        self.successful
    }

    /// The response body.
    pub fn response_body(&self) -> &str {
        self.response_body.as_deref().unwrap_or("")
    }
}

/// Abstract transport for peer calls.
#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    /// POST `payload` to each `url`, returning one result per url.
    async fn post_many(&self, urls: Vec<String>, payload: String) -> Vec<NodeResult>;

    /// GET each `url`, returning one result per url.
    async fn get_many(&self, urls: Vec<String>) -> Vec<NodeResult>;
}

/// A `reqwest`-backed transport.
#[derive(Clone)]
pub struct HttpTransport {
    client: reqwest::Client,
}

impl HttpTransport {
    /// Construct a transport with the connect/read timeouts.
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(crate::constants::VIEW_TIMER_SECONDS * 1000))
            .timeout(Duration::from_secs(crate::constants::VIEW_TIMER_SECONDS * 4))
            .build()
            .map_err(|e| BlockChainError::io_msg(format!("failed to build HTTP client: {e}")))?;
        Ok(HttpTransport { client })
    }

    /// The underlying client.
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }
}

impl Default for HttpTransport {
    fn default() -> Self {
        HttpTransport::new().unwrap_or_else(|_| HttpTransport {
            client: reqwest::Client::new(),
        })
    }
}

#[async_trait::async_trait]
impl Transport for HttpTransport {
    async fn post_many(&self, urls: Vec<String>, payload: String) -> Vec<NodeResult> {
        let mut handles = Vec::with_capacity(urls.len());
        for url in urls {
            let client = self.client.clone();
            let body = payload.clone();
            handles.push(tokio::spawn(async move {
                let start = std::time::Instant::now();
                match client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .body(body)
                    .send()
                    .await
                {
                    Ok(response) => {
                        let status = response.status().as_u16() as i32;
                        let text = response.text().await.unwrap_or_default();
                        NodeResult::http_response(url, status, text, start.elapsed().as_millis() as i64)
                    }
                    Err(e) => NodeResult::send_error(
                        url,
                        "reqwest::Error",
                        e.to_string(),
                        start.elapsed().as_millis() as i64,
                    ),
                }
            }));
        }
        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok(result) = handle.await {
                results.push(result);
            }
        }
        results
    }

    async fn get_many(&self, urls: Vec<String>) -> Vec<NodeResult> {
        let mut handles = Vec::with_capacity(urls.len());
        for url in urls {
            let client = self.client.clone();
            handles.push(tokio::spawn(async move {
                let start = std::time::Instant::now();
                match client.get(&url).send().await {
                    Ok(response) => {
                        let status = response.status().as_u16() as i32;
                        let text = response.text().await.unwrap_or_default();
                        NodeResult::http_response(url, status, text, start.elapsed().as_millis() as i64)
                    }
                    Err(e) => NodeResult::send_error(
                        url,
                        "reqwest::Error",
                        e.to_string(),
                        start.elapsed().as_millis() as i64,
                    ),
                }
            }));
        }
        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok(result) = handle.await {
                results.push(result);
            }
        }
        results
    }
}

/// The consensus RPC façade.
#[derive(Clone)]
pub struct BlockChainRpc {
    transport: Arc<dyn Transport>,
    local_node_id: String,
}

impl BlockChainRpc {
    /// Construct an RPC façade with an explicit transport.
    pub fn with_transport(transport: Arc<dyn Transport>, local_node_id: impl Into<String>) -> Self {
        BlockChainRpc {
            transport,
            local_node_id: local_node_id.into(),
        }
    }

    /// Construct the default HTTP façade for a local node id.
    pub fn http(local_node_id: impl Into<String>) -> Result<Self> {
        Ok(BlockChainRpc::with_transport(
            Arc::new(HttpTransport::new()?),
            local_node_id,
        ))
    }

    /// The transport in use.
    pub fn transport(&self) -> &Arc<dyn Transport> {
        &self.transport
    }

    fn remote_urls(
        &self,
        entries: impl IntoIterator<Item = RoutingTableEntry>,
    ) -> Vec<String> {
        entries
            .into_iter()
            .filter(|e| e.node_id() != self.local_node_id)
            .map(|e| e.url().to_string())
            .collect()
    }

    /// Send a block proposal to every replica.
    pub async fn propose_block_to_replicas(
        &self,
        validator_set: &BTreeMap<String, RoutingTableEntry>,
        proposal: &BlockProposal,
        _local_node_id: &str,
    ) -> Result<Vec<NodeResult>> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_PROPOSE);
        let targets: Vec<String> = self
            .remote_urls(validator_set.values().cloned())
            .into_iter()
            .map(|base| format!("{}{}", base, url))
            .collect();
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .transport
            .post_many(targets, proposal.to_json_string())
            .await)
    }

    /// Broadcast a view timeout to every validator.
    pub async fn broadcast_view_timeout(
        &self,
        validator_set: &BTreeMap<String, RoutingTableEntry>,
        view_timeout: &ViewTimeout,
    ) -> Result<Vec<NodeResult>> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_VIEW_TIMEOUT);
        let targets: Vec<String> = self
            .remote_urls(validator_set.values().cloned())
            .into_iter()
            .map(|base| format!("{}{}", base, url))
            .collect();
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .transport
            .post_many(targets, view_timeout.to_json_string())
            .await)
    }

    /// Broadcast a QC to the given destinations.
    pub async fn broadcast_qc(
        &self,
        destinations: &[RoutingTableEntry],
        qc: &QuorumCertificate,
        _local_node_id: &str,
    ) -> Result<Vec<NodeResult>> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_QC_GOSSIP);
        let targets: Vec<String> = self
            .remote_urls(destinations.iter().cloned())
            .into_iter()
            .map(|base| format!("{}{}", base, url))
            .collect();
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.transport.post_many(targets, qc.to_json_string()).await)
    }

    /// Publish a committed block result to the given nodes.
    pub async fn publish_block_to_nodes(
        &self,
        destinations: &[RoutingTableEntry],
        result: &BlockProposalResult,
        _local_node_id: &str,
    ) -> Result<Vec<NodeResult>> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_BLOCK_RESULTS);
        let targets: Vec<String> = self
            .remote_urls(destinations.iter().cloned())
            .into_iter()
            .map(|base| format!("{}{}", base, url))
            .collect();
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .transport
            .post_many(targets, result.to_json_string())
            .await)
    }

    /// Send a vote to the leader.
    pub async fn send_vote_to_leader(
        &self,
        leader: &RoutingTableEntry,
        vote: &Vote,
        _local_node_id: &str,
    ) -> Result<Vec<NodeResult>> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_VOTE);
        let target = format!("{}{}", leader.url(), url);
        Ok(self.transport.post_many(vec![target], vote.to_json_string()).await)
    }

    /// Fetch the high QC from every validator.
    pub async fn fetch_high_qcs(
        &self,
        validator_set: &BTreeMap<String, RoutingTableEntry>,
    ) -> Result<Vec<NodeResult>> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_FETCH_HIGH_QC);
        let targets: Vec<String> = self
            .remote_urls(validator_set.values().cloned())
            .into_iter()
            .map(|base| format!("{}{}", base, url))
            .collect();
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.transport.get_many(targets).await)
    }

    /// Fetch the current leader from a validator node.
    pub async fn get_leader_info(&self, validator_node: &RoutingTableEntry) -> Result<RoutingTableEntry> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_GET_CURRENT_LEADER);
        let target = format!("{}{}", validator_node.url(), url);
        let results = self.transport.get_many(vec![target]).await;
        let first = results
            .into_iter()
            .next()
            .ok_or_else(|| BlockChainError::rpc(String::new(), RpcErrorType::RpcUnknownError, "No response"))?;
        if !first.successful() {
            return Err(BlockChainError::rpc(
                String::new(),
                RpcErrorType::RpcUnknownError,
                first.response_body().to_string(),
            ));
        }
        RoutingTableEntry::from_json(first.response_body())
    }

    /// Ask a remote leader to create a block.
    pub async fn create_block_on_chain(&self, payload: &str) -> Result<Option<BlockProposalResult>> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_CREATE_BLOCK);
        // The caller is expected to pass the peer list via the consensus layer.
        // This helper posts to `payload` as a single target for symmetry.
        let results = self
            .transport
            .post_many(vec![format!("{}{}", payload, url)], payload.to_string())
            .await;
        for result in results {
            if result.successful() {
                if let Ok(parsed) = BlockProposalResult::from_json(result.response_body()) {
                    return Ok(Some(parsed));
                }
            }
        }
        Ok(None)
    }

    /// Read the current view number from a remote validator.
    pub async fn get_remote_current_view_number(
        &self,
        validator_set: &BTreeMap<String, RoutingTableEntry>,
    ) -> Option<i64> {
        let url = crate::constants::blockchain_command_path(crate::constants::REST_CURRENT_VIEW_NUMBER);
        let targets: Vec<String> = self
            .remote_urls(validator_set.values().cloned())
            .into_iter()
            .map(|base| format!("{}{}", base, url))
            .collect();
        let results = self.transport.get_many(targets).await;
        for result in results {
            if result.successful() {
                if let Ok(view) = result.response_body().trim().parse::<i64>() {
                    return Some(view);
                }
            }
        }
        None
    }
}
