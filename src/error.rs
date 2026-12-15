//! Error types.
//!
//! Error handling for the consensus layer.
//!
//! [`BlockChainError`] covers consensus, data-validation, proposal, RPC,
//! state-transition, view-change, transport and IO failures.  The string
//! rendering of each variant includes the `"Node ID: …"` prefix where a node id
//! is present, because messages are logged and occasionally returned to callers
//! verbatim.

use std::fmt;

use crate::data::validation::{DataType, DataValidationErrorType};

/// Shorthand for results produced by the consensus layer.
pub type Result<T> = std::result::Result<T, BlockChainError>;

/// The consensus-layer error type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockChainError {
    /// Base consensus error.
    Consensus { node_id: String, message: String },

    /// Data-validation failure.
    DataValidation {
        node_id: String,
        data_type: DataType,
        error_type: DataValidationErrorType,
        message: String,
    },

    /// Proposal failure.
    Proposal {
        node_id: String,
        error_type: ProposalErrorType,
        details: String,
    },

    /// RPC failure.
    Rpc {
        node_id: String,
        error_type: RpcErrorType,
        details: String,
    },

    /// State-transition failure.
    StateTransition {
        node_id: String,
        message: String,
        from_state: String,
        to_state: String,
    },

    /// View-change failure.
    ViewChange {
        node_id: String,
        message: String,
        source_view_number: Option<i64>,
        target_view_number: Option<i64>,
    },

    /// File-system / IO failure.
    Io {
        message: String,
        source: Option<String>,
    },

    /// JSON (de)serialisation failure.
    Json {
        message: String,
        source: Option<String>,
    },

    /// An unsupported operation (e.g. the stub QC validators).
    Unsupported {
        message: String,
    },
}

/// Proposal-layer error categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalErrorType {
    NotLeader,
    LeaderNotRunning,
    LayerNotRunning,
    DuplicatedVote,
    BlockProposalFailed,
}

impl ProposalErrorType {
    /// The static message table.
    pub fn message(self) -> &'static str {
        match self {
            ProposalErrorType::NotLeader => {
                "The local node is not a leader. Could not propose a new block"
            }
            ProposalErrorType::LeaderNotRunning => {
                "The local leader node is not running. Could not propose a new block"
            }
            ProposalErrorType::LayerNotRunning => {
                "The local consensus layer is not running. Could not propose a new block"
            }
            ProposalErrorType::DuplicatedVote => "The voter has already voted",
            ProposalErrorType::BlockProposalFailed => {
                "Block proposal failed due to an unknown error"
            }
        }
    }
}

/// RPC-layer error categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcErrorType {
    InvalidRpcRequest,
    InvalidRpcResponse,
    RpcTimeout,
    RpcConnectionError,
    RpcDataError,
    RpcUnknownError,
}

impl RpcErrorType {
    /// The static message table.
    pub fn message(self) -> &'static str {
        match self {
            RpcErrorType::InvalidRpcRequest => "The RPC request is invalid",
            RpcErrorType::InvalidRpcResponse => "The RPC response is invalid",
            RpcErrorType::RpcTimeout => "The RPC request timed out",
            RpcErrorType::RpcConnectionError => "The RPC connection failed",
            RpcErrorType::RpcDataError => "The RPC data is invalid",
            RpcErrorType::RpcUnknownError => "An unknown RPC error occurred",
        }
    }
}

impl BlockChainError {
    /// Construct a base consensus error tagged with the local node id.
    pub fn consensus(node_id: impl Into<String>, message: impl Into<String>) -> Self {
        BlockChainError::Consensus {
            node_id: node_id.into(),
            message: message.into(),
        }
    }

    /// Construct a data-validation error that prepends the data-type and
    /// error-type descriptions.
    pub fn data_validation(
        node_id: impl Into<String>,
        data_type: DataType,
        error_type: DataValidationErrorType,
        message: impl Into<String>,
    ) -> Self {
        BlockChainError::DataValidation {
            node_id: node_id.into(),
            data_type,
            error_type,
            message: message.into(),
        }
    }

    /// Construct a proposal error from a category and an optional detail suffix.
    pub fn proposal(
        node_id: impl Into<String>,
        error_type: ProposalErrorType,
        details: impl Into<String>,
    ) -> Self {
        BlockChainError::Proposal {
            node_id: node_id.into(),
            error_type,
            details: details.into(),
        }
    }

    /// Construct an RPC error from a category and a detail suffix.
    pub fn rpc(
        node_id: impl Into<String>,
        error_type: RpcErrorType,
        details: impl Into<String>,
    ) -> Self {
        BlockChainError::Rpc {
            node_id: node_id.into(),
            error_type,
            details: details.into(),
        }
    }

    /// Construct a state-transition error.
    pub fn state_transition(
        node_id: impl Into<String>,
        message: impl Into<String>,
        from_state: impl Into<String>,
        to_state: impl Into<String>,
    ) -> Self {
        BlockChainError::StateTransition {
            node_id: node_id.into(),
            message: message.into(),
            from_state: from_state.into(),
            to_state: to_state.into(),
        }
    }

    /// Construct a view-change error.
    pub fn view_change(
        node_id: impl Into<String>,
        message: impl Into<String>,
        source_view_number: Option<i64>,
        target_view_number: Option<i64>,
    ) -> Self {
        BlockChainError::ViewChange {
            node_id: node_id.into(),
            message: message.into(),
            source_view_number,
            target_view_number,
        }
    }

    /// Construct an IO error from any `std::error::Error`.
    pub fn io<E: std::error::Error>(err: E) -> Self {
        BlockChainError::Io {
            message: err.to_string(),
            source: Some(err.to_string()),
        }
    }

    /// Construct an IO error from a plain message.
    pub fn io_msg(message: impl Into<String>) -> Self {
        BlockChainError::Io {
            message: message.into(),
            source: None,
        }
    }

    /// Construct a JSON error from a `serde_json` error.
    pub fn json(err: serde_json::Error) -> Self {
        BlockChainError::Json {
            message: err.to_string(),
            source: Some(err.to_string()),
        }
    }

    /// Construct a JSON error from a plain message.
    pub fn json_msg(message: impl Into<String>) -> Self {
        BlockChainError::Json {
            message: message.into(),
            source: None,
        }
    }

    /// Construct an "unimplemented" error (used by the stub QC validators).
    pub fn unsupported(message: impl Into<String>) -> Self {
        BlockChainError::Unsupported {
            message: message.into(),
        }
    }

    /// The node id recorded on the error, when the variant carries one.
    pub fn node_id(&self) -> Option<&str> {
        match self {
            BlockChainError::Consensus { node_id, .. }
            | BlockChainError::DataValidation { node_id, .. }
            | BlockChainError::Proposal { node_id, .. }
            | BlockChainError::Rpc { node_id, .. }
            | BlockChainError::StateTransition { node_id, .. }
            | BlockChainError::ViewChange { node_id, .. } => Some(node_id),
            _ => None,
        }
    }

    /// True for the data-validation variant.
    pub fn is_data_validation(&self) -> bool {
        matches!(self, BlockChainError::DataValidation { .. })
    }
}

impl fmt::Display for BlockChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockChainError::Consensus { node_id, message } => {
                write!(f, "Node ID: {}, {}", node_id, message)
            }
            BlockChainError::DataValidation {
                node_id,
                data_type,
                error_type,
                message,
            } => write!(
                f,
                "Node ID: {}, {}, {}: {}",
                node_id,
                data_type.description(),
                error_type.description(),
                message
            ),
            BlockChainError::Proposal {
                node_id,
                error_type,
                details,
            } => {
                let base = error_type.message();
                if details.is_empty() {
                    write!(f, "Node ID: {}, {}", node_id, base)
                } else {
                    write!(f, "Node ID: {}, {} Details: {}", node_id, base, details)
                }
            }
            BlockChainError::Rpc {
                node_id,
                error_type,
                details,
            } => write!(
                f,
                "Node ID: {}, {} Details: {}",
                node_id,
                error_type.message(),
                details
            ),
            BlockChainError::StateTransition {
                node_id,
                message,
                from_state,
                to_state,
            } => write!(
                f,
                "Node ID: {}, {} (from {} to {})",
                node_id, message, from_state, to_state
            ),
            BlockChainError::ViewChange {
                node_id,
                message,
                source_view_number,
                target_view_number,
            } => {
                write!(f, "Node ID: {}, {}", node_id, message)?;
                if let (Some(s), Some(t)) = (source_view_number, target_view_number) {
                    write!(f, " (view {} -> {})", s, t)?;
                }
                Ok(())
            }
            BlockChainError::Io { message, .. } => write!(f, "IO error: {}", message),
            BlockChainError::Json { message, .. } => write!(f, "JSON error: {}", message),
            BlockChainError::Unsupported { message } => {
                write!(f, "Unsupported operation: {}", message)
            }
        }
    }
}

impl std::error::Error for BlockChainError {}

impl From<std::io::Error> for BlockChainError {
    fn from(err: std::io::Error) -> Self {
        BlockChainError::io(err)
    }
}

impl From<serde_json::Error> for BlockChainError {
    fn from(err: serde_json::Error) -> Self {
        BlockChainError::json(err)
    }
}
