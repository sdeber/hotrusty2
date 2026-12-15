//! The consensus data model.
//!
//! Types: [`BlockHeader`], [`BlockProposal`], [`BlockProposalResult`],
//! [`QuorumCertificate`], [`Vote`], [`ViewTimeout`], [`NodeState`],
//! [`NodeInitResult`], [`ViewIndexPage`] and [`RoutingTableEntry`].

pub mod block_header;
pub mod block_proposal;
pub mod quorum_certificate;
pub mod results;
pub mod routing_entry;
pub mod validation;
pub mod validator;
pub mod view_timeout;
pub mod vote;

pub use block_header::BlockHeader;
pub use block_proposal::BlockProposal;
pub use quorum_certificate::QuorumCertificate;
pub use results::{BlockProposalResult, NodeInitResult, NodeState, ViewIndexPage};
pub use routing_entry::RoutingTableEntry;
pub use view_timeout::ViewTimeout;
pub use vote::Vote;
