//! HotStuff-2 consensus layer.
//!
//! ## Wire format
//!
//! The consensus protocol hashes structured JSON (block IDs, vote digests and
//! signatures).  Those bytes must follow the expected JSON layout exactly, so the
//! serializers in [`json`] and the data types in [`data`] implement:
//!
//! * properties sorted alphabetically, maps ordered by key;
//! * a `"type"` discriminator written first;
//! * `long` view numbers rendered as decimal **strings**;
//! * timestamps rendered as ISO-8601 (0/3/6/9 fractional digits);
//! * `null` members preserved.
//!
//! The BLS12-381 signature scheme is used for votes and quorum-certificate
//! aggregation: every validator signs the shared vote digest, and the QC
//! aggregate is the sum of the G2 signature points.  See [`crypto`] for the
//! exact construction.
//!
//! ## State and concurrency
//!
//! State is shared through dependency injection (`Arc`), `Mutex`/`RwLock`,
//! `tokio` tasks and one-shot result handles.

pub mod configuration;
pub mod consensus;
pub mod constants;
pub mod crypto;
pub mod data;
pub mod environment;
pub mod error;
pub mod json;
pub mod node;
pub mod rpc;
pub mod rpc_client;
pub mod state_machine;
pub mod testing;
pub mod util;
pub mod validator;
pub mod view;

pub use configuration::BlockChainConfiguration;
pub use consensus::HotrustyConsensusLayer;
pub use error::{BlockChainError, Result};
pub use rpc_client::BlockChainRpc;
