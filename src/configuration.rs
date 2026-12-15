//! Consensus configuration.

use std::path::PathBuf;

use crate::constants::{DEFAULT_MIN_NUMBER_OF_VALIDATORS, DEFAULT_PORTFOLIO_DIR};

/// Configuration for the consensus layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockChainConfiguration {
    /// Root folder for configuration files.
    pub configuration_root_folder: String,
    /// Folder where blocks are stored.
    pub blockchain_data_folder: String,
    /// The minimal number of validators required.
    pub min_num_validator: i32,
}

impl Default for BlockChainConfiguration {
    fn default() -> Self {
        BlockChainConfiguration {
            configuration_root_folder: DEFAULT_PORTFOLIO_DIR.to_string(),
            blockchain_data_folder: format!("{}/blocks", DEFAULT_PORTFOLIO_DIR),
            min_num_validator: DEFAULT_MIN_NUMBER_OF_VALIDATORS,
        }
    }
}

impl BlockChainConfiguration {
    /// A configuration with the given root folder.
    pub fn with_root_folder(folder: impl Into<String>) -> Self {
        let configuration_root_folder = folder.into();
        BlockChainConfiguration {
            blockchain_data_folder: format!("{}/blocks", configuration_root_folder),
            configuration_root_folder,
            min_num_validator: DEFAULT_MIN_NUMBER_OF_VALIDATORS,
        }
    }

    /// The configuration root folder.
    pub fn configuration_root_folder(&self) -> &str {
        &self.configuration_root_folder
    }

    /// The block-data folder.
    pub fn blockchain_data_folder(&self) -> &str {
        &self.blockchain_data_folder
    }

    /// The minimal validator count.
    pub fn min_num_validator(&self) -> i32 {
        self.min_num_validator
    }

    /// The configuration root folder as a [`PathBuf`].
    pub fn root_path(&self) -> PathBuf {
        PathBuf::from(&self.configuration_root_folder)
    }

    /// The block-data folder as a [`PathBuf`].
    pub fn data_path(&self) -> PathBuf {
        PathBuf::from(&self.blockchain_data_folder)
    }
}
