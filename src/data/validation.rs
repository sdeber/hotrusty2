//! Data-validation categories.
//!
//! `DataType` identifies *what* failed validation; `DataValidationErrorType`
//! identifies *why*.  Their `description()` methods produce the static strings
//! used when composing error messages.

/// The kind of object being validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataType {
    Vote,
    Proposal,
    Qc,
}

impl DataType {
    /// The human-readable label used in error messages.
    pub fn description(self) -> &'static str {
        match self {
            DataType::Vote => "Vote",
            DataType::Proposal => "Proposal",
            DataType::Qc => "Quorum Certificate",
        }
    }
}

/// The specific validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataValidationErrorType {
    InvalidSignature,
    InvalidNodeId,
    InvalidPublicKey,
    InvalidPrivateKey,
    InvalidViewNumber,
    InvalidDataContents,
    InvalidDataFormat,
}

impl DataValidationErrorType {
    /// The human-readable label used in error messages.
    pub fn description(self) -> &'static str {
        match self {
            DataValidationErrorType::InvalidSignature => "The signature is invalid",
            DataValidationErrorType::InvalidNodeId => "The node ID is invalid",
            DataValidationErrorType::InvalidPublicKey => "The public key is invalid",
            DataValidationErrorType::InvalidPrivateKey => "The private key is invalid",
            DataValidationErrorType::InvalidViewNumber => "The view number is invalid",
            DataValidationErrorType::InvalidDataContents => "The content is invalid",
            DataValidationErrorType::InvalidDataFormat => "The data format is invalid",
        }
    }
}
