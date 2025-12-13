//! Unified Error Handling for ZK-SQL
//!
//! This module provides comprehensive error types for all ZK-SQL operations.
//! All errors implement standard traits and provide detailed context for debugging.

use thiserror::Error;

/// Main error type for ZK-SQL operations
#[derive(Error, Debug)]
pub enum ZkSqlError {
    /// Data layer errors
    #[error("Data error: {0}")]
    Data(#[from] DataError),

    /// SQL parsing and execution errors
    #[error("SQL error: {0}")]
    Sql(#[from] SqlError),

    /// Proof generation errors
    #[error("Proof error: {0}")]
    Proof(#[from] ProofError),

    /// Verification errors
    #[error("Verification error: {0}")]
    Verification(#[from] VerificationError),

    /// Configuration errors
    #[error("Configuration error: {0}")]
    Config(#[from] ConfigError),

    /// I/O errors
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Consent management errors
    #[error("Consent error: {0}")]
    Consent(String),

    /// Feature extraction errors
    #[error("Feature extraction error: {0}")]
    Feature(String),

    /// Serialization errors
    #[error("Serialization error: {0}")]
    Serialization(String),

    /// Internal errors (should not occur in normal operation)
    #[error("Internal error: {0}")]
    Internal(String),
}

/// Data layer errors
#[derive(Error, Debug, Clone)]
pub enum DataError {
    /// Table not found
    #[error("Table not found: {name}")]
    TableNotFound { name: String },

    /// Column not found
    #[error("Column '{column}' not found in table '{table}'")]
    ColumnNotFound { table: String, column: String },

    /// Row not found
    #[error("Row {index} not found in table '{table}'")]
    RowNotFound { table: String, index: usize },

    /// Invalid schema
    #[error("Invalid schema: {reason}")]
    InvalidSchema { reason: String },

    /// Column count mismatch
    #[error("Column count mismatch: expected {expected}, got {got}")]
    ColumnCountMismatch { expected: usize, got: usize },

    /// Invalid data type
    #[error("Invalid data type for column '{column}': expected {expected}, got {got}")]
    InvalidDataType {
        column: String,
        expected: String,
        got: String,
    },

    /// Merkle tree error
    #[error("Merkle tree error: {reason}")]
    MerkleError { reason: String },

    /// Hash computation error
    #[error("Hash computation error: {reason}")]
    HashError { reason: String },

    /// Commitment error
    #[error("Commitment error: {reason}")]
    CommitmentError { reason: String },

    /// Data overflow
    #[error("Data overflow: value {value} exceeds maximum for field")]
    Overflow { value: String },

    /// Empty data
    #[error("Empty data: {context}")]
    EmptyData { context: String },
}

impl From<crate::data::table::TableError> for DataError {
    fn from(err: crate::data::table::TableError) -> Self {
        match err {
            crate::data::table::TableError::ColumnCountMismatch { expected, got } => {
                DataError::ColumnCountMismatch { expected, got }
            }
            crate::data::table::TableError::ParseError { value, expected_type } => {
                DataError::InvalidDataType {
                    column: "unknown".to_string(),
                    expected: expected_type,
                    got: value,
                }
            }
            crate::data::table::TableError::ColumnNotFound(name) => {
                DataError::ColumnNotFound {
                    table: "unknown".to_string(),
                    column: name,
                }
            }
            crate::data::table::TableError::IoError(msg) => {
                DataError::InvalidSchema { reason: msg }
            }
        }
    }
}

/// SQL parsing and execution errors
#[derive(Error, Debug, Clone)]
pub enum SqlError {
    /// Parse error
    #[error("Parse error at position {position}: {message}")]
    ParseError { position: usize, message: String },

    /// Invalid syntax
    #[error("Invalid SQL syntax: {message}")]
    InvalidSyntax { message: String },

    /// Unsupported operation
    #[error("Unsupported SQL operation: {operation}")]
    UnsupportedOperation { operation: String },

    /// Invalid query
    #[error("Invalid query: {reason}")]
    InvalidQuery { reason: String },

    /// Execution error
    #[error("Execution error: {reason}")]
    ExecutionError { reason: String },

    /// Join error
    #[error("Join error: {reason}")]
    JoinError { reason: String },

    /// Subquery error
    #[error("Subquery error: {reason}")]
    SubqueryError { reason: String },

    /// Aggregation error
    #[error("Aggregation error: {reason}")]
    AggregationError { reason: String },

    /// Window function error
    #[error("Window function error: {reason}")]
    WindowError { reason: String },

    /// Group by error
    #[error("GROUP BY error: {reason}")]
    GroupByError { reason: String },

    /// Type mismatch
    #[error("Type mismatch in expression: {reason}")]
    TypeMismatch { reason: String },

    /// Division by zero
    #[error("Division by zero in expression")]
    DivisionByZero,
}

/// Proof generation errors
#[derive(Error, Debug, Clone)]
pub enum ProofError {
    /// Invalid witness
    #[error("Invalid witness: {reason}")]
    InvalidWitness { reason: String },

    /// Constraint violation
    #[error("Constraint violation at index {index}: {reason}")]
    ConstraintViolation { index: usize, reason: String },

    /// Circuit compilation error
    #[error("Circuit compilation error: {reason}")]
    CircuitCompilationError { reason: String },

    /// Proof generation failed
    #[error("Proof generation failed: {reason}")]
    GenerationFailed { reason: String },

    /// Invalid public input
    #[error("Invalid public input at index {index}")]
    InvalidPublicInput { index: usize },

    /// Recursion error
    #[error("Recursion error: {reason}")]
    RecursionError { reason: String },

    /// GPU error
    #[error("GPU error: {reason}")]
    GpuError { reason: String },

    /// Distributed proving error
    #[error("Distributed proving error: {reason}")]
    DistributedError { reason: String },

    /// Timeout
    #[error("Proof generation timed out after {seconds} seconds")]
    Timeout { seconds: u64 },

    /// Resource exhausted
    #[error("Resource exhausted: {resource}")]
    ResourceExhausted { resource: String },
}

/// Verification errors
#[derive(Error, Debug, Clone)]
pub enum VerificationError {
    /// Invalid proof format
    #[error("Invalid proof format: {reason}")]
    InvalidProofFormat { reason: String },

    /// Verification failed
    #[error("Verification failed: {reason}")]
    VerificationFailed { reason: String },

    /// Public input mismatch
    #[error("Public input mismatch: expected {expected}, got {got}")]
    PublicInputMismatch { expected: String, got: String },

    /// Invalid commitment
    #[error("Invalid commitment: {reason}")]
    InvalidCommitment { reason: String },

    /// Merkle proof invalid
    #[error("Merkle proof verification failed")]
    MerkleProofInvalid,

    /// FRI verification failed
    #[error("FRI verification failed at round {round}")]
    FriVerificationFailed { round: usize },

    /// Expired proof
    #[error("Proof has expired")]
    ExpiredProof,
}

/// Configuration errors
#[derive(Error, Debug, Clone)]
pub enum ConfigError {
    /// Invalid configuration value
    #[error("Invalid configuration value for '{key}': {reason}")]
    InvalidValue { key: String, reason: String },

    /// Missing required configuration
    #[error("Missing required configuration: {key}")]
    MissingRequired { key: String },

    /// Configuration file error
    #[error("Configuration file error: {reason}")]
    FileError { reason: String },

    /// Environment variable error
    #[error("Environment variable error for '{var}': {reason}")]
    EnvVarError { var: String, reason: String },
}

/// Result type alias for ZK-SQL operations
pub type Result<T> = std::result::Result<T, ZkSqlError>;

/// Result type alias for data operations
pub type DataResult<T> = std::result::Result<T, DataError>;

/// Result type alias for SQL operations
pub type SqlResult<T> = std::result::Result<T, SqlError>;

/// Result type alias for proof operations
pub type ProofResult<T> = std::result::Result<T, ProofError>;

/// Result type alias for verification operations
pub type VerificationResult<T> = std::result::Result<T, VerificationError>;

// Error context extension trait
pub trait ErrorContext<T> {
    /// Add context to an error
    fn context(self, context: impl Into<String>) -> Result<T>;

    /// Add context with a closure (lazy evaluation)
    fn with_context<F: FnOnce() -> String>(self, f: F) -> Result<T>;
}

impl<T, E: Into<ZkSqlError>> ErrorContext<T> for std::result::Result<T, E> {
    fn context(self, context: impl Into<String>) -> Result<T> {
        self.map_err(|e| {
            let err = e.into();
            ZkSqlError::Internal(format!("{}: {}", context.into(), err))
        })
    }

    fn with_context<F: FnOnce() -> String>(self, f: F) -> Result<T> {
        self.map_err(|e| {
            let err = e.into();
            ZkSqlError::Internal(format!("{}: {}", f(), err))
        })
    }
}

/// Security-related errors
#[derive(Error, Debug, Clone)]
pub enum SecurityError {
    /// Input validation failed
    #[error("Input validation failed: {reason}")]
    ValidationFailed { reason: String },

    /// Size limit exceeded
    #[error("Size limit exceeded: {limit} bytes maximum, got {actual}")]
    SizeLimitExceeded { limit: usize, actual: usize },

    /// Depth limit exceeded
    #[error("Depth limit exceeded: {limit} maximum, got {actual}")]
    DepthLimitExceeded { limit: usize, actual: usize },

    /// Unauthorized operation
    #[error("Unauthorized operation: {operation}")]
    Unauthorized { operation: String },

    /// Rate limit exceeded
    #[error("Rate limit exceeded")]
    RateLimitExceeded,
}

impl From<SecurityError> for ZkSqlError {
    fn from(err: SecurityError) -> Self {
        ZkSqlError::Internal(err.to_string())
    }
}

impl From<serde_json::Error> for ZkSqlError {
    fn from(err: serde_json::Error) -> Self {
        ZkSqlError::Serialization(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = DataError::TableNotFound {
            name: "users".to_string(),
        };
        assert_eq!(err.to_string(), "Table not found: users");
    }

    #[test]
    fn test_error_conversion() {
        let data_err = DataError::ColumnNotFound {
            table: "users".to_string(),
            column: "age".to_string(),
        };
        let zk_err: ZkSqlError = data_err.into();
        assert!(matches!(zk_err, ZkSqlError::Data(_)));
    }

    #[test]
    fn test_sql_error() {
        let err = SqlError::ParseError {
            position: 10,
            message: "unexpected token".to_string(),
        };
        assert!(err.to_string().contains("position 10"));
    }

    #[test]
    fn test_proof_error() {
        let err = ProofError::Timeout { seconds: 30 };
        assert!(err.to_string().contains("30 seconds"));
    }
}
