//! # ZK-SQL Engine
//!
//! Zero-Knowledge Proof SQL Engine - Execute verifiable SQL queries
//! without revealing the underlying data.
//!
//! ## Architecture
//!
//! The engine consists of three main layers:
//!
//! 1. **Data Layer**: Cryptographic commitment of data using Merkle Trees with Poseidon Hash
//! 2. **Compiler Layer**: SQL to ZK Circuit compilation
//! 3. **Proving Layer**: Proof generation and verification using Plonky2
//!
//! ## Features
//!
//! - Fast proof generation using Goldilocks field
//! - Recursive proofs for scalability
//! - Poseidon hash for ZK-friendly commitments
//! - Support for SQL operations (SELECT, WHERE, AND, OR, JOIN)
//! - Subqueries support (IN, EXISTS, scalar subqueries)
//! - INSERT/UPDATE/DELETE with proofs
//! - GROUP BY with HAVING clause
//! - Window functions (ROW_NUMBER, RANK, SUM OVER, etc.)
//! - GPU acceleration for parallel proving
//! - Distributed proving across multiple workers
//! - WASM support for browser/Node.js
//!
//! ## Quick Start
//!
//! ```rust,ignore
//! use zk_sql::{Table, SqlParser, TableCommitment};
//!
//! // Create a table
//! let mut table = Table::new("users".to_string(), vec!["id".to_string(), "age".to_string()]);
//! table.add_row(vec![1, 25]);
//! table.add_row(vec![2, 30]);
//!
//! // Create commitment
//! let commitment = TableCommitment::from_table(&table);
//!
//! // Parse and execute query
//! let parser = SqlParser::new();
//! let query = parser.parse("SELECT * FROM users WHERE age > 25").unwrap();
//! ```
//!
//! ## Security
//!
//! This crate implements production-grade security features:
//! - Input validation and sanitization
//! - Rate limiting
//! - Secure memory handling (zeroization)
//! - Configurable security policies
//!
//! See the [`security`] module for more details.

// Core modules
pub mod compiler;
pub mod data;
pub mod prover;
pub mod sql;
pub mod utils;
pub mod wasm;

// Production modules
pub mod api;
pub mod circuit_registry;
pub mod config;
pub mod consent;
pub mod dashboard;
pub mod deployment;
pub mod error;
pub mod features;
pub mod monitoring;
pub mod sdk;
pub mod security;
pub mod telemetry;
pub mod tests;
pub mod validation;

// Re-exports for convenient access
pub use compiler::circuit::CircuitCompiler;
pub use data::commitment::TableCommitment;
pub use data::merkle::{MerkleProof, MerkleTree};
pub use data::table::{Column, DataType, Row, Table};
pub use prover::proof::{ProofResult, ZkProof};
pub use sql::ast::{Operator, SqlQuery, WhereClause};
pub use sql::groupby::{GroupByClause, GroupByExecutor, HavingClause};
pub use sql::join::{JoinCondition, JoinExecutor, JoinOperation, JoinType};
pub use sql::mutations::{DeleteStatement, InsertStatement, MutationExecutor, UpdateStatement};
pub use sql::parser::SqlParser;
pub use sql::subquery::{Subquery, SubqueryExecutor, SubqueryResult};
pub use sql::window::{WindowExecutor, WindowExpr, WindowFunction, WindowSpec};

// Production re-exports
pub use config::{ConfigBuilder, ZkSqlConfig};
pub use consent::{ConsentManager, ConsentToken, FeatureScope};
pub use error::{DataError, ProofError, Result, SqlError, VerificationError, ZkSqlError};
pub use features::{FeatureExtractor, FeatureType, FeatureResult};
pub use security::{InputValidator, SecureBuffer, SecurityConfig};
pub use telemetry::{init_telemetry, metrics, Metrics, TelemetryConfig};

/// The prime field used for ZK operations (Goldilocks field)
/// p = 2^64 - 2^32 + 1 = 0xFFFFFFFF00000001
pub const GOLDILOCKS_PRIME: u64 = 0xFFFFFFFF00000001;

/// Maximum number of rows per chunk for parallel proving
pub const CHUNK_SIZE: usize = 1000;

/// Version information
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Initialize ZK-SQL with default configuration for AI data sharing
pub fn init() -> Result<()> {
    init_with_config(ZkSqlConfig::default())
}

/// Initialize ZK-SQL with AI-focused configuration
pub fn init_for_ai_sharing(config: ZkSqlConfig) -> Result<()> {
    config.validate().map_err(|e| ZkSqlError::Config(e))?;
    init_telemetry(&config.telemetry_config());

    // Initialize consent manager for KVKK/GDPR compliance
    consent::init_consent_manager()?;

    Ok(())
}

/// Initialize ZK-SQL with custom configuration
pub fn init_with_config(config: ZkSqlConfig) -> Result<()> {
    config.validate().map_err(|e| ZkSqlError::Config(e))?;
    init_telemetry(&config.telemetry_config());
    Ok(())
}

/// Prelude module for common imports
pub mod prelude {
    pub use crate::{
        CircuitCompiler, Column, DataType, MerkleProof, MerkleTree, Row, SqlParser, Table,
        TableCommitment, ZkProof,
    };
    pub use crate::{ConfigBuilder, InputValidator, Result, ZkSqlConfig, ZkSqlError};
}
