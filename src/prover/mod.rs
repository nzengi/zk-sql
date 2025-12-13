//! Prover Module
//!
//! ZK proof generation and verification using Plonky2.
//! Provides cryptographic guarantees for verifiable SQL query execution.

pub mod proof;
pub mod verifier;

// Re-export main types
pub use proof::{Prover, ProverConfig, ProofResult, ZkProof, ProofMetadata, ProverError};
pub use verifier::{Verifier, VerificationResult};

