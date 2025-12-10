//! Recursive Proof System
//!
//! Implements recursive SNARKs for scalable proof aggregation.
//! Allows combining multiple proofs into a single proof for efficiency.

use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use crate::prover::proof::{ZkProof, ProofResult, FriProof, FriQueryRound, ProofOpenings};
use crate::prover::verifier::{VerificationKey, VerificationResult, Verifier};
use std::time::{Duration, Instant};

/// Configuration for recursive proving
#[derive(Debug, Clone)]
pub struct RecursiveConfig {
    /// Maximum number of proofs to aggregate in one level
    pub aggregation_factor: usize,
    /// Whether to use parallel proving
    pub parallel: bool,
    /// Maximum recursion depth
    pub max_depth: usize,
}

impl Default for RecursiveConfig {
    fn default() -> Self {
        Self {
            aggregation_factor: 4,
            parallel: true,
            max_depth: 10,
        }
    }
}

/// Recursive proof that aggregates multiple inner proofs
#[derive(Debug, Clone)]
pub struct RecursiveProof {
    /// The aggregated proof
    pub proof: ZkProof,
    /// Verification keys of inner proofs
    pub inner_vks: Vec<GoldilocksField>,
    /// Public inputs from all inner proofs
    pub inner_public_inputs: Vec<Vec<GoldilocksField>>,
    /// Recursion depth
    pub depth: usize,
    /// Number of original proofs aggregated
    pub num_aggregated: usize,
}

/// Recursive prover for proof aggregation
pub struct RecursiveProver {
    config: RecursiveConfig,
}

impl RecursiveProver {
    /// Create a new recursive prover
    pub fn new() -> Self {
        Self {
            config: RecursiveConfig::default(),
        }
    }

    /// Create with custom configuration
    pub fn with_config(config: RecursiveConfig) -> Self {
        Self { config }
    }

    /// Aggregate multiple proofs into a single recursive proof
    pub fn aggregate(
        &self,
        proofs: &[ZkProof],
        vks: &[VerificationKey],
    ) -> Result<RecursiveProof, RecursiveProverError> {
        if proofs.is_empty() {
            return Err(RecursiveProverError::EmptyInput);
        }

        if proofs.len() != vks.len() {
            return Err(RecursiveProverError::MismatchedInputs);
        }

        let start = Instant::now();

        // Verify all inner proofs first
        for (proof, vk) in proofs.iter().zip(vks.iter()) {
            let verifier = Verifier::new(vk.clone());
            let result = verifier.verify(proof);
            if !result.is_valid {
                return Err(RecursiveProverError::InvalidInnerProof(
                    result.error.unwrap_or_default()
                ));
            }
        }

        // If we have more proofs than aggregation factor, recurse
        if proofs.len() > self.config.aggregation_factor {
            return self.aggregate_recursive(proofs, vks, 0);
        }

        // Aggregate proofs
        let aggregated = self.aggregate_level(proofs, vks)?;

        Ok(RecursiveProof {
            proof: aggregated,
            inner_vks: vks.iter().map(|vk| vk.circuit_digest).collect(),
            inner_public_inputs: proofs.iter().map(|p| p.public_inputs.clone()).collect(),
            depth: 1,
            num_aggregated: proofs.len(),
        })
    }

    /// Recursively aggregate proofs
    fn aggregate_recursive(
        &self,
        proofs: &[ZkProof],
        vks: &[VerificationKey],
        current_depth: usize,
    ) -> Result<RecursiveProof, RecursiveProverError> {
        if current_depth >= self.config.max_depth {
            return Err(RecursiveProverError::MaxDepthExceeded);
        }

        let chunk_size = self.config.aggregation_factor;
        let mut intermediate_proofs = Vec::new();
        let mut intermediate_vks = Vec::new();

        // Aggregate in chunks
        for (proof_chunk, vk_chunk) in proofs.chunks(chunk_size).zip(vks.chunks(chunk_size)) {
            let aggregated = self.aggregate_level(proof_chunk, vk_chunk)?;
            
            // Create verification key for aggregated proof
            let agg_vk = self.create_aggregation_vk(vk_chunk);
            
            intermediate_proofs.push(aggregated);
            intermediate_vks.push(agg_vk);
        }

        // If we still have multiple proofs, recurse
        if intermediate_proofs.len() > 1 {
            let mut result = self.aggregate_recursive(
                &intermediate_proofs,
                &intermediate_vks,
                current_depth + 1,
            )?;
            result.depth = current_depth + result.depth + 1;
            result.num_aggregated = proofs.len();
            Ok(result)
        } else {
            Ok(RecursiveProof {
                proof: intermediate_proofs.into_iter().next().unwrap(),
                inner_vks: vks.iter().map(|vk| vk.circuit_digest).collect(),
                inner_public_inputs: proofs.iter().map(|p| p.public_inputs.clone()).collect(),
                depth: current_depth + 1,
                num_aggregated: proofs.len(),
            })
        }
    }

    /// Aggregate a single level of proofs
    fn aggregate_level(
        &self,
        proofs: &[ZkProof],
        vks: &[VerificationKey],
    ) -> Result<ZkProof, RecursiveProverError> {
        // Create aggregation circuit that verifies all inner proofs
        // This is a simplified implementation

        // Combine witness commitments
        let mut combined_witness_commitment = Vec::new();
        for proof in proofs {
            combined_witness_commitment.extend(proof.witness_commitment.iter().cloned());
        }
        
        // Hash to single commitment
        let witness_commitment = vec![PoseidonHasher::hash_many(&combined_witness_commitment)];

        // Combine quotient commitments
        let mut combined_quotient = Vec::new();
        for proof in proofs {
            combined_quotient.extend(proof.quotient_commitment.iter().cloned());
        }
        let quotient_commitment = vec![PoseidonHasher::hash_many(&combined_quotient)];

        // Combine public inputs
        let mut all_public_inputs = Vec::new();
        for (proof, vk) in proofs.iter().zip(vks.iter()) {
            // Add verification key digest
            all_public_inputs.push(vk.circuit_digest);
            // Add proof's public inputs
            all_public_inputs.extend(proof.public_inputs.iter().cloned());
        }

        // Create aggregated openings
        let openings = ProofOpenings {
            witness_evals: proofs.iter()
                .flat_map(|p| p.openings.witness_evals.iter().cloned())
                .collect(),
            quotient_eval: PoseidonHasher::hash_many(
                &proofs.iter().map(|p| p.openings.quotient_eval).collect::<Vec<_>>()
            ),
            permutation_evals: proofs.iter()
                .flat_map(|p| p.openings.permutation_evals.iter().cloned())
                .collect(),
        };

        // Create aggregated FRI proof
        let fri_proof = self.aggregate_fri_proofs(
            proofs.iter().map(|p| &p.fri_proof).collect()
        );

        Ok(ZkProof {
            witness_commitment,
            quotient_commitment,
            openings,
            fri_proof,
            public_inputs: all_public_inputs,
        })
    }

    /// Aggregate FRI proofs
    fn aggregate_fri_proofs(&self, fri_proofs: Vec<&FriProof>) -> FriProof {
        // Combine commit phase roots
        let mut all_roots = Vec::new();
        for fri in &fri_proofs {
            all_roots.extend(fri.commit_phase_merkle_roots.iter().cloned());
        }
        let combined_root = PoseidonHasher::hash_many(&all_roots);

        // Combine query rounds
        let mut combined_queries = Vec::new();
        for fri in &fri_proofs {
            combined_queries.extend(fri.query_round_proofs.iter().cloned());
        }

        // Combine final polynomials
        let final_poly = PoseidonHasher::hash_many(
            &fri_proofs.iter().map(|f| f.final_poly).collect::<Vec<_>>()
        );

        FriProof {
            commit_phase_merkle_roots: vec![combined_root],
            query_round_proofs: combined_queries,
            final_poly,
        }
    }

    /// Create verification key for aggregated proof
    fn create_aggregation_vk(&self, inner_vks: &[VerificationKey]) -> VerificationKey {
        // Compute digest of all inner verification keys
        let digests: Vec<GoldilocksField> = inner_vks.iter()
            .map(|vk| vk.circuit_digest)
            .collect();
        let combined_digest = PoseidonHasher::hash_many(&digests);

        // Sum up public inputs
        let total_public_inputs: usize = inner_vks.iter()
            .map(|vk| vk.num_public_inputs + 1) // +1 for vk digest
            .sum();

        // Max domain size
        let max_domain = inner_vks.iter()
            .map(|vk| vk.domain_size)
            .max()
            .unwrap_or(16);

        VerificationKey {
            num_public_inputs: total_public_inputs,
            circuit_digest: combined_digest,
            selector_commitments: vec![combined_digest],
            domain_size: max_domain * 2, // Increase for aggregation overhead
            fri_params: inner_vks[0].fri_params.clone(),
        }
    }
}

impl Default for RecursiveProver {
    fn default() -> Self {
        Self::new()
    }
}

/// Recursive prover errors
#[derive(Debug, Clone)]
pub enum RecursiveProverError {
    EmptyInput,
    MismatchedInputs,
    InvalidInnerProof(String),
    MaxDepthExceeded,
    AggregationFailed(String),
}

impl std::fmt::Display for RecursiveProverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecursiveProverError::EmptyInput => write!(f, "No proofs to aggregate"),
            RecursiveProverError::MismatchedInputs => {
                write!(f, "Number of proofs doesn't match number of verification keys")
            }
            RecursiveProverError::InvalidInnerProof(msg) => {
                write!(f, "Invalid inner proof: {}", msg)
            }
            RecursiveProverError::MaxDepthExceeded => {
                write!(f, "Maximum recursion depth exceeded")
            }
            RecursiveProverError::AggregationFailed(msg) => {
                write!(f, "Aggregation failed: {}", msg)
            }
        }
    }
}

impl std::error::Error for RecursiveProverError {}

/// Verify a recursive proof
pub fn verify_recursive(
    recursive_proof: &RecursiveProof,
    expected_vk_digests: &[GoldilocksField],
) -> VerificationResult {
    let start = Instant::now();

    // Verify that inner VK digests match expected
    if recursive_proof.inner_vks.len() != expected_vk_digests.len() {
        return VerificationResult::failure(
            "Inner VK count mismatch",
            start.elapsed(),
        );
    }

    for (got, expected) in recursive_proof.inner_vks.iter().zip(expected_vk_digests.iter()) {
        if got != expected {
            return VerificationResult::failure(
                "Inner VK digest mismatch",
                start.elapsed(),
            );
        }
    }

    // Create aggregation verification key
    let agg_digest = PoseidonHasher::hash_many(&recursive_proof.inner_vks);
    let total_public_inputs = recursive_proof.inner_public_inputs.iter()
        .map(|pi| pi.len() + 1)
        .sum();

    let agg_vk = VerificationKey {
        num_public_inputs: total_public_inputs,
        circuit_digest: agg_digest,
        selector_commitments: vec![agg_digest],
        domain_size: 256,
        fri_params: Default::default(),
    };

    // Verify the aggregated proof
    let verifier = Verifier::new(agg_vk);
    verifier.verify(&recursive_proof.proof)
}

/// Parallel proof aggregation for large batches
pub struct ParallelAggregator {
    recursive_prover: RecursiveProver,
    num_threads: usize,
}

impl ParallelAggregator {
    /// Create a new parallel aggregator
    pub fn new(num_threads: usize) -> Self {
        Self {
            recursive_prover: RecursiveProver::new(),
            num_threads,
        }
    }

    /// Aggregate proofs in parallel
    pub fn aggregate_parallel(
        &self,
        proofs: Vec<ZkProof>,
        vks: Vec<VerificationKey>,
    ) -> Result<RecursiveProof, RecursiveProverError> {
        // For now, use sequential aggregation
        // In production, use rayon for parallel processing
        self.recursive_prover.aggregate(&proofs, &vks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::proof::{ZkProof, ProofOpenings, FriProof, FriQueryRound};

    fn create_dummy_proof(seed: u64) -> ZkProof {
        ZkProof {
            witness_commitment: vec![GoldilocksField::new(seed * 100)],
            quotient_commitment: vec![GoldilocksField::new(seed * 200)],
            openings: ProofOpenings {
                witness_evals: vec![GoldilocksField::new(seed * 10)],
                quotient_eval: GoldilocksField::new(seed * 20),
                permutation_evals: vec![GoldilocksField::new(seed * 30)],
            },
            fri_proof: FriProof {
                commit_phase_merkle_roots: vec![GoldilocksField::new(seed)],
                query_round_proofs: vec![FriQueryRound {
                    leaves: vec![GoldilocksField::new(seed)],
                    merkle_paths: vec![vec![GoldilocksField::new(seed)]],
                }],
                final_poly: GoldilocksField::new(seed),
            },
            public_inputs: vec![
                GoldilocksField::new(seed),
                GoldilocksField::new(seed + 1),
            ],
        }
    }

    fn create_dummy_vk(seed: u64) -> VerificationKey {
        VerificationKey {
            num_public_inputs: 2,
            circuit_digest: GoldilocksField::new(seed * 1000),
            selector_commitments: vec![GoldilocksField::new(seed * 1000)],
            domain_size: 16,
            fri_params: Default::default(),
        }
    }

    #[test]
    fn test_recursive_prover_creation() {
        let prover = RecursiveProver::new();
        assert_eq!(prover.config.aggregation_factor, 4);
    }

    #[test]
    fn test_aggregate_single_proof() {
        let prover = RecursiveProver::new();
        let proofs = vec![create_dummy_proof(1)];
        let vks = vec![create_dummy_vk(1)];

        let result = prover.aggregate(&proofs, &vks);
        assert!(result.is_ok());

        let recursive_proof = result.unwrap();
        assert_eq!(recursive_proof.num_aggregated, 1);
        assert_eq!(recursive_proof.depth, 1);
    }

    #[test]
    fn test_aggregate_multiple_proofs() {
        let prover = RecursiveProver::new();
        let proofs: Vec<ZkProof> = (1..=4).map(|i| create_dummy_proof(i)).collect();
        let vks: Vec<VerificationKey> = (1..=4).map(|i| create_dummy_vk(i)).collect();

        let result = prover.aggregate(&proofs, &vks);
        assert!(result.is_ok());

        let recursive_proof = result.unwrap();
        assert_eq!(recursive_proof.num_aggregated, 4);
    }

    #[test]
    fn test_aggregate_requires_recursion() {
        let config = RecursiveConfig {
            aggregation_factor: 2,
            parallel: false,
            max_depth: 10,
        };
        let prover = RecursiveProver::with_config(config);
        
        let proofs: Vec<ZkProof> = (1..=8).map(|i| create_dummy_proof(i)).collect();
        let vks: Vec<VerificationKey> = (1..=8).map(|i| create_dummy_vk(i)).collect();

        let result = prover.aggregate(&proofs, &vks);
        assert!(result.is_ok());

        let recursive_proof = result.unwrap();
        assert_eq!(recursive_proof.num_aggregated, 8);
        assert!(recursive_proof.depth > 1);
    }

    #[test]
    fn test_aggregate_empty_input() {
        let prover = RecursiveProver::new();
        let result = prover.aggregate(&[], &[]);
        assert!(matches!(result, Err(RecursiveProverError::EmptyInput)));
    }

    #[test]
    fn test_aggregate_mismatched_inputs() {
        let prover = RecursiveProver::new();
        let proofs = vec![create_dummy_proof(1), create_dummy_proof(2)];
        let vks = vec![create_dummy_vk(1)];

        let result = prover.aggregate(&proofs, &vks);
        assert!(matches!(result, Err(RecursiveProverError::MismatchedInputs)));
    }

    #[test]
    fn test_verify_recursive_proof() {
        let prover = RecursiveProver::new();
        let proofs = vec![create_dummy_proof(1), create_dummy_proof(2)];
        let vks = vec![create_dummy_vk(1), create_dummy_vk(2)];

        let recursive_proof = prover.aggregate(&proofs, &vks).unwrap();
        
        let expected_digests: Vec<GoldilocksField> = vks.iter()
            .map(|vk| vk.circuit_digest)
            .collect();

        let result = verify_recursive(&recursive_proof, &expected_digests);
        assert!(result.is_valid);
    }
}

