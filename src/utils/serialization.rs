//! Serialization Utilities
//!
//! Provides serialization and deserialization for ZK-SQL data structures.

use crate::data::poseidon::GoldilocksField;
use crate::prover::proof::ZkProof;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// Serialization format
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerializationFormat {
    /// JSON format (human readable)
    Json,
    /// Binary format (compact)
    Binary,
    /// Hex-encoded binary
    Hex,
}

/// Serialize a proof to bytes
pub fn serialize_proof(proof: &ZkProof, format: SerializationFormat) -> Result<Vec<u8>, SerializationError> {
    match format {
        SerializationFormat::Json => {
            serde_json::to_vec(proof)
                .map_err(|e| SerializationError::JsonError(e.to_string()))
        }
        SerializationFormat::Binary => {
            serialize_binary(proof)
        }
        SerializationFormat::Hex => {
            let binary = serialize_binary(proof)?;
            Ok(hex::encode(&binary).into_bytes())
        }
    }
}

/// Deserialize a proof from bytes
pub fn deserialize_proof(data: &[u8], format: SerializationFormat) -> Result<ZkProof, SerializationError> {
    match format {
        SerializationFormat::Json => {
            serde_json::from_slice(data)
                .map_err(|e| SerializationError::JsonError(e.to_string()))
        }
        SerializationFormat::Binary => {
            deserialize_binary(data)
        }
        SerializationFormat::Hex => {
            let hex_str = std::str::from_utf8(data)
                .map_err(|e| SerializationError::InvalidData(e.to_string()))?;
            let binary = hex::decode(hex_str)
                .map_err(|e| SerializationError::InvalidData(e.to_string()))?;
            deserialize_binary(&binary)
        }
    }
}

/// Serialize to compact binary format
fn serialize_binary(proof: &ZkProof) -> Result<Vec<u8>, SerializationError> {
    let mut buffer = Vec::new();

    // Write magic number and version
    buffer.extend_from_slice(b"ZKSQ");
    buffer.push(1); // Version 1

    // Write public inputs
    write_field_elements(&mut buffer, &proof.public_inputs)?;

    // Write witness commitment
    write_field_elements(&mut buffer, &proof.witness_commitment)?;

    // Write quotient commitment
    write_field_elements(&mut buffer, &proof.quotient_commitment)?;

    // Write openings
    write_field_elements(&mut buffer, &proof.openings.witness_evals)?;
    write_field_element(&mut buffer, proof.openings.quotient_eval)?;
    write_field_elements(&mut buffer, &proof.openings.permutation_evals)?;

    // Write FRI proof
    write_field_elements(&mut buffer, &proof.fri_proof.commit_phase_merkle_roots)?;
    write_field_element(&mut buffer, proof.fri_proof.final_poly)?;

    // Write query rounds
    write_u32(&mut buffer, proof.fri_proof.query_round_proofs.len() as u32)?;
    for round in &proof.fri_proof.query_round_proofs {
        write_field_elements(&mut buffer, &round.leaves)?;
        write_u32(&mut buffer, round.merkle_paths.len() as u32)?;
        for path in &round.merkle_paths {
            write_field_elements(&mut buffer, path)?;
        }
    }

    Ok(buffer)
}

/// Deserialize from binary format
fn deserialize_binary(data: &[u8]) -> Result<ZkProof, SerializationError> {
    let mut cursor = std::io::Cursor::new(data);

    // Verify magic number
    let mut magic = [0u8; 4];
    cursor.read_exact(&mut magic)
        .map_err(|e| SerializationError::IoError(e.to_string()))?;
    if &magic != b"ZKSQ" {
        return Err(SerializationError::InvalidData("Invalid magic number".to_string()));
    }

    // Read version
    let mut version = [0u8; 1];
    cursor.read_exact(&mut version)
        .map_err(|e| SerializationError::IoError(e.to_string()))?;
    if version[0] != 1 {
        return Err(SerializationError::InvalidData(format!("Unsupported version: {}", version[0])));
    }

    // Read public inputs
    let public_inputs = read_field_elements(&mut cursor)?;

    // Read witness commitment
    let witness_commitment = read_field_elements(&mut cursor)?;

    // Read quotient commitment
    let quotient_commitment = read_field_elements(&mut cursor)?;

    // Read openings
    let witness_evals = read_field_elements(&mut cursor)?;
    let quotient_eval = read_field_element(&mut cursor)?;
    let permutation_evals = read_field_elements(&mut cursor)?;

    // Read FRI proof
    let commit_phase_merkle_roots = read_field_elements(&mut cursor)?;
    let final_poly = read_field_element(&mut cursor)?;

    // Read query rounds
    let num_rounds = read_u32(&mut cursor)? as usize;
    let mut query_round_proofs = Vec::with_capacity(num_rounds);
    for _ in 0..num_rounds {
        let leaves = read_field_elements(&mut cursor)?;
        let num_paths = read_u32(&mut cursor)? as usize;
        let mut merkle_paths = Vec::with_capacity(num_paths);
        for _ in 0..num_paths {
            merkle_paths.push(read_field_elements(&mut cursor)?);
        }
        query_round_proofs.push(crate::prover::proof::FriQueryRound {
            leaves,
            merkle_paths,
        });
    }

    Ok(ZkProof {
        witness_commitment,
        quotient_commitment,
        openings: crate::prover::proof::ProofOpenings {
            witness_evals,
            quotient_eval,
            permutation_evals,
        },
        fri_proof: crate::prover::proof::FriProof {
            commit_phase_merkle_roots,
            query_round_proofs,
            final_poly,
        },
        public_inputs,
    })
}

/// Write a field element
fn write_field_element(buffer: &mut Vec<u8>, elem: GoldilocksField) -> Result<(), SerializationError> {
    buffer.extend_from_slice(&elem.0.to_le_bytes());
    Ok(())
}

/// Write multiple field elements
fn write_field_elements(buffer: &mut Vec<u8>, elems: &[GoldilocksField]) -> Result<(), SerializationError> {
    write_u32(buffer, elems.len() as u32)?;
    for elem in elems {
        write_field_element(buffer, *elem)?;
    }
    Ok(())
}

/// Write u32
fn write_u32(buffer: &mut Vec<u8>, value: u32) -> Result<(), SerializationError> {
    buffer.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Read a field element
fn read_field_element<R: Read>(reader: &mut R) -> Result<GoldilocksField, SerializationError> {
    let mut bytes = [0u8; 8];
    reader.read_exact(&mut bytes)
        .map_err(|e| SerializationError::IoError(e.to_string()))?;
    Ok(GoldilocksField::new(u64::from_le_bytes(bytes)))
}

/// Read multiple field elements
fn read_field_elements<R: Read>(reader: &mut R) -> Result<Vec<GoldilocksField>, SerializationError> {
    let len = read_u32(reader)? as usize;
    let mut elems = Vec::with_capacity(len);
    for _ in 0..len {
        elems.push(read_field_element(reader)?);
    }
    Ok(elems)
}

/// Read u32
fn read_u32<R: Read>(reader: &mut R) -> Result<u32, SerializationError> {
    let mut bytes = [0u8; 4];
    reader.read_exact(&mut bytes)
        .map_err(|e| SerializationError::IoError(e.to_string()))?;
    Ok(u32::from_le_bytes(bytes))
}

/// Serialization errors
#[derive(Debug, Clone)]
pub enum SerializationError {
    JsonError(String),
    IoError(String),
    InvalidData(String),
}

impl std::fmt::Display for SerializationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SerializationError::JsonError(e) => write!(f, "JSON error: {}", e),
            SerializationError::IoError(e) => write!(f, "IO error: {}", e),
            SerializationError::InvalidData(e) => write!(f, "Invalid data: {}", e),
        }
    }
}

impl std::error::Error for SerializationError {}

/// Implement Serialize for GoldilocksField
impl Serialize for GoldilocksField {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_u64(self.0)
    }
}

/// Implement Deserialize for GoldilocksField
impl<'de> Deserialize<'de> for GoldilocksField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = u64::deserialize(deserializer)?;
        Ok(GoldilocksField::new(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::proof::{FriProof, FriQueryRound, ProofOpenings};

    fn create_test_proof() -> ZkProof {
        ZkProof {
            witness_commitment: vec![GoldilocksField::new(123), GoldilocksField::new(456)],
            quotient_commitment: vec![GoldilocksField::new(789)],
            openings: ProofOpenings {
                witness_evals: vec![GoldilocksField::new(111), GoldilocksField::new(222)],
                quotient_eval: GoldilocksField::new(333),
                permutation_evals: vec![GoldilocksField::new(444)],
            },
            fri_proof: FriProof {
                commit_phase_merkle_roots: vec![GoldilocksField::new(555)],
                query_round_proofs: vec![
                    FriQueryRound {
                        leaves: vec![GoldilocksField::new(666)],
                        merkle_paths: vec![vec![GoldilocksField::new(777)]],
                    },
                ],
                final_poly: GoldilocksField::new(888),
            },
            public_inputs: vec![GoldilocksField::new(999), GoldilocksField::new(1000)],
        }
    }

    #[test]
    fn test_json_roundtrip() {
        let proof = create_test_proof();
        
        let serialized = serialize_proof(&proof, SerializationFormat::Json).unwrap();
        let deserialized = deserialize_proof(&serialized, SerializationFormat::Json).unwrap();
        
        assert_eq!(proof.public_inputs, deserialized.public_inputs);
        assert_eq!(proof.witness_commitment, deserialized.witness_commitment);
    }

    #[test]
    fn test_binary_roundtrip() {
        let proof = create_test_proof();
        
        let serialized = serialize_proof(&proof, SerializationFormat::Binary).unwrap();
        let deserialized = deserialize_proof(&serialized, SerializationFormat::Binary).unwrap();
        
        assert_eq!(proof.public_inputs, deserialized.public_inputs);
        assert_eq!(proof.witness_commitment, deserialized.witness_commitment);
    }

    #[test]
    fn test_hex_roundtrip() {
        let proof = create_test_proof();
        
        let serialized = serialize_proof(&proof, SerializationFormat::Hex).unwrap();
        let deserialized = deserialize_proof(&serialized, SerializationFormat::Hex).unwrap();
        
        assert_eq!(proof.public_inputs, deserialized.public_inputs);
    }

    #[test]
    fn test_binary_is_compact() {
        let proof = create_test_proof();
        
        let json_size = serialize_proof(&proof, SerializationFormat::Json).unwrap().len();
        let binary_size = serialize_proof(&proof, SerializationFormat::Binary).unwrap().len();
        
        // Binary should be more compact than JSON
        assert!(binary_size < json_size);
    }
}

