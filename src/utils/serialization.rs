//! Serialization utilities for ZK-SQL
//!
//! Provides binary, JSON, and hex serialization for ZK proofs and related data structures.

use crate::data::poseidon::GoldilocksField;
use crate::prover::{ZkProof, ProofMetadata};
use std::io::Read;

/// Serialization format
#[derive(Debug, Clone, Copy)]
pub enum SerializationFormat {
    /// JSON format
    Json,
    /// Compact binary format
    Binary,
    /// Hex-encoded binary
    Hex,
}

/// Serialization error
#[derive(Debug)]
pub enum SerializationError {
    IoError(String),
    JsonError(String),
    InvalidData(String),
}

impl std::fmt::Display for SerializationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SerializationError::IoError(e) => write!(f, "IO error: {}", e),
            SerializationError::JsonError(e) => write!(f, "JSON error: {}", e),
            SerializationError::InvalidData(e) => write!(f, "Invalid data: {}", e),
        }
    }
}

impl std::error::Error for SerializationError {}

/// JSON-serializable proof structure
#[derive(serde::Serialize, serde::Deserialize)]
struct ZkProofJson {
    proof_bytes: String, // Base64 encoded
    public_inputs: Vec<u64>, // GoldilocksField values as u64
    metadata: ProofMetadataJson,
}

/// JSON-serializable metadata
#[derive(serde::Serialize, serde::Deserialize)]
struct ProofMetadataJson {
    circuit_size: usize,
    proof_size: usize,
    num_public_inputs: usize,
    proving_time_ms: u64,
    verification_time_ms: u64,
}

/// Serialize proof to bytes
pub fn serialize_proof(proof: &ZkProof, format: SerializationFormat) -> Result<Vec<u8>, SerializationError> {
    match format {
        SerializationFormat::Json => {
            use base64::Engine;
            let proof_json = ZkProofJson {
                proof_bytes: base64::engine::general_purpose::STANDARD.encode(&proof.proof_bytes),
                public_inputs: proof.public_inputs.iter().map(|f| f.0).collect(),
                metadata: ProofMetadataJson {
                    circuit_size: proof.metadata.circuit_size,
                    proof_size: proof.metadata.proof_size,
                    num_public_inputs: proof.metadata.num_public_inputs,
                    proving_time_ms: proof.metadata.proving_time_ms,
                    verification_time_ms: proof.metadata.verification_time_ms,
                },
            };
            serde_json::to_vec(&proof_json)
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
            use base64::Engine;
            let proof_json: ZkProofJson = serde_json::from_slice(data)
                .map_err(|e| SerializationError::JsonError(e.to_string()))?;
            
            let proof_bytes = base64::engine::general_purpose::STANDARD.decode(&proof_json.proof_bytes)
                .map_err(|e| SerializationError::InvalidData(format!("Failed to decode base64: {}", e)))?;
            
            let public_inputs: Vec<GoldilocksField> = proof_json.public_inputs.iter()
                .map(|&v| GoldilocksField(v))
                .collect();
            
            Ok(ZkProof {
                proof_bytes,
                public_inputs,
                metadata: ProofMetadata {
                    circuit_size: proof_json.metadata.circuit_size,
                    proof_size: proof_json.metadata.proof_size,
                    num_public_inputs: proof_json.metadata.num_public_inputs,
                    proving_time_ms: proof_json.metadata.proving_time_ms,
                    verification_time_ms: proof_json.metadata.verification_time_ms,
                },
            })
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
    buffer.push(2); // Version 2 for new proof format

    // Write proof bytes
    write_u32(&mut buffer, proof.proof_bytes.len() as u32)?;
    buffer.extend_from_slice(&proof.proof_bytes);

    // Write public inputs
    write_field_elements(&mut buffer, &proof.public_inputs)?;

    // Write metadata
    write_u32(&mut buffer, proof.metadata.circuit_size as u32)?;
    write_u32(&mut buffer, proof.metadata.proof_size as u32)?;
    write_u32(&mut buffer, proof.metadata.num_public_inputs as u32)?;
    write_u64(&mut buffer, proof.metadata.proving_time_ms)?;
    write_u64(&mut buffer, proof.metadata.verification_time_ms)?;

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
    if version[0] != 2 {
        return Err(SerializationError::InvalidData(format!("Unsupported version: {}. Only version 2 is supported for new proof format.", version[0])));
    }

    // Read proof bytes
    let proof_size = read_u32(&mut cursor)? as usize;
    let mut proof_bytes = vec![0u8; proof_size];
    cursor.read_exact(&mut proof_bytes)
        .map_err(|e| SerializationError::IoError(e.to_string()))?;

    // Read public inputs
    let public_inputs = read_field_elements(&mut cursor)?;

    // Read metadata
    let circuit_size = read_u32(&mut cursor)? as usize;
    let proof_size_meta = read_u32(&mut cursor)? as usize;
    let num_public_inputs = read_u32(&mut cursor)? as usize;
    let proving_time_ms = read_u64(&mut cursor)?;
    let verification_time_ms = read_u64(&mut cursor)?;

    Ok(ZkProof {
        proof_bytes,
        public_inputs,
        metadata: crate::prover::ProofMetadata {
            circuit_size,
            proof_size: proof_size_meta,
            num_public_inputs,
            proving_time_ms,
            verification_time_ms,
        },
    })
}

/// Write a u32 in little-endian
fn write_u32(buffer: &mut Vec<u8>, value: u32) -> Result<(), SerializationError> {
    buffer.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Write a u64 in little-endian
fn write_u64(buffer: &mut Vec<u8>, value: u64) -> Result<(), SerializationError> {
    buffer.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Write field elements
fn write_field_elements(buffer: &mut Vec<u8>, elements: &[GoldilocksField]) -> Result<(), SerializationError> {
    write_u32(buffer, elements.len() as u32)?;
    for elem in elements {
        buffer.extend_from_slice(&elem.0.to_le_bytes());
    }
    Ok(())
}

/// Read a u32 in little-endian
fn read_u32(cursor: &mut std::io::Cursor<&[u8]>) -> Result<u32, SerializationError> {
    let mut bytes = [0u8; 4];
    cursor.read_exact(&mut bytes)
        .map_err(|e| SerializationError::IoError(e.to_string()))?;
    Ok(u32::from_le_bytes(bytes))
}

/// Read a u64 in little-endian
fn read_u64(cursor: &mut std::io::Cursor<&[u8]>) -> Result<u64, SerializationError> {
    let mut bytes = [0u8; 8];
    cursor.read_exact(&mut bytes)
        .map_err(|e| SerializationError::IoError(e.to_string()))?;
    Ok(u64::from_le_bytes(bytes))
}

/// Read field elements
fn read_field_elements(cursor: &mut std::io::Cursor<&[u8]>) -> Result<Vec<GoldilocksField>, SerializationError> {
    let count = read_u32(cursor)? as usize;
    let mut elements = Vec::with_capacity(count);
    for _ in 0..count {
        let mut bytes = [0u8; 8];
        cursor.read_exact(&mut bytes)
            .map_err(|e| SerializationError::IoError(e.to_string()))?;
        elements.push(GoldilocksField(u64::from_le_bytes(bytes)));
    }
    Ok(elements)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialize_deserialize_binary() {
        // Create a mock proof
        let proof = ZkProof {
            proof_bytes: vec![1, 2, 3, 4, 5],
            public_inputs: vec![GoldilocksField(42), GoldilocksField(123)],
            metadata: crate::prover::ProofMetadata {
                circuit_size: 1024,
                proof_size: 2048,
                num_public_inputs: 2,
                proving_time_ms: 1000,
                verification_time_ms: 100,
            },
        };

        // Serialize
        let serialized = serialize_proof(&proof, SerializationFormat::Binary).unwrap();

        // Deserialize
        let deserialized = deserialize_proof(&serialized, SerializationFormat::Binary).unwrap();

        // Check equality
        assert_eq!(proof.proof_bytes, deserialized.proof_bytes);
        assert_eq!(proof.public_inputs.len(), deserialized.public_inputs.len());
        assert_eq!(proof.metadata.circuit_size, deserialized.metadata.circuit_size);
    }

    #[test]
    fn test_serialize_deserialize_json() {
        // Create a mock proof
        let proof = ZkProof {
            proof_bytes: vec![1, 2, 3, 4, 5],
            public_inputs: vec![GoldilocksField(42), GoldilocksField(123)],
            metadata: crate::prover::ProofMetadata {
                circuit_size: 1024,
                proof_size: 2048,
                num_public_inputs: 2,
                proving_time_ms: 1000,
                verification_time_ms: 100,
            },
        };

        // Serialize
        let serialized = serialize_proof(&proof, SerializationFormat::Json).unwrap();

        // Deserialize
        let deserialized = deserialize_proof(&serialized, SerializationFormat::Json).unwrap();

        // Check equality
        assert_eq!(proof.proof_bytes, deserialized.proof_bytes);
        assert_eq!(proof.public_inputs.len(), deserialized.public_inputs.len());
        assert_eq!(proof.metadata.circuit_size, deserialized.metadata.circuit_size);
    }
}