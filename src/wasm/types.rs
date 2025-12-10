//! WASM-compatible type definitions
//!
//! Provides serializable types for WASM interop.

use serde::{Deserialize, Serialize};

/// WASM-compatible field element
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct WasmFieldElement {
    /// Low 32 bits
    pub low: u32,
    /// High 32 bits
    pub high: u32,
}

impl WasmFieldElement {
    /// Create from u64
    pub fn from_u64(value: u64) -> Self {
        Self {
            low: value as u32,
            high: (value >> 32) as u32,
        }
    }

    /// Convert to u64
    pub fn to_u64(&self) -> u64 {
        (self.high as u64) << 32 | (self.low as u64)
    }
}

impl From<crate::data::poseidon::GoldilocksField> for WasmFieldElement {
    fn from(field: crate::data::poseidon::GoldilocksField) -> Self {
        Self::from_u64(field.0)
    }
}

impl From<WasmFieldElement> for crate::data::poseidon::GoldilocksField {
    fn from(wasm: WasmFieldElement) -> Self {
        crate::data::poseidon::GoldilocksField::new(wasm.to_u64())
    }
}

/// WASM-compatible table schema
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmTableSchema {
    pub name: String,
    pub columns: Vec<WasmColumn>,
}

/// WASM-compatible column definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmColumn {
    pub name: String,
    pub data_type: String,
    pub index: usize,
}

/// WASM-compatible row
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmRow {
    pub id: u64,
    pub values: Vec<WasmFieldElement>,
    pub hash: WasmFieldElement,
}

/// WASM-compatible query result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmQueryResult {
    pub rows: Vec<WasmRow>,
    pub total_count: usize,
    pub aggregations: Option<Vec<WasmFieldElement>>,
}

/// WASM-compatible proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmProof {
    pub witness_commitment: Vec<WasmFieldElement>,
    pub quotient_commitment: Vec<WasmFieldElement>,
    pub public_inputs: Vec<WasmFieldElement>,
    pub proof_bytes: Vec<u8>,
}

/// WASM-compatible verification result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmVerificationResult {
    pub is_valid: bool,
    pub error: Option<String>,
}

/// WASM-compatible table commitment
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmTableCommitment {
    pub root: WasmFieldElement,
    pub table_name: String,
    pub num_rows: usize,
}

/// WASM error
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmError {
    pub code: String,
    pub message: String,
}

impl WasmError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn parse_error(msg: impl Into<String>) -> Self {
        Self::new("PARSE_ERROR", msg)
    }

    pub fn execution_error(msg: impl Into<String>) -> Self {
        Self::new("EXECUTION_ERROR", msg)
    }

    pub fn proof_error(msg: impl Into<String>) -> Self {
        Self::new("PROOF_ERROR", msg)
    }

    pub fn verification_error(msg: impl Into<String>) -> Self {
        Self::new("VERIFICATION_ERROR", msg)
    }
}

/// WASM result type
pub type WasmResult<T> = Result<T, WasmError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_field_element_conversion() {
        let value = 0x123456789ABCDEF0u64;
        let wasm = WasmFieldElement::from_u64(value);
        assert_eq!(wasm.to_u64(), value);
    }

    #[test]
    fn test_field_element_from_goldilocks() {
        use crate::data::poseidon::GoldilocksField;
        
        let field = GoldilocksField::new(12345);
        let wasm: WasmFieldElement = field.into();
        let back: GoldilocksField = wasm.into();
        
        assert_eq!(field.0, back.0);
    }
}

