//! Table Commitment Module
//!
//! Provides cryptographic commitment to table state using Merkle trees.
//! The commitment (root hash) serves as a public input to ZK proofs.

use crate::data::merkle::{MerkleTree, MerkleProof};
use crate::data::poseidon::GoldilocksField;
use crate::data::table::{Table, Row};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Commitment to a table's current state
#[derive(Debug, Clone)]
pub struct TableCommitment {
    /// The underlying Merkle tree
    merkle_tree: MerkleTree,
    /// Table name
    table_name: String,
    /// Number of rows
    num_rows: usize,
    /// Schema hash (for verification)
    schema_hash: GoldilocksField,
}

impl TableCommitment {
    /// Create a commitment from a table
    pub fn from_table(table: &Table) -> Self {
        let row_hashes = table.row_hashes();
        let merkle_tree = MerkleTree::new(row_hashes);
        
        // Hash the schema for additional verification
        let schema_hash = Self::compute_schema_hash(table);

        Self {
            merkle_tree,
            table_name: table.schema.name.clone(),
            num_rows: table.num_rows(),
            schema_hash,
        }
    }

    /// Compute hash of the table schema
    fn compute_schema_hash(table: &Table) -> GoldilocksField {
        use crate::data::poseidon::PoseidonHasher;
        
        let mut hasher = PoseidonHasher::new();
        
        // Hash table name
        hasher.absorb(PoseidonHasher::hash_bytes(table.schema.name.as_bytes()));
        
        // Hash each column
        for col in &table.schema.columns {
            hasher.absorb(PoseidonHasher::hash_bytes(col.name.as_bytes()));
            hasher.absorb(GoldilocksField::new(col.index as u64));
        }
        
        hasher.squeeze()
    }

    /// Get the root hash (public commitment)
    pub fn root(&self) -> GoldilocksField {
        self.merkle_tree.root()
    }

    /// Get the root as hex string
    pub fn root_hex(&self) -> String {
        format!("0x{:016x}", self.root().0)
    }

    /// Get number of rows
    pub fn num_rows(&self) -> usize {
        self.num_rows
    }

    /// Get table name
    pub fn table_name(&self) -> &str {
        &self.table_name
    }

    /// Get schema hash
    pub fn schema_hash(&self) -> GoldilocksField {
        self.schema_hash
    }

    /// Generate a proof of inclusion for a row
    pub fn prove_row(&self, row_index: usize) -> Option<MerkleProof> {
        self.merkle_tree.prove(row_index)
    }

    /// Generate proofs for multiple rows
    pub fn prove_rows(&self, indices: &[usize]) -> Vec<MerkleProof> {
        self.merkle_tree.prove_batch(indices)
    }

    /// Verify a row inclusion proof
    pub fn verify_proof(&self, proof: &MerkleProof) -> bool {
        self.merkle_tree.verify_proof(proof)
    }

    /// Get the underlying Merkle tree
    pub fn merkle_tree(&self) -> &MerkleTree {
        &self.merkle_tree
    }
}

/// Witness data for a SQL query
/// Contains the private inputs needed to generate a ZK proof
#[derive(Debug, Clone)]
pub struct QueryWitness {
    /// Rows that match the query (indices and data)
    pub matching_rows: Vec<(usize, Row)>,
    /// Merkle proofs for matching rows
    pub merkle_proofs: Vec<MerkleProof>,
    /// Table commitment root (public input)
    pub table_root: GoldilocksField,
    /// Additional witness data (query-specific)
    pub auxiliary_data: HashMap<String, Vec<GoldilocksField>>,
}

impl QueryWitness {
    /// Create a new empty witness
    pub fn new(table_root: GoldilocksField) -> Self {
        Self {
            matching_rows: Vec::new(),
            merkle_proofs: Vec::new(),
            table_root,
            auxiliary_data: HashMap::new(),
        }
    }

    /// Add a matching row with its proof
    pub fn add_row(&mut self, index: usize, row: Row, proof: MerkleProof) {
        self.matching_rows.push((index, row));
        self.merkle_proofs.push(proof);
    }

    /// Add auxiliary data
    pub fn add_auxiliary(&mut self, key: impl Into<String>, data: Vec<GoldilocksField>) {
        self.auxiliary_data.insert(key.into(), data);
    }

    /// Get number of matching rows
    pub fn num_matches(&self) -> usize {
        self.matching_rows.len()
    }

    /// Verify all Merkle proofs in the witness
    pub fn verify_proofs(&self) -> bool {
        self.merkle_proofs.iter().all(|p| p.verify() && p.root == self.table_root)
    }
}

/// Public inputs for a ZK proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicInputs {
    /// Table commitment root
    pub table_root: GoldilocksField,
    /// Query result (aggregated or hashed)
    pub result: GoldilocksField,
    /// Number of matching rows
    pub num_matches: u64,
    /// Query hash (for verification)
    pub query_hash: GoldilocksField,
}

impl PublicInputs {
    /// Create new public inputs
    pub fn new(
        table_root: GoldilocksField,
        result: GoldilocksField,
        num_matches: u64,
        query_hash: GoldilocksField,
    ) -> Self {
        Self {
            table_root,
            result,
            num_matches,
            query_hash,
        }
    }

    /// Convert to field elements for circuit input
    pub fn to_field_elements(&self) -> Vec<GoldilocksField> {
        vec![
            self.table_root,
            self.result,
            GoldilocksField::new(self.num_matches),
            self.query_hash,
        ]
    }

    /// Create from field elements
    pub fn from_field_elements(elements: &[GoldilocksField]) -> Option<Self> {
        if elements.len() < 4 {
            return None;
        }
        Some(Self {
            table_root: elements[0],
            result: elements[1],
            num_matches: elements[2].0,
            query_hash: elements[3],
        })
    }
}

/// Commitment to query results
#[derive(Debug, Clone)]
pub struct ResultCommitment {
    /// Root of result Merkle tree
    pub result_root: GoldilocksField,
    /// Number of result rows
    pub num_results: usize,
    /// Individual result hashes
    pub result_hashes: Vec<GoldilocksField>,
}

impl ResultCommitment {
    /// Create commitment from result rows
    pub fn from_rows(rows: &[Row]) -> Self {
        let result_hashes: Vec<GoldilocksField> = rows.iter().map(|r| r.hash).collect();
        let tree = MerkleTree::new(result_hashes.clone());

        Self {
            result_root: tree.root(),
            num_results: rows.len(),
            result_hashes,
        }
    }

    /// Create commitment from field values (for aggregations)
    pub fn from_values(values: &[GoldilocksField]) -> Self {
        let tree = MerkleTree::new(values.to_vec());

        Self {
            result_root: tree.root(),
            num_results: values.len(),
            result_hashes: values.to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{TableSchema, Column, DataType};

    fn create_test_table() -> Table {
        let schema = TableSchema::new("users", vec![
            Column::new("id", DataType::UInt64, 0),
            Column::new("age", DataType::UInt64, 1),
            Column::new("salary", DataType::UInt64, 2),
        ]);

        let mut table = Table::new(schema);
        
        // Add some test rows
        for i in 0..10 {
            table.add_row(vec![
                GoldilocksField::new(i),
                GoldilocksField::new(20 + i),
                GoldilocksField::new(50000 + i * 1000),
            ]).unwrap();
        }

        table
    }

    #[test]
    fn test_table_commitment() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);

        assert_eq!(commitment.num_rows(), 10);
        assert_eq!(commitment.table_name(), "users");
        
        // Root should be non-zero
        assert_ne!(commitment.root(), GoldilocksField::ZERO);
    }

    #[test]
    fn test_row_proof() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);

        // Prove and verify each row
        for i in 0..10 {
            let proof = commitment.prove_row(i).expect("Should generate proof");
            assert!(commitment.verify_proof(&proof), "Proof should verify for row {}", i);
        }
    }

    #[test]
    fn test_query_witness() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        
        let mut witness = QueryWitness::new(commitment.root());
        
        // Add rows that match some condition (e.g., age > 25)
        for i in 0..10 {
            let row = table.get_row(i).unwrap();
            if row.values[1].0 > 25 {
                let proof = commitment.prove_row(i).unwrap();
                witness.add_row(i, row.clone(), proof);
            }
        }

        assert!(witness.verify_proofs());
        assert!(witness.num_matches() > 0);
    }

    #[test]
    fn test_deterministic_commitment() {
        let table1 = create_test_table();
        let table2 = create_test_table();

        let commitment1 = TableCommitment::from_table(&table1);
        let commitment2 = TableCommitment::from_table(&table2);

        assert_eq!(commitment1.root(), commitment2.root());
    }
}

