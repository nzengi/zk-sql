//! INSERT/UPDATE/DELETE Operations with ZK Proofs
//!
//! Implements data mutation operations that generate ZK proofs
//! to verify the correctness of the mutation without revealing data.

use crate::data::commitment::TableCommitment;
use crate::data::merkle::MerkleProof;
use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use crate::data::table::{Row, Table, TableError};
use crate::sql::ast::*;
use serde::{Deserialize, Serialize};

/// Mutation type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationType {
    Insert,
    Update,
    Delete,
}

/// INSERT statement
#[derive(Debug, Clone)]
pub struct InsertStatement {
    /// Target table name
    pub table: String,
    /// Column names (optional, if None uses all columns in order)
    pub columns: Option<Vec<String>>,
    /// Values to insert
    pub values: Vec<Vec<Value>>,
}

impl InsertStatement {
    /// Create a new INSERT statement
    pub fn new(table: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            columns: None,
            values: Vec::new(),
        }
    }

    /// Specify columns
    pub fn columns(mut self, columns: Vec<String>) -> Self {
        self.columns = Some(columns);
        self
    }

    /// Add values row
    pub fn values(mut self, values: Vec<Value>) -> Self {
        self.values.push(values);
        self
    }

    /// Add multiple value rows
    pub fn values_many(mut self, rows: Vec<Vec<Value>>) -> Self {
        self.values.extend(rows);
        self
    }
}

/// UPDATE statement
#[derive(Debug, Clone)]
pub struct UpdateStatement {
    /// Target table name
    pub table: String,
    /// SET clause: column = value pairs
    pub set_clauses: Vec<(String, Value)>,
    /// WHERE clause (optional)
    pub where_clause: Option<WhereClause>,
}

impl UpdateStatement {
    /// Create a new UPDATE statement
    pub fn new(table: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            set_clauses: Vec::new(),
            where_clause: None,
        }
    }

    /// Add SET clause
    pub fn set(mut self, column: impl Into<String>, value: Value) -> Self {
        self.set_clauses.push((column.into(), value));
        self
    }

    /// Add WHERE clause
    pub fn where_clause(mut self, clause: WhereClause) -> Self {
        self.where_clause = Some(clause);
        self
    }
}

/// DELETE statement
#[derive(Debug, Clone)]
pub struct DeleteStatement {
    /// Target table name
    pub table: String,
    /// WHERE clause (optional, if None deletes all rows)
    pub where_clause: Option<WhereClause>,
}

impl DeleteStatement {
    /// Create a new DELETE statement
    pub fn new(table: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            where_clause: None,
        }
    }

    /// Add WHERE clause
    pub fn where_clause(mut self, clause: WhereClause) -> Self {
        self.where_clause = Some(clause);
        self
    }
}

/// Proof of a mutation operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationProof {
    /// Type of mutation
    pub mutation_type: String,
    /// Old table root (before mutation)
    pub old_root: GoldilocksField,
    /// New table root (after mutation)
    pub new_root: GoldilocksField,
    /// Number of rows affected
    pub rows_affected: usize,
    /// Hash of the mutation parameters
    pub mutation_hash: GoldilocksField,
    /// Proofs for affected rows
    pub row_proofs: Vec<RowMutationProof>,
}

/// Proof for a single row mutation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RowMutationProof {
    /// Row index
    pub row_index: usize,
    /// Old row hash (None for INSERT)
    pub old_hash: Option<GoldilocksField>,
    /// New row hash (None for DELETE)
    pub new_hash: Option<GoldilocksField>,
    /// Merkle proof for old row (None for INSERT)
    pub old_merkle_proof: Option<MerkleProofData>,
    /// Merkle proof for new row (None for DELETE)
    pub new_merkle_proof: Option<MerkleProofData>,
}

/// Serializable Merkle proof data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProofData {
    pub leaf_index: usize,
    pub leaf: GoldilocksField,
    pub path: Vec<(GoldilocksField, u8)>, // (sibling, direction)
    pub root: GoldilocksField,
}

impl From<&MerkleProof> for MerkleProofData {
    fn from(proof: &MerkleProof) -> Self {
        Self {
            leaf_index: proof.leaf_index,
            leaf: proof.leaf,
            path: proof
                .path
                .iter()
                .map(|step| (step.sibling, step.direction as u8))
                .collect(),
            root: proof.root,
        }
    }
}

/// Result of a mutation operation
#[derive(Debug, Clone)]
pub struct MutationResult {
    /// Updated table
    pub table: Table,
    /// New commitment
    pub commitment: TableCommitment,
    /// Mutation proof
    pub proof: MutationProof,
    /// Number of rows affected
    pub rows_affected: usize,
}

/// Mutation executor
pub struct MutationExecutor {
    table: Table,
    commitment: TableCommitment,
}

impl MutationExecutor {
    /// Create a new mutation executor
    pub fn new(table: Table) -> Self {
        let commitment = TableCommitment::from_table(&table);
        Self { table, commitment }
    }

    /// Get current table
    pub fn table(&self) -> &Table {
        &self.table
    }

    /// Get current commitment
    pub fn commitment(&self) -> &TableCommitment {
        &self.commitment
    }

    /// Execute INSERT statement
    pub fn insert(&mut self, stmt: &InsertStatement) -> Result<MutationResult, MutationError> {
        let old_root = self.commitment.root();
        let old_num_rows = self.table.num_rows();
        let mut row_proofs = Vec::new();

        // Validate table name
        if stmt.table != self.table.schema.name {
            return Err(MutationError::TableNotFound(stmt.table.clone()));
        }

        // Insert each row
        for values in &stmt.values {
            let row_index = self.table.num_rows();

            // Convert values to field elements
            let field_values = self.convert_values(values, &stmt.columns)?;

            // Add row to table
            self.table.add_row(field_values)?;

            // Create row proof
            let new_row = self.table.get_row(row_index).unwrap();
            row_proofs.push(RowMutationProof {
                row_index,
                old_hash: None,
                new_hash: Some(new_row.hash),
                old_merkle_proof: None,
                new_merkle_proof: None, // Will be filled after recomputing tree
            });
        }

        // Recompute commitment
        self.commitment = TableCommitment::from_table(&self.table);
        let new_root = self.commitment.root();

        // Update merkle proofs
        for proof in &mut row_proofs {
            if let Some(merkle_proof) = self.commitment.prove_row(proof.row_index) {
                proof.new_merkle_proof = Some(MerkleProofData::from(&merkle_proof));
            }
        }

        // Compute mutation hash
        let mutation_hash = self.compute_insert_hash(stmt);

        let proof = MutationProof {
            mutation_type: "INSERT".to_string(),
            old_root,
            new_root,
            rows_affected: stmt.values.len(),
            mutation_hash,
            row_proofs,
        };

        Ok(MutationResult {
            table: self.table.clone(),
            commitment: self.commitment.clone(),
            proof,
            rows_affected: stmt.values.len(),
        })
    }

    /// Execute UPDATE statement
    pub fn update(&mut self, stmt: &UpdateStatement) -> Result<MutationResult, MutationError> {
        let old_root = self.commitment.root();
        let mut row_proofs = Vec::new();
        let mut rows_affected = 0;

        // Validate table name
        if stmt.table != self.table.schema.name {
            return Err(MutationError::TableNotFound(stmt.table.clone()));
        }

        // Find matching rows
        let matching_indices = self.find_matching_rows(&stmt.where_clause)?;

        // Get column indices for SET clauses
        let set_indices: Vec<(usize, GoldilocksField)> = stmt
            .set_clauses
            .iter()
            .map(|(col, val)| {
                let idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| MutationError::ColumnNotFound(col.clone()))?;
                let field_val = val
                    .to_field_element()
                    .ok_or_else(|| MutationError::InvalidValue("NULL not supported".to_string()))?;
                Ok((idx, field_val))
            })
            .collect::<Result<Vec<_>, MutationError>>()?;

        // Update matching rows
        for &row_idx in &matching_indices {
            let old_row = self.table.get_row(row_idx).unwrap();
            let old_hash = old_row.hash;
            let old_proof = self.commitment.prove_row(row_idx);

            // Create new values
            let mut new_values = old_row.values.clone();
            for (col_idx, new_val) in &set_indices {
                new_values[*col_idx] = *new_val;
            }

            // Update row in place (we need to rebuild the table)
            self.table.rows[row_idx] = Row::new(row_idx as u64, new_values);
            rows_affected += 1;

            row_proofs.push(RowMutationProof {
                row_index: row_idx,
                old_hash: Some(old_hash),
                new_hash: Some(self.table.rows[row_idx].hash),
                old_merkle_proof: old_proof.as_ref().map(MerkleProofData::from),
                new_merkle_proof: None,
            });
        }

        // Recompute commitment
        self.commitment = TableCommitment::from_table(&self.table);
        let new_root = self.commitment.root();

        // Update new merkle proofs
        for proof in &mut row_proofs {
            if let Some(merkle_proof) = self.commitment.prove_row(proof.row_index) {
                proof.new_merkle_proof = Some(MerkleProofData::from(&merkle_proof));
            }
        }

        let mutation_hash = self.compute_update_hash(stmt);

        let proof = MutationProof {
            mutation_type: "UPDATE".to_string(),
            old_root,
            new_root,
            rows_affected,
            mutation_hash,
            row_proofs,
        };

        Ok(MutationResult {
            table: self.table.clone(),
            commitment: self.commitment.clone(),
            proof,
            rows_affected,
        })
    }

    /// Execute DELETE statement
    pub fn delete(&mut self, stmt: &DeleteStatement) -> Result<MutationResult, MutationError> {
        let old_root = self.commitment.root();
        let mut row_proofs = Vec::new();

        // Validate table name
        if stmt.table != self.table.schema.name {
            return Err(MutationError::TableNotFound(stmt.table.clone()));
        }

        // Find matching rows
        let matching_indices = self.find_matching_rows(&stmt.where_clause)?;
        let rows_affected = matching_indices.len();

        // Collect proofs before deletion
        for &row_idx in &matching_indices {
            let old_row = self.table.get_row(row_idx).unwrap();
            let old_proof = self.commitment.prove_row(row_idx);

            row_proofs.push(RowMutationProof {
                row_index: row_idx,
                old_hash: Some(old_row.hash),
                new_hash: None,
                old_merkle_proof: old_proof.as_ref().map(MerkleProofData::from),
                new_merkle_proof: None,
            });
        }

        // Delete rows (in reverse order to maintain indices)
        let mut sorted_indices = matching_indices.clone();
        sorted_indices.sort_by(|a, b| b.cmp(a));
        for idx in sorted_indices {
            self.table.rows.remove(idx);
        }

        // Reindex remaining rows
        for (i, row) in self.table.rows.iter_mut().enumerate() {
            row.id = i as u64;
        }

        // Recompute commitment
        self.commitment = TableCommitment::from_table(&self.table);
        let new_root = self.commitment.root();

        let mutation_hash = self.compute_delete_hash(stmt);

        let proof = MutationProof {
            mutation_type: "DELETE".to_string(),
            old_root,
            new_root,
            rows_affected,
            mutation_hash,
            row_proofs,
        };

        Ok(MutationResult {
            table: self.table.clone(),
            commitment: self.commitment.clone(),
            proof,
            rows_affected,
        })
    }

    /// Convert values to field elements
    fn convert_values(
        &self,
        values: &[Value],
        columns: &Option<Vec<String>>,
    ) -> Result<Vec<GoldilocksField>, MutationError> {
        let expected_cols = columns
            .as_ref()
            .map(|c| c.len())
            .unwrap_or(self.table.schema.num_columns());

        if values.len() != expected_cols {
            return Err(MutationError::ColumnCountMismatch {
                expected: expected_cols,
                got: values.len(),
            });
        }

        values
            .iter()
            .map(|v| {
                v.to_field_element()
                    .ok_or_else(|| MutationError::InvalidValue("NULL not supported".to_string()))
            })
            .collect()
    }

    /// Find rows matching WHERE clause
    fn find_matching_rows(
        &self,
        where_clause: &Option<WhereClause>,
    ) -> Result<Vec<usize>, MutationError> {
        match where_clause {
            None => Ok((0..self.table.num_rows()).collect()),
            Some(clause) => {
                let mut matching = Vec::new();
                for (idx, row) in self.table.rows.iter().enumerate() {
                    if self.evaluate_where(clause, row)? {
                        matching.push(idx);
                    }
                }
                Ok(matching)
            }
        }
    }

    /// Evaluate WHERE clause for a row
    fn evaluate_where(&self, clause: &WhereClause, row: &Row) -> Result<bool, MutationError> {
        match clause {
            WhereClause::True => Ok(true),
            WhereClause::Condition(cond) => self.evaluate_condition(cond, row),
            WhereClause::Logical { left, op, right } => {
                let left_result = self.evaluate_where(left, row)?;
                let right_result = self.evaluate_where(right, row)?;
                Ok(match op {
                    LogicalOp::And => left_result && right_result,
                    LogicalOp::Or => left_result || right_result,
                })
            }
            WhereClause::Not(inner) => Ok(!self.evaluate_where(inner, row)?),
        }
    }

    /// Evaluate condition
    fn evaluate_condition(&self, cond: &Condition, row: &Row) -> Result<bool, MutationError> {
        let left_val = self.resolve_value(&cond.left, row)?;
        let right_val = self.resolve_value(&cond.right, row)?;

        Ok(match cond.operator {
            Operator::Eq => left_val.0 == right_val.0,
            Operator::Ne => left_val.0 != right_val.0,
            Operator::Gt => left_val.0 > right_val.0,
            Operator::Ge => left_val.0 >= right_val.0,
            Operator::Lt => left_val.0 < right_val.0,
            Operator::Le => left_val.0 <= right_val.0,
        })
    }

    /// Resolve value
    fn resolve_value(&self, value: &Value, row: &Row) -> Result<GoldilocksField, MutationError> {
        match value {
            Value::Column(name) => {
                let idx = self
                    .table
                    .schema
                    .column_index(name)
                    .ok_or_else(|| MutationError::ColumnNotFound(name.clone()))?;
                Ok(row.values[idx])
            }
            _ => value
                .to_field_element()
                .ok_or_else(|| MutationError::InvalidValue("NULL not supported".to_string())),
        }
    }

    /// Compute hash for INSERT statement
    fn compute_insert_hash(&self, stmt: &InsertStatement) -> GoldilocksField {
        let mut hasher = PoseidonHasher::new();
        hasher.absorb(PoseidonHasher::hash_bytes(stmt.table.as_bytes()));
        hasher.absorb(GoldilocksField::new(stmt.values.len() as u64));
        for row in &stmt.values {
            for val in row {
                if let Some(fe) = val.to_field_element() {
                    hasher.absorb(fe);
                }
            }
        }
        hasher.squeeze()
    }

    /// Compute hash for UPDATE statement
    fn compute_update_hash(&self, stmt: &UpdateStatement) -> GoldilocksField {
        let mut hasher = PoseidonHasher::new();
        hasher.absorb(PoseidonHasher::hash_bytes(stmt.table.as_bytes()));
        for (col, val) in &stmt.set_clauses {
            hasher.absorb(PoseidonHasher::hash_bytes(col.as_bytes()));
            if let Some(fe) = val.to_field_element() {
                hasher.absorb(fe);
            }
        }
        if let Some(where_clause) = &stmt.where_clause {
            hasher.absorb(where_clause.hash());
        }
        hasher.squeeze()
    }

    /// Compute hash for DELETE statement
    fn compute_delete_hash(&self, stmt: &DeleteStatement) -> GoldilocksField {
        let mut hasher = PoseidonHasher::new();
        hasher.absorb(PoseidonHasher::hash_bytes(stmt.table.as_bytes()));
        if let Some(where_clause) = &stmt.where_clause {
            hasher.absorb(where_clause.hash());
        }
        hasher.squeeze()
    }
}

/// Mutation errors
#[derive(Debug, Clone)]
pub enum MutationError {
    TableNotFound(String),
    ColumnNotFound(String),
    ColumnCountMismatch { expected: usize, got: usize },
    InvalidValue(String),
    TableError(String),
}

impl std::fmt::Display for MutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MutationError::TableNotFound(t) => write!(f, "Table not found: {}", t),
            MutationError::ColumnNotFound(c) => write!(f, "Column not found: {}", c),
            MutationError::ColumnCountMismatch { expected, got } => {
                write!(
                    f,
                    "Column count mismatch: expected {}, got {}",
                    expected, got
                )
            }
            MutationError::InvalidValue(msg) => write!(f, "Invalid value: {}", msg),
            MutationError::TableError(msg) => write!(f, "Table error: {}", msg),
        }
    }
}

impl std::error::Error for MutationError {}

impl From<TableError> for MutationError {
    fn from(e: TableError) -> Self {
        MutationError::TableError(e.to_string())
    }
}

/// Verify a mutation proof
pub fn verify_mutation_proof(
    proof: &MutationProof,
    expected_old_root: GoldilocksField,
    expected_new_root: GoldilocksField,
) -> bool {
    // Verify roots match
    if proof.old_root != expected_old_root || proof.new_root != expected_new_root {
        return false;
    }

    // Verify row proofs
    for row_proof in &proof.row_proofs {
        // For old proofs, verify against old root
        if let Some(old_merkle) = &row_proof.old_merkle_proof {
            if old_merkle.root != expected_old_root {
                return false;
            }
        }

        // For new proofs, verify against new root
        if let Some(new_merkle) = &row_proof.new_merkle_proof {
            if new_merkle.root != expected_new_root {
                return false;
            }
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{Column, DataType, TableSchema};

    fn create_test_table() -> Table {
        let schema = TableSchema::new(
            "users",
            vec![
                Column::new("id", DataType::UInt64, 0),
                Column::new("age", DataType::UInt64, 1),
                Column::new("score", DataType::UInt64, 2),
            ],
        );

        let mut table = Table::new(schema);
        table
            .add_row(vec![
                GoldilocksField::new(1),
                GoldilocksField::new(25),
                GoldilocksField::new(100),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(2),
                GoldilocksField::new(30),
                GoldilocksField::new(200),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(3),
                GoldilocksField::new(35),
                GoldilocksField::new(300),
            ])
            .unwrap();
        table
    }

    #[test]
    fn test_insert() {
        let table = create_test_table();
        let mut executor = MutationExecutor::new(table);
        let old_root = executor.commitment().root();

        let stmt = InsertStatement::new("users").values(vec![
            Value::Integer(4),
            Value::Integer(40),
            Value::Integer(400),
        ]);

        let result = executor.insert(&stmt).unwrap();

        assert_eq!(result.rows_affected, 1);
        assert_eq!(result.table.num_rows(), 4);
        assert_ne!(result.proof.old_root, result.proof.new_root);
        assert_eq!(result.proof.old_root, old_root);
    }

    #[test]
    fn test_update() {
        let table = create_test_table();
        let mut executor = MutationExecutor::new(table);

        let stmt = UpdateStatement::new("users")
            .set("score", Value::Integer(999))
            .where_clause(WhereClause::condition(
                Value::Column("id".to_string()),
                Operator::Eq,
                Value::Integer(2),
            ));

        let result = executor.update(&stmt).unwrap();

        assert_eq!(result.rows_affected, 1);

        // Verify the update
        let row = result.table.get_row(1).unwrap();
        assert_eq!(row.values[2].0, 999);
    }

    #[test]
    fn test_delete() {
        let table = create_test_table();
        let mut executor = MutationExecutor::new(table);

        let stmt = DeleteStatement::new("users").where_clause(WhereClause::condition(
            Value::Column("age".to_string()),
            Operator::Lt,
            Value::Integer(30),
        ));

        let result = executor.delete(&stmt).unwrap();

        assert_eq!(result.rows_affected, 1);
        assert_eq!(result.table.num_rows(), 2);
    }

    #[test]
    fn test_mutation_proof_verification() {
        let table = create_test_table();
        let mut executor = MutationExecutor::new(table);
        let old_root = executor.commitment().root();

        let stmt = InsertStatement::new("users").values(vec![
            Value::Integer(4),
            Value::Integer(40),
            Value::Integer(400),
        ]);

        let result = executor.insert(&stmt).unwrap();
        let new_root = result.commitment.root();

        assert!(verify_mutation_proof(&result.proof, old_root, new_root));
        assert!(!verify_mutation_proof(&result.proof, new_root, old_root)); // Wrong order
    }
}
