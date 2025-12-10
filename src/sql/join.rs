//! JOIN Operations
//!
//! Implements SQL JOIN operations with ZK proof support.
//! Supports INNER JOIN, LEFT JOIN, RIGHT JOIN, and CROSS JOIN.

use crate::data::commitment::TableCommitment;
use crate::data::merkle::MerkleProof;
use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use crate::data::table::{Column, Table, TableSchema};
use std::collections::HashMap;

/// JOIN type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinType {
    /// INNER JOIN - only matching rows
    Inner,
    /// LEFT JOIN - all rows from left, matching from right
    Left,
    /// RIGHT JOIN - all rows from right, matching from left
    Right,
    /// FULL OUTER JOIN - all rows from both tables
    FullOuter,
    /// CROSS JOIN - cartesian product
    Cross,
}

impl std::fmt::Display for JoinType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JoinType::Inner => write!(f, "INNER JOIN"),
            JoinType::Left => write!(f, "LEFT JOIN"),
            JoinType::Right => write!(f, "RIGHT JOIN"),
            JoinType::FullOuter => write!(f, "FULL OUTER JOIN"),
            JoinType::Cross => write!(f, "CROSS JOIN"),
        }
    }
}

/// JOIN condition
#[derive(Debug, Clone)]
pub struct JoinCondition {
    /// Left table column
    pub left_column: String,
    /// Right table column
    pub right_column: String,
}

impl JoinCondition {
    pub fn new(left_column: impl Into<String>, right_column: impl Into<String>) -> Self {
        Self {
            left_column: left_column.into(),
            right_column: right_column.into(),
        }
    }
}

/// JOIN operation definition
#[derive(Debug, Clone)]
pub struct JoinOperation {
    /// Type of join
    pub join_type: JoinType,
    /// Join condition (ON clause)
    pub condition: Option<JoinCondition>,
}

impl JoinOperation {
    pub fn inner(condition: JoinCondition) -> Self {
        Self {
            join_type: JoinType::Inner,
            condition: Some(condition),
        }
    }

    pub fn left(condition: JoinCondition) -> Self {
        Self {
            join_type: JoinType::Left,
            condition: Some(condition),
        }
    }

    pub fn right(condition: JoinCondition) -> Self {
        Self {
            join_type: JoinType::Right,
            condition: Some(condition),
        }
    }

    pub fn cross() -> Self {
        Self {
            join_type: JoinType::Cross,
            condition: None,
        }
    }
}

/// Result of a JOIN operation
#[derive(Debug, Clone)]
pub struct JoinResult {
    /// Resulting table
    pub table: Table,
    /// Left table row indices used
    pub left_indices: Vec<Option<usize>>,
    /// Right table row indices used
    pub right_indices: Vec<Option<usize>>,
    /// Combined Merkle proofs
    pub proofs: Vec<JoinRowProof>,
}

/// Proof for a single joined row
#[derive(Debug, Clone)]
pub struct JoinRowProof {
    /// Left row proof (None for RIGHT JOIN unmatched)
    pub left_proof: Option<MerkleProof>,
    /// Right row proof (None for LEFT JOIN unmatched)
    pub right_proof: Option<MerkleProof>,
    /// Combined row hash
    pub combined_hash: GoldilocksField,
}

/// JOIN executor
pub struct JoinExecutor<'a> {
    left_table: &'a Table,
    right_table: &'a Table,
    left_commitment: &'a TableCommitment,
    right_commitment: &'a TableCommitment,
}

impl<'a> JoinExecutor<'a> {
    /// Create a new JOIN executor
    pub fn new(
        left_table: &'a Table,
        right_table: &'a Table,
        left_commitment: &'a TableCommitment,
        right_commitment: &'a TableCommitment,
    ) -> Self {
        Self {
            left_table,
            right_table,
            left_commitment,
            right_commitment,
        }
    }

    /// Execute a JOIN operation
    pub fn execute(&self, operation: &JoinOperation) -> Result<JoinResult, JoinError> {
        match operation.join_type {
            JoinType::Inner => self.execute_inner_join(operation.condition.as_ref()),
            JoinType::Left => self.execute_left_join(operation.condition.as_ref()),
            JoinType::Right => self.execute_right_join(operation.condition.as_ref()),
            JoinType::FullOuter => self.execute_full_outer_join(operation.condition.as_ref()),
            JoinType::Cross => self.execute_cross_join(),
        }
    }

    /// Execute INNER JOIN
    fn execute_inner_join(
        &self,
        condition: Option<&JoinCondition>,
    ) -> Result<JoinResult, JoinError> {
        let condition = condition.ok_or(JoinError::MissingCondition)?;

        let left_col_idx = self
            .left_table
            .schema
            .column_index(&condition.left_column)
            .ok_or_else(|| JoinError::ColumnNotFound(condition.left_column.clone()))?;
        let right_col_idx = self
            .right_table
            .schema
            .column_index(&condition.right_column)
            .ok_or_else(|| JoinError::ColumnNotFound(condition.right_column.clone()))?;

        // Build hash index on right table for efficient lookup
        let mut right_index: HashMap<u64, Vec<usize>> = HashMap::new();
        for (idx, row) in self.right_table.rows.iter().enumerate() {
            let key = row.values[right_col_idx].0;
            right_index.entry(key).or_default().push(idx);
        }

        // Create combined schema
        let combined_schema = self.create_combined_schema("joined")?;
        let mut result_table = Table::new(combined_schema);
        let mut left_indices = Vec::new();
        let mut right_indices = Vec::new();
        let mut proofs = Vec::new();

        // Perform join
        for (left_idx, left_row) in self.left_table.rows.iter().enumerate() {
            let left_key = left_row.values[left_col_idx].0;

            if let Some(matching_right_indices) = right_index.get(&left_key) {
                for &right_idx in matching_right_indices {
                    let right_row = &self.right_table.rows[right_idx];

                    // Combine row values
                    let mut combined_values = left_row.values.clone();
                    combined_values.extend(right_row.values.iter().cloned());

                    result_table.add_row(combined_values)?;
                    left_indices.push(Some(left_idx));
                    right_indices.push(Some(right_idx));

                    // Generate proofs
                    let proof = self.create_join_proof(Some(left_idx), Some(right_idx))?;
                    proofs.push(proof);
                }
            }
        }

        Ok(JoinResult {
            table: result_table,
            left_indices,
            right_indices,
            proofs,
        })
    }

    /// Execute LEFT JOIN
    fn execute_left_join(
        &self,
        condition: Option<&JoinCondition>,
    ) -> Result<JoinResult, JoinError> {
        let condition = condition.ok_or(JoinError::MissingCondition)?;

        let left_col_idx = self
            .left_table
            .schema
            .column_index(&condition.left_column)
            .ok_or_else(|| JoinError::ColumnNotFound(condition.left_column.clone()))?;
        let right_col_idx = self
            .right_table
            .schema
            .column_index(&condition.right_column)
            .ok_or_else(|| JoinError::ColumnNotFound(condition.right_column.clone()))?;

        // Build hash index on right table
        let mut right_index: HashMap<u64, Vec<usize>> = HashMap::new();
        for (idx, row) in self.right_table.rows.iter().enumerate() {
            let key = row.values[right_col_idx].0;
            right_index.entry(key).or_default().push(idx);
        }

        let combined_schema = self.create_combined_schema("left_joined")?;
        let mut result_table = Table::new(combined_schema);
        let mut left_indices = Vec::new();
        let mut right_indices = Vec::new();
        let mut proofs = Vec::new();

        let null_right_values: Vec<GoldilocksField> = (0..self.right_table.schema.num_columns())
            .map(|_| GoldilocksField::ZERO)
            .collect();

        for (left_idx, left_row) in self.left_table.rows.iter().enumerate() {
            let left_key = left_row.values[left_col_idx].0;

            if let Some(matching_right_indices) = right_index.get(&left_key) {
                for &right_idx in matching_right_indices {
                    let right_row = &self.right_table.rows[right_idx];

                    let mut combined_values = left_row.values.clone();
                    combined_values.extend(right_row.values.iter().cloned());

                    result_table.add_row(combined_values)?;
                    left_indices.push(Some(left_idx));
                    right_indices.push(Some(right_idx));

                    let proof = self.create_join_proof(Some(left_idx), Some(right_idx))?;
                    proofs.push(proof);
                }
            } else {
                // No match - include left row with NULL right values
                let mut combined_values = left_row.values.clone();
                combined_values.extend(null_right_values.iter().cloned());

                result_table.add_row(combined_values)?;
                left_indices.push(Some(left_idx));
                right_indices.push(None);

                let proof = self.create_join_proof(Some(left_idx), None)?;
                proofs.push(proof);
            }
        }

        Ok(JoinResult {
            table: result_table,
            left_indices,
            right_indices,
            proofs,
        })
    }

    /// Execute RIGHT JOIN
    fn execute_right_join(
        &self,
        condition: Option<&JoinCondition>,
    ) -> Result<JoinResult, JoinError> {
        let condition = condition.ok_or(JoinError::MissingCondition)?;

        let left_col_idx = self
            .left_table
            .schema
            .column_index(&condition.left_column)
            .ok_or_else(|| JoinError::ColumnNotFound(condition.left_column.clone()))?;
        let right_col_idx = self
            .right_table
            .schema
            .column_index(&condition.right_column)
            .ok_or_else(|| JoinError::ColumnNotFound(condition.right_column.clone()))?;

        // Build hash index on left table
        let mut left_index: HashMap<u64, Vec<usize>> = HashMap::new();
        for (idx, row) in self.left_table.rows.iter().enumerate() {
            let key = row.values[left_col_idx].0;
            left_index.entry(key).or_default().push(idx);
        }

        let combined_schema = self.create_combined_schema("right_joined")?;
        let mut result_table = Table::new(combined_schema);
        let mut left_indices = Vec::new();
        let mut right_indices = Vec::new();
        let mut proofs = Vec::new();

        let null_left_values: Vec<GoldilocksField> = (0..self.left_table.schema.num_columns())
            .map(|_| GoldilocksField::ZERO)
            .collect();

        for (right_idx, right_row) in self.right_table.rows.iter().enumerate() {
            let right_key = right_row.values[right_col_idx].0;

            if let Some(matching_left_indices) = left_index.get(&right_key) {
                for &left_idx in matching_left_indices {
                    let left_row = &self.left_table.rows[left_idx];

                    let mut combined_values = left_row.values.clone();
                    combined_values.extend(right_row.values.iter().cloned());

                    result_table.add_row(combined_values)?;
                    left_indices.push(Some(left_idx));
                    right_indices.push(Some(right_idx));

                    let proof = self.create_join_proof(Some(left_idx), Some(right_idx))?;
                    proofs.push(proof);
                }
            } else {
                // No match - include right row with NULL left values
                let mut combined_values = null_left_values.clone();
                combined_values.extend(right_row.values.iter().cloned());

                result_table.add_row(combined_values)?;
                left_indices.push(None);
                right_indices.push(Some(right_idx));

                let proof = self.create_join_proof(None, Some(right_idx))?;
                proofs.push(proof);
            }
        }

        Ok(JoinResult {
            table: result_table,
            left_indices,
            right_indices,
            proofs,
        })
    }

    /// Execute FULL OUTER JOIN
    fn execute_full_outer_join(
        &self,
        condition: Option<&JoinCondition>,
    ) -> Result<JoinResult, JoinError> {
        let condition = condition.ok_or(JoinError::MissingCondition)?;

        let left_col_idx = self
            .left_table
            .schema
            .column_index(&condition.left_column)
            .ok_or_else(|| JoinError::ColumnNotFound(condition.left_column.clone()))?;
        let right_col_idx = self
            .right_table
            .schema
            .column_index(&condition.right_column)
            .ok_or_else(|| JoinError::ColumnNotFound(condition.right_column.clone()))?;

        // Build hash indices
        let mut right_index: HashMap<u64, Vec<usize>> = HashMap::new();
        for (idx, row) in self.right_table.rows.iter().enumerate() {
            let key = row.values[right_col_idx].0;
            right_index.entry(key).or_default().push(idx);
        }

        let combined_schema = self.create_combined_schema("full_joined")?;
        let mut result_table = Table::new(combined_schema);
        let mut left_indices = Vec::new();
        let mut right_indices = Vec::new();
        let mut proofs = Vec::new();
        let mut matched_right: std::collections::HashSet<usize> = std::collections::HashSet::new();

        let null_left_values: Vec<GoldilocksField> = (0..self.left_table.schema.num_columns())
            .map(|_| GoldilocksField::ZERO)
            .collect();
        let null_right_values: Vec<GoldilocksField> = (0..self.right_table.schema.num_columns())
            .map(|_| GoldilocksField::ZERO)
            .collect();

        // Process left table
        for (left_idx, left_row) in self.left_table.rows.iter().enumerate() {
            let left_key = left_row.values[left_col_idx].0;

            if let Some(matching_right_indices) = right_index.get(&left_key) {
                for &right_idx in matching_right_indices {
                    matched_right.insert(right_idx);
                    let right_row = &self.right_table.rows[right_idx];

                    let mut combined_values = left_row.values.clone();
                    combined_values.extend(right_row.values.iter().cloned());

                    result_table.add_row(combined_values)?;
                    left_indices.push(Some(left_idx));
                    right_indices.push(Some(right_idx));

                    let proof = self.create_join_proof(Some(left_idx), Some(right_idx))?;
                    proofs.push(proof);
                }
            } else {
                let mut combined_values = left_row.values.clone();
                combined_values.extend(null_right_values.iter().cloned());

                result_table.add_row(combined_values)?;
                left_indices.push(Some(left_idx));
                right_indices.push(None);

                let proof = self.create_join_proof(Some(left_idx), None)?;
                proofs.push(proof);
            }
        }

        // Add unmatched right rows
        for (right_idx, right_row) in self.right_table.rows.iter().enumerate() {
            if !matched_right.contains(&right_idx) {
                let mut combined_values = null_left_values.clone();
                combined_values.extend(right_row.values.iter().cloned());

                result_table.add_row(combined_values)?;
                left_indices.push(None);
                right_indices.push(Some(right_idx));

                let proof = self.create_join_proof(None, Some(right_idx))?;
                proofs.push(proof);
            }
        }

        Ok(JoinResult {
            table: result_table,
            left_indices,
            right_indices,
            proofs,
        })
    }

    /// Execute CROSS JOIN (cartesian product)
    fn execute_cross_join(&self) -> Result<JoinResult, JoinError> {
        let combined_schema = self.create_combined_schema("cross_joined")?;
        let mut result_table = Table::new(combined_schema);
        let mut left_indices = Vec::new();
        let mut right_indices = Vec::new();
        let mut proofs = Vec::new();

        for (left_idx, left_row) in self.left_table.rows.iter().enumerate() {
            for (right_idx, right_row) in self.right_table.rows.iter().enumerate() {
                let mut combined_values = left_row.values.clone();
                combined_values.extend(right_row.values.iter().cloned());

                result_table.add_row(combined_values)?;
                left_indices.push(Some(left_idx));
                right_indices.push(Some(right_idx));

                let proof = self.create_join_proof(Some(left_idx), Some(right_idx))?;
                proofs.push(proof);
            }
        }

        Ok(JoinResult {
            table: result_table,
            left_indices,
            right_indices,
            proofs,
        })
    }

    /// Create combined schema from two tables
    fn create_combined_schema(&self, name: &str) -> Result<TableSchema, JoinError> {
        let mut columns = Vec::new();
        let mut idx = 0;

        // Add left table columns with prefix
        for col in &self.left_table.schema.columns {
            columns.push(Column::new(
                format!("{}_{}", self.left_table.schema.name, col.name),
                col.data_type.clone(),
                idx,
            ));
            idx += 1;
        }

        // Add right table columns with prefix
        for col in &self.right_table.schema.columns {
            columns.push(Column::new(
                format!("{}_{}", self.right_table.schema.name, col.name),
                col.data_type.clone(),
                idx,
            ));
            idx += 1;
        }

        Ok(TableSchema::new(name, columns))
    }

    /// Create proof for a joined row
    fn create_join_proof(
        &self,
        left_idx: Option<usize>,
        right_idx: Option<usize>,
    ) -> Result<JoinRowProof, JoinError> {
        let left_proof = left_idx.and_then(|idx| self.left_commitment.prove_row(idx));
        let right_proof = right_idx.and_then(|idx| self.right_commitment.prove_row(idx));

        // Compute combined hash
        let left_hash = left_idx
            .map(|idx| self.left_table.rows[idx].hash)
            .unwrap_or(GoldilocksField::ZERO);
        let right_hash = right_idx
            .map(|idx| self.right_table.rows[idx].hash)
            .unwrap_or(GoldilocksField::ZERO);

        let combined_hash = PoseidonHasher::hash_two(left_hash, right_hash);

        Ok(JoinRowProof {
            left_proof,
            right_proof,
            combined_hash,
        })
    }
}

/// JOIN errors
#[derive(Debug, Clone)]
pub enum JoinError {
    ColumnNotFound(String),
    MissingCondition,
    TableError(String),
}

impl std::fmt::Display for JoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JoinError::ColumnNotFound(col) => write!(f, "Column not found: {}", col),
            JoinError::MissingCondition => write!(f, "JOIN condition required"),
            JoinError::TableError(msg) => write!(f, "Table error: {}", msg),
        }
    }
}

impl std::error::Error for JoinError {}

impl From<crate::data::table::TableError> for JoinError {
    fn from(e: crate::data::table::TableError) -> Self {
        JoinError::TableError(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{Column, DataType, TableSchema};

    fn create_employees_table() -> Table {
        let schema = TableSchema::new(
            "employees",
            vec![
                Column::new("id", DataType::UInt64, 0),
                Column::new("name_hash", DataType::UInt64, 1),
                Column::new("dept_id", DataType::UInt64, 2),
            ],
        );

        let mut table = Table::new(schema);
        table
            .add_row(vec![
                GoldilocksField::new(1),
                GoldilocksField::new(100),
                GoldilocksField::new(10),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(2),
                GoldilocksField::new(200),
                GoldilocksField::new(20),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(3),
                GoldilocksField::new(300),
                GoldilocksField::new(10),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(4),
                GoldilocksField::new(400),
                GoldilocksField::new(30),
            ])
            .unwrap();
        table
    }

    fn create_departments_table() -> Table {
        let schema = TableSchema::new(
            "departments",
            vec![
                Column::new("id", DataType::UInt64, 0),
                Column::new("budget", DataType::UInt64, 1),
            ],
        );

        let mut table = Table::new(schema);
        table
            .add_row(vec![GoldilocksField::new(10), GoldilocksField::new(100000)])
            .unwrap();
        table
            .add_row(vec![GoldilocksField::new(20), GoldilocksField::new(200000)])
            .unwrap();
        table
            .add_row(vec![GoldilocksField::new(40), GoldilocksField::new(400000)])
            .unwrap(); // No employees
        table
    }

    #[test]
    fn test_inner_join() {
        let employees = create_employees_table();
        let departments = create_departments_table();
        let emp_commit = TableCommitment::from_table(&employees);
        let dept_commit = TableCommitment::from_table(&departments);

        let executor = JoinExecutor::new(&employees, &departments, &emp_commit, &dept_commit);
        let operation = JoinOperation::inner(JoinCondition::new("dept_id", "id"));

        let result = executor.execute(&operation).unwrap();

        // Should have 3 matches (emp 1,3 -> dept 10, emp 2 -> dept 20)
        assert_eq!(result.table.num_rows(), 3);
        assert_eq!(result.proofs.len(), 3);
    }

    #[test]
    fn test_left_join() {
        let employees = create_employees_table();
        let departments = create_departments_table();
        let emp_commit = TableCommitment::from_table(&employees);
        let dept_commit = TableCommitment::from_table(&departments);

        let executor = JoinExecutor::new(&employees, &departments, &emp_commit, &dept_commit);
        let operation = JoinOperation::left(JoinCondition::new("dept_id", "id"));

        let result = executor.execute(&operation).unwrap();

        // Should have 4 rows (all employees, emp 4 has no matching dept)
        assert_eq!(result.table.num_rows(), 4);
    }

    #[test]
    fn test_right_join() {
        let employees = create_employees_table();
        let departments = create_departments_table();
        let emp_commit = TableCommitment::from_table(&employees);
        let dept_commit = TableCommitment::from_table(&departments);

        let executor = JoinExecutor::new(&employees, &departments, &emp_commit, &dept_commit);
        let operation = JoinOperation::right(JoinCondition::new("dept_id", "id"));

        let result = executor.execute(&operation).unwrap();

        // Should have 4 rows (3 matches + dept 40 with no employees)
        assert_eq!(result.table.num_rows(), 4);
    }

    #[test]
    fn test_cross_join() {
        let employees = create_employees_table();
        let departments = create_departments_table();
        let emp_commit = TableCommitment::from_table(&employees);
        let dept_commit = TableCommitment::from_table(&departments);

        let executor = JoinExecutor::new(&employees, &departments, &emp_commit, &dept_commit);
        let operation = JoinOperation::cross();

        let result = executor.execute(&operation).unwrap();

        // Should have 4 * 3 = 12 rows
        assert_eq!(result.table.num_rows(), 12);
    }
}
