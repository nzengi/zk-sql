//! SQL Query Executor
//!
//! Executes SQL queries on committed tables and generates witnesses
//! for ZK proof generation.

use crate::data::commitment::{PublicInputs, QueryWitness, TableCommitment};
use crate::data::poseidon::GoldilocksField;
use crate::data::table::{Row, Table};
use crate::sql::ast::*;
use std::cmp::Ordering;

/// Query execution errors
#[derive(Debug, Clone)]
pub enum ExecutionError {
    ColumnNotFound(String),
    TypeMismatch { column: String, expected: String },
    InvalidQuery(String),
    TableNotFound(String),
}

impl std::fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecutionError::ColumnNotFound(name) => write!(f, "Column not found: {}", name),
            ExecutionError::TypeMismatch { column, expected } => {
                write!(
                    f,
                    "Type mismatch for column {}: expected {}",
                    column, expected
                )
            }
            ExecutionError::InvalidQuery(msg) => write!(f, "Invalid query: {}", msg),
            ExecutionError::TableNotFound(name) => write!(f, "Table not found: {}", name),
        }
    }
}

impl std::error::Error for ExecutionError {}

/// Query execution result
#[derive(Debug, Clone)]
pub struct QueryResult {
    /// Matching rows (indices and values)
    pub rows: Vec<(usize, Vec<GoldilocksField>)>,
    /// Selected column indices
    pub column_indices: Vec<usize>,
    /// Aggregation results (if any)
    pub aggregations: Option<Vec<GoldilocksField>>,
    /// Total count of matching rows
    pub total_count: usize,
}

impl QueryResult {
    /// Create empty result
    pub fn empty() -> Self {
        Self {
            rows: Vec::new(),
            column_indices: Vec::new(),
            aggregations: None,
            total_count: 0,
        }
    }

    /// Get result as field elements (for commitment)
    pub fn to_field_elements(&self) -> Vec<GoldilocksField> {
        if let Some(aggs) = &self.aggregations {
            aggs.clone()
        } else {
            self.rows
                .iter()
                .flat_map(|(_, values)| values.iter().cloned())
                .collect()
        }
    }
}

/// SQL Query Executor
pub struct QueryExecutor<'a> {
    table: &'a Table,
    commitment: &'a TableCommitment,
}

impl<'a> QueryExecutor<'a> {
    /// Create a new executor
    pub fn new(table: &'a Table, commitment: &'a TableCommitment) -> Self {
        Self { table, commitment }
    }

    /// Execute a query and return results with witness
    pub fn execute(&self, query: &SqlQuery) -> Result<(QueryResult, QueryWitness), ExecutionError> {
        // Validate query against schema
        self.validate_query(query)?;

        // Get column indices for SELECT
        let column_indices = self.resolve_select_columns(&query.select)?;

        // Execute WHERE clause to find matching rows
        let matching_indices = self.find_matching_rows(&query.where_clause)?;

        // Apply ORDER BY
        let ordered_indices = self.apply_order_by(&matching_indices, &query.order_by)?;

        // Apply LIMIT and OFFSET
        let final_indices = self.apply_limit_offset(&ordered_indices, query.limit, query.offset);

        // Build result
        let total_count = matching_indices.len();
        let rows: Vec<(usize, Vec<GoldilocksField>)> = final_indices
            .iter()
            .map(|&idx| {
                let row = &self.table.rows[idx];
                let selected_values: Vec<GoldilocksField> = if column_indices.is_empty() {
                    // SELECT * - return all values
                    row.values.clone()
                } else {
                    column_indices
                        .iter()
                        .filter_map(|&col_idx| row.values.get(col_idx).copied())
                        .collect()
                };
                (idx, selected_values)
            })
            .collect();

        // Compute aggregations if needed
        let aggregations = if query.has_aggregation() {
            Some(self.compute_aggregations(&query.select, &matching_indices)?)
        } else {
            None
        };

        let result = QueryResult {
            rows,
            column_indices,
            aggregations,
            total_count,
        };

        // Build witness
        let witness = self.build_witness(&final_indices, query)?;

        Ok((result, witness))
    }

    /// Validate query against table schema
    fn validate_query(&self, query: &SqlQuery) -> Result<(), ExecutionError> {
        // Validate table name
        if query.from != self.table.schema.name {
            return Err(ExecutionError::TableNotFound(query.from.clone()));
        }

        // Validate column references
        for col_name in query.referenced_columns() {
            if col_name != "*" && self.table.schema.column_index(col_name).is_none() {
                return Err(ExecutionError::ColumnNotFound(col_name.to_string()));
            }
        }

        Ok(())
    }

    /// Resolve SELECT columns to indices
    fn resolve_select_columns(&self, select: &[SelectExpr]) -> Result<Vec<usize>, ExecutionError> {
        let mut indices = Vec::new();

        for expr in select {
            match expr {
                SelectExpr::All => {
                    // Return empty to indicate all columns
                    return Ok(Vec::new());
                }
                SelectExpr::Column(name) => {
                    let idx = self
                        .table
                        .schema
                        .column_index(name)
                        .ok_or_else(|| ExecutionError::ColumnNotFound(name.clone()))?;
                    indices.push(idx);
                }
                SelectExpr::Aggregate { column, .. } => {
                    if column != "*" {
                        let idx = self
                            .table
                            .schema
                            .column_index(column)
                            .ok_or_else(|| ExecutionError::ColumnNotFound(column.clone()))?;
                        indices.push(idx);
                    }
                }
                SelectExpr::Literal(_) => {
                    // Literals don't need column resolution
                }
            }
        }

        Ok(indices)
    }

    /// Find rows matching WHERE clause
    fn find_matching_rows(
        &self,
        where_clause: &Option<WhereClause>,
    ) -> Result<Vec<usize>, ExecutionError> {
        match where_clause {
            None => {
                // No WHERE clause - return all rows
                Ok((0..self.table.num_rows()).collect())
            }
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

    /// Evaluate WHERE clause for a single row
    fn evaluate_where(&self, clause: &WhereClause, row: &Row) -> Result<bool, ExecutionError> {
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

    /// Evaluate a single condition
    fn evaluate_condition(&self, cond: &Condition, row: &Row) -> Result<bool, ExecutionError> {
        let left_value = self.resolve_value(&cond.left, row)?;
        let right_value = self.resolve_value(&cond.right, row)?;

        let result = match cond.operator {
            Operator::Eq => left_value.0 == right_value.0,
            Operator::Ne => left_value.0 != right_value.0,
            Operator::Gt => left_value.0 > right_value.0,
            Operator::Ge => left_value.0 >= right_value.0,
            Operator::Lt => left_value.0 < right_value.0,
            Operator::Le => left_value.0 <= right_value.0,
        };

        Ok(result)
    }

    /// Resolve a value (column reference or literal) to field element
    fn resolve_value(&self, value: &Value, row: &Row) -> Result<GoldilocksField, ExecutionError> {
        match value {
            Value::Column(name) => {
                let idx = self
                    .table
                    .schema
                    .column_index(name)
                    .ok_or_else(|| ExecutionError::ColumnNotFound(name.clone()))?;
                row.values
                    .get(idx)
                    .copied()
                    .ok_or_else(|| ExecutionError::ColumnNotFound(name.clone()))
            }
            _ => value.to_field_element().ok_or_else(|| {
                ExecutionError::InvalidQuery("NULL value in comparison".to_string())
            }),
        }
    }

    /// Apply ORDER BY to row indices
    fn apply_order_by(
        &self,
        indices: &[usize],
        order_by: &Option<Vec<OrderBy>>,
    ) -> Result<Vec<usize>, ExecutionError> {
        let Some(orders) = order_by else {
            return Ok(indices.to_vec());
        };

        // Resolve column indices for ordering
        let order_cols: Vec<(usize, OrderDirection)> = orders
            .iter()
            .map(|ob| {
                let col_idx = self
                    .table
                    .schema
                    .column_index(&ob.column)
                    .ok_or_else(|| ExecutionError::ColumnNotFound(ob.column.clone()))?;
                Ok((col_idx, ob.direction))
            })
            .collect::<Result<Vec<_>, ExecutionError>>()?;

        let mut sorted = indices.to_vec();
        sorted.sort_by(|&a, &b| {
            let row_a = &self.table.rows[a];
            let row_b = &self.table.rows[b];

            for &(col_idx, direction) in &order_cols {
                let val_a = row_a.values.get(col_idx).map(|f| f.0).unwrap_or(0);
                let val_b = row_b.values.get(col_idx).map(|f| f.0).unwrap_or(0);

                let cmp = val_a.cmp(&val_b);
                if cmp != Ordering::Equal {
                    return match direction {
                        OrderDirection::Asc => cmp,
                        OrderDirection::Desc => cmp.reverse(),
                    };
                }
            }
            Ordering::Equal
        });

        Ok(sorted)
    }

    /// Apply LIMIT and OFFSET
    fn apply_limit_offset(
        &self,
        indices: &[usize],
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Vec<usize> {
        let start = offset.unwrap_or(0);
        let end = limit.map(|l| start + l).unwrap_or(indices.len());

        indices
            .iter()
            .skip(start)
            .take(end - start)
            .copied()
            .collect()
    }

    /// Compute aggregation results
    fn compute_aggregations(
        &self,
        select: &[SelectExpr],
        matching_indices: &[usize],
    ) -> Result<Vec<GoldilocksField>, ExecutionError> {
        let mut results = Vec::new();

        for expr in select {
            if let SelectExpr::Aggregate { func, column } = expr {
                let value =
                    match func {
                        AggregateFunc::Count => GoldilocksField::new(matching_indices.len() as u64),
                        AggregateFunc::Sum => {
                            if column == "*" {
                                return Err(ExecutionError::InvalidQuery(
                                    "SUM(*) is not valid".to_string(),
                                ));
                            }
                            let col_idx =
                                self.table.schema.column_index(column).ok_or_else(|| {
                                    ExecutionError::ColumnNotFound(column.clone())
                                })?;

                            let sum: u64 = matching_indices
                                .iter()
                                .filter_map(|&idx| self.table.rows[idx].values.get(col_idx))
                                .map(|f| f.0)
                                .sum();
                            GoldilocksField::new(sum)
                        }
                        AggregateFunc::Avg => {
                            if column == "*" {
                                return Err(ExecutionError::InvalidQuery(
                                    "AVG(*) is not valid".to_string(),
                                ));
                            }
                            let col_idx =
                                self.table.schema.column_index(column).ok_or_else(|| {
                                    ExecutionError::ColumnNotFound(column.clone())
                                })?;

                            let sum: u64 = matching_indices
                                .iter()
                                .filter_map(|&idx| self.table.rows[idx].values.get(col_idx))
                                .map(|f| f.0)
                                .sum();
                            let count = matching_indices.len() as u64;
                            GoldilocksField::new(if count > 0 { sum / count } else { 0 })
                        }
                        AggregateFunc::Min => {
                            if column == "*" {
                                return Err(ExecutionError::InvalidQuery(
                                    "MIN(*) is not valid".to_string(),
                                ));
                            }
                            let col_idx =
                                self.table.schema.column_index(column).ok_or_else(|| {
                                    ExecutionError::ColumnNotFound(column.clone())
                                })?;

                            let min = matching_indices
                                .iter()
                                .filter_map(|&idx| self.table.rows[idx].values.get(col_idx))
                                .map(|f| f.0)
                                .min()
                                .unwrap_or(0);
                            GoldilocksField::new(min)
                        }
                        AggregateFunc::Max => {
                            if column == "*" {
                                return Err(ExecutionError::InvalidQuery(
                                    "MAX(*) is not valid".to_string(),
                                ));
                            }
                            let col_idx =
                                self.table.schema.column_index(column).ok_or_else(|| {
                                    ExecutionError::ColumnNotFound(column.clone())
                                })?;

                            let max = matching_indices
                                .iter()
                                .filter_map(|&idx| self.table.rows[idx].values.get(col_idx))
                                .map(|f| f.0)
                                .max()
                                .unwrap_or(0);
                            GoldilocksField::new(max)
                        }
                    };
                results.push(value);
            }
        }

        Ok(results)
    }

    /// Build witness for ZK proof
    fn build_witness(
        &self,
        indices: &[usize],
        query: &SqlQuery,
    ) -> Result<QueryWitness, ExecutionError> {
        let mut witness = QueryWitness::new(self.commitment.root());

        // Add matching rows with their Merkle proofs
        for &idx in indices {
            let row = self.table.rows[idx].clone();
            let proof = self.commitment.prove_row(idx).ok_or_else(|| {
                ExecutionError::InvalidQuery(format!("Failed to generate proof for row {}", idx))
            })?;
            witness.add_row(idx, row, proof);
        }

        // Add query hash as auxiliary data
        witness.add_auxiliary("query_hash", vec![query.hash()]);

        Ok(witness)
    }

    /// Get public inputs for proof verification
    pub fn get_public_inputs(&self, query: &SqlQuery, result: &QueryResult) -> PublicInputs {
        use crate::data::poseidon::PoseidonHasher;

        // Compute result commitment
        let result_hash = if let Some(aggs) = &result.aggregations {
            PoseidonHasher::hash_many(aggs)
        } else {
            let values = result.to_field_elements();
            PoseidonHasher::hash_many(&values)
        };

        PublicInputs::new(
            self.commitment.root(),
            result_hash,
            result.total_count as u64,
            query.hash(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{Column, DataType, TableSchema};

    fn create_test_table() -> Table {
        let schema = TableSchema::new(
            "employees",
            vec![
                Column::new("id", DataType::UInt64, 0),
                Column::new("age", DataType::UInt64, 1),
                Column::new("salary", DataType::UInt64, 2),
                Column::new("department", DataType::UInt64, 3),
            ],
        );

        let mut table = Table::new(schema);

        // Add test data
        let data = vec![
            vec![1, 25, 50000, 1],
            vec![2, 30, 60000, 1],
            vec![3, 35, 70000, 2],
            vec![4, 28, 55000, 1],
            vec![5, 45, 90000, 2],
            vec![6, 22, 45000, 3],
            vec![7, 38, 75000, 2],
            vec![8, 32, 65000, 1],
        ];

        for row in data {
            table
                .add_row(row.into_iter().map(|v| GoldilocksField::new(v)).collect())
                .unwrap();
        }

        table
    }

    #[test]
    fn test_select_all() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = QueryExecutor::new(&table, &commitment);

        let query = SqlParser::parse("SELECT * FROM employees").unwrap();
        let (result, witness) = executor.execute(&query).unwrap();

        assert_eq!(result.total_count, 8);
        assert_eq!(result.rows.len(), 8);
        assert!(witness.verify_proofs());
    }

    #[test]
    fn test_where_gt() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = QueryExecutor::new(&table, &commitment);

        let query = SqlParser::parse("SELECT * FROM employees WHERE age > 30").unwrap();
        let (result, witness) = executor.execute(&query).unwrap();

        // Should match: age 35, 45, 38, 32
        assert_eq!(result.total_count, 4);
        assert!(witness.verify_proofs());
    }

    #[test]
    fn test_where_and() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = QueryExecutor::new(&table, &commitment);

        let query =
            SqlParser::parse("SELECT * FROM employees WHERE age > 25 AND salary >= 60000").unwrap();
        let (result, witness) = executor.execute(&query).unwrap();

        // Should match: (30, 60000), (35, 70000), (45, 90000), (38, 75000), (32, 65000)
        assert_eq!(result.total_count, 5);
        assert!(witness.verify_proofs());
    }

    #[test]
    fn test_aggregation_count() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = QueryExecutor::new(&table, &commitment);

        let query =
            SqlParser::parse("SELECT COUNT(*) FROM employees WHERE department = 1").unwrap();
        let (result, _) = executor.execute(&query).unwrap();

        assert!(result.aggregations.is_some());
        let aggs = result.aggregations.unwrap();
        assert_eq!(aggs[0].0, 4); // 4 employees in department 1
    }

    #[test]
    fn test_aggregation_sum() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = QueryExecutor::new(&table, &commitment);

        let query =
            SqlParser::parse("SELECT SUM(salary) FROM employees WHERE department = 2").unwrap();
        let (result, _) = executor.execute(&query).unwrap();

        let aggs = result.aggregations.unwrap();
        // Department 2: 70000 + 90000 + 75000 = 235000
        assert_eq!(aggs[0].0, 235000);
    }

    #[test]
    fn test_order_by() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = QueryExecutor::new(&table, &commitment);

        let query =
            SqlParser::parse("SELECT salary FROM employees ORDER BY salary DESC LIMIT 3").unwrap();
        let (result, _) = executor.execute(&query).unwrap();

        assert_eq!(result.rows.len(), 3);
        // Top 3 salaries: 90000, 75000, 70000
        assert_eq!(result.rows[0].1[0].0, 90000);
        assert_eq!(result.rows[1].1[0].0, 75000);
        assert_eq!(result.rows[2].1[0].0, 70000);
    }

    #[test]
    fn test_limit_offset() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = QueryExecutor::new(&table, &commitment);

        let query = SqlParser::parse("SELECT * FROM employees LIMIT 3 OFFSET 2").unwrap();
        let (result, _) = executor.execute(&query).unwrap();

        assert_eq!(result.rows.len(), 3);
        assert_eq!(result.total_count, 8); // Total matches before limit
    }

    #[test]
    fn test_column_not_found() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = QueryExecutor::new(&table, &commitment);

        let query = SqlParser::parse("SELECT nonexistent FROM employees").unwrap();
        let result = executor.execute(&query);

        assert!(matches!(result, Err(ExecutionError::ColumnNotFound(_))));
    }

    use crate::sql::parser::SqlParser;
}
