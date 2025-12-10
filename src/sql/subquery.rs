//! Subquery Support
//!
//! Implements SQL subqueries with ZK proof support.
//! Supports scalar subqueries, IN subqueries, and EXISTS subqueries.

use crate::data::commitment::TableCommitment;
use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use crate::data::table::{Column, DataType, Row, Table, TableSchema};
use crate::sql::ast::*;
use crate::sql::executor::{ExecutionError, QueryExecutor, QueryResult};
use std::collections::HashSet;

/// Subquery type
#[derive(Debug, Clone)]
pub enum SubqueryType {
    /// Scalar subquery - returns single value
    Scalar,
    /// IN subquery - returns set of values for membership test
    In,
    /// EXISTS subquery - returns boolean
    Exists,
    /// NOT EXISTS subquery
    NotExists,
    /// ANY/SOME subquery
    Any,
    /// ALL subquery
    All,
}

/// Subquery definition
#[derive(Debug, Clone)]
pub struct Subquery {
    /// The inner query
    pub query: SqlQuery,
    /// Type of subquery
    pub subquery_type: SubqueryType,
    /// Alias for the subquery result
    pub alias: Option<String>,
}

impl Subquery {
    /// Create a scalar subquery
    pub fn scalar(query: SqlQuery) -> Self {
        Self {
            query,
            subquery_type: SubqueryType::Scalar,
            alias: None,
        }
    }

    /// Create an IN subquery
    pub fn in_subquery(query: SqlQuery) -> Self {
        Self {
            query,
            subquery_type: SubqueryType::In,
            alias: None,
        }
    }

    /// Create an EXISTS subquery
    pub fn exists(query: SqlQuery) -> Self {
        Self {
            query,
            subquery_type: SubqueryType::Exists,
            alias: None,
        }
    }

    /// Create a NOT EXISTS subquery
    pub fn not_exists(query: SqlQuery) -> Self {
        Self {
            query,
            subquery_type: SubqueryType::NotExists,
            alias: None,
        }
    }

    /// Set alias
    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        self.alias = Some(alias.into());
        self
    }
}

/// Subquery result
#[derive(Debug, Clone)]
pub struct SubqueryResult {
    /// Result type
    pub result_type: SubqueryResultType,
    /// Hash of the subquery result (for ZK proof)
    pub result_hash: GoldilocksField,
}

/// Type of subquery result
#[derive(Debug, Clone)]
pub enum SubqueryResultType {
    /// Single scalar value
    Scalar(GoldilocksField),
    /// Set of values (for IN)
    Set(HashSet<u64>),
    /// Boolean result (for EXISTS)
    Boolean(bool),
}

impl SubqueryResult {
    /// Create scalar result
    pub fn scalar(value: GoldilocksField) -> Self {
        let result_hash = PoseidonHasher::hash_many(&[value]);
        Self {
            result_type: SubqueryResultType::Scalar(value),
            result_hash,
        }
    }

    /// Create set result
    pub fn set(values: HashSet<u64>) -> Self {
        let sorted: Vec<u64> = {
            let mut v: Vec<u64> = values.iter().copied().collect();
            v.sort();
            v
        };
        let field_values: Vec<GoldilocksField> =
            sorted.iter().map(|&v| GoldilocksField::new(v)).collect();
        let result_hash = PoseidonHasher::hash_many(&field_values);

        Self {
            result_type: SubqueryResultType::Set(values),
            result_hash,
        }
    }

    /// Create boolean result
    pub fn boolean(value: bool) -> Self {
        let field_value = GoldilocksField::new(if value { 1 } else { 0 });
        let result_hash = PoseidonHasher::hash_many(&[field_value]);
        Self {
            result_type: SubqueryResultType::Boolean(value),
            result_hash,
        }
    }

    /// Get scalar value
    pub fn as_scalar(&self) -> Option<GoldilocksField> {
        match &self.result_type {
            SubqueryResultType::Scalar(v) => Some(*v),
            _ => None,
        }
    }

    /// Get set values
    pub fn as_set(&self) -> Option<&HashSet<u64>> {
        match &self.result_type {
            SubqueryResultType::Set(s) => Some(s),
            _ => None,
        }
    }

    /// Get boolean value
    pub fn as_boolean(&self) -> Option<bool> {
        match &self.result_type {
            SubqueryResultType::Boolean(b) => Some(*b),
            _ => None,
        }
    }

    /// Check if value is in set (for IN subqueries)
    pub fn contains(&self, value: u64) -> bool {
        match &self.result_type {
            SubqueryResultType::Set(s) => s.contains(&value),
            _ => false,
        }
    }
}

/// Subquery executor
pub struct SubqueryExecutor<'a> {
    table: &'a Table,
    commitment: &'a TableCommitment,
}

impl<'a> SubqueryExecutor<'a> {
    /// Create a new subquery executor
    pub fn new(table: &'a Table, commitment: &'a TableCommitment) -> Self {
        Self { table, commitment }
    }

    /// Execute a subquery
    pub fn execute(&self, subquery: &Subquery) -> Result<SubqueryResult, SubqueryError> {
        let executor = QueryExecutor::new(self.table, self.commitment);
        let (result, _witness) = executor
            .execute(&subquery.query)
            .map_err(|e| SubqueryError::ExecutionError(e.to_string()))?;

        match subquery.subquery_type {
            SubqueryType::Scalar => self.execute_scalar(&result),
            SubqueryType::In => self.execute_in(&result),
            SubqueryType::Exists => self.execute_exists(&result),
            SubqueryType::NotExists => self.execute_not_exists(&result),
            SubqueryType::Any => self.execute_any(&result),
            SubqueryType::All => self.execute_all(&result),
        }
    }

    /// Execute scalar subquery
    fn execute_scalar(&self, result: &QueryResult) -> Result<SubqueryResult, SubqueryError> {
        if result.rows.len() != 1 {
            return Err(SubqueryError::NotScalar(result.rows.len()));
        }

        let row = &result.rows[0].1;
        if row.len() != 1 {
            return Err(SubqueryError::MultipleColumns(row.len()));
        }

        Ok(SubqueryResult::scalar(row[0]))
    }

    /// Execute IN subquery
    fn execute_in(&self, result: &QueryResult) -> Result<SubqueryResult, SubqueryError> {
        let mut values = HashSet::new();

        for (_idx, row) in &result.rows {
            if row.is_empty() {
                continue;
            }
            // Use first column value
            values.insert(row[0].0);
        }

        Ok(SubqueryResult::set(values))
    }

    /// Execute EXISTS subquery
    fn execute_exists(&self, result: &QueryResult) -> Result<SubqueryResult, SubqueryError> {
        Ok(SubqueryResult::boolean(!result.rows.is_empty()))
    }

    /// Execute NOT EXISTS subquery
    fn execute_not_exists(&self, result: &QueryResult) -> Result<SubqueryResult, SubqueryError> {
        Ok(SubqueryResult::boolean(result.rows.is_empty()))
    }

    /// Execute ANY subquery (returns set for comparison)
    fn execute_any(&self, result: &QueryResult) -> Result<SubqueryResult, SubqueryError> {
        self.execute_in(result)
    }

    /// Execute ALL subquery (returns set for comparison)
    fn execute_all(&self, result: &QueryResult) -> Result<SubqueryResult, SubqueryError> {
        self.execute_in(result)
    }
}

/// Extended WHERE clause with subquery support
#[derive(Debug, Clone)]
pub enum ExtendedWhereClause {
    /// Simple condition
    Simple(WhereClause),
    /// IN subquery: column IN (SELECT ...)
    InSubquery {
        column: String,
        subquery: Box<Subquery>,
        negated: bool,
    },
    /// EXISTS subquery: EXISTS (SELECT ...)
    ExistsSubquery {
        subquery: Box<Subquery>,
        negated: bool,
    },
    /// Scalar comparison: column op (SELECT ...)
    ScalarComparison {
        column: String,
        operator: Operator,
        subquery: Box<Subquery>,
    },
    /// Logical combination
    Logical {
        left: Box<ExtendedWhereClause>,
        op: LogicalOp,
        right: Box<ExtendedWhereClause>,
    },
}

impl ExtendedWhereClause {
    /// Create IN subquery condition
    pub fn in_subquery(column: impl Into<String>, subquery: Subquery) -> Self {
        ExtendedWhereClause::InSubquery {
            column: column.into(),
            subquery: Box::new(subquery),
            negated: false,
        }
    }

    /// Create NOT IN subquery condition
    pub fn not_in_subquery(column: impl Into<String>, subquery: Subquery) -> Self {
        ExtendedWhereClause::InSubquery {
            column: column.into(),
            subquery: Box::new(subquery),
            negated: true,
        }
    }

    /// Create EXISTS condition
    pub fn exists(subquery: Subquery) -> Self {
        ExtendedWhereClause::ExistsSubquery {
            subquery: Box::new(subquery),
            negated: false,
        }
    }

    /// Create NOT EXISTS condition
    pub fn not_exists(subquery: Subquery) -> Self {
        ExtendedWhereClause::ExistsSubquery {
            subquery: Box::new(subquery),
            negated: true,
        }
    }

    /// Create scalar comparison
    pub fn scalar_comparison(
        column: impl Into<String>,
        operator: Operator,
        subquery: Subquery,
    ) -> Self {
        ExtendedWhereClause::ScalarComparison {
            column: column.into(),
            operator,
            subquery: Box::new(subquery),
        }
    }

    /// Combine with AND
    pub fn and(self, other: ExtendedWhereClause) -> Self {
        ExtendedWhereClause::Logical {
            left: Box::new(self),
            op: LogicalOp::And,
            right: Box::new(other),
        }
    }

    /// Combine with OR
    pub fn or(self, other: ExtendedWhereClause) -> Self {
        ExtendedWhereClause::Logical {
            left: Box::new(self),
            op: LogicalOp::Or,
            right: Box::new(other),
        }
    }
}

/// Subquery errors
#[derive(Debug, Clone)]
pub enum SubqueryError {
    NotScalar(usize),
    MultipleColumns(usize),
    ExecutionError(String),
    InvalidSubquery(String),
}

impl std::fmt::Display for SubqueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SubqueryError::NotScalar(n) => {
                write!(f, "Scalar subquery returned {} rows, expected 1", n)
            }
            SubqueryError::MultipleColumns(n) => {
                write!(f, "Scalar subquery returned {} columns, expected 1", n)
            }
            SubqueryError::ExecutionError(e) => write!(f, "Subquery execution error: {}", e),
            SubqueryError::InvalidSubquery(msg) => write!(f, "Invalid subquery: {}", msg),
        }
    }
}

impl std::error::Error for SubqueryError {}

/// Correlated subquery support
#[derive(Debug, Clone)]
pub struct CorrelatedSubquery {
    /// The subquery
    pub subquery: Subquery,
    /// Correlation condition (outer column = inner column)
    pub correlations: Vec<(String, String)>,
}

impl CorrelatedSubquery {
    /// Create a correlated subquery
    pub fn new(subquery: Subquery, correlations: Vec<(String, String)>) -> Self {
        Self {
            subquery,
            correlations,
        }
    }

    /// Add a correlation
    pub fn with_correlation(
        mut self,
        outer_col: impl Into<String>,
        inner_col: impl Into<String>,
    ) -> Self {
        self.correlations.push((outer_col.into(), inner_col.into()));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{Column, DataType};

    fn create_test_table() -> Table {
        let schema = TableSchema::new(
            "test",
            vec![
                Column::new("id", DataType::UInt64, 0),
                Column::new("value", DataType::UInt64, 1),
                Column::new("category", DataType::UInt64, 2),
            ],
        );

        let mut table = Table::new(schema);
        table
            .add_row(vec![
                GoldilocksField::new(1),
                GoldilocksField::new(100),
                GoldilocksField::new(1),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(2),
                GoldilocksField::new(200),
                GoldilocksField::new(1),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(3),
                GoldilocksField::new(300),
                GoldilocksField::new(2),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(4),
                GoldilocksField::new(400),
                GoldilocksField::new(2),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(5),
                GoldilocksField::new(500),
                GoldilocksField::new(3),
            ])
            .unwrap();
        table
    }

    #[test]
    fn test_scalar_subquery() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = SubqueryExecutor::new(&table, &commitment);

        // SELECT MAX(value) FROM test WHERE category = 1
        // This would return 200 in a real scenario
        let query = SqlQuery::select_columns(vec!["value".to_string()], "test")
            .with_where(WhereClause::condition(
                Value::Column("category".to_string()),
                Operator::Eq,
                Value::Integer(1),
            ))
            .with_limit(1);

        let subquery = Subquery::scalar(query);
        let result = executor.execute(&subquery).unwrap();

        assert!(result.as_scalar().is_some());
    }

    #[test]
    fn test_in_subquery() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = SubqueryExecutor::new(&table, &commitment);

        // SELECT category FROM test WHERE value > 200
        let query = SqlQuery::select_columns(vec!["category".to_string()], "test").with_where(
            WhereClause::condition(
                Value::Column("value".to_string()),
                Operator::Gt,
                Value::Integer(200),
            ),
        );

        let subquery = Subquery::in_subquery(query);
        let result = executor.execute(&subquery).unwrap();

        let set = result.as_set().unwrap();
        assert!(set.contains(&2)); // category 2 has values 300, 400
        assert!(set.contains(&3)); // category 3 has value 500
    }

    #[test]
    fn test_exists_subquery() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = SubqueryExecutor::new(&table, &commitment);

        // EXISTS (SELECT * FROM test WHERE value > 1000)
        let query = SqlQuery::select_all("test").with_where(WhereClause::condition(
            Value::Column("value".to_string()),
            Operator::Gt,
            Value::Integer(1000),
        ));

        let subquery = Subquery::exists(query);
        let result = executor.execute(&subquery).unwrap();

        assert_eq!(result.as_boolean(), Some(false)); // No values > 1000
    }

    #[test]
    fn test_subquery_result_hash() {
        let result1 = SubqueryResult::scalar(GoldilocksField::new(100));
        let result2 = SubqueryResult::scalar(GoldilocksField::new(100));
        let result3 = SubqueryResult::scalar(GoldilocksField::new(200));

        assert_eq!(result1.result_hash, result2.result_hash);
        assert_ne!(result1.result_hash, result3.result_hash);
    }
}
