//! GROUP BY and HAVING Support
//!
//! Implements GROUP BY aggregation with HAVING clause filtering
//! and ZK proof generation for grouped results.

use crate::data::commitment::TableCommitment;
use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use crate::data::table::{Column, DataType, Row, Table, TableSchema};
use crate::sql::ast::{AggregateFunc, Operator, Value, WhereClause};
use std::collections::HashMap;

/// GROUP BY clause
#[derive(Debug, Clone)]
pub struct GroupByClause {
    /// Columns to group by
    pub columns: Vec<String>,
}

impl GroupByClause {
    /// Create a new GROUP BY clause
    pub fn new(columns: Vec<String>) -> Self {
        Self { columns }
    }

    /// Create from single column
    pub fn column(name: impl Into<String>) -> Self {
        Self {
            columns: vec![name.into()],
        }
    }

    /// Add another column
    pub fn and(mut self, column: impl Into<String>) -> Self {
        self.columns.push(column.into());
        self
    }
}

/// HAVING clause - filter on aggregated values
#[derive(Debug, Clone)]
pub enum HavingClause {
    /// Simple condition on aggregate
    Condition(HavingCondition),
    /// Logical AND
    And(Box<HavingClause>, Box<HavingClause>),
    /// Logical OR
    Or(Box<HavingClause>, Box<HavingClause>),
    /// Negation
    Not(Box<HavingClause>),
}

impl HavingClause {
    /// Create a condition on COUNT
    pub fn count(op: Operator, value: i64) -> Self {
        HavingClause::Condition(HavingCondition {
            aggregate: AggregateExpr::Count,
            operator: op,
            value: GoldilocksField::from(value),
        })
    }

    /// Create a condition on SUM
    pub fn sum(column: impl Into<String>, op: Operator, value: i64) -> Self {
        HavingClause::Condition(HavingCondition {
            aggregate: AggregateExpr::Sum(column.into()),
            operator: op,
            value: GoldilocksField::from(value),
        })
    }

    /// Create a condition on AVG
    pub fn avg(column: impl Into<String>, op: Operator, value: i64) -> Self {
        HavingClause::Condition(HavingCondition {
            aggregate: AggregateExpr::Avg(column.into()),
            operator: op,
            value: GoldilocksField::from(value),
        })
    }

    /// Create a condition on MIN
    pub fn min(column: impl Into<String>, op: Operator, value: i64) -> Self {
        HavingClause::Condition(HavingCondition {
            aggregate: AggregateExpr::Min(column.into()),
            operator: op,
            value: GoldilocksField::from(value),
        })
    }

    /// Create a condition on MAX
    pub fn max(column: impl Into<String>, op: Operator, value: i64) -> Self {
        HavingClause::Condition(HavingCondition {
            aggregate: AggregateExpr::Max(column.into()),
            operator: op,
            value: GoldilocksField::from(value),
        })
    }

    /// Combine with AND
    pub fn and(self, other: HavingClause) -> Self {
        HavingClause::And(Box::new(self), Box::new(other))
    }

    /// Combine with OR
    pub fn or(self, other: HavingClause) -> Self {
        HavingClause::Or(Box::new(self), Box::new(other))
    }

    /// Negate
    pub fn not(self) -> Self {
        HavingClause::Not(Box::new(self))
    }

    /// Evaluate HAVING clause against aggregated values
    pub fn evaluate(&self, aggregates: &GroupAggregates) -> bool {
        match self {
            HavingClause::Condition(cond) => cond.evaluate(aggregates),
            HavingClause::And(left, right) => {
                left.evaluate(aggregates) && right.evaluate(aggregates)
            }
            HavingClause::Or(left, right) => {
                left.evaluate(aggregates) || right.evaluate(aggregates)
            }
            HavingClause::Not(inner) => !inner.evaluate(aggregates),
        }
    }

    /// Compute hash of HAVING clause
    pub fn hash(&self) -> GoldilocksField {
        match self {
            HavingClause::Condition(cond) => cond.hash(),
            HavingClause::And(left, right) => {
                PoseidonHasher::hash_many(&[left.hash(), GoldilocksField::new(0), right.hash()])
            }
            HavingClause::Or(left, right) => {
                PoseidonHasher::hash_many(&[left.hash(), GoldilocksField::new(1), right.hash()])
            }
            HavingClause::Not(inner) => {
                PoseidonHasher::hash_many(&[GoldilocksField::new(2), inner.hash()])
            }
        }
    }
}

/// A single HAVING condition
#[derive(Debug, Clone)]
pub struct HavingCondition {
    /// Aggregate expression
    pub aggregate: AggregateExpr,
    /// Comparison operator
    pub operator: Operator,
    /// Value to compare against
    pub value: GoldilocksField,
}

impl HavingCondition {
    /// Evaluate this condition
    pub fn evaluate(&self, aggregates: &GroupAggregates) -> bool {
        let agg_value = self.aggregate.compute(aggregates);
        self.compare(agg_value, self.value)
    }

    fn compare(&self, left: GoldilocksField, right: GoldilocksField) -> bool {
        match self.operator {
            Operator::Eq => left.0 == right.0,
            Operator::Ne => left.0 != right.0,
            Operator::Gt => left.0 > right.0,
            Operator::Ge => left.0 >= right.0,
            Operator::Lt => left.0 < right.0,
            Operator::Le => left.0 <= right.0,
        }
    }

    /// Compute hash
    pub fn hash(&self) -> GoldilocksField {
        let agg_hash = self.aggregate.hash();
        let op_hash = GoldilocksField::new(self.operator as u64);
        PoseidonHasher::hash_many(&[agg_hash, op_hash, self.value])
    }
}

/// Aggregate expression for HAVING
#[derive(Debug, Clone)]
pub enum AggregateExpr {
    Count,
    Sum(String),
    Avg(String),
    Min(String),
    Max(String),
}

impl AggregateExpr {
    /// Compute the aggregate value
    pub fn compute(&self, aggregates: &GroupAggregates) -> GoldilocksField {
        match self {
            AggregateExpr::Count => GoldilocksField::new(aggregates.count as u64),
            AggregateExpr::Sum(col) => aggregates
                .sums
                .get(col)
                .copied()
                .unwrap_or(GoldilocksField::ZERO),
            AggregateExpr::Avg(col) => {
                if aggregates.count == 0 {
                    GoldilocksField::ZERO
                } else {
                    let sum = aggregates
                        .sums
                        .get(col)
                        .copied()
                        .unwrap_or(GoldilocksField::ZERO);
                    GoldilocksField::new(sum.0 / aggregates.count as u64)
                }
            }
            AggregateExpr::Min(col) => aggregates
                .mins
                .get(col)
                .copied()
                .unwrap_or(GoldilocksField::ZERO),
            AggregateExpr::Max(col) => aggregates
                .maxs
                .get(col)
                .copied()
                .unwrap_or(GoldilocksField::ZERO),
        }
    }

    /// Compute hash
    pub fn hash(&self) -> GoldilocksField {
        match self {
            AggregateExpr::Count => GoldilocksField::new(0),
            AggregateExpr::Sum(col) => PoseidonHasher::hash_many(&[
                GoldilocksField::new(1),
                PoseidonHasher::hash_bytes(col.as_bytes()),
            ]),
            AggregateExpr::Avg(col) => PoseidonHasher::hash_many(&[
                GoldilocksField::new(2),
                PoseidonHasher::hash_bytes(col.as_bytes()),
            ]),
            AggregateExpr::Min(col) => PoseidonHasher::hash_many(&[
                GoldilocksField::new(3),
                PoseidonHasher::hash_bytes(col.as_bytes()),
            ]),
            AggregateExpr::Max(col) => PoseidonHasher::hash_many(&[
                GoldilocksField::new(4),
                PoseidonHasher::hash_bytes(col.as_bytes()),
            ]),
        }
    }
}

/// Aggregates for a single group
#[derive(Debug, Clone, Default)]
pub struct GroupAggregates {
    /// Row count
    pub count: usize,
    /// Sum per column
    pub sums: HashMap<String, GoldilocksField>,
    /// Min per column
    pub mins: HashMap<String, GoldilocksField>,
    /// Max per column
    pub maxs: HashMap<String, GoldilocksField>,
    /// Row indices in this group
    pub row_indices: Vec<usize>,
}

impl GroupAggregates {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a row to this group
    pub fn add_row(&mut self, row_idx: usize, values: &HashMap<String, GoldilocksField>) {
        self.count += 1;
        self.row_indices.push(row_idx);

        for (col, value) in values {
            // Sum
            let sum = self
                .sums
                .entry(col.clone())
                .or_insert(GoldilocksField::ZERO);
            *sum = sum.add(value);

            // Min
            let min = self.mins.entry(col.clone()).or_insert(*value);
            if value.0 < min.0 {
                *min = *value;
            }

            // Max
            let max = self.maxs.entry(col.clone()).or_insert(*value);
            if value.0 > max.0 {
                *max = *value;
            }
        }
    }

    /// Get average for a column
    pub fn avg(&self, column: &str) -> Option<GoldilocksField> {
        if self.count == 0 {
            return None;
        }
        self.sums
            .get(column)
            .map(|sum| GoldilocksField::new(sum.0 / self.count as u64))
    }
}

/// Result of a GROUP BY operation
#[derive(Debug, Clone)]
pub struct GroupByResult {
    /// Group key -> aggregates
    pub groups: HashMap<Vec<GoldilocksField>, GroupAggregates>,
    /// Column names used for grouping
    pub group_columns: Vec<String>,
    /// Hash of the entire result
    pub result_hash: GoldilocksField,
}

impl GroupByResult {
    /// Filter groups by HAVING clause
    pub fn filter_having(&self, having: &HavingClause) -> Self {
        let filtered: HashMap<Vec<GoldilocksField>, GroupAggregates> = self
            .groups
            .iter()
            .filter(|(_, agg)| having.evaluate(agg))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let result_hash = Self::compute_hash(&filtered);

        Self {
            groups: filtered,
            group_columns: self.group_columns.clone(),
            result_hash,
        }
    }

    fn compute_hash(groups: &HashMap<Vec<GoldilocksField>, GroupAggregates>) -> GoldilocksField {
        let mut hasher = PoseidonHasher::new();
        hasher.absorb(GoldilocksField::new(groups.len() as u64));
        for (key, agg) in groups {
            for k in key {
                hasher.absorb(*k);
            }
            hasher.absorb(GoldilocksField::new(agg.count as u64));
        }
        hasher.squeeze()
    }

    /// Convert to result table
    pub fn to_table(&self, name: &str, aggregate_columns: &[(AggregateFunc, String)]) -> Table {
        let mut columns: Vec<Column> = self
            .group_columns
            .iter()
            .enumerate()
            .map(|(i, name)| Column::new(name, DataType::UInt64, i))
            .collect();

        for (i, (func, col)) in aggregate_columns.iter().enumerate() {
            let col_name = format!("{}_{}", func, col);
            columns.push(Column::new(
                &col_name,
                DataType::UInt64,
                self.group_columns.len() + i,
            ));
        }

        let schema = TableSchema::new(name, columns);
        let mut table = Table::new(schema);

        for (key, aggregates) in &self.groups {
            let mut values = key.clone();
            for (func, col) in aggregate_columns {
                let agg_value = match func {
                    AggregateFunc::Count => GoldilocksField::new(aggregates.count as u64),
                    AggregateFunc::Sum => aggregates
                        .sums
                        .get(col)
                        .copied()
                        .unwrap_or(GoldilocksField::ZERO),
                    AggregateFunc::Avg => aggregates.avg(col).unwrap_or(GoldilocksField::ZERO),
                    AggregateFunc::Min => aggregates
                        .mins
                        .get(col)
                        .copied()
                        .unwrap_or(GoldilocksField::ZERO),
                    AggregateFunc::Max => aggregates
                        .maxs
                        .get(col)
                        .copied()
                        .unwrap_or(GoldilocksField::ZERO),
                };
                values.push(agg_value);
            }
            let _ = table.add_row(values);
        }

        table
    }
}

/// GROUP BY executor
pub struct GroupByExecutor<'a> {
    table: &'a Table,
    commitment: &'a TableCommitment,
}

impl<'a> GroupByExecutor<'a> {
    /// Create a new GROUP BY executor
    pub fn new(table: &'a Table, commitment: &'a TableCommitment) -> Self {
        Self { table, commitment }
    }

    /// Execute GROUP BY
    pub fn execute(
        &self,
        group_by: &GroupByClause,
        where_clause: Option<&WhereClause>,
    ) -> Result<GroupByResult, GroupByError> {
        // Get column indices for grouping
        let group_indices: Vec<usize> = group_by
            .columns
            .iter()
            .map(|col| {
                self.table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| GroupByError::ColumnNotFound(col.clone()))
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Get all column indices for aggregation
        let all_columns: Vec<(String, usize)> = self
            .table
            .schema
            .columns
            .iter()
            .map(|c| (c.name.clone(), c.index))
            .collect();

        let mut groups: HashMap<Vec<GoldilocksField>, GroupAggregates> = HashMap::new();

        // Process each row
        for (row_idx, row) in self.table.rows.iter().enumerate() {
            // Apply WHERE filter if present
            if let Some(clause) = where_clause {
                if !self.evaluate_where(clause, row)? {
                    continue;
                }
            }

            // Extract group key
            let key: Vec<GoldilocksField> = group_indices.iter().map(|&i| row.values[i]).collect();

            // Collect all column values
            let values: HashMap<String, GoldilocksField> = all_columns
                .iter()
                .map(|(name, idx)| (name.clone(), row.values[*idx]))
                .collect();

            // Add to group
            groups.entry(key).or_default().add_row(row_idx, &values);
        }

        let result_hash = GroupByResult::compute_hash(&groups);

        Ok(GroupByResult {
            groups,
            group_columns: group_by.columns.clone(),
            result_hash,
        })
    }

    /// Execute GROUP BY with HAVING
    pub fn execute_with_having(
        &self,
        group_by: &GroupByClause,
        where_clause: Option<&WhereClause>,
        having: &HavingClause,
    ) -> Result<GroupByResult, GroupByError> {
        let result = self.execute(group_by, where_clause)?;
        Ok(result.filter_having(having))
    }

    fn evaluate_where(&self, clause: &WhereClause, row: &Row) -> Result<bool, GroupByError> {
        match clause {
            WhereClause::True => Ok(true),
            WhereClause::Condition(cond) => {
                let left = self.resolve_value(&cond.left, row)?;
                let right = self.resolve_value(&cond.right, row)?;
                Ok(match cond.operator {
                    Operator::Eq => left.0 == right.0,
                    Operator::Ne => left.0 != right.0,
                    Operator::Gt => left.0 > right.0,
                    Operator::Ge => left.0 >= right.0,
                    Operator::Lt => left.0 < right.0,
                    Operator::Le => left.0 <= right.0,
                })
            }
            WhereClause::Logical { left, op, right } => {
                let l = self.evaluate_where(left, row)?;
                let r = self.evaluate_where(right, row)?;
                Ok(match op {
                    crate::sql::ast::LogicalOp::And => l && r,
                    crate::sql::ast::LogicalOp::Or => l || r,
                })
            }
            WhereClause::Not(inner) => Ok(!self.evaluate_where(inner, row)?),
        }
    }

    fn resolve_value(&self, value: &Value, row: &Row) -> Result<GoldilocksField, GroupByError> {
        match value {
            Value::Column(name) => {
                let idx = self
                    .table
                    .schema
                    .column_index(name)
                    .ok_or_else(|| GroupByError::ColumnNotFound(name.clone()))?;
                Ok(row.values[idx])
            }
            _ => value
                .to_field_element()
                .ok_or_else(|| GroupByError::InvalidValue("NULL not supported".to_string())),
        }
    }
}

/// GROUP BY errors
#[derive(Debug, Clone)]
pub enum GroupByError {
    ColumnNotFound(String),
    InvalidValue(String),
}

impl std::fmt::Display for GroupByError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroupByError::ColumnNotFound(col) => write!(f, "Column not found: {}", col),
            GroupByError::InvalidValue(msg) => write!(f, "Invalid value: {}", msg),
        }
    }
}

impl std::error::Error for GroupByError {}

/// Proof for GROUP BY result
#[derive(Debug, Clone)]
pub struct GroupByProof {
    /// Hash of the original table root
    pub table_root: GoldilocksField,
    /// Hash of the GROUP BY result
    pub result_hash: GoldilocksField,
    /// Number of groups
    pub num_groups: usize,
    /// Total rows processed
    pub total_rows: usize,
    /// HAVING clause hash (if any)
    pub having_hash: Option<GoldilocksField>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_table() -> Table {
        let schema = TableSchema::new(
            "sales",
            vec![
                Column::new("id", DataType::UInt64, 0),
                Column::new("category", DataType::UInt64, 1),
                Column::new("amount", DataType::UInt64, 2),
                Column::new("region", DataType::UInt64, 3),
            ],
        );

        let mut table = Table::new(schema);
        // Category 1, Region 1
        table
            .add_row(vec![
                GoldilocksField::new(1),
                GoldilocksField::new(1),
                GoldilocksField::new(100),
                GoldilocksField::new(1),
            ])
            .unwrap();
        // Category 1, Region 1
        table
            .add_row(vec![
                GoldilocksField::new(2),
                GoldilocksField::new(1),
                GoldilocksField::new(200),
                GoldilocksField::new(1),
            ])
            .unwrap();
        // Category 2, Region 1
        table
            .add_row(vec![
                GoldilocksField::new(3),
                GoldilocksField::new(2),
                GoldilocksField::new(150),
                GoldilocksField::new(1),
            ])
            .unwrap();
        // Category 1, Region 2
        table
            .add_row(vec![
                GoldilocksField::new(4),
                GoldilocksField::new(1),
                GoldilocksField::new(300),
                GoldilocksField::new(2),
            ])
            .unwrap();
        // Category 2, Region 2
        table
            .add_row(vec![
                GoldilocksField::new(5),
                GoldilocksField::new(2),
                GoldilocksField::new(250),
                GoldilocksField::new(2),
            ])
            .unwrap();
        table
    }

    #[test]
    fn test_group_by_single_column() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = GroupByExecutor::new(&table, &commitment);

        let group_by = GroupByClause::column("category");
        let result = executor.execute(&group_by, None).unwrap();

        // Should have 2 groups (category 1 and 2)
        assert_eq!(result.groups.len(), 2);

        // Category 1 should have 3 rows
        let cat1_key = vec![GoldilocksField::new(1)];
        assert_eq!(result.groups.get(&cat1_key).unwrap().count, 3);

        // Category 2 should have 2 rows
        let cat2_key = vec![GoldilocksField::new(2)];
        assert_eq!(result.groups.get(&cat2_key).unwrap().count, 2);
    }

    #[test]
    fn test_group_by_multiple_columns() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = GroupByExecutor::new(&table, &commitment);

        let group_by = GroupByClause::column("category").and("region");
        let result = executor.execute(&group_by, None).unwrap();

        // Should have 4 groups
        assert_eq!(result.groups.len(), 4);
    }

    #[test]
    fn test_having_count() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = GroupByExecutor::new(&table, &commitment);

        let group_by = GroupByClause::column("category");
        let having = HavingClause::count(Operator::Gt, 2);

        let result = executor
            .execute_with_having(&group_by, None, &having)
            .unwrap();

        // Only category 1 has count > 2
        assert_eq!(result.groups.len(), 1);
    }

    #[test]
    fn test_having_sum() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = GroupByExecutor::new(&table, &commitment);

        let group_by = GroupByClause::column("category");
        let having = HavingClause::sum("amount", Operator::Ge, 400);

        let result = executor
            .execute_with_having(&group_by, None, &having)
            .unwrap();

        // Category 1: 100+200+300=600 >= 400 ✓
        // Category 2: 150+250=400 >= 400 ✓
        assert_eq!(result.groups.len(), 2);
    }

    #[test]
    fn test_having_compound() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = GroupByExecutor::new(&table, &commitment);

        let group_by = GroupByClause::column("category");
        let having = HavingClause::count(Operator::Ge, 2).and(HavingClause::sum(
            "amount",
            Operator::Gt,
            500,
        ));

        let result = executor
            .execute_with_having(&group_by, None, &having)
            .unwrap();

        // Category 1: count=3>=2 AND sum=600>500 ✓
        // Category 2: count=2>=2 AND sum=400>500 ✗
        assert_eq!(result.groups.len(), 1);
    }

    #[test]
    fn test_group_by_with_where() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = GroupByExecutor::new(&table, &commitment);

        let group_by = GroupByClause::column("category");
        let where_clause = WhereClause::condition(
            Value::Column("region".to_string()),
            Operator::Eq,
            Value::Integer(1),
        );

        let result = executor.execute(&group_by, Some(&where_clause)).unwrap();

        // Only rows from region 1
        // Category 1: 2 rows
        // Category 2: 1 row
        let cat1_key = vec![GoldilocksField::new(1)];
        let cat2_key = vec![GoldilocksField::new(2)];

        assert_eq!(result.groups.get(&cat1_key).unwrap().count, 2);
        assert_eq!(result.groups.get(&cat2_key).unwrap().count, 1);
    }

    #[test]
    fn test_group_aggregates() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = GroupByExecutor::new(&table, &commitment);

        let group_by = GroupByClause::column("category");
        let result = executor.execute(&group_by, None).unwrap();

        let cat1_key = vec![GoldilocksField::new(1)];
        let cat1_agg = result.groups.get(&cat1_key).unwrap();

        // Sum of amounts for category 1: 100 + 200 + 300 = 600
        assert_eq!(cat1_agg.sums.get("amount").unwrap().0, 600);
        // Min amount: 100
        assert_eq!(cat1_agg.mins.get("amount").unwrap().0, 100);
        // Max amount: 300
        assert_eq!(cat1_agg.maxs.get("amount").unwrap().0, 300);
        // Avg: 600 / 3 = 200
        assert_eq!(cat1_agg.avg("amount").unwrap().0, 200);
    }
}
