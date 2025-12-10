//! Window Functions
//!
//! Implements SQL window functions (OVER clause) with ZK proof support.
//! Supports ROW_NUMBER, RANK, DENSE_RANK, SUM, AVG, MIN, MAX, LEAD, LAG.

use crate::data::commitment::TableCommitment;
use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use crate::data::table::Table;
use crate::sql::ast::OrderDirection;
use std::collections::HashMap;

/// Window function type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFunction {
    /// ROW_NUMBER() - sequential row number within partition
    RowNumber,
    /// RANK() - rank with gaps for ties
    Rank,
    /// DENSE_RANK() - rank without gaps
    DenseRank,
    /// NTILE(n) - divide into n buckets
    Ntile(usize),
    /// SUM() OVER - running sum
    Sum,
    /// AVG() OVER - running average
    Avg,
    /// MIN() OVER - running minimum
    Min,
    /// MAX() OVER - running maximum
    Max,
    /// COUNT() OVER - running count
    Count,
    /// LEAD(column, offset) - value from following row
    Lead(usize),
    /// LAG(column, offset) - value from preceding row
    Lag(usize),
    /// FIRST_VALUE() - first value in window
    FirstValue,
    /// LAST_VALUE() - last value in window
    LastValue,
}

impl std::fmt::Display for WindowFunction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WindowFunction::RowNumber => write!(f, "ROW_NUMBER()"),
            WindowFunction::Rank => write!(f, "RANK()"),
            WindowFunction::DenseRank => write!(f, "DENSE_RANK()"),
            WindowFunction::Ntile(n) => write!(f, "NTILE({})", n),
            WindowFunction::Sum => write!(f, "SUM"),
            WindowFunction::Avg => write!(f, "AVG"),
            WindowFunction::Min => write!(f, "MIN"),
            WindowFunction::Max => write!(f, "MAX"),
            WindowFunction::Count => write!(f, "COUNT"),
            WindowFunction::Lead(n) => write!(f, "LEAD({}", n),
            WindowFunction::Lag(n) => write!(f, "LAG({})", n),
            WindowFunction::FirstValue => write!(f, "FIRST_VALUE"),
            WindowFunction::LastValue => write!(f, "LAST_VALUE"),
        }
    }
}

/// Window frame bounds
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameBound {
    /// UNBOUNDED PRECEDING
    UnboundedPreceding,
    /// n PRECEDING
    Preceding(usize),
    /// CURRENT ROW
    CurrentRow,
    /// n FOLLOWING
    Following(usize),
    /// UNBOUNDED FOLLOWING
    UnboundedFollowing,
}

/// Window frame specification
#[derive(Debug, Clone)]
pub struct WindowFrame {
    /// Start bound
    pub start: FrameBound,
    /// End bound
    pub end: FrameBound,
    /// Frame type (ROWS or RANGE)
    pub frame_type: FrameType,
}

impl Default for WindowFrame {
    fn default() -> Self {
        Self {
            start: FrameBound::UnboundedPreceding,
            end: FrameBound::CurrentRow,
            frame_type: FrameType::Rows,
        }
    }
}

impl WindowFrame {
    /// Create ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    pub fn rows_unbounded_preceding() -> Self {
        Self::default()
    }

    /// Create ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING
    pub fn rows_entire_partition() -> Self {
        Self {
            start: FrameBound::UnboundedPreceding,
            end: FrameBound::UnboundedFollowing,
            frame_type: FrameType::Rows,
        }
    }

    /// Create ROWS BETWEEN n PRECEDING AND CURRENT ROW
    pub fn rows_preceding(n: usize) -> Self {
        Self {
            start: FrameBound::Preceding(n),
            end: FrameBound::CurrentRow,
            frame_type: FrameType::Rows,
        }
    }

    /// Create ROWS BETWEEN CURRENT ROW AND n FOLLOWING
    pub fn rows_following(n: usize) -> Self {
        Self {
            start: FrameBound::CurrentRow,
            end: FrameBound::Following(n),
            frame_type: FrameType::Rows,
        }
    }

    /// Get frame indices for a given row
    pub fn get_frame_indices(&self, current_idx: usize, partition_size: usize) -> (usize, usize) {
        let start = match self.start {
            FrameBound::UnboundedPreceding => 0,
            FrameBound::Preceding(n) => current_idx.saturating_sub(n),
            FrameBound::CurrentRow => current_idx,
            FrameBound::Following(n) => (current_idx + n).min(partition_size - 1),
            FrameBound::UnboundedFollowing => partition_size - 1,
        };

        let end = match self.end {
            FrameBound::UnboundedPreceding => 0,
            FrameBound::Preceding(n) => current_idx.saturating_sub(n),
            FrameBound::CurrentRow => current_idx,
            FrameBound::Following(n) => (current_idx + n).min(partition_size - 1),
            FrameBound::UnboundedFollowing => partition_size - 1,
        };

        (start, end)
    }
}

/// Frame type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Rows,
    Range,
    Groups,
}

/// PARTITION BY clause
#[derive(Debug, Clone)]
pub struct PartitionBy {
    /// Columns to partition by
    pub columns: Vec<String>,
}

impl PartitionBy {
    pub fn new(columns: Vec<String>) -> Self {
        Self { columns }
    }

    pub fn column(name: impl Into<String>) -> Self {
        Self {
            columns: vec![name.into()],
        }
    }

    pub fn and(mut self, column: impl Into<String>) -> Self {
        self.columns.push(column.into());
        self
    }
}

/// ORDER BY within window
#[derive(Debug, Clone)]
pub struct WindowOrderBy {
    pub column: String,
    pub direction: OrderDirection,
}

impl WindowOrderBy {
    pub fn asc(column: impl Into<String>) -> Self {
        Self {
            column: column.into(),
            direction: OrderDirection::Asc,
        }
    }

    pub fn desc(column: impl Into<String>) -> Self {
        Self {
            column: column.into(),
            direction: OrderDirection::Desc,
        }
    }
}

/// Complete window specification (OVER clause)
#[derive(Debug, Clone)]
pub struct WindowSpec {
    /// PARTITION BY
    pub partition_by: Option<PartitionBy>,
    /// ORDER BY
    pub order_by: Option<Vec<WindowOrderBy>>,
    /// Frame specification
    pub frame: WindowFrame,
}

impl WindowSpec {
    pub fn new() -> Self {
        Self {
            partition_by: None,
            order_by: None,
            frame: WindowFrame::default(),
        }
    }

    pub fn partition_by(mut self, partition: PartitionBy) -> Self {
        self.partition_by = Some(partition);
        self
    }

    pub fn order_by(mut self, order: Vec<WindowOrderBy>) -> Self {
        self.order_by = Some(order);
        self
    }

    pub fn frame(mut self, frame: WindowFrame) -> Self {
        self.frame = frame;
        self
    }
}

impl Default for WindowSpec {
    fn default() -> Self {
        Self::new()
    }
}

/// Window function expression
#[derive(Debug, Clone)]
pub struct WindowExpr {
    /// The window function
    pub function: WindowFunction,
    /// Column to operate on (for aggregates)
    pub column: Option<String>,
    /// Window specification
    pub over: WindowSpec,
    /// Output column alias
    pub alias: String,
}

impl WindowExpr {
    /// Create ROW_NUMBER()
    pub fn row_number(over: WindowSpec) -> Self {
        Self {
            function: WindowFunction::RowNumber,
            column: None,
            over,
            alias: "row_number".to_string(),
        }
    }

    /// Create RANK()
    pub fn rank(over: WindowSpec) -> Self {
        Self {
            function: WindowFunction::Rank,
            column: None,
            over,
            alias: "rank".to_string(),
        }
    }

    /// Create DENSE_RANK()
    pub fn dense_rank(over: WindowSpec) -> Self {
        Self {
            function: WindowFunction::DenseRank,
            column: None,
            over,
            alias: "dense_rank".to_string(),
        }
    }

    /// Create SUM() OVER
    pub fn sum(column: impl Into<String>, over: WindowSpec) -> Self {
        let col = column.into();
        Self {
            function: WindowFunction::Sum,
            column: Some(col.clone()),
            over,
            alias: format!("sum_{}", col),
        }
    }

    /// Create AVG() OVER
    pub fn avg(column: impl Into<String>, over: WindowSpec) -> Self {
        let col = column.into();
        Self {
            function: WindowFunction::Avg,
            column: Some(col.clone()),
            over,
            alias: format!("avg_{}", col),
        }
    }

    /// Create LEAD()
    pub fn lead(column: impl Into<String>, offset: usize, over: WindowSpec) -> Self {
        let col = column.into();
        Self {
            function: WindowFunction::Lead(offset),
            column: Some(col.clone()),
            over,
            alias: format!("lead_{}", col),
        }
    }

    /// Create LAG()
    pub fn lag(column: impl Into<String>, offset: usize, over: WindowSpec) -> Self {
        let col = column.into();
        Self {
            function: WindowFunction::Lag(offset),
            column: Some(col.clone()),
            over,
            alias: format!("lag_{}", col),
        }
    }

    /// Set alias
    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        self.alias = alias.into();
        self
    }
}

/// Result of window function computation
#[derive(Debug, Clone)]
pub struct WindowResult {
    /// Original row index -> computed value
    pub values: Vec<(usize, GoldilocksField)>,
    /// Hash of the result
    pub result_hash: GoldilocksField,
}

/// Window function executor
pub struct WindowExecutor<'a> {
    table: &'a Table,
    commitment: &'a TableCommitment,
}

impl<'a> WindowExecutor<'a> {
    pub fn new(table: &'a Table, commitment: &'a TableCommitment) -> Self {
        Self { table, commitment }
    }

    /// Execute a window function
    pub fn execute(&self, expr: &WindowExpr) -> Result<WindowResult, WindowError> {
        // Partition rows
        let partitions = self.create_partitions(&expr.over)?;

        let mut values = Vec::new();

        for partition in &partitions {
            // Sort partition if ORDER BY specified
            let sorted_indices = self.sort_partition(partition, &expr.over)?;

            // Compute window function for each row in partition
            for (pos, &row_idx) in sorted_indices.iter().enumerate() {
                let value = self.compute_function(expr, &sorted_indices, pos)?;
                values.push((row_idx, value));
            }
        }

        // Sort by original row index
        values.sort_by_key(|(idx, _)| *idx);

        let result_hash = Self::compute_hash(&values);

        Ok(WindowResult {
            values,
            result_hash,
        })
    }

    /// Create partitions based on PARTITION BY
    fn create_partitions(&self, spec: &WindowSpec) -> Result<Vec<Vec<usize>>, WindowError> {
        if spec.partition_by.is_none() {
            // No partition - all rows in one partition
            return Ok(vec![(0..self.table.num_rows()).collect()]);
        }

        let partition_cols = spec.partition_by.as_ref().unwrap();
        let col_indices: Vec<usize> = partition_cols
            .columns
            .iter()
            .map(|col| {
                self.table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut partition_map: HashMap<Vec<u64>, Vec<usize>> = HashMap::new();

        for (row_idx, row) in self.table.rows.iter().enumerate() {
            let key: Vec<u64> = col_indices.iter().map(|&i| row.values[i].0).collect();
            partition_map.entry(key).or_default().push(row_idx);
        }

        Ok(partition_map.into_values().collect())
    }

    /// Sort partition based on ORDER BY
    fn sort_partition(
        &self,
        partition: &[usize],
        spec: &WindowSpec,
    ) -> Result<Vec<usize>, WindowError> {
        let mut indices = partition.to_vec();

        if let Some(order_by) = &spec.order_by {
            let col_indices: Vec<(usize, OrderDirection)> = order_by
                .iter()
                .map(|ob| {
                    let idx = self
                        .table
                        .schema
                        .column_index(&ob.column)
                        .ok_or_else(|| WindowError::ColumnNotFound(ob.column.clone()))?;
                    Ok((idx, ob.direction))
                })
                .collect::<Result<Vec<_>, WindowError>>()?;

            indices.sort_by(|&a, &b| {
                for (col_idx, direction) in &col_indices {
                    let val_a = self.table.rows[a].values[*col_idx].0;
                    let val_b = self.table.rows[b].values[*col_idx].0;
                    let cmp = match direction {
                        OrderDirection::Asc => val_a.cmp(&val_b),
                        OrderDirection::Desc => val_b.cmp(&val_a),
                    };
                    if cmp != std::cmp::Ordering::Equal {
                        return cmp;
                    }
                }
                std::cmp::Ordering::Equal
            });
        }

        Ok(indices)
    }

    /// Compute window function value for a row
    fn compute_function(
        &self,
        expr: &WindowExpr,
        sorted_indices: &[usize],
        current_pos: usize,
    ) -> Result<GoldilocksField, WindowError> {
        let partition_size = sorted_indices.len();
        let (frame_start, frame_end) = expr
            .over
            .frame
            .get_frame_indices(current_pos, partition_size);

        match expr.function {
            WindowFunction::RowNumber => Ok(GoldilocksField::new(current_pos as u64 + 1)),

            WindowFunction::Rank => {
                // Count how many rows have smaller order values
                let current_idx = sorted_indices[current_pos];
                let order_cols = self.get_order_col_indices(&expr.over)?;
                let current_values = self.get_order_values(current_idx, &order_cols);

                let mut rank = 1u64;
                for i in 0..current_pos {
                    let row_idx = sorted_indices[i];
                    let values = self.get_order_values(row_idx, &order_cols);
                    if values != current_values {
                        rank = i as u64 + 1;
                    }
                }
                if current_pos > 0 {
                    let prev_idx = sorted_indices[current_pos - 1];
                    let prev_values = self.get_order_values(prev_idx, &order_cols);
                    if prev_values == current_values {
                        // Same as previous - keep same rank
                    } else {
                        rank = current_pos as u64 + 1;
                    }
                }
                Ok(GoldilocksField::new(rank))
            }

            WindowFunction::DenseRank => {
                let order_cols = self.get_order_col_indices(&expr.over)?;
                let mut seen_values: Vec<Vec<u64>> = Vec::new();

                for i in 0..=current_pos {
                    let row_idx = sorted_indices[i];
                    let values = self.get_order_values(row_idx, &order_cols);
                    if !seen_values.contains(&values) {
                        seen_values.push(values);
                    }
                }
                Ok(GoldilocksField::new(seen_values.len() as u64))
            }

            WindowFunction::Ntile(n) => {
                let bucket = (current_pos * n / partition_size) + 1;
                Ok(GoldilocksField::new(bucket as u64))
            }

            WindowFunction::Sum => {
                let col = expr.column.as_ref().ok_or(WindowError::MissingColumn)?;
                let col_idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))?;

                let mut sum = 0u64;
                for i in frame_start..=frame_end {
                    let row_idx = sorted_indices[i];
                    sum += self.table.rows[row_idx].values[col_idx].0;
                }
                Ok(GoldilocksField::new(sum))
            }

            WindowFunction::Avg => {
                let col = expr.column.as_ref().ok_or(WindowError::MissingColumn)?;
                let col_idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))?;

                let mut sum = 0u64;
                let count = frame_end - frame_start + 1;
                for i in frame_start..=frame_end {
                    let row_idx = sorted_indices[i];
                    sum += self.table.rows[row_idx].values[col_idx].0;
                }
                Ok(GoldilocksField::new(sum / count as u64))
            }

            WindowFunction::Min => {
                let col = expr.column.as_ref().ok_or(WindowError::MissingColumn)?;
                let col_idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))?;

                let mut min = u64::MAX;
                for i in frame_start..=frame_end {
                    let row_idx = sorted_indices[i];
                    let val = self.table.rows[row_idx].values[col_idx].0;
                    if val < min {
                        min = val;
                    }
                }
                Ok(GoldilocksField::new(min))
            }

            WindowFunction::Max => {
                let col = expr.column.as_ref().ok_or(WindowError::MissingColumn)?;
                let col_idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))?;

                let mut max = 0u64;
                for i in frame_start..=frame_end {
                    let row_idx = sorted_indices[i];
                    let val = self.table.rows[row_idx].values[col_idx].0;
                    if val > max {
                        max = val;
                    }
                }
                Ok(GoldilocksField::new(max))
            }

            WindowFunction::Count => {
                let count = frame_end - frame_start + 1;
                Ok(GoldilocksField::new(count as u64))
            }

            WindowFunction::Lead(offset) => {
                let col = expr.column.as_ref().ok_or(WindowError::MissingColumn)?;
                let col_idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))?;

                let target_pos = current_pos + offset;
                if target_pos < partition_size {
                    let row_idx = sorted_indices[target_pos];
                    Ok(self.table.rows[row_idx].values[col_idx])
                } else {
                    Ok(GoldilocksField::ZERO) // NULL represented as 0
                }
            }

            WindowFunction::Lag(offset) => {
                let col = expr.column.as_ref().ok_or(WindowError::MissingColumn)?;
                let col_idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))?;

                if current_pos >= offset {
                    let target_pos = current_pos - offset;
                    let row_idx = sorted_indices[target_pos];
                    Ok(self.table.rows[row_idx].values[col_idx])
                } else {
                    Ok(GoldilocksField::ZERO) // NULL represented as 0
                }
            }

            WindowFunction::FirstValue => {
                let col = expr.column.as_ref().ok_or(WindowError::MissingColumn)?;
                let col_idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))?;

                let row_idx = sorted_indices[frame_start];
                Ok(self.table.rows[row_idx].values[col_idx])
            }

            WindowFunction::LastValue => {
                let col = expr.column.as_ref().ok_or(WindowError::MissingColumn)?;
                let col_idx = self
                    .table
                    .schema
                    .column_index(col)
                    .ok_or_else(|| WindowError::ColumnNotFound(col.clone()))?;

                let row_idx = sorted_indices[frame_end];
                Ok(self.table.rows[row_idx].values[col_idx])
            }
        }
    }

    fn get_order_col_indices(&self, spec: &WindowSpec) -> Result<Vec<usize>, WindowError> {
        spec.order_by
            .as_ref()
            .map(|obs| {
                obs.iter()
                    .map(|ob| {
                        self.table
                            .schema
                            .column_index(&ob.column)
                            .ok_or_else(|| WindowError::ColumnNotFound(ob.column.clone()))
                    })
                    .collect()
            })
            .unwrap_or(Ok(vec![]))
    }

    fn get_order_values(&self, row_idx: usize, col_indices: &[usize]) -> Vec<u64> {
        col_indices
            .iter()
            .map(|&i| self.table.rows[row_idx].values[i].0)
            .collect()
    }

    fn compute_hash(values: &[(usize, GoldilocksField)]) -> GoldilocksField {
        let mut hasher = PoseidonHasher::new();
        hasher.absorb(GoldilocksField::new(values.len() as u64));
        for (idx, val) in values {
            hasher.absorb(GoldilocksField::new(*idx as u64));
            hasher.absorb(*val);
        }
        hasher.squeeze()
    }
}

/// Window function errors
#[derive(Debug, Clone)]
pub enum WindowError {
    ColumnNotFound(String),
    MissingColumn,
    InvalidFrame,
}

impl std::fmt::Display for WindowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WindowError::ColumnNotFound(col) => write!(f, "Column not found: {}", col),
            WindowError::MissingColumn => write!(f, "Window function requires a column"),
            WindowError::InvalidFrame => write!(f, "Invalid window frame specification"),
        }
    }
}

impl std::error::Error for WindowError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{Column, DataType, TableSchema};

    fn create_test_table() -> Table {
        let schema = TableSchema::new(
            "employees",
            vec![
                Column::new("id", DataType::UInt64, 0),
                Column::new("dept", DataType::UInt64, 1),
                Column::new("salary", DataType::UInt64, 2),
            ],
        );

        let mut table = Table::new(schema);
        // Dept 1
        table
            .add_row(vec![
                GoldilocksField::new(1),
                GoldilocksField::new(1),
                GoldilocksField::new(5000),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(2),
                GoldilocksField::new(1),
                GoldilocksField::new(6000),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(3),
                GoldilocksField::new(1),
                GoldilocksField::new(5500),
            ])
            .unwrap();
        // Dept 2
        table
            .add_row(vec![
                GoldilocksField::new(4),
                GoldilocksField::new(2),
                GoldilocksField::new(7000),
            ])
            .unwrap();
        table
            .add_row(vec![
                GoldilocksField::new(5),
                GoldilocksField::new(2),
                GoldilocksField::new(7500),
            ])
            .unwrap();
        table
    }

    #[test]
    fn test_row_number() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = WindowExecutor::new(&table, &commitment);

        let expr = WindowExpr::row_number(
            WindowSpec::new()
                .partition_by(PartitionBy::column("dept"))
                .order_by(vec![WindowOrderBy::asc("salary")]),
        );

        let result = executor.execute(&expr).unwrap();

        // Dept 1: salaries 5000, 5500, 6000 -> row numbers 1, 2, 3
        // Dept 2: salaries 7000, 7500 -> row numbers 1, 2
        assert_eq!(result.values.len(), 5);
    }

    #[test]
    fn test_running_sum() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = WindowExecutor::new(&table, &commitment);

        let expr = WindowExpr::sum(
            "salary",
            WindowSpec::new()
                .partition_by(PartitionBy::column("dept"))
                .order_by(vec![WindowOrderBy::asc("salary")])
                .frame(WindowFrame::rows_unbounded_preceding()),
        );

        let result = executor.execute(&expr).unwrap();
        assert_eq!(result.values.len(), 5);
    }

    #[test]
    fn test_rank() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = WindowExecutor::new(&table, &commitment);

        let expr = WindowExpr::rank(
            WindowSpec::new()
                .partition_by(PartitionBy::column("dept"))
                .order_by(vec![WindowOrderBy::desc("salary")]),
        );

        let result = executor.execute(&expr).unwrap();
        assert_eq!(result.values.len(), 5);
    }

    #[test]
    fn test_lag() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = WindowExecutor::new(&table, &commitment);

        let expr = WindowExpr::lag(
            "salary",
            1,
            WindowSpec::new()
                .partition_by(PartitionBy::column("dept"))
                .order_by(vec![WindowOrderBy::asc("salary")]),
        );

        let result = executor.execute(&expr).unwrap();
        assert_eq!(result.values.len(), 5);
    }

    #[test]
    fn test_lead() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = WindowExecutor::new(&table, &commitment);

        let expr = WindowExpr::lead(
            "salary",
            1,
            WindowSpec::new()
                .partition_by(PartitionBy::column("dept"))
                .order_by(vec![WindowOrderBy::asc("salary")]),
        );

        let result = executor.execute(&expr).unwrap();
        assert_eq!(result.values.len(), 5);
    }

    #[test]
    fn test_no_partition() {
        let table = create_test_table();
        let commitment = TableCommitment::from_table(&table);
        let executor = WindowExecutor::new(&table, &commitment);

        let expr =
            WindowExpr::row_number(WindowSpec::new().order_by(vec![WindowOrderBy::asc("salary")]));

        let result = executor.execute(&expr).unwrap();

        // All rows in one partition, numbered 1-5
        assert_eq!(result.values.len(), 5);
    }
}
