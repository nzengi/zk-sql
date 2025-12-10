//! SQL Abstract Syntax Tree
//!
//! Defines the AST structures for ZK-SQL queries.
//! Supports a subset of SQL optimized for ZK proof generation.

use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Comparison operators
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operator {
    /// Equal (=)
    Eq,
    /// Not equal (!=, <>)
    Ne,
    /// Greater than (>)
    Gt,
    /// Greater than or equal (>=)
    Ge,
    /// Less than (<)
    Lt,
    /// Less than or equal (<=)
    Le,
}

impl Operator {
    /// Get the ZK constraint representation
    /// Returns (needs_inverse, is_range_check)
    pub fn constraint_type(&self) -> ConstraintType {
        match self {
            Operator::Eq => ConstraintType::Equality,
            Operator::Ne => ConstraintType::NonEquality,
            Operator::Gt | Operator::Ge | Operator::Lt | Operator::Le => ConstraintType::Range,
        }
    }
}

impl fmt::Display for Operator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operator::Eq => write!(f, "="),
            Operator::Ne => write!(f, "!="),
            Operator::Gt => write!(f, ">"),
            Operator::Ge => write!(f, ">="),
            Operator::Lt => write!(f, "<"),
            Operator::Le => write!(f, "<="),
        }
    }
}

/// Type of ZK constraint
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstraintType {
    /// a - b === 0
    Equality,
    /// (a - b) * inv(a - b) === 1
    NonEquality,
    /// Bit decomposition range check
    Range,
}

/// Logical operators for combining conditions
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogicalOp {
    And,
    Or,
}

impl fmt::Display for LogicalOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogicalOp::And => write!(f, "AND"),
            LogicalOp::Or => write!(f, "OR"),
        }
    }
}

/// A value in a SQL expression
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Value {
    /// Integer literal
    Integer(i64),
    /// Unsigned integer literal
    UnsignedInteger(u64),
    /// Decimal literal (stored as fixed-point)
    Decimal { value: i64, precision: u8 },
    /// String literal (will be hashed)
    String(String),
    /// Boolean literal
    Boolean(bool),
    /// Column reference
    Column(String),
    /// Null value
    Null,
}

impl Value {
    /// Convert to field element
    pub fn to_field_element(&self) -> Option<GoldilocksField> {
        match self {
            Value::Integer(v) => Some(GoldilocksField::from(*v)),
            Value::UnsignedInteger(v) => Some(GoldilocksField::new(*v)),
            Value::Decimal { value, .. } => Some(GoldilocksField::from(*value)),
            Value::String(s) => Some(PoseidonHasher::hash_bytes(s.as_bytes())),
            Value::Boolean(b) => Some(GoldilocksField::new(if *b { 1 } else { 0 })),
            Value::Column(name) => Some(PoseidonHasher::hash_bytes(name.as_bytes())),
            Value::Null => None,
        }
    }

    /// Check if this is a column reference
    pub fn is_column(&self) -> bool {
        matches!(self, Value::Column(_))
    }

    /// Get column name if this is a column reference
    pub fn column_name(&self) -> Option<&str> {
        match self {
            Value::Column(name) => Some(name),
            _ => None,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Integer(v) => write!(f, "{}", v),
            Value::UnsignedInteger(v) => write!(f, "{}", v),
            Value::Decimal { value, precision } => {
                let divisor = 10i64.pow(*precision as u32);
                write!(f, "{}.{:0>width$}", value / divisor, value % divisor, width = *precision as usize)
            }
            Value::String(s) => write!(f, "'{}'", s),
            Value::Boolean(b) => write!(f, "{}", b),
            Value::Column(name) => write!(f, "{}", name),
            Value::Null => write!(f, "NULL"),
        }
    }
}

/// A single condition in a WHERE clause
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    /// Left side of comparison
    pub left: Value,
    /// Comparison operator
    pub operator: Operator,
    /// Right side of comparison
    pub right: Value,
}

impl Condition {
    pub fn new(left: Value, operator: Operator, right: Value) -> Self {
        Self { left, operator, right }
    }

    /// Get the column name from this condition (if any)
    pub fn column_name(&self) -> Option<&str> {
        self.left.column_name().or_else(|| self.right.column_name())
    }

    /// Get the literal value from this condition (if any)
    pub fn literal_value(&self) -> Option<&Value> {
        if self.left.is_column() {
            Some(&self.right)
        } else if self.right.is_column() {
            Some(&self.left)
        } else {
            None
        }
    }

    /// Compute hash of this condition (for query identification)
    pub fn hash(&self) -> GoldilocksField {
        let mut hasher = PoseidonHasher::new();
        
        // Hash left value
        if let Some(fe) = self.left.to_field_element() {
            hasher.absorb(fe);
        }
        
        // Hash operator
        hasher.absorb(GoldilocksField::new(self.operator as u64));
        
        // Hash right value
        if let Some(fe) = self.right.to_field_element() {
            hasher.absorb(fe);
        }
        
        hasher.squeeze()
    }
}

impl fmt::Display for Condition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.left, self.operator, self.right)
    }
}

/// WHERE clause (can be nested)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum WhereClause {
    /// Simple condition
    Condition(Condition),
    /// Logical combination of clauses
    Logical {
        left: Box<WhereClause>,
        op: LogicalOp,
        right: Box<WhereClause>,
    },
    /// Negation
    Not(Box<WhereClause>),
    /// Always true (no filter)
    True,
}

impl WhereClause {
    /// Create a simple condition
    pub fn condition(left: Value, op: Operator, right: Value) -> Self {
        WhereClause::Condition(Condition::new(left, op, right))
    }

    /// Combine with AND
    pub fn and(self, other: WhereClause) -> Self {
        WhereClause::Logical {
            left: Box::new(self),
            op: LogicalOp::And,
            right: Box::new(other),
        }
    }

    /// Combine with OR
    pub fn or(self, other: WhereClause) -> Self {
        WhereClause::Logical {
            left: Box::new(self),
            op: LogicalOp::Or,
            right: Box::new(other),
        }
    }

    /// Negate the clause
    pub fn not(self) -> Self {
        WhereClause::Not(Box::new(self))
    }

    /// Get all column names referenced in this clause
    pub fn referenced_columns(&self) -> Vec<&str> {
        match self {
            WhereClause::Condition(cond) => {
                let mut cols = Vec::new();
                if let Some(name) = cond.left.column_name() {
                    cols.push(name);
                }
                if let Some(name) = cond.right.column_name() {
                    cols.push(name);
                }
                cols
            }
            WhereClause::Logical { left, right, .. } => {
                let mut cols = left.referenced_columns();
                cols.extend(right.referenced_columns());
                cols
            }
            WhereClause::Not(inner) => inner.referenced_columns(),
            WhereClause::True => Vec::new(),
        }
    }

    /// Count the number of conditions
    pub fn condition_count(&self) -> usize {
        match self {
            WhereClause::Condition(_) => 1,
            WhereClause::Logical { left, right, .. } => {
                left.condition_count() + right.condition_count()
            }
            WhereClause::Not(inner) => inner.condition_count(),
            WhereClause::True => 0,
        }
    }

    /// Compute hash of this WHERE clause
    pub fn hash(&self) -> GoldilocksField {
        match self {
            WhereClause::Condition(cond) => cond.hash(),
            WhereClause::Logical { left, op, right } => {
                let left_hash = left.hash();
                let right_hash = right.hash();
                let op_hash = GoldilocksField::new(*op as u64);
                PoseidonHasher::hash_many(&[left_hash, op_hash, right_hash])
            }
            WhereClause::Not(inner) => {
                let inner_hash = inner.hash();
                PoseidonHasher::hash_many(&[GoldilocksField::new(u64::MAX), inner_hash])
            }
            WhereClause::True => GoldilocksField::ZERO,
        }
    }
}

impl fmt::Display for WhereClause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WhereClause::Condition(cond) => write!(f, "{}", cond),
            WhereClause::Logical { left, op, right } => {
                write!(f, "({} {} {})", left, op, right)
            }
            WhereClause::Not(inner) => write!(f, "NOT ({})", inner),
            WhereClause::True => write!(f, "TRUE"),
        }
    }
}

/// Aggregation function
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AggregateFunc {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

impl fmt::Display for AggregateFunc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AggregateFunc::Count => write!(f, "COUNT"),
            AggregateFunc::Sum => write!(f, "SUM"),
            AggregateFunc::Avg => write!(f, "AVG"),
            AggregateFunc::Min => write!(f, "MIN"),
            AggregateFunc::Max => write!(f, "MAX"),
        }
    }
}

/// SELECT expression
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SelectExpr {
    /// All columns (*)
    All,
    /// Single column
    Column(String),
    /// Aggregation
    Aggregate {
        func: AggregateFunc,
        column: String,
    },
    /// Literal value
    Literal(Value),
}

impl fmt::Display for SelectExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SelectExpr::All => write!(f, "*"),
            SelectExpr::Column(name) => write!(f, "{}", name),
            SelectExpr::Aggregate { func, column } => write!(f, "{}({})", func, column),
            SelectExpr::Literal(val) => write!(f, "{}", val),
        }
    }
}

/// ORDER BY direction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrderDirection {
    Asc,
    Desc,
}

/// ORDER BY clause
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrderBy {
    pub column: String,
    pub direction: OrderDirection,
}

/// Complete SQL query
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlQuery {
    /// SELECT expressions
    pub select: Vec<SelectExpr>,
    /// FROM table name
    pub from: String,
    /// WHERE clause (optional)
    pub where_clause: Option<WhereClause>,
    /// ORDER BY (optional)
    pub order_by: Option<Vec<OrderBy>>,
    /// LIMIT (optional)
    pub limit: Option<usize>,
    /// OFFSET (optional)
    pub offset: Option<usize>,
}

impl SqlQuery {
    /// Create a simple SELECT * FROM table query
    pub fn select_all(table: impl Into<String>) -> Self {
        Self {
            select: vec![SelectExpr::All],
            from: table.into(),
            where_clause: None,
            order_by: None,
            limit: None,
            offset: None,
        }
    }

    /// Create a SELECT with specific columns
    pub fn select_columns(columns: Vec<String>, table: impl Into<String>) -> Self {
        Self {
            select: columns.into_iter().map(SelectExpr::Column).collect(),
            from: table.into(),
            where_clause: None,
            order_by: None,
            limit: None,
            offset: None,
        }
    }

    /// Add WHERE clause
    pub fn with_where(mut self, clause: WhereClause) -> Self {
        self.where_clause = Some(clause);
        self
    }

    /// Add LIMIT
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Add OFFSET
    pub fn with_offset(mut self, offset: usize) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Check if query has aggregations
    pub fn has_aggregation(&self) -> bool {
        self.select.iter().any(|s| matches!(s, SelectExpr::Aggregate { .. }))
    }

    /// Get all referenced column names
    pub fn referenced_columns(&self) -> Vec<&str> {
        let mut cols = Vec::new();

        for expr in &self.select {
            match expr {
                SelectExpr::Column(name) => cols.push(name.as_str()),
                SelectExpr::Aggregate { column, .. } => cols.push(column.as_str()),
                _ => {}
            }
        }

        if let Some(where_clause) = &self.where_clause {
            cols.extend(where_clause.referenced_columns());
        }

        if let Some(order_by) = &self.order_by {
            for ob in order_by {
                cols.push(ob.column.as_str());
            }
        }

        cols
    }

    /// Compute query hash (for proof verification)
    pub fn hash(&self) -> GoldilocksField {
        let mut hasher = PoseidonHasher::new();

        // Hash table name
        hasher.absorb(PoseidonHasher::hash_bytes(self.from.as_bytes()));

        // Hash SELECT expressions
        for expr in &self.select {
            match expr {
                SelectExpr::All => hasher.absorb(GoldilocksField::new(0)),
                SelectExpr::Column(name) => {
                    hasher.absorb(GoldilocksField::new(1));
                    hasher.absorb(PoseidonHasher::hash_bytes(name.as_bytes()));
                }
                SelectExpr::Aggregate { func, column } => {
                    hasher.absorb(GoldilocksField::new(2));
                    hasher.absorb(GoldilocksField::new(*func as u64));
                    hasher.absorb(PoseidonHasher::hash_bytes(column.as_bytes()));
                }
                SelectExpr::Literal(val) => {
                    hasher.absorb(GoldilocksField::new(3));
                    if let Some(fe) = val.to_field_element() {
                        hasher.absorb(fe);
                    }
                }
            }
        }

        // Hash WHERE clause
        if let Some(where_clause) = &self.where_clause {
            hasher.absorb(where_clause.hash());
        }

        // Hash LIMIT/OFFSET
        if let Some(limit) = self.limit {
            hasher.absorb(GoldilocksField::new(limit as u64));
        }
        if let Some(offset) = self.offset {
            hasher.absorb(GoldilocksField::new(offset as u64));
        }

        hasher.squeeze()
    }
}

impl fmt::Display for SqlQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SELECT ")?;
        
        for (i, expr) in self.select.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{}", expr)?;
        }

        write!(f, " FROM {}", self.from)?;

        if let Some(where_clause) = &self.where_clause {
            write!(f, " WHERE {}", where_clause)?;
        }

        if let Some(order_by) = &self.order_by {
            write!(f, " ORDER BY ")?;
            for (i, ob) in order_by.iter().enumerate() {
                if i > 0 {
                    write!(f, ", ")?;
                }
                write!(f, "{} {:?}", ob.column, ob.direction)?;
            }
        }

        if let Some(limit) = self.limit {
            write!(f, " LIMIT {}", limit)?;
        }

        if let Some(offset) = self.offset {
            write!(f, " OFFSET {}", offset)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_query() {
        let query = SqlQuery::select_all("users");
        assert_eq!(query.from, "users");
        assert!(query.where_clause.is_none());
    }

    #[test]
    fn test_query_with_where() {
        let query = SqlQuery::select_columns(vec!["name".to_string(), "age".to_string()], "users")
            .with_where(WhereClause::condition(
                Value::Column("age".to_string()),
                Operator::Gt,
                Value::Integer(18),
            ));

        assert!(query.where_clause.is_some());
        let cols = query.referenced_columns();
        assert!(cols.contains(&"age"));
        assert!(cols.contains(&"name"));
    }

    #[test]
    fn test_compound_where() {
        let clause = WhereClause::condition(
            Value::Column("age".to_string()),
            Operator::Gt,
            Value::Integer(18),
        )
        .and(WhereClause::condition(
            Value::Column("salary".to_string()),
            Operator::Ge,
            Value::Integer(50000),
        ));

        assert_eq!(clause.condition_count(), 2);
        
        let cols = clause.referenced_columns();
        assert!(cols.contains(&"age"));
        assert!(cols.contains(&"salary"));
    }

    #[test]
    fn test_query_hash_deterministic() {
        let query1 = SqlQuery::select_all("users")
            .with_where(WhereClause::condition(
                Value::Column("age".to_string()),
                Operator::Gt,
                Value::Integer(18),
            ));

        let query2 = SqlQuery::select_all("users")
            .with_where(WhereClause::condition(
                Value::Column("age".to_string()),
                Operator::Gt,
                Value::Integer(18),
            ));

        assert_eq!(query1.hash(), query2.hash());
    }

    #[test]
    fn test_query_display() {
        let query = SqlQuery::select_columns(vec!["name".to_string()], "users")
            .with_where(WhereClause::condition(
                Value::Column("age".to_string()),
                Operator::Gt,
                Value::Integer(18),
            ))
            .with_limit(10);

        let sql = format!("{}", query);
        assert!(sql.contains("SELECT name"));
        assert!(sql.contains("FROM users"));
        assert!(sql.contains("WHERE"));
        assert!(sql.contains("LIMIT 10"));
    }
}

