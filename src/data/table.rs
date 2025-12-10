//! Table Data Structures
//!
//! Defines the core data structures for representing SQL tables
//! in a ZK-friendly format.

use std::collections::HashMap;
use std::fmt;
use serde::{Deserialize, Serialize};
use crate::data::poseidon::{GoldilocksField, PoseidonHasher};

/// Supported data types in ZK-SQL
/// Note: All types are ultimately converted to field elements for ZK operations
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataType {
    /// Unsigned 64-bit integer
    UInt64,
    /// Signed 64-bit integer (stored as field element)
    Int64,
    /// Fixed-point decimal with specified precision (e.g., DECIMAL(10,2) = 2 decimal places)
    Decimal { precision: u8 },
    /// Boolean (stored as 0 or 1)
    Boolean,
    /// String hash (strings are hashed for ZK compatibility)
    StringHash,
    /// Enum with predefined values (stored as index)
    Enum { variants: Vec<String> },
}

impl DataType {
    /// Convert a string value to field element based on data type
    pub fn parse_value(&self, value: &str) -> Result<GoldilocksField, TableError> {
        match self {
            DataType::UInt64 => {
                let v: u64 = value.parse().map_err(|_| TableError::ParseError {
                    value: value.to_string(),
                    expected_type: "UInt64".to_string(),
                })?;
                Ok(GoldilocksField::new(v))
            }
            DataType::Int64 => {
                let v: i64 = value.parse().map_err(|_| TableError::ParseError {
                    value: value.to_string(),
                    expected_type: "Int64".to_string(),
                })?;
                Ok(GoldilocksField::from(v))
            }
            DataType::Decimal { precision } => {
                // Parse as float and convert to fixed-point integer
                let v: f64 = value.parse().map_err(|_| TableError::ParseError {
                    value: value.to_string(),
                    expected_type: format!("Decimal({})", precision),
                })?;
                let multiplier = 10u64.pow(*precision as u32);
                let fixed_point = (v * multiplier as f64).round() as u64;
                Ok(GoldilocksField::new(fixed_point))
            }
            DataType::Boolean => {
                let v = match value.to_lowercase().as_str() {
                    "true" | "1" | "yes" => 1u64,
                    "false" | "0" | "no" => 0u64,
                    _ => return Err(TableError::ParseError {
                        value: value.to_string(),
                        expected_type: "Boolean".to_string(),
                    }),
                };
                Ok(GoldilocksField::new(v))
            }
            DataType::StringHash => {
                // Hash the string for ZK compatibility
                Ok(PoseidonHasher::hash_bytes(value.as_bytes()))
            }
            DataType::Enum { variants } => {
                // Find index of variant
                let index = variants.iter()
                    .position(|v| v == value)
                    .ok_or_else(|| TableError::ParseError {
                        value: value.to_string(),
                        expected_type: format!("Enum({:?})", variants),
                    })?;
                Ok(GoldilocksField::new(index as u64))
            }
        }
    }
}

/// Column definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Column {
    /// Column name
    pub name: String,
    /// Column data type
    pub data_type: DataType,
    /// Column index in the table
    pub index: usize,
    /// Is this column nullable?
    pub nullable: bool,
}

impl Column {
    pub fn new(name: impl Into<String>, data_type: DataType, index: usize) -> Self {
        Self {
            name: name.into(),
            data_type,
            index,
            nullable: false,
        }
    }

    pub fn nullable(mut self) -> Self {
        self.nullable = true;
        self
    }
}

/// A single row in the table
#[derive(Debug, Clone)]
pub struct Row {
    /// Row index (primary key)
    pub id: u64,
    /// Field values (as field elements)
    pub values: Vec<GoldilocksField>,
    /// Hash of the entire row (for Merkle tree)
    pub hash: GoldilocksField,
}

impl Row {
    /// Create a new row from field values
    pub fn new(id: u64, values: Vec<GoldilocksField>) -> Self {
        // Compute row hash: H(id, v1, v2, ..., vn)
        let mut all_values = vec![GoldilocksField::new(id)];
        all_values.extend(values.iter().cloned());
        let hash = PoseidonHasher::hash_many(&all_values);

        Self { id, values, hash }
    }

    /// Get a specific column value
    pub fn get(&self, index: usize) -> Option<GoldilocksField> {
        self.values.get(index).copied()
    }

    /// Get the row hash
    pub fn hash(&self) -> GoldilocksField {
        self.hash
    }
}

/// Table schema definition
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSchema {
    /// Table name
    pub name: String,
    /// Column definitions
    pub columns: Vec<Column>,
    /// Column name to index mapping
    #[serde(skip)]
    column_index: HashMap<String, usize>,
}

impl TableSchema {
    /// Create a new table schema
    pub fn new(name: impl Into<String>, columns: Vec<Column>) -> Self {
        let column_index: HashMap<String, usize> = columns
            .iter()
            .map(|c| (c.name.clone(), c.index))
            .collect();

        Self {
            name: name.into(),
            columns,
            column_index,
        }
    }

    /// Get column index by name
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.column_index.get(name).copied()
    }

    /// Get column by name
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.column_index(name).map(|i| &self.columns[i])
    }

    /// Get column by index
    pub fn column_by_index(&self, index: usize) -> Option<&Column> {
        self.columns.get(index)
    }

    /// Number of columns
    pub fn num_columns(&self) -> usize {
        self.columns.len()
    }

    /// Rebuild column index (needed after deserialization)
    pub fn rebuild_index(&mut self) {
        self.column_index = self.columns
            .iter()
            .map(|c| (c.name.clone(), c.index))
            .collect();
    }
}

/// Complete table with schema and data
#[derive(Debug, Clone)]
pub struct Table {
    /// Table schema
    pub schema: TableSchema,
    /// Table rows
    pub rows: Vec<Row>,
}

impl Table {
    /// Create a new empty table
    pub fn new(schema: TableSchema) -> Self {
        Self {
            schema,
            rows: Vec::new(),
        }
    }

    /// Add a row to the table
    pub fn add_row(&mut self, values: Vec<GoldilocksField>) -> Result<(), TableError> {
        if values.len() != self.schema.num_columns() {
            return Err(TableError::ColumnCountMismatch {
                expected: self.schema.num_columns(),
                got: values.len(),
            });
        }

        let id = self.rows.len() as u64;
        self.rows.push(Row::new(id, values));
        Ok(())
    }

    /// Add a row from string values (parses according to schema)
    pub fn add_row_from_strings(&mut self, values: &[&str]) -> Result<(), TableError> {
        if values.len() != self.schema.num_columns() {
            return Err(TableError::ColumnCountMismatch {
                expected: self.schema.num_columns(),
                got: values.len(),
            });
        }

        let parsed: Result<Vec<GoldilocksField>, _> = values
            .iter()
            .zip(self.schema.columns.iter())
            .map(|(v, col)| col.data_type.parse_value(v))
            .collect();

        self.add_row(parsed?)
    }

    /// Get number of rows
    pub fn num_rows(&self) -> usize {
        self.rows.len()
    }

    /// Get a row by index
    pub fn get_row(&self, index: usize) -> Option<&Row> {
        self.rows.get(index)
    }

    /// Iterate over all rows
    pub fn iter(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter()
    }

    /// Get all row hashes (for Merkle tree construction)
    pub fn row_hashes(&self) -> Vec<GoldilocksField> {
        self.rows.iter().map(|r| r.hash).collect()
    }

    /// Load table from CSV file
    pub fn from_csv(
        path: &str,
        schema: TableSchema,
    ) -> Result<Self, TableError> {
        let mut table = Self::new(schema);
        
        let mut reader = csv::Reader::from_path(path)
            .map_err(|e| TableError::IoError(e.to_string()))?;

        for (line_num, result) in reader.records().enumerate() {
            let record = result.map_err(|e| TableError::IoError(e.to_string()))?;
            
            let values: Vec<&str> = record.iter().collect();
            
            table.add_row_from_strings(&values).map_err(|e| {
                TableError::IoError(format!("Line {}: {}", line_num + 2, e))
            })?;
        }

        Ok(table)
    }

    /// Create a table from raw data (for testing)
    pub fn from_raw_data(
        schema: TableSchema,
        data: Vec<Vec<u64>>,
    ) -> Result<Self, TableError> {
        let mut table = Self::new(schema);
        
        for row_data in data {
            let values: Vec<GoldilocksField> = row_data
                .into_iter()
                .map(GoldilocksField::new)
                .collect();
            table.add_row(values)?;
        }

        Ok(table)
    }
}

/// Table-related errors
#[derive(Debug, Clone)]
pub enum TableError {
    /// Column count mismatch when adding row
    ColumnCountMismatch { expected: usize, got: usize },
    /// Failed to parse value
    ParseError { value: String, expected_type: String },
    /// Column not found
    ColumnNotFound(String),
    /// IO error
    IoError(String),
}

impl fmt::Display for TableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TableError::ColumnCountMismatch { expected, got } => {
                write!(f, "Column count mismatch: expected {}, got {}", expected, got)
            }
            TableError::ParseError { value, expected_type } => {
                write!(f, "Failed to parse '{}' as {}", value, expected_type)
            }
            TableError::ColumnNotFound(name) => {
                write!(f, "Column not found: {}", name)
            }
            TableError::IoError(msg) => {
                write!(f, "IO error: {}", msg)
            }
        }
    }
}

impl std::error::Error for TableError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_schema() -> TableSchema {
        TableSchema::new("users", vec![
            Column::new("id", DataType::UInt64, 0),
            Column::new("age", DataType::UInt64, 1),
            Column::new("salary", DataType::UInt64, 2),
        ])
    }

    #[test]
    fn test_create_table() {
        let schema = create_test_schema();
        let table = Table::new(schema);
        
        assert_eq!(table.num_rows(), 0);
        assert_eq!(table.schema.num_columns(), 3);
    }

    #[test]
    fn test_add_row() {
        let schema = create_test_schema();
        let mut table = Table::new(schema);
        
        let values = vec![
            GoldilocksField::new(1),
            GoldilocksField::new(25),
            GoldilocksField::new(50000),
        ];
        
        table.add_row(values).unwrap();
        
        assert_eq!(table.num_rows(), 1);
        
        let row = table.get_row(0).unwrap();
        assert_eq!(row.id, 0);
        assert_eq!(row.values[1].0, 25);
    }

    #[test]
    fn test_row_hash_deterministic() {
        let values = vec![
            GoldilocksField::new(1),
            GoldilocksField::new(25),
            GoldilocksField::new(50000),
        ];
        
        let row1 = Row::new(0, values.clone());
        let row2 = Row::new(0, values);
        
        assert_eq!(row1.hash, row2.hash);
    }

    #[test]
    fn test_parse_decimal() {
        let decimal_type = DataType::Decimal { precision: 2 };
        let value = decimal_type.parse_value("123.45").unwrap();
        
        // 123.45 * 100 = 12345
        assert_eq!(value.0, 12345);
    }

    #[test]
    fn test_column_mismatch() {
        let schema = create_test_schema();
        let mut table = Table::new(schema);
        
        let values = vec![GoldilocksField::new(1)]; // Only 1 value, need 3
        
        let result = table.add_row(values);
        assert!(matches!(result, Err(TableError::ColumnCountMismatch { .. })));
    }
}

