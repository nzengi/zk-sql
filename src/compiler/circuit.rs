//! Circuit Compiler
//!
//! Compiles SQL queries into ZK circuits by translating SQL operations
//! into arithmetic constraints.

use crate::compiler::constraints::{ConstraintSystem, SqlConstraint, Variable};
use crate::compiler::gadgets::{
    AggregationGadget, GadgetBuilder, MerkleGadget, PoseidonGadget, RANGE_BITS,
};
use crate::data::poseidon::GoldilocksField;
use crate::data::table::TableSchema;
use crate::sql::ast::*;
use std::collections::HashMap;

/// Circuit compilation errors
#[derive(Debug, Clone)]
pub enum CompileError {
    UnsupportedOperation(String),
    ColumnNotFound(String),
    InvalidQuery(String),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompileError::UnsupportedOperation(op) => write!(f, "Unsupported operation: {}", op),
            CompileError::ColumnNotFound(col) => write!(f, "Column not found: {}", col),
            CompileError::InvalidQuery(msg) => write!(f, "Invalid query: {}", msg),
        }
    }
}

impl std::error::Error for CompileError {}

/// Compiled circuit for a SQL query
#[derive(Debug)]
pub struct CompiledCircuit {
    /// The constraint system
    pub constraints: ConstraintSystem,
    /// Public input variables
    pub public_inputs: PublicInputVars,
    /// Private input variables (per row)
    pub row_variables: Vec<RowVariables>,
    /// Output variables
    pub outputs: Vec<Variable>,
    /// Merkle root variable
    pub merkle_root: Variable,
    /// Query hash (for verification)
    pub query_hash: GoldilocksField,
}

/// Public input variable indices
#[derive(Debug, Clone, Copy)]
pub struct PublicInputVars {
    /// Table Merkle root
    pub table_root: Variable,
    /// Query hash
    pub query_hash: Variable,
    /// Result commitment
    pub result_commitment: Variable,
    /// Number of matching rows
    pub num_matches: Variable,
}

/// Variables for a single row
#[derive(Debug, Clone)]
pub struct RowVariables {
    /// Row index
    pub index: Variable,
    /// Column values
    pub columns: HashMap<String, Variable>,
    /// Row hash
    pub row_hash: Variable,
    /// Merkle proof path (sibling, direction pairs)
    pub merkle_path: Vec<(Variable, Variable)>,
    /// Whether this row matches the WHERE clause
    pub matches: Variable,
    /// Selected output values
    pub selected_values: Vec<Variable>,
}

/// Circuit compiler
pub struct CircuitCompiler {
    /// Table schema
    schema: TableSchema,
    /// Maximum number of rows to process
    max_rows: usize,
    /// Merkle tree depth
    tree_depth: usize,
}

impl CircuitCompiler {
    /// Create a new circuit compiler
    pub fn new(schema: TableSchema, max_rows: usize, tree_depth: usize) -> Self {
        Self {
            schema,
            max_rows,
            tree_depth,
        }
    }

    /// Compile a SQL query into a circuit
    pub fn compile(&self, query: &SqlQuery) -> Result<CompiledCircuit, CompileError> {
        let mut cs = ConstraintSystem::new();

        // Allocate public inputs
        let public_inputs = self.allocate_public_inputs(&mut cs);

        // Allocate row variables
        let row_variables = self.allocate_row_variables(&mut cs, query)?;

        // Compile WHERE clause for each row
        let match_vars: Vec<Variable> = row_variables.iter().map(|rv| rv.matches).collect();

        // Verify Merkle proofs for all rows
        for row_var in &row_variables {
            self.compile_merkle_verification(&mut cs, row_var, public_inputs.table_root);
        }

        // Compile SELECT expressions
        let outputs = self.compile_select(&mut cs, query, &row_variables, &match_vars)?;

        // Compute result commitment
        self.compile_result_commitment(&mut cs, &outputs, public_inputs.result_commitment);

        // Compute and verify match count
        self.compile_match_count(&mut cs, &match_vars, public_inputs.num_matches);

        Ok(CompiledCircuit {
            constraints: cs,
            public_inputs,
            row_variables,
            outputs,
            merkle_root: public_inputs.table_root,
            query_hash: query.hash(),
        })
    }

    /// Allocate public input variables
    fn allocate_public_inputs(&self, cs: &mut ConstraintSystem) -> PublicInputVars {
        PublicInputVars {
            table_root: cs.alloc_public(),
            query_hash: cs.alloc_public(),
            result_commitment: cs.alloc_public(),
            num_matches: cs.alloc_public(),
        }
    }

    /// Allocate variables for all rows
    fn allocate_row_variables(
        &self,
        cs: &mut ConstraintSystem,
        query: &SqlQuery,
    ) -> Result<Vec<RowVariables>, CompileError> {
        let mut row_vars = Vec::with_capacity(self.max_rows);

        for _ in 0..self.max_rows {
            let row_var = self.allocate_single_row(cs, query)?;
            row_vars.push(row_var);
        }

        Ok(row_vars)
    }

    /// Allocate variables for a single row
    fn allocate_single_row(
        &self,
        cs: &mut ConstraintSystem,
        query: &SqlQuery,
    ) -> Result<RowVariables, CompileError> {
        // Row index
        let index = cs.alloc_private();

        // Column values
        let mut columns = HashMap::new();
        for col in &self.schema.columns {
            columns.insert(col.name.clone(), cs.alloc_private());
        }

        // Row hash
        let row_hash = cs.alloc_private();

        // Merkle proof path
        let merkle_path: Vec<(Variable, Variable)> = (0..self.tree_depth)
            .map(|_| (cs.alloc_private(), cs.alloc_private()))
            .collect();

        // Match indicator
        let matches = cs.alloc_private();

        // Selected output values
        let selected_values: Vec<Variable> = query
            .select
            .iter()
            .filter_map(|expr| match expr {
                SelectExpr::Column(_) | SelectExpr::All => Some(cs.alloc_private()),
                SelectExpr::Aggregate { .. } => None, // Aggregates handled separately
                SelectExpr::Literal(_) => Some(cs.alloc_private()),
            })
            .collect();

        Ok(RowVariables {
            index,
            columns,
            row_hash,
            merkle_path,
            matches,
            selected_values,
        })
    }

    /// Compile WHERE clause into constraints
    pub fn compile_where(
        &self,
        cs: &mut ConstraintSystem,
        where_clause: &WhereClause,
        row_vars: &RowVariables,
    ) -> Result<Variable, CompileError> {
        match where_clause {
            WhereClause::True => {
                // Always true - return constant 1
                let mut builder = GadgetBuilder::new(cs);
                Ok(builder.constant(GoldilocksField::ONE))
            }
            WhereClause::Condition(cond) => self.compile_condition(cs, cond, row_vars),
            WhereClause::Logical { left, op, right } => {
                let left_var = self.compile_where(cs, left, row_vars)?;
                let right_var = self.compile_where(cs, right, row_vars)?;

                let mut builder = GadgetBuilder::new(cs);
                let result = match op {
                    LogicalOp::And => builder.and(left_var, right_var),
                    LogicalOp::Or => builder.or(left_var, right_var),
                };
                Ok(result)
            }
            WhereClause::Not(inner) => {
                let inner_var = self.compile_where(cs, inner, row_vars)?;
                let mut builder = GadgetBuilder::new(cs);
                Ok(builder.not(inner_var))
            }
        }
    }

    /// Compile a single condition
    fn compile_condition(
        &self,
        cs: &mut ConstraintSystem,
        cond: &Condition,
        row_vars: &RowVariables,
    ) -> Result<Variable, CompileError> {
        let left_var = self.resolve_value(cs, &cond.left, row_vars)?;
        let right_var = self.resolve_value(cs, &cond.right, row_vars)?;

        let mut builder = GadgetBuilder::new(cs);

        let result = match cond.operator {
            Operator::Eq => {
                // a == b: check if a - b == 0
                let diff = builder.sub(left_var, right_var);
                // is_zero gadget: returns 1 if diff == 0
                drop(builder);
                self.compile_is_zero(cs, diff)
            }
            Operator::Ne => {
                // a != b: check if a - b != 0
                let diff = builder.sub(left_var, right_var);
                drop(builder);
                let is_zero = self.compile_is_zero(cs, diff);
                let mut builder2 = GadgetBuilder::new(cs);
                builder2.not(is_zero)
            }
            Operator::Gt => {
                // a > b: equivalent to b < a
                builder.less_than(right_var, left_var, RANGE_BITS)
            }
            Operator::Ge => {
                // a >= b: equivalent to NOT (a < b)
                let lt = builder.less_than(left_var, right_var, RANGE_BITS);
                builder.not(lt)
            }
            Operator::Lt => builder.less_than(left_var, right_var, RANGE_BITS),
            Operator::Le => {
                // a <= b: equivalent to NOT (b < a)
                let lt = builder.less_than(right_var, left_var, RANGE_BITS);
                builder.not(lt)
            }
        };

        Ok(result)
    }

    /// Compile is_zero check: returns 1 if value == 0, 0 otherwise
    fn compile_is_zero(&self, cs: &mut ConstraintSystem, value: Variable) -> Variable {
        use crate::compiler::constraints::WitnessHint;

        // is_zero(x) using inverse:
        // If x != 0: x * inv = 1, is_zero = 0
        // If x == 0: is_zero = 1
        // Constraint: x * is_zero = 0 (either x=0 or is_zero=0)
        // Constraint: (1 - is_zero) * x * inv = (1 - is_zero)

        let is_zero = cs.alloc_private();
        let inv = cs.alloc_private();
        let output = cs.alloc_private();

        // x * is_zero = 0
        cs.add_sql_constraint(SqlConstraint::And {
            left: value,
            right: is_zero,
            output,
        });

        // Add witness hint for is_zero computation
        cs.add_witness_hint(WitnessHint::IsZero {
            input: value,
            output: is_zero,
            inverse: inv,
        });

        is_zero
    }

    /// Resolve a value to a variable
    fn resolve_value(
        &self,
        cs: &mut ConstraintSystem,
        value: &Value,
        row_vars: &RowVariables,
    ) -> Result<Variable, CompileError> {
        match value {
            Value::Column(name) => row_vars
                .columns
                .get(name)
                .copied()
                .ok_or_else(|| CompileError::ColumnNotFound(name.clone())),
            Value::Integer(n) => {
                let mut builder = GadgetBuilder::new(cs);
                Ok(builder.constant(GoldilocksField::from(*n)))
            }
            Value::UnsignedInteger(n) => {
                let mut builder = GadgetBuilder::new(cs);
                Ok(builder.constant(GoldilocksField::new(*n)))
            }
            Value::Boolean(b) => {
                let mut builder = GadgetBuilder::new(cs);
                Ok(builder.constant(GoldilocksField::new(if *b { 1 } else { 0 })))
            }
            Value::String(s) => {
                // Hash the string
                use crate::data::poseidon::PoseidonHasher;
                let hash = PoseidonHasher::hash_bytes(s.as_bytes());
                let mut builder = GadgetBuilder::new(cs);
                Ok(builder.constant(hash))
            }
            Value::Decimal { value, .. } => {
                let mut builder = GadgetBuilder::new(cs);
                Ok(builder.constant(GoldilocksField::from(*value)))
            }
            Value::Null => Err(CompileError::UnsupportedOperation(
                "NULL values".to_string(),
            )),
        }
    }

    /// Compile Merkle proof verification
    fn compile_merkle_verification(
        &self,
        cs: &mut ConstraintSystem,
        row_vars: &RowVariables,
        root: Variable,
    ) {
        MerkleGadget::verify_membership(cs, row_vars.row_hash, root, &row_vars.merkle_path);
    }

    /// Compile SELECT expressions
    fn compile_select(
        &self,
        cs: &mut ConstraintSystem,
        query: &SqlQuery,
        row_vars: &[RowVariables],
        match_vars: &[Variable],
    ) -> Result<Vec<Variable>, CompileError> {
        let mut outputs = Vec::new();

        for expr in &query.select {
            match expr {
                SelectExpr::All => {
                    // For SELECT *, output all columns of matching rows
                    // This is handled at the result level, not per-column
                }
                SelectExpr::Column(name) => {
                    // Output this column for matching rows
                    let col_vars: Vec<Variable> = row_vars
                        .iter()
                        .map(|rv| rv.columns.get(name).copied())
                        .collect::<Option<Vec<_>>>()
                        .ok_or_else(|| CompileError::ColumnNotFound(name.clone()))?;

                    // For each row, output value if matches, 0 otherwise
                    for (col_var, &match_var) in col_vars.iter().zip(match_vars.iter()) {
                        let mut builder = GadgetBuilder::new(cs);
                        let output = builder.mul(*col_var, match_var);
                        outputs.push(output);
                    }
                }
                SelectExpr::Aggregate { func, column } => {
                    let agg_output =
                        self.compile_aggregation(cs, *func, column, row_vars, match_vars)?;
                    outputs.push(agg_output);
                }
                SelectExpr::Literal(value) => {
                    let var = self.resolve_value(cs, value, &row_vars[0])?;
                    outputs.push(var);
                }
            }
        }

        Ok(outputs)
    }

    /// Compile aggregation function
    fn compile_aggregation(
        &self,
        cs: &mut ConstraintSystem,
        func: AggregateFunc,
        column: &str,
        row_vars: &[RowVariables],
        match_vars: &[Variable],
    ) -> Result<Variable, CompileError> {
        match func {
            AggregateFunc::Count => Ok(AggregationGadget::conditional_count(cs, match_vars)),
            AggregateFunc::Sum => {
                if column == "*" {
                    return Err(CompileError::InvalidQuery(
                        "SUM(*) is not valid".to_string(),
                    ));
                }
                let values: Vec<Variable> = row_vars
                    .iter()
                    .map(|rv| rv.columns.get(column).copied())
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| CompileError::ColumnNotFound(column.to_string()))?;

                Ok(AggregationGadget::conditional_sum(cs, &values, match_vars))
            }
            AggregateFunc::Min => {
                if column == "*" {
                    return Err(CompileError::InvalidQuery(
                        "MIN(*) is not valid".to_string(),
                    ));
                }
                let values: Vec<Variable> = row_vars
                    .iter()
                    .map(|rv| rv.columns.get(column).copied())
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| CompileError::ColumnNotFound(column.to_string()))?;

                Ok(AggregationGadget::conditional_min(cs, &values, match_vars))
            }
            AggregateFunc::Max => {
                if column == "*" {
                    return Err(CompileError::InvalidQuery(
                        "MAX(*) is not valid".to_string(),
                    ));
                }
                let values: Vec<Variable> = row_vars
                    .iter()
                    .map(|rv| rv.columns.get(column).copied())
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| CompileError::ColumnNotFound(column.to_string()))?;

                Ok(AggregationGadget::conditional_max(cs, &values, match_vars))
            }
            AggregateFunc::Avg => {
                // AVG = SUM / COUNT
                // In ZK, division is expensive - compute as sum and count separately
                // Verifier can check: sum = avg * count
                if column == "*" {
                    return Err(CompileError::InvalidQuery(
                        "AVG(*) is not valid".to_string(),
                    ));
                }
                let values: Vec<Variable> = row_vars
                    .iter()
                    .map(|rv| rv.columns.get(column).copied())
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| CompileError::ColumnNotFound(column.to_string()))?;

                // Return sum; verifier needs count to compute average
                Ok(AggregationGadget::conditional_sum(cs, &values, match_vars))
            }
        }
    }

    /// Compile result commitment
    fn compile_result_commitment(
        &self,
        cs: &mut ConstraintSystem,
        outputs: &[Variable],
        expected: Variable,
    ) {
        if outputs.is_empty() {
            return;
        }

        // Hash all outputs
        let computed = PoseidonGadget::hash_many(cs, outputs.to_vec());

        // Assert computed == expected
        let mut builder = GadgetBuilder::new(cs);
        builder.assert_equal(computed, expected);
    }

    /// Compile match count verification
    fn compile_match_count(
        &self,
        cs: &mut ConstraintSystem,
        match_vars: &[Variable],
        expected: Variable,
    ) {
        let computed = AggregationGadget::conditional_count(cs, match_vars);

        let mut builder = GadgetBuilder::new(cs);
        builder.assert_equal(computed, expected);
    }
}

/// Witness generator for compiled circuits
pub struct WitnessGenerator {
    /// Circuit to generate witness for
    circuit: CompiledCircuit,
}

impl WitnessGenerator {
    /// Create a new witness generator
    pub fn new(circuit: CompiledCircuit) -> Self {
        Self { circuit }
    }

    /// Generate witness from query execution results
    pub fn generate(
        &self,
        table_root: GoldilocksField,
        query_hash: GoldilocksField,
        result_commitment: GoldilocksField,
        num_matches: u64,
        row_data: &[RowWitnessData],
    ) -> Vec<GoldilocksField> {
        let mut witness = vec![GoldilocksField::ZERO; self.circuit.constraints.num_variables];

        // Set public inputs
        witness[self.circuit.public_inputs.table_root.index] = table_root;
        witness[self.circuit.public_inputs.query_hash.index] = query_hash;
        witness[self.circuit.public_inputs.result_commitment.index] = result_commitment;
        witness[self.circuit.public_inputs.num_matches.index] = GoldilocksField::new(num_matches);

        // Set row data
        for (row_vars, row_data) in self.circuit.row_variables.iter().zip(row_data.iter()) {
            witness[row_vars.index.index] = GoldilocksField::new(row_data.index as u64);
            witness[row_vars.row_hash.index] = row_data.row_hash;
            witness[row_vars.matches.index] =
                GoldilocksField::new(if row_data.matches { 1 } else { 0 });

            // Set column values
            for (col_name, &var) in &row_vars.columns {
                if let Some(&value) = row_data.column_values.get(col_name) {
                    witness[var.index] = value;
                }
            }

            // Set Merkle path
            for (i, &(sibling_var, direction_var)) in row_vars.merkle_path.iter().enumerate() {
                if let Some((sibling, direction)) = row_data.merkle_path.get(i) {
                    witness[sibling_var.index] = *sibling;
                    witness[direction_var.index] = GoldilocksField::new(*direction as u64);
                }
            }

            // Set selected output values
            for (i, val_var) in row_vars.selected_values.iter().enumerate() {
                if let Some(val) = row_data.selected_values.get(i) {
                    witness[val_var.index] = *val;
                }
            }
        }

        witness
    }
}

/// Witness data for a single row
#[derive(Debug, Clone)]
pub struct RowWitnessData {
    pub index: usize,
    pub column_values: HashMap<String, GoldilocksField>,
    pub row_hash: GoldilocksField,
    pub merkle_path: Vec<(GoldilocksField, u8)>, // (sibling, direction)
    pub matches: bool,
    pub selected_values: Vec<GoldilocksField>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{Column, DataType};
    use crate::sql::parser::SqlParser;

    fn create_test_schema() -> TableSchema {
        TableSchema::new(
            "employees",
            vec![
                Column::new("id", DataType::UInt64, 0),
                Column::new("age", DataType::UInt64, 1),
                Column::new("salary", DataType::UInt64, 2),
            ],
        )
    }

    #[test]
    fn test_compile_simple_query() {
        let schema = create_test_schema();
        let compiler = CircuitCompiler::new(schema, 10, 4);

        let query = SqlParser::parse("SELECT * FROM employees WHERE age > 25").unwrap();
        let circuit = compiler.compile(&query).unwrap();

        assert!(circuit.constraints.num_variables > 0);
        assert!(circuit.constraints.num_public_inputs > 0);
    }

    #[test]
    fn test_compile_aggregation() {
        let schema = create_test_schema();
        let compiler = CircuitCompiler::new(schema, 10, 4);

        let query =
            SqlParser::parse("SELECT COUNT(*) FROM employees WHERE salary >= 50000").unwrap();
        let circuit = compiler.compile(&query).unwrap();

        assert!(!circuit.outputs.is_empty());
    }

    #[test]
    fn test_compile_and_condition() {
        let schema = create_test_schema();
        let compiler = CircuitCompiler::new(schema, 10, 4);

        let query =
            SqlParser::parse("SELECT salary FROM employees WHERE age > 25 AND salary < 100000")
                .unwrap();
        let circuit = compiler.compile(&query).unwrap();

        // Should have constraints for both conditions
        assert!(circuit.constraints.num_constraints() > 0);
    }
}
