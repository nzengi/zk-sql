//! Integration tests for ZK-SQL
//!
//! These tests verify the complete workflow:
//! 1. Create table and commitment
//! 2. Parse SQL query
//! 3. Compile to circuit
//! 4. Execute query and generate witness
//! 5. Generate proof
//! 6. Verify proof

use std::collections::HashMap;
use zk_sql::compiler::circuit::{CircuitCompiler, RowWitnessData};
use zk_sql::compiler::constraints::ConstraintSystem;
use zk_sql::data::commitment::{PublicInputs, QueryWitness, TableCommitment};
use zk_sql::data::merkle::Direction;
use zk_sql::data::poseidon::GoldilocksField;
use zk_sql::data::table::{Column, DataType, Table, TableSchema};
use zk_sql::prover::proof::Prover;
use zk_sql::prover::verifier::{generate_verification_key, Verifier};
use zk_sql::sql::executor::QueryExecutor;
use zk_sql::sql::parser::SqlParser;

fn build_row_witness_data(
    table: &Table,
    commitment: &TableCommitment,
    witness: &QueryWitness,
    tree_depth: usize,
    max_rows: usize,
    select_len: usize,
) -> Vec<RowWitnessData> {
    let matching_indices: std::collections::HashSet<usize> =
        witness.matching_rows.iter().map(|(i, _)| *i).collect();

    let mut rows = Vec::with_capacity(max_rows);
    for i in 0..max_rows {
        if let Some(row) = table.get_row(i) {
            let mut column_values = HashMap::new();
            for (idx, col) in table.schema.columns.iter().enumerate() {
                if let Some(val) = row.get(idx) {
                    column_values.insert(col.name.clone(), val);
                }
            }

            let proof = commitment.prove_row(i);
            let mut merkle_path: Vec<(GoldilocksField, u8)> = Vec::with_capacity(tree_depth);
            if let Some(proof) = proof {
                for step in proof.path.iter().take(tree_depth) {
                    let dir = match step.direction {
                        // MerkleGadget expects: 0 => sibling on right, 1 => sibling on left
                        Direction::Left => 1u8,
                        Direction::Right => 0u8,
                    };
                    merkle_path.push((step.sibling, dir));
                }
            }
            while merkle_path.len() < tree_depth {
                merkle_path.push((GoldilocksField::ZERO, 0u8));
            }

            let mut selected_values = Vec::with_capacity(select_len);
            if matching_indices.contains(&i) {
                selected_values.extend_from_slice(&row.values);
            }
            while selected_values.len() < select_len {
                selected_values.push(GoldilocksField::ZERO);
            }
            if selected_values.len() > select_len {
                selected_values.truncate(select_len);
            }

            rows.push(RowWitnessData {
                index: i,
                column_values,
                row_hash: row.hash,
                merkle_path,
                matches: matching_indices.contains(&i),
                selected_values,
            });
        } else {
            // Pad remaining rows with zero values
            rows.push(RowWitnessData {
                index: i,
                column_values: HashMap::new(),
                row_hash: GoldilocksField::ZERO,
                merkle_path: vec![(GoldilocksField::ZERO, 0u8); tree_depth],
                matches: false,
                selected_values: vec![GoldilocksField::ZERO; select_len],
            });
        }
    }

    rows
}

fn circuit_digest(cs: &ConstraintSystem) -> GoldilocksField {
    use zk_sql::data::poseidon::PoseidonHasher;
    // Deterministic digest for tests; sufficient to bind vk/proof pairs.
    let bytes = format!(
        "{}-{}-{}",
        cs.num_variables,
        cs.num_public_inputs,
        cs.num_constraints()
    )
    .into_bytes();
    PoseidonHasher::hash_bytes(&bytes)
}

fn generate_witness_for_circuit(
    circuit: &zk_sql::compiler::circuit::CompiledCircuit,
    public_inputs: &PublicInputs,
    row_data: &[RowWitnessData],
    query: &zk_sql::sql::ast::SqlQuery,
) -> Vec<GoldilocksField> {
    let mut witness = vec![GoldilocksField::ZERO; circuit.constraints.num_variables];

    // Public inputs
    witness[circuit.public_inputs.table_root.index] = public_inputs.table_root;
    witness[circuit.public_inputs.query_hash.index] = public_inputs.query_hash;
    witness[circuit.public_inputs.result_commitment.index] = public_inputs.result;
    witness[circuit.public_inputs.num_matches.index] =
        GoldilocksField::new(public_inputs.num_matches);

    // Rows
    for (row_vars, row_data) in circuit.row_variables.iter().zip(row_data.iter()) {
        witness[row_vars.index.index] = GoldilocksField::new(row_data.index as u64);
        witness[row_vars.row_hash.index] = row_data.row_hash;
        witness[row_vars.matches.index] =
            GoldilocksField::new(if row_data.matches { 1 } else { 0 });

        for (col_name, &var) in &row_vars.columns {
            if let Some(&value) = row_data.column_values.get(col_name) {
                witness[var.index] = value;
            }
        }

        for (i, &(sibling_var, direction_var)) in row_vars.merkle_path.iter().enumerate() {
            if let Some((sibling, direction)) = row_data.merkle_path.get(i) {
                witness[sibling_var.index] = *sibling;
                witness[direction_var.index] = GoldilocksField::new(*direction as u64);
            }
        }

        for (i, val_var) in row_vars.selected_values.iter().enumerate() {
            if let Some(val) = row_data.selected_values.get(i) {
                witness[val_var.index] = *val;
            }
        }
    }

    // Outputs (non-aggregate columns/literals). Aggregates left as zero for now.
    let mut out_idx = 0;
    for expr in &query.select {
        match expr {
            zk_sql::sql::ast::SelectExpr::Column(name) => {
                for rd in row_data.iter() {
                    if out_idx >= circuit.outputs.len() {
                        break;
                    }
                    let var = circuit.outputs[out_idx];
                    let mut val = *rd.column_values.get(name).unwrap_or(&GoldilocksField::ZERO);
                    if !rd.matches {
                        val = GoldilocksField::ZERO;
                    }
                    witness[var.index] = val;
                    out_idx += 1;
                }
            }
            zk_sql::sql::ast::SelectExpr::Literal(v) => {
                if out_idx < circuit.outputs.len() {
                    let var = circuit.outputs[out_idx];
                    use zk_sql::sql::ast::Value;
                    let lit = match v {
                        Value::Integer(n) => GoldilocksField::from(*n),
                        Value::UnsignedInteger(n) => GoldilocksField::new(*n),
                        Value::Boolean(b) => GoldilocksField::new(if *b { 1 } else { 0 }),
                        Value::Decimal { value, .. } => GoldilocksField::from(*value),
                        Value::String(s) => {
                            use zk_sql::data::poseidon::PoseidonHasher;
                            PoseidonHasher::hash_bytes(s.as_bytes())
                        }
                        Value::Null => GoldilocksField::ZERO,
                        Value::Column(_) => GoldilocksField::ZERO,
                    };
                    witness[var.index] = lit;
                    out_idx += 1;
                }
            }
            _ => {}
        }
    }

    // Propagate witness values using circuit hints
    // This computes all intermediate gadget variables
    circuit.constraints.propagate_witness(&mut witness);

    witness
}

fn recompute_public_inputs_from_outputs(
    circuit: &zk_sql::compiler::circuit::CompiledCircuit,
    base: &PublicInputs,
    witness: &[GoldilocksField],
) -> PublicInputs {
    use zk_sql::data::poseidon::PoseidonHasher;
    if circuit.outputs.is_empty() {
        return base.clone();
    }
    let outputs: Vec<GoldilocksField> = circuit.outputs.iter().map(|v| witness[v.index]).collect();
    let result_hash = PoseidonHasher::hash_many(&outputs);
    PublicInputs::new(
        base.table_root,
        result_hash,
        base.num_matches,
        base.query_hash,
    )
}

fn apply_public_inputs_to_witness(
    witness: &mut [GoldilocksField],
    circuit: &zk_sql::compiler::circuit::CompiledCircuit,
    pi: &PublicInputs,
) {
    witness[circuit.public_inputs.table_root.index] = pi.table_root;
    witness[circuit.public_inputs.query_hash.index] = pi.query_hash;
    witness[circuit.public_inputs.result_commitment.index] = pi.result;
    witness[circuit.public_inputs.num_matches.index] = GoldilocksField::new(pi.num_matches);
}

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

    // Add sample data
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
fn test_end_to_end_query_with_proof() {
    // Step 1: Create table and commitment
    let table = create_test_table();
    let commitment = TableCommitment::from_table(&table);
    let root = commitment.root();

    assert_eq!(table.num_rows(), 8);
    assert_ne!(root.0, 0);

    // Step 2: Parse SQL query
    let sql = "SELECT salary FROM employees WHERE age > 30";
    let query = SqlParser::parse(sql).expect("Failed to parse SQL");

    // Step 3: Execute query
    let executor = QueryExecutor::new(&table, &commitment);
    let (result, witness) = executor.execute(&query).expect("Failed to execute query");

    // Verify query results
    assert_eq!(result.total_count, 4); // ages: 35, 45, 38, 32
    assert!(witness.verify_proofs());

    // Step 4: Compile circuit
    let tree_depth = commitment.merkle_tree().depth();
    let compiler = CircuitCompiler::new(table.schema.clone(), table.num_rows(), tree_depth);
    let circuit = compiler.compile(&query).expect("Failed to compile circuit");

    // Verify circuit structure
    assert!(circuit.constraints.num_constraints() > 0);
    assert!(circuit.constraints.num_variables > 0);

    // Step 5: Generate witness from query execution (structured)
    let base_public_inputs = executor.get_public_inputs(&query, &result);
    let tree_depth = circuit
        .row_variables
        .get(0)
        .map(|rv| rv.merkle_path.len())
        .unwrap_or(0);
    let select_len = circuit
        .row_variables
        .get(0)
        .map(|rv| rv.selected_values.len())
        .unwrap_or(0);
    let row_data = build_row_witness_data(
        &table,
        &commitment,
        &witness,
        tree_depth,
        circuit.row_variables.len(),
        select_len,
    );
    let mut witness_values =
        generate_witness_for_circuit(&circuit, &base_public_inputs, &row_data, &query);
    let public_inputs =
        recompute_public_inputs_from_outputs(&circuit, &base_public_inputs, &witness_values);
    apply_public_inputs_to_witness(&mut witness_values, &circuit, &public_inputs);

    assert_eq!(witness_values.len(), circuit.constraints.num_variables);
    assert!(circuit.constraints.verify(&witness_values));

    // Step 6: Generate proof
    let prover = Prover::new();
    let proof_result = prover
        .prove(&circuit, &witness_values, &public_inputs)
        .expect("Failed to generate proof");

    // Verify proof structure
    assert!(!proof_result.proof.witness_commitment.is_empty());
    assert!(!proof_result.proof.quotient_commitment.is_empty());
    assert!(!proof_result
        .proof
        .fri_proof
        .commit_phase_merkle_roots
        .is_empty());
    assert_eq!(
        proof_result.proof.public_inputs.len(),
        public_inputs.to_field_elements().len()
    );

    // Step 7: Generate verification key
    let circuit_digest = circuit_digest(&circuit.constraints);
    let vk = generate_verification_key(
        circuit_digest,
        circuit.constraints.num_public_inputs,
        circuit.constraints.num_constraints(),
    );

    // Step 8: Verify proof
    let verifier = Verifier::new(vk);
    let verification_result = verifier.verify(&proof_result.proof);

    assert!(
        verification_result.is_valid,
        "Proof verification failed: {:?}",
        verification_result.error
    );
    assert_eq!(
        verification_result.public_inputs.len(),
        proof_result.proof.public_inputs.len()
    );
}

#[test]
fn test_merkle_proof_verification() {
    let table = create_test_table();
    let commitment = TableCommitment::from_table(&table);

    // Test proof for each row
    for i in 0..table.num_rows() {
        let proof = commitment
            .prove_row(i)
            .expect(&format!("Failed to generate proof for row {}", i));

        // Verify proof
        assert!(
            commitment.verify_proof(&proof),
            "Merkle proof verification failed for row {}",
            i
        );

        // Verify proof contains correct row data
        let _row = table.get_row(i).unwrap();
        let row_hashes = table.row_hashes();
        assert_eq!(proof.leaf, row_hashes[i]);
    }
}

#[test]
fn test_circuit_constraint_satisfaction() {
    let table = create_test_table();
    let commitment = TableCommitment::from_table(&table);

    // Test different WHERE clauses
    let queries = vec![
        ("SELECT * FROM employees WHERE age = 30", 1),
        ("SELECT * FROM employees WHERE age > 30", 4),
        ("SELECT * FROM employees WHERE age < 30", 3),
        ("SELECT * FROM employees WHERE salary >= 60000", 5),
        (
            "SELECT * FROM employees WHERE age > 25 AND salary < 70000",
            3,
        ),
    ];

    for (sql, expected_count) in queries {
        let query = SqlParser::parse(sql).expect(&format!("Failed to parse: {}", sql));
        let executor = QueryExecutor::new(&table, &commitment);
        let (result, witness) = executor
            .execute(&query)
            .expect(&format!("Failed to execute: {}", sql));

        assert_eq!(
            result.total_count, expected_count,
            "Query '{}' returned wrong count",
            sql
        );
        assert!(
            witness.verify_proofs(),
            "Witness verification failed for: {}",
            sql
        );

        // Compile and verify constraints
        let tree_depth = commitment.merkle_tree().depth();
        let compiler = CircuitCompiler::new(table.schema.clone(), table.num_rows(), tree_depth);
        let circuit = compiler
            .compile(&query)
            .expect(&format!("Failed to compile: {}", sql));

        let select_len = circuit
            .row_variables
            .get(0)
            .map(|rv| rv.selected_values.len())
            .unwrap_or(0);
        let row_data = build_row_witness_data(
            &table,
            &commitment,
            &witness,
            tree_depth,
            circuit.row_variables.len(),
            select_len,
        );
        let base_public_inputs = executor.get_public_inputs(&query, &result);
        let mut witness_values =
            generate_witness_for_circuit(&circuit, &base_public_inputs, &row_data, &query);
        let pub_inputs =
            recompute_public_inputs_from_outputs(&circuit, &base_public_inputs, &witness_values);
        apply_public_inputs_to_witness(&mut witness_values, &circuit, &pub_inputs);

        assert!(
            circuit.constraints.verify(&witness_values),
            "Constraints not satisfied for: {}",
            sql
        );
    }
}

#[test]
fn test_aggregation_queries() {
    let table = create_test_table();
    let commitment = TableCommitment::from_table(&table);

    // Test COUNT
    let query = SqlParser::parse("SELECT COUNT(*) FROM employees WHERE department = 1").unwrap();
    let executor = QueryExecutor::new(&table, &commitment);
    let (result, witness) = executor.execute(&query).unwrap();

    assert_eq!(result.total_count, 4); // 4 employees in department 1
    assert!(result.aggregations.is_some());
    assert!(witness.verify_proofs());

    // Test SUM
    let query = SqlParser::parse("SELECT SUM(salary) FROM employees WHERE age > 30").unwrap();
    let executor = QueryExecutor::new(&table, &commitment);
    let (result, witness) = executor.execute(&query).unwrap();

    assert!(result.aggregations.is_some());
    assert!(witness.verify_proofs());

    // Verify sum is correct: 70000 + 90000 + 75000 + 65000 = 300000
    if let Some(aggs) = &result.aggregations {
        assert_eq!(aggs[0].0, 300000);
    }
}

#[test]
fn test_invalid_witness_rejection() {
    let table = create_test_table();
    let commitment = TableCommitment::from_table(&table);

    let query = SqlParser::parse("SELECT * FROM employees WHERE age > 30").unwrap();
    let tree_depth = commitment.merkle_tree().depth();
    let compiler = CircuitCompiler::new(table.schema.clone(), table.num_rows(), tree_depth);
    let circuit = compiler.compile(&query).unwrap();

    // Create invalid witness (wrong length)
    let invalid_witness = vec![GoldilocksField::new(1); 10];

    // Should fail constraint verification
    assert!(!circuit.constraints.verify(&invalid_witness));

    // Try to generate proof with invalid witness
    let prover = Prover::new();
    let executor = QueryExecutor::new(&table, &commitment);
    let (result, _) = executor.execute(&query).unwrap();
    let public_inputs = executor.get_public_inputs(&query, &result);

    let proof_result = prover.prove(&circuit, &invalid_witness, &public_inputs);
    assert!(proof_result.is_err());
}

#[test]
fn test_merkle_root_consistency() {
    let table = create_test_table();
    let commitment1 = TableCommitment::from_table(&table);
    let root1 = commitment1.root();

    // Create same table again
    let table2 = create_test_table();
    let commitment2 = TableCommitment::from_table(&table2);
    let root2 = commitment2.root();

    // Roots should be identical
    assert_eq!(root1, root2);

    // Modify table
    let mut table3 = create_test_table();
    table3
        .add_row(vec![
            GoldilocksField::new(9),
            GoldilocksField::new(50),
            GoldilocksField::new(100000),
            GoldilocksField::new(3),
        ])
        .unwrap();

    let commitment3 = TableCommitment::from_table(&table3);
    let root3 = commitment3.root();

    // Root should be different
    assert_ne!(root1, root3);
}

#[test]
fn test_proof_serialization_roundtrip() {
    let table = create_test_table();
    let commitment = TableCommitment::from_table(&table);

    let query = SqlParser::parse("SELECT * FROM employees WHERE age > 30").unwrap();
    let executor = QueryExecutor::new(&table, &commitment);
    let (result, witness) = executor.execute(&query).unwrap();

    let tree_depth = commitment.merkle_tree().depth();
    let compiler = CircuitCompiler::new(table.schema.clone(), table.num_rows(), tree_depth);
    let circuit = compiler.compile(&query).unwrap();

    let prover = Prover::new();
    let base_public_inputs = executor.get_public_inputs(&query, &result);
    let select_len = circuit
        .row_variables
        .get(0)
        .map(|rv| rv.selected_values.len())
        .unwrap_or(0);
    let row_data = build_row_witness_data(
        &table,
        &commitment,
        &witness,
        tree_depth,
        circuit.row_variables.len(),
        select_len,
    );
    let mut witness_values =
        generate_witness_for_circuit(&circuit, &base_public_inputs, &row_data, &query);
    let public_inputs =
        recompute_public_inputs_from_outputs(&circuit, &base_public_inputs, &witness_values);
    apply_public_inputs_to_witness(&mut witness_values, &circuit, &public_inputs);

    let proof_result = prover
        .prove(&circuit, &witness_values, &public_inputs)
        .unwrap();

    // Serialize proof
    let serialized = serde_json::to_string(&proof_result.proof).expect("Failed to serialize proof");

    // Deserialize proof
    let deserialized: zk_sql::prover::proof::ZkProof =
        serde_json::from_str(&serialized).expect("Failed to deserialize proof");

    // Verify deserialized proof
    let circuit_digest = circuit_digest(&circuit.constraints);
    let vk = generate_verification_key(
        circuit_digest,
        circuit.constraints.num_public_inputs,
        circuit.constraints.num_constraints(),
    );
    let verifier = Verifier::new(vk);
    let verification_result = verifier.verify(&deserialized);

    assert!(verification_result.is_valid);
}
