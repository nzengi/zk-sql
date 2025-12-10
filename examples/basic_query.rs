//! Basic Query Example
//!
//! This example demonstrates how to:
//! - Create a table with data
//! - Create a cryptographic commitment
//! - Verify data integrity

use zk_sql::data::commitment::TableCommitment;
use zk_sql::data::poseidon::GoldilocksField;
use zk_sql::data::table::{Column, DataType, Table, TableSchema};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== ZK-SQL Basic Query Example ===\n");

    // Step 1: Create a table schema
    println!("Step 1: Creating table schema...");
    let schema = TableSchema::new(
        "employees",
        vec![
            Column::new("id", DataType::UInt64, 0),
            Column::new("name", DataType::UInt64, 1), // Using hash for name
            Column::new("age", DataType::UInt64, 2),
            Column::new("salary", DataType::UInt64, 3),
            Column::new("department", DataType::UInt64, 4),
        ],
    );
    println!("  Schema created: {} columns", schema.num_columns());

    // Step 2: Create table and add data
    println!("\nStep 2: Creating table with sample data...");
    let mut table = Table::new(schema);

    // Add sample employee rows
    let employees = vec![
        vec![1u64, 101, 28, 75000, 1], // Alice, Engineering
        vec![2, 102, 35, 95000, 1],    // Bob, Engineering
        vec![3, 103, 42, 120000, 2],   // Charlie, Management
        vec![4, 104, 25, 65000, 3],    // Diana, Marketing
        vec![5, 105, 31, 85000, 1],    // Eve, Engineering
    ];

    for emp in &employees {
        let values: Vec<GoldilocksField> = emp.iter().map(|&v| GoldilocksField::new(v)).collect();
        table.add_row(values)?;
    }

    println!("  Created table with {} rows", table.num_rows());

    // Step 3: Create cryptographic commitment
    println!("\nStep 3: Creating Merkle tree commitment...");
    let commitment = TableCommitment::from_table(&table);
    println!("  Root hash: {}", commitment.root_hex());
    println!("  Number of rows committed: {}", commitment.num_rows());

    // Step 4: Verify data integrity
    println!("\nStep 4: Verifying data integrity...");
    let new_commitment = TableCommitment::from_table(&table);
    if commitment.root().0 == new_commitment.root().0 {
        println!("  ✓ Data integrity verified - root hash unchanged");
    } else {
        println!("  ✗ Data integrity check failed");
    }

    // Step 5: Demonstrate Merkle proof
    println!("\nStep 5: Generating Merkle proof for row 2...");
    if let Some(proof) = commitment.prove_row(2) {
        println!("  Proof generated with {} path elements", proof.path.len());
        let is_valid = commitment.verify_proof(&proof);
        if is_valid {
            println!("  ✓ Merkle proof verified successfully");
        }
    }

    // Architecture overview
    println!("\n=== ZK-SQL Architecture Overview ===");
    println!("\nIn production, the full workflow is:");
    println!("  1. Create table with data");
    println!("  2. Generate Merkle tree commitment (root hash)");
    println!("  3. Parse SQL query into AST");
    println!("  4. Compile query to ZK circuit");
    println!("  5. Generate ZK proof of correct execution");
    println!("  6. Send proof to verifier (without revealing data)");
    println!("  7. Verifier confirms result correctness");

    println!("\n=== Example completed successfully ===");

    Ok(())
}
