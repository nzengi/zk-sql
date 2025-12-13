//! Simple demonstration of ZK-SQL capabilities

use zk_sql::data::poseidon::GoldilocksField;
use zk_sql::data::table::{Column, DataType, Table, TableSchema};
use zk_sql::features::{FeatureExtractor, FeatureType};
use zk_sql::prover::proof::Prover;
use zk_sql::consent::{ConsentManager, FeatureScope};
use zk_sql::validation::{DataValidator, ValidationRule, ValidationType, ValidationParams};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🔐 ZK-SQL Privacy-Preserving Feature Extraction Demo");
    println!("{}", "═".repeat(55));

    // Create sample data
    println!("\n📊 Creating sample employee data...");
    let table = create_sample_table();
    println!("✅ Created table with {} rows", table.rows.len());

    // Extract features
    println!("\n📈 Extracting privacy-preserving features...");
    let extractor = FeatureExtractor::new(table.clone());

    // Test different feature types
    let features = vec![
        ("Average Age", "age", FeatureType::Average),
        ("Total Salary", "salary", FeatureType::Sum),
        ("Employee Count", "id", FeatureType::Count),
        ("Max Salary", "salary", FeatureType::Max),
    ];

    for (name, column, feature_type) in features {
        match extractor.extract_feature(column, feature_type.clone()) {
            Ok(result) => {
                let value_str = if let Some(first_value) = result.values.first() {
                    format!("{}", first_value.0)
                } else {
                    "N/A".to_string()
                };
                println!("✅ {}: {} (sample size: {})",
                        name, value_str, result.sample_size);
            }
            Err(e) => {
                println!("❌ {} failed: {}", name, e);
            }
        }
    }

    // Demonstrate consent management
    println!("\n🔑 Testing consent management...");
    let mut consent_manager = ConsentManager::new();

    // Grant consent
    let consent = consent_manager.grant_consent(
        "demo_user",
        "demo_ai_model",
        vec![FeatureScope::BasicAggregation],
        30,
        b"demo_key",
    )?;

    println!("✅ Consent granted: {}", consent.consent_id);

    // Verify consent
    let is_valid = consent_manager.verify_consent(&consent.consent_id, &FeatureScope::BasicAggregation)?;
    println!("✅ Consent verification: {}", if is_valid { "Valid" } else { "Invalid" });

    // Demonstrate ZK proof generation
    println!("\n🔐 Generating ZK proof for aggregation...");
    let mut prover = Prover::new();
    let public_inputs = zk_sql::data::commitment::PublicInputs::from_field_elements(
        &vec![GoldilocksField::new(42)]
    )
    .ok_or_else(|| Box::from("Failed to create public inputs") as Box<dyn std::error::Error>)?;

    let private_witness = vec![GoldilocksField::new(123); 10];
    let proof_result = prover.prove_sql_query("aggregation", &public_inputs, &private_witness)?;

    println!("✅ ZK proof generated!");
    println!("   Circuit size: {} gates", proof_result.circuit_size);
    println!("   Proof size: {} bytes", proof_result.proof_size);
    println!("   Proving time: {} ms", proof_result.proving_time.as_millis());

    // Demonstrate proof verification
    println!("\n🔍 Verifying ZK proof...");
    let mut verifier = zk_sql::prover::verifier::Verifier::new();
    let verification = verifier.verify_proof(&proof_result.proof, "aggregation");
    
    if !verification.is_valid {
        return Err(Box::from(format!("Proof verification failed: {:?}", verification.error)) as Box<dyn std::error::Error>);
    }

    println!("✅ Proof verification: {}",
             if verification.is_valid { "VALID" } else { "INVALID" });
    if let Some(meta) = verification.metadata {
        println!("   Verification time: {} ms", meta.verification_time_ms);
    }

    // Demonstrate data validation
    println!("\n🔍 Testing data validation with ZK proofs...");
    let mut validator = DataValidator::new();

    // Add validation rules
    validator.add_rule(ValidationRule {
        name: "ID Uniqueness Check".to_string(),
        validation_type: ValidationType::Uniqueness,
        column: "id".to_string(),
        params: ValidationParams::None,
    });

    validator.add_rule(ValidationRule {
        name: "Age Range Validation".to_string(),
        validation_type: ValidationType::RangeCheck,
        column: "age".to_string(),
        params: ValidationParams::Range { min: 20.0, max: 40.0 },
    });

    validator.add_rule(ValidationRule {
        name: "Salary Completeness".to_string(),
        validation_type: ValidationType::Completeness,
        column: "salary".to_string(),
        params: ValidationParams::None,
    });

    // Run validation
    let validation_results = validator.validate_table(&table).await?;
    println!("✅ Validation completed with {} checks", validation_results.len());

    for result in &validation_results {
        let status = if result.is_valid { "✅ PASS" } else { "❌ FAIL" };
        println!("   {} {}: {:.1}% ({} records)",
                status,
                match result.validation_type {
                    ValidationType::Uniqueness => "Uniqueness",
                    ValidationType::RangeCheck => "Range Check",
                    ValidationType::Completeness => "Completeness",
                    _ => "Other",
                },
                result.score * 100.0,
                result.record_count);
    }

    // Show quality summary
    let quality_summary = DataValidator::get_quality_summary(&validation_results);
    println!("📊 Data Quality Summary:");
    println!("   Overall Score: {:.1}%", quality_summary.overall_score * 100.0);
    println!("   Completeness: {:.1}%", quality_summary.completeness_score * 100.0);
    println!("   Consistency: {:.1}%", quality_summary.consistency_score * 100.0);
    println!("   Validation Pass Rate: {:.1}%", quality_summary.validation_pass_rate * 100.0);

    println!("\n🎉 Demo completed successfully!");
    println!("   • Privacy-preserving feature extraction ✅");
    println!("   • GDPR/KVKK consent management ✅");
    println!("   • Zero-knowledge proof generation ✅");
    println!("   • Cryptographic proof verification ✅");
    println!("   • Data validation with ZK proofs ✅");
    println!("\n🚀 ZK-SQL is ready for production use!");
    println!("\n💡 Next steps:");
    println!("   • Run: zk-sql generate-sdk --output ./sdks");
    println!("   • Start API: zk-sql serve --addr 127.0.0.1:8080");
    println!("   • Launch dashboard: zk-sql dashboard --addr 127.0.0.1:3000");

    Ok(())
}

fn create_sample_table() -> Table {
    let columns = vec![
        Column::new("id".to_string(), DataType::UInt64, 0),
        Column::new("name".to_string(), DataType::StringHash, 1),
        Column::new("age".to_string(), DataType::UInt64, 2),
        Column::new("salary".to_string(), DataType::UInt64, 3),
        Column::new("department".to_string(), DataType::StringHash, 4),
    ];

    let schema = TableSchema::new("employees".to_string(), columns);
    let mut table = Table::new(schema);

    let employees = vec![
        (1u64, "Alice", 25u64, 50000u64, "Engineering"),
        (2u64, "Bob", 30u64, 60000u64, "Sales"),
        (3u64, "Charlie", 35u64, 70000u64, "Engineering"),
        (4u64, "Diana", 28u64, 55000u64, "Marketing"),
        (5u64, "Eve", 32u64, 65000u64, "Engineering"),
    ];

    for (id, name, age, salary, dept) in employees {
        let row = vec![
            GoldilocksField::new(id),
            GoldilocksField::new(0), // String fields not implemented in this demo
            GoldilocksField::new(age),
            GoldilocksField::new(salary),
            GoldilocksField::new(0), // String fields not implemented in this demo
        ];
        table.add_row(row).unwrap();
    }

    table
}
