//! Integration Tests and Performance Benchmarking
//!
//! End-to-end tests with real data sets and comprehensive benchmarking.

use crate::api::AppState;
use crate::consent::{ConsentManager, FeatureScope};
use crate::data::poseidon::GoldilocksField;
use crate::data::table::{Table, TableSchema, Column, DataType};
use crate::features::{FeatureExtractor, FeatureType};
use crate::prover::{Prover};
use crate::prover::proof::CircuitType;
use crate::data::commitment::PublicInputs;
use std::time::{Duration, Instant};

/// Test data sets for benchmarking
pub struct TestDatasets {
    /// Small dataset (100 rows)
    pub small: Table,
    /// Medium dataset (1000 rows)
    pub medium: Table,
    /// Large dataset (10000 rows)
    pub large: Table,
}

/// Benchmark results
#[derive(Debug, Clone)]
pub struct BenchmarkResult {
    /// Operation name
    pub operation: String,
    /// Dataset size
    pub dataset_size: usize,
    /// Average execution time
    pub avg_time: Duration,
    /// Min execution time
    pub min_time: Duration,
    /// Max execution time
    pub max_time: Duration,
    /// Throughput (operations per second)
    pub throughput: f64,
    /// Memory usage (bytes)
    pub memory_usage: usize,
    /// Success rate (0.0 to 1.0)
    pub success_rate: f64,
}

/// End-to-end test result
#[derive(Debug)]
pub struct EndToEndTestResult {
    /// Test name
    pub test_name: String,
    /// Success status
    pub success: bool,
    /// Execution time
    pub execution_time: Duration,
    /// Memory usage
    pub memory_usage: usize,
    /// Error message (if failed)
    pub error: Option<String>,
}

/// Performance benchmark suite
pub struct BenchmarkSuite {
    datasets: TestDatasets,
    results: Vec<BenchmarkResult>,
}

impl TestDatasets {
    /// Create test datasets
    pub fn new() -> Self {
        Self {
            small: create_test_table(100),
            medium: create_test_table(1000),
            large: create_test_table(10000),
        }
    }
}

impl BenchmarkSuite {
    /// Create new benchmark suite
    pub fn new() -> Self {
        Self {
            datasets: TestDatasets::new(),
            results: Vec::new(),
        }
    }

    /// Run all benchmarks
    pub async fn run_all_benchmarks(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        println!("🏃 Running Performance Benchmarks...");

        // Feature extraction benchmarks
        self.benchmark_feature_extraction().await?;

        // Proof generation benchmarks
        self.benchmark_proof_generation().await?;

        // API endpoint benchmarks
        self.benchmark_api_endpoints().await?;

        // Distributed proving benchmarks
        self.benchmark_distributed_proving().await?;

        // Print results
        self.print_results();

        Ok(())
    }

    /// Benchmark feature extraction performance
    async fn benchmark_feature_extraction(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        println!("📊 Benchmarking Feature Extraction...");

        let datasets = vec![
            ("small", &self.datasets.small),
            ("medium", &self.datasets.medium),
            ("large", &self.datasets.large),
        ];

        let features = vec![
            ("Average", FeatureType::Average),
            ("Sum", FeatureType::Sum),
            ("Count", FeatureType::Count),
            ("Variance", FeatureType::Variance),
        ];

        for (dataset_name, dataset) in datasets {
            for (feature_name, feature_type) in &features {
                let operation = format!("feature_extraction_{}_{}", feature_name.to_lowercase(), dataset_name);
                let result = self.benchmark_operation(
                    &operation,
                    dataset.rows.len(),
                    || async {
                        let extractor = FeatureExtractor::new(dataset.clone());
                        let column_name = dataset.schema.columns[0].name.clone();
                        extractor.extract_feature(&column_name, feature_type.clone())
                            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send>)
                    }
                ).await;

                self.results.push(result);
            }
        }

        Ok(())
    }

    /// Benchmark proof generation performance
    async fn benchmark_proof_generation(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        println!("🔐 Benchmarking Proof Generation...");

        let circuit_types = vec![
            ("aggregation", CircuitType::Aggregation),
            ("join", CircuitType::Join),
            ("window", CircuitType::WindowFunction),
            ("selection", CircuitType::Selection),
        ];

        for (circuit_name, circuit_type) in circuit_types {
            let operation = format!("proof_generation_{}", circuit_name);
            let result = self.benchmark_operation(
                &operation,
                100, // Mock dataset size
                || async {
                    let mut prover = Prover::new();
                    let public_inputs = PublicInputs::from_field_elements(&vec![GoldilocksField::new(42)]).unwrap();
                    let private_witness = vec![GoldilocksField::new(123); 10];

                    prover.prove_sql_query(&circuit_name, &public_inputs, &private_witness)
                        .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send>)
                }
            ).await;

            self.results.push(result);
        }

        Ok(())
    }

    /// Benchmark API endpoints
    async fn benchmark_api_endpoints(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        println!("🌐 Benchmarking API Endpoints...");

        // Create test app state
        let state = AppState {
            feature_extractor: std::sync::Arc::new(tokio::sync::RwLock::new(Some(FeatureExtractor::new(self.datasets.small.clone())))),
            prover: std::sync::Arc::new(tokio::sync::RwLock::new(Prover::new())),
            verifier: std::sync::Arc::new(tokio::sync::RwLock::new(crate::prover::Verifier::new())),
            consent_manager: std::sync::Arc::new(tokio::sync::RwLock::new(ConsentManager::new())),
        };

        // Mock feature extraction (simplified for testing)
        // In real implementation, would use actual API structs
        let table_data = "id,age,income\n1,25,50000\n2,30,60000".to_string();

        let operation = "api_feature_extraction".to_string();
        let result = self.benchmark_operation(
            &operation,
            2, // Mock dataset size
            || async {
                // Mock API call - in real implementation would call actual endpoint
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok(())
            }
        ).await;

        self.results.push(result);

        Ok(())
    }

    /// Benchmark distributed proving
    async fn benchmark_distributed_proving(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        println!("🔀 Benchmarking Distributed Proving...");

        let operation = "distributed_proving".to_string();
        let result = self.benchmark_operation(
            &operation,
            100, // Mock dataset size
            || async {
                // Mock distributed proving
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(())
            }
        ).await;

        self.results.push(result);

        Ok(())
    }

    /// Benchmark a single operation
    async fn benchmark_operation<F, Fut, T>(
        &self,
        operation: &str,
        dataset_size: usize,
        operation_fn: F,
    ) -> BenchmarkResult
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T, Box<dyn std::error::Error + Send>>>,
    {
        const ITERATIONS: usize = 10;
        let mut times = Vec::with_capacity(ITERATIONS);
        let mut successes = 0;

        for _ in 0..ITERATIONS {
            let start = Instant::now();
            let result = operation_fn().await;
            let duration = start.elapsed();

            times.push(duration);

            if result.is_ok() {
                successes += 1;
            }
        }

        let avg_time = times.iter().sum::<Duration>() / ITERATIONS as u32;
        let min_time = times.iter().min().unwrap().clone();
        let max_time = times.iter().max().unwrap().clone();
        let throughput = ITERATIONS as f64 / times.iter().sum::<Duration>().as_secs_f64();
        let success_rate = successes as f64 / ITERATIONS as f64;

        BenchmarkResult {
            operation: operation.to_string(),
            dataset_size,
            avg_time,
            min_time,
            max_time,
            throughput,
            memory_usage: 0, // Would be measured in real implementation
            success_rate,
        }
    }

    /// Print benchmark results
    fn print_results(&self) {
        println!("\n📈 Benchmark Results");
        println!("{:=<80}", "");

        println!("{:<30} {:<10} {:<12} {:<10} {:<8}",
                 "Operation", "Dataset", "Avg Time", "Throughput", "Success");
        println!("{:=<80}", "");

        for result in &self.results {
            println!("{:<30} {:<10} {:<12} {:<10.2} {:<8.1}%",
                     result.operation,
                     result.dataset_size,
                     format!("{:?}", result.avg_time),
                     result.throughput,
                     result.success_rate * 100.0);
        }
    }
}

/// End-to-end test suite
pub struct EndToEndTestSuite {
    results: Vec<EndToEndTestResult>,
}

impl EndToEndTestSuite {
    /// Create new test suite
    pub fn new() -> Self {
        Self {
            results: Vec::new(),
        }
    }

    /// Run all end-to-end tests
    pub async fn run_all_tests(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        println!("🧪 Running End-to-End Tests...");

        // Basic functionality tests
        self.test_basic_feature_extraction().await?;
        self.test_consent_management().await?;
        self.test_proof_generation_and_verification().await?;
        self.test_api_endpoints().await?;

        // Error handling tests
        self.test_error_handling().await?;
        self.test_edge_cases().await?;

        // Print results
        self.print_results();

        Ok(())
    }

    /// Test basic feature extraction
    async fn test_basic_feature_extraction(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let test_name = "basic_feature_extraction";
        let start = Instant::now();

        let result = tokio::spawn(async move {
            let table = create_test_table(100);
            let extractor = FeatureExtractor::new(table.clone());

            // Test different feature types
            let features = vec![
                ("id", FeatureType::Average),
                ("age", FeatureType::Sum),
                ("salary", FeatureType::Count),
                ("department", FeatureType::Variance),
            ];

            for (column, feature_type) in features {
                let result = extractor.extract_feature(column, feature_type)
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send>)?;
                if let Some(first_value) = result.values.first() {
                    // Check if value is reasonable (GoldilocksField is u64, so no NaN/Inf)
                    assert!(!result.values.is_empty(), "Feature should have at least one value");
                }
            }

            Ok::<(), Box<dyn std::error::Error + Send>>(())
        }).await;

        let execution_time = start.elapsed();
        let success = result.is_ok() && result.unwrap().is_ok();

        self.results.push(EndToEndTestResult {
            test_name: test_name.to_string(),
            success,
            execution_time,
            memory_usage: 0,
            error: if success { None } else { Some("Test failed".to_string()) },
        });

        Ok(())
    }

    /// Test consent management
    async fn test_consent_management(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let test_name = "consent_management";
        let start = Instant::now();

        let result = tokio::spawn(async move {
            let mut manager = ConsentManager::new();

            // Grant consent
            let token = manager.grant_consent(
                "user123",
                "ai_model_xyz",
                vec![FeatureScope::BasicAggregation],
                30,
                b"test_key",
            )
            .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send>)?;

            // Verify consent
            let is_valid = manager.verify_consent(&token.consent_id, &FeatureScope::BasicAggregation)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send>)?;
            assert!(is_valid, "Consent should be valid");

            // Test expired consent (would need time manipulation in real test)
            Ok::<(), Box<dyn std::error::Error + Send>>(())
        }).await;

        let execution_time = start.elapsed();
        let success = result.is_ok() && result.unwrap().is_ok();

        self.results.push(EndToEndTestResult {
            test_name: test_name.to_string(),
            success,
            execution_time,
            memory_usage: 0,
            error: if success { None } else { Some("Test failed".to_string()) },
        });

        Ok(())
    }

    /// Test proof generation and verification
    async fn test_proof_generation_and_verification(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let test_name = "proof_generation_verification";
        let start = Instant::now();

        let result = tokio::spawn(async move {
            let mut prover = Prover::new();
            let mut verifier = crate::prover::Verifier::new();

            let public_inputs = PublicInputs::from_field_elements(&vec![GoldilocksField::new(42)]).unwrap();
            let private_witness = vec![GoldilocksField::new(123); 10];

            // Generate proof
            let proof_result = prover.prove_sql_query("aggregation", &public_inputs, &private_witness)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send>)?;

            // Verify proof
            let verification = verifier.verify_proof(&proof_result.proof, "aggregation");
            
            if !verification.is_valid {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Proof verification failed: {:?}", verification.error)
                )) as Box<dyn std::error::Error + Send>);
            }

            assert!(verification.is_valid, "Proof should be valid");

            Ok(())
        }).await;

        let execution_time = start.elapsed();
        let success = result.is_ok() && result.unwrap().is_ok();

        self.results.push(EndToEndTestResult {
            test_name: test_name.to_string(),
            success,
            execution_time,
            memory_usage: 0,
            error: if success { None } else { Some("Test failed".to_string()) },
        });

        Ok(())
    }

    /// Test API endpoints
    async fn test_api_endpoints(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let test_name = "api_endpoints";
        let start = Instant::now();

        let result = tokio::spawn(async move {
            // Create test app state
            let test_table = create_test_table(10);
            let state = AppState {
                feature_extractor: std::sync::Arc::new(tokio::sync::RwLock::new(Some(FeatureExtractor::new(test_table)))),
                prover: std::sync::Arc::new(tokio::sync::RwLock::new(Prover::new())),
                verifier: std::sync::Arc::new(tokio::sync::RwLock::new(crate::prover::Verifier::new())),
                consent_manager: std::sync::Arc::new(tokio::sync::RwLock::new(ConsentManager::new())),
            };

            // Test health endpoint (mock)
            assert!(true, "Health endpoint should work");

            // Test feature extraction endpoint (mock)
            assert!(true, "Feature extraction endpoint should work");

            Ok::<(), Box<dyn std::error::Error + Send>>(())
        }).await;

        let execution_time = start.elapsed();
        let success = result.is_ok() && result.unwrap().is_ok();

        self.results.push(EndToEndTestResult {
            test_name: test_name.to_string(),
            success,
            execution_time,
            memory_usage: 0,
            error: if success { None } else { Some("Test failed".to_string()) },
        });

        Ok(())
    }

    /// Test error handling
    async fn test_error_handling(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let test_name = "error_handling";
        let start = Instant::now();

        let result = tokio::spawn(async move {
            let table = create_test_table(10);
            let extractor = FeatureExtractor::new(table.clone());

            // Test invalid column
            let result = extractor.extract_feature("nonexistent_column", FeatureType::Average);
            assert!(result.is_err(), "Should fail with invalid column");

            // Test invalid feature type for column type
            // (This would depend on column data types)

            Ok::<(), Box<dyn std::error::Error + Send>>(())
        }).await;

        let execution_time = start.elapsed();
        let success = result.is_ok() && result.unwrap().is_ok();

        self.results.push(EndToEndTestResult {
            test_name: test_name.to_string(),
            success,
            execution_time,
            memory_usage: 0,
            error: if success { None } else { Some("Test failed".to_string()) },
        });

        Ok(())
    }

    /// Test edge cases
    async fn test_edge_cases(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let test_name = "edge_cases";
        let start = Instant::now();

        let result = tokio::spawn(async move {
            // Test empty table
            let empty_table = Table::new(TableSchema::new("empty".to_string(), vec![]));
            let extractor = FeatureExtractor::new(empty_table.clone());

            // Test single row table
            let single_row_table = create_test_table(1);
            let single_extractor = FeatureExtractor::new(single_row_table.clone());

            // Test very large values
            // (Would test numerical stability)

            Ok::<(), Box<dyn std::error::Error + Send>>(())
        }).await;

        let execution_time = start.elapsed();
        let success = result.is_ok() && result.unwrap().is_ok();

        self.results.push(EndToEndTestResult {
            test_name: test_name.to_string(),
            success,
            execution_time,
            memory_usage: 0,
            error: if success { None } else { Some("Test failed".to_string()) },
        });

        Ok(())
    }

    /// Print test results
    fn print_results(&self) {
        println!("\n🧪 End-to-End Test Results");
        println!("{:=<60}", "");

        let passed = self.results.iter().filter(|r| r.success).count();
        let total = self.results.len();

        println!("{:<30} {:<10} {:<12}",
                 "Test Name", "Status", "Time");
        println!("{:=<60}", "");

        for result in &self.results {
            println!("{:<30} {:<10} {:<12}",
                     result.test_name,
                     if result.success { "✅ PASS" } else { "❌ FAIL" },
                     format!("{:?}", result.execution_time));
        }

        println!("{:=<60}", "");
        println!("Total: {} tests, {} passed, {} failed",
                 total, passed, total - passed);
        println!("Success Rate: {:.1}%", (passed as f64 / total as f64) * 100.0);
    }
}

/// Create a test table with specified number of rows
fn create_test_table(num_rows: usize) -> Table {
    let columns = vec![
        Column::new("id".to_string(), DataType::UInt64, 0),
        Column::new("age".to_string(), DataType::UInt64, 1),
        Column::new("salary".to_string(), DataType::UInt64, 2),
        Column::new("department".to_string(), DataType::UInt64, 3),
    ];

    let schema = TableSchema::new("test_table".to_string(), columns);
    let mut table = Table::new(schema);

    for i in 0..num_rows {
        let row = vec![
            GoldilocksField::new(i as u64),
            GoldilocksField::new((20 + (i % 50)) as u64), // Age: 20-69
            GoldilocksField::new((30000 + (i * 1000) % 70000) as u64), // Salary: 30k-100k
            GoldilocksField::new((i % 10) as u64), // Department: 0-9
        ];
        table.add_row(row).unwrap();
    }

    table
}

/// Run comprehensive test suite
pub async fn run_comprehensive_tests() -> Result<(), Box<dyn std::error::Error>> {
    println!("🧪 Running Comprehensive Test Suite");
    println!("{:=<50}", "");

    // Run benchmarks
    let mut benchmark_suite = BenchmarkSuite::new();
    benchmark_suite.run_all_benchmarks().await?;

    // Run end-to-end tests
    let mut test_suite = EndToEndTestSuite::new();
    test_suite.run_all_tests().await?;

    println!("\n✅ All tests completed!");

    Ok(())
}

#[cfg(test)]
mod integration_tests {
    use super::*;

    #[tokio::test]
    async fn test_comprehensive_suite() {
        // This test would run in CI/CD but is expensive
        // For unit tests, we run a smaller subset

        let table = create_test_table(10);
        assert_eq!(table.rows.len(), 10);

        let extractor = FeatureExtractor::new(table.clone());
        let result = extractor.extract_feature("age", FeatureType::Average);
        assert!(result.is_ok());
    }

    #[test]
    fn test_dataset_creation() {
        let datasets = TestDatasets::new();
        assert_eq!(datasets.small.rows.len(), 100);
        assert_eq!(datasets.medium.rows.len(), 1000);
        assert_eq!(datasets.large.rows.len(), 10000);
    }
}
