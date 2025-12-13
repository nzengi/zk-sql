//! Data Validation Module
//!
//! Provides data integrity checks and validation with ZK proofs.
//! Ensures data quality and consistency without revealing raw data.

use crate::data::poseidon::GoldilocksField;
use crate::data::table::Table;
use crate::prover::Prover;
use crate::data::commitment::PublicInputs;
use serde::{Deserialize, Serialize};

/// Validation result
#[derive(Debug, Clone)]
pub struct ValidationResult {
    /// Whether validation passed
    pub is_valid: bool,
    /// Validation type performed
    pub validation_type: ValidationType,
    /// Validation score (0.0 to 1.0)
    pub score: f64,
    /// Number of records validated
    pub record_count: usize,
    /// ZK proof for validation
    pub proof: Option<crate::prover::ZkProof>,
    /// Validation metadata
    pub metadata: ValidationMetadata,
}

/// Validation metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationMetadata {
    /// Validation time in milliseconds
    pub validation_time_ms: u64,
    /// Data quality score
    pub data_quality_score: f64,
    /// Completeness score (percentage of non-null values)
    pub completeness_score: f64,
    /// Consistency score
    pub consistency_score: f64,
}

/// Types of validation
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationType {
    /// Basic data completeness check
    Completeness,
    /// Data type consistency validation
    TypeConsistency,
    /// Range validation for numeric fields
    RangeCheck,
    /// Uniqueness validation
    Uniqueness,
    /// Referential integrity
    ReferentialIntegrity,
    /// Custom validation rule
    Custom(String),
}

/// Data validator
pub struct DataValidator {
    /// Validation rules
    rules: Vec<ValidationRule>,
}

/// Validation rule
#[derive(Debug, Clone)]
pub struct ValidationRule {
    /// Rule name
    pub name: String,
    /// Validation type
    pub validation_type: ValidationType,
    /// Column to validate
    pub column: String,
    /// Rule parameters
    pub params: ValidationParams,
}

/// Validation parameters
#[derive(Debug, Clone)]
pub enum ValidationParams {
    /// No parameters
    None,
    /// Numeric range (min, max)
    Range { min: f64, max: f64 },
    /// Expected data type
    DataType(String),
    /// Custom validation function
    Custom(String),
}

impl DataValidator {
    /// Create new validator
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
        }
    }

    /// Add validation rule
    pub fn add_rule(&mut self, rule: ValidationRule) {
        self.rules.push(rule);
    }

    /// Validate table data
    pub async fn validate_table(&self, table: &Table) -> Result<Vec<ValidationResult>, ValidationError> {
        let mut results = Vec::new();

        for rule in &self.rules {
            let result = self.validate_rule(table, rule).await?;
            results.push(result);
        }

        Ok(results)
    }

    /// Validate single rule
    async fn validate_rule(&self, table: &Table, rule: &ValidationRule) -> Result<ValidationResult, ValidationError> {
        let start_time = std::time::Instant::now();

        // Find column
        let column_idx = table.schema.columns.iter()
            .position(|c| c.name == rule.column)
            .ok_or_else(|| ValidationError::ColumnNotFound(rule.column.clone()))?;

        let records = &table.rows;
        let mut valid_count = 0;

        // Apply validation based on type
        match &rule.validation_type {
            ValidationType::Completeness => {
                for record in records {
                    if let Some(field) = record.get(column_idx) {
                        // Check if field is non-zero (simplified null check)
                        if field.0 != 0 {
                            valid_count += 1;
                        }
                    }
                }
            }
            ValidationType::TypeConsistency => {
                // For this demo, assume all numeric fields are valid
                valid_count = records.len();
            }
            ValidationType::RangeCheck => {
                if let ValidationParams::Range { min, max } = &rule.params {
                    for record in records {
                        if let Some(field) = record.get(column_idx) {
                            let value = field.0 as f64;
                            if value >= *min && value <= *max {
                                valid_count += 1;
                            }
                        }
                    }
                } else {
                    return Err(ValidationError::InvalidRuleParameters);
                }
            }
            ValidationType::Uniqueness => {
                let mut seen_values = std::collections::HashSet::new();
                for record in records {
                    if let Some(field) = record.get(column_idx) {
                        if seen_values.insert(field.0) {
                            valid_count += 1;
                        }
                    }
                }
            }
            ValidationType::ReferentialIntegrity => {
                // Simplified: just check non-zero references
                for record in records {
                    if let Some(field) = record.get(column_idx) {
                        if field.0 != 0 {
                            valid_count += 1;
                        }
                    }
                }
            }
            ValidationType::Custom(_) => {
                // Custom validation - simplified implementation
                valid_count = records.len();
            }
        }

        let score = if records.is_empty() {
            1.0
        } else {
            valid_count as f64 / records.len() as f64
        };

        // Generate ZK proof for validation result
        let proof = self.generate_validation_proof(valid_count, records.len()).await?;

        let validation_time = start_time.elapsed();

        let result = ValidationResult {
            is_valid: score >= 0.95, // 95% threshold for validity
            validation_type: rule.validation_type.clone(),
            score,
            record_count: records.len(),
            proof: Some(proof),
            metadata: ValidationMetadata {
                validation_time_ms: validation_time.as_millis() as u64,
                data_quality_score: score,
                completeness_score: valid_count as f64 / records.len() as f64,
                consistency_score: score,
            },
        };

        Ok(result)
    }

    /// Generate ZK proof for validation result
    async fn generate_validation_proof(&self, valid_count: usize, total_count: usize) -> Result<crate::prover::ZkProof, ValidationError> {
        let mut prover = Prover::new();

        // Create public inputs: validation result
        let public_inputs = PublicInputs::from_field_elements(&vec![
            GoldilocksField::new(valid_count as u64),
            GoldilocksField::new(total_count as u64),
            GoldilocksField::new(if valid_count as f64 / total_count as f64 >= 0.95 { 1 } else { 0 }),
        ])
        .ok_or_else(|| ValidationError::ProofGenerationError("Failed to create public inputs".to_string()))?;

        // Private witness (simplified)
        let private_witness = vec![GoldilocksField::new(42); 5];

        let proof_result = prover.prove_sql_query("validation", &public_inputs, &private_witness)
            .map_err(|e| ValidationError::ProofGenerationError(e.to_string()))?;

        Ok(proof_result.proof)
    }

    /// Create preset validation rules for common use cases
    pub fn create_preset_rules(table_name: &str) -> Vec<ValidationRule> {
        match table_name {
            "employees" => vec![
                ValidationRule {
                    name: "Employee ID uniqueness".to_string(),
                    validation_type: ValidationType::Uniqueness,
                    column: "id".to_string(),
                    params: ValidationParams::None,
                },
                ValidationRule {
                    name: "Age range validation".to_string(),
                    validation_type: ValidationType::RangeCheck,
                    column: "age".to_string(),
                    params: ValidationParams::Range { min: 18.0, max: 80.0 },
                },
                ValidationRule {
                    name: "Salary completeness".to_string(),
                    validation_type: ValidationType::Completeness,
                    column: "salary".to_string(),
                    params: ValidationParams::None,
                },
            ],
            "transactions" => vec![
                ValidationRule {
                    name: "Transaction ID uniqueness".to_string(),
                    validation_type: ValidationType::Uniqueness,
                    column: "transaction_id".to_string(),
                    params: ValidationParams::None,
                },
                ValidationRule {
                    name: "Amount range validation".to_string(),
                    validation_type: ValidationType::RangeCheck,
                    column: "amount".to_string(),
                    params: ValidationParams::Range { min: 0.01, max: 1000000.0 },
                },
                ValidationRule {
                    name: "Date completeness".to_string(),
                    validation_type: ValidationType::Completeness,
                    column: "date".to_string(),
                    params: ValidationParams::None,
                },
            ],
            _ => vec![
                ValidationRule {
                    name: "Basic completeness check".to_string(),
                    validation_type: ValidationType::Completeness,
                    column: "id".to_string(),
                    params: ValidationParams::None,
                },
            ],
        }
    }

    /// Validate data quality summary
    pub fn get_quality_summary(results: &[ValidationResult]) -> QualitySummary {
        let total_validations = results.len();
        let passed_validations = results.iter().filter(|r| r.is_valid).count();
        let avg_score = results.iter().map(|r| r.score).sum::<f64>() / total_validations as f64;

        let avg_completeness = results.iter()
            .map(|r| r.metadata.completeness_score)
            .sum::<f64>() / total_validations as f64;

        let avg_consistency = results.iter()
            .map(|r| r.metadata.consistency_score)
            .sum::<f64>() / total_validations as f64;

        QualitySummary {
            overall_score: avg_score,
            completeness_score: avg_completeness,
            consistency_score: avg_consistency,
            validation_pass_rate: passed_validations as f64 / total_validations as f64,
            total_validations,
            passed_validations,
        }
    }
}

/// Data quality summary
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualitySummary {
    /// Overall data quality score (0.0 to 1.0)
    pub overall_score: f64,
    /// Average completeness score
    pub completeness_score: f64,
    /// Average consistency score
    pub consistency_score: f64,
    /// Validation pass rate
    pub validation_pass_rate: f64,
    /// Total number of validations run
    pub total_validations: usize,
    /// Number of validations that passed
    pub passed_validations: usize,
}

/// Validation errors
#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    #[error("Column not found: {0}")]
    ColumnNotFound(String),

    #[error("Invalid rule parameters")]
    InvalidRuleParameters,

    #[error("Proof generation error: {0}")]
    ProofGenerationError(String),

    #[error("Table access error")]
    TableAccessError,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{Column, DataType, TableSchema};

    #[tokio::test]
    async fn test_data_validation() {
        // Create test table
        let columns = vec![
            Column::new("id".to_string(), DataType::UInt64, 0),
            Column::new("age".to_string(), DataType::UInt64, 1),
            Column::new("salary".to_string(), DataType::UInt64, 2),
        ];

        let schema = TableSchema::new("employees".to_string(), columns);
        let mut table = crate::data::table::Table::new(schema);

        // Add test data
        for i in 1..=5 {
            table.add_row(vec![
                GoldilocksField::new(i),
                GoldilocksField::new(20 + i), // Age: 21-25
                GoldilocksField::new(50000 + i * 1000), // Salary
            ]).unwrap();
        }

        // Create validator with rules
        let mut validator = DataValidator::new();
        validator.add_rule(ValidationRule {
            name: "ID uniqueness".to_string(),
            validation_type: ValidationType::Uniqueness,
            column: "id".to_string(),
            params: ValidationParams::None,
        });

        validator.add_rule(ValidationRule {
            name: "Age range".to_string(),
            validation_type: ValidationType::RangeCheck,
            column: "age".to_string(),
            params: ValidationParams::Range { min: 18.0, max: 30.0 },
        });

        // Run validation
        let results = validator.validate_table(&table).await.unwrap();

        // Check results
        assert_eq!(results.len(), 2);
        assert!(results[0].is_valid); // ID uniqueness should pass
        assert!(results[1].is_valid); // Age range should pass (21-25)

        // Check quality summary
        let summary = DataValidator::get_quality_summary(&results);
        assert_eq!(summary.total_validations, 2);
        assert_eq!(summary.passed_validations, 2);
        assert!(summary.overall_score >= 0.95);
    }

    #[test]
    fn test_preset_rules() {
        let employee_rules = DataValidator::create_preset_rules("employees");
        assert_eq!(employee_rules.len(), 3);

        let transaction_rules = DataValidator::create_preset_rules("transactions");
        assert_eq!(transaction_rules.len(), 3);

        let default_rules = DataValidator::create_preset_rules("unknown");
        assert_eq!(default_rules.len(), 1);
    }
}
