//! WASM Bindings
//!
//! JavaScript/TypeScript bindings for the ZK-SQL engine.

use crate::wasm::types::*;
use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use crate::data::table::{Table, TableSchema, Column, DataType};
use crate::data::commitment::TableCommitment;
use crate::sql::parser::SqlParser;
use crate::sql::executor::QueryExecutor;
use std::collections::HashMap;

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

/// WASM-compatible ZK-SQL Engine
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct ZkSqlEngine {
    tables: HashMap<String, Table>,
    commitments: HashMap<String, TableCommitment>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl ZkSqlEngine {
    /// Create a new ZK-SQL engine
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(constructor))]
    pub fn new() -> Self {
        Self {
            tables: HashMap::new(),
            commitments: HashMap::new(),
        }
    }

    /// Create a table from JSON schema
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn create_table(&mut self, schema_json: &str) -> Result<String, String> {
        let wasm_schema: WasmTableSchema = serde_json::from_str(schema_json)
            .map_err(|e| format!("Invalid schema JSON: {}", e))?;

        let columns: Vec<Column> = wasm_schema.columns
            .iter()
            .map(|c| {
                let data_type = match c.data_type.as_str() {
                    "uint64" | "u64" => DataType::UInt64,
                    "int64" | "i64" => DataType::Int64,
                    "bool" | "boolean" => DataType::Boolean,
                    "string" => DataType::StringHash,
                    _ => DataType::UInt64,
                };
                Column::new(&c.name, data_type, c.index)
            })
            .collect();

        let schema = TableSchema::new(&wasm_schema.name, columns);
        let table = Table::new(schema);
        let commitment = TableCommitment::from_table(&table);

        let table_name = wasm_schema.name.clone();
        self.tables.insert(table_name.clone(), table);
        self.commitments.insert(table_name.clone(), commitment);

        Ok(table_name)
    }

    /// Insert a row into a table
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn insert_row(&mut self, table_name: &str, values_json: &str) -> Result<String, String> {
        let values: Vec<u64> = serde_json::from_str(values_json)
            .map_err(|e| format!("Invalid values JSON: {}", e))?;

        let table = self.tables.get_mut(table_name)
            .ok_or_else(|| format!("Table not found: {}", table_name))?;

        let field_values: Vec<GoldilocksField> = values.iter()
            .map(|&v| GoldilocksField::new(v))
            .collect();

        table.add_row(field_values)
            .map_err(|e| format!("Failed to add row: {}", e))?;

        // Update commitment
        let commitment = TableCommitment::from_table(table);
        self.commitments.insert(table_name.to_string(), commitment);

        Ok(format!("Row inserted into {}", table_name))
    }

    /// Execute a SQL query and return JSON result
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn execute_query(&self, sql: &str) -> Result<String, String> {
        let query = SqlParser::parse(sql)
            .map_err(|e| format!("Parse error: {}", e))?;

        let table = self.tables.get(&query.from)
            .ok_or_else(|| format!("Table not found: {}", query.from))?;
        let commitment = self.commitments.get(&query.from)
            .ok_or_else(|| format!("Commitment not found: {}", query.from))?;

        let executor = QueryExecutor::new(table, commitment);
        let (result, _witness) = executor.execute(&query)
            .map_err(|e| format!("Execution error: {}", e))?;

        let wasm_result = WasmQueryResult {
            rows: result.rows.iter().map(|(idx, values)| {
                WasmRow {
                    id: *idx as u64,
                    values: values.iter().map(|v| WasmFieldElement::from(*v)).collect(),
                    hash: WasmFieldElement::from_u64(0), // Simplified
                }
            }).collect(),
            total_count: result.total_count,
            aggregations: result.aggregations.map(|aggs| {
                aggs.iter().map(|a| WasmFieldElement::from(*a)).collect()
            }),
        };

        serde_json::to_string(&wasm_result)
            .map_err(|e| format!("Serialization error: {}", e))
    }

    /// Get table commitment as JSON
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn get_commitment(&self, table_name: &str) -> Result<String, String> {
        let commitment = self.commitments.get(table_name)
            .ok_or_else(|| format!("Table not found: {}", table_name))?;

        let wasm_commitment = WasmTableCommitment {
            root: WasmFieldElement::from(commitment.root()),
            table_name: commitment.table_name().to_string(),
            num_rows: commitment.num_rows(),
        };

        serde_json::to_string(&wasm_commitment)
            .map_err(|e| format!("Serialization error: {}", e))
    }

    /// Get table row count
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn get_row_count(&self, table_name: &str) -> Result<usize, String> {
        let table = self.tables.get(table_name)
            .ok_or_else(|| format!("Table not found: {}", table_name))?;
        Ok(table.num_rows())
    }

    /// Hash a string using Poseidon
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn hash_string(&self, input: &str) -> String {
        let hash = PoseidonHasher::hash_bytes(input.as_bytes());
        format!("0x{:016x}", hash.0)
    }

    /// Verify a Merkle proof
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn verify_row_proof(&self, table_name: &str, row_index: usize) -> Result<bool, String> {
        let commitment = self.commitments.get(table_name)
            .ok_or_else(|| format!("Table not found: {}", table_name))?;

        let proof = commitment.prove_row(row_index)
            .ok_or_else(|| format!("Row not found: {}", row_index))?;

        Ok(proof.verify())
    }

    /// Get engine version
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn version() -> String {
        crate::VERSION.to_string()
    }

    /// Extract features for AI training (KVKK/GDPR compliant)
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn extract_features(
        &self,
        table_name: &str,
        features_json: &str,
        consent_token: Option<String>,
    ) -> Result<String, String> {
        let table = self.tables.get(table_name)
            .ok_or_else(|| format!("Table not found: {}", table_name))?;

        let extractor = crate::features::FeatureExtractor::new(table.clone());

        // Parse feature requests
        let requests: Vec<serde_json::Value> = serde_json::from_str(features_json)
            .map_err(|e| format!("Invalid features JSON: {}", e))?;

        let mut results = Vec::new();

        for request in requests {
            let column = request["column"].as_str().unwrap_or("age");
            let feature_str = request["feature"].as_str().unwrap_or("Average");

            let feature_type = match feature_str {
                "Average" => crate::features::FeatureType::Average,
                "Sum" => crate::features::FeatureType::Sum,
                "Count" => crate::features::FeatureType::Count,
                "Min" => crate::features::FeatureType::Min,
                "Max" => crate::features::FeatureType::Max,
                "Variance" => crate::features::FeatureType::Variance,
                "Histogram" => crate::features::FeatureType::Histogram { bins: 10 },
                _ => crate::features::FeatureType::Average,
            };

            // Validate consent if provided
            if let Some(token) = &consent_token {
                // Map FeatureType to FeatureScope for consent validation
                let feature_scope = match feature_type {
                    crate::features::FeatureType::Sum | crate::features::FeatureType::Count | 
                    crate::features::FeatureType::Average | crate::features::FeatureType::Min | 
                    crate::features::FeatureType::Max => crate::consent::FeatureScope::BasicAggregation,
                    crate::features::FeatureType::Variance | crate::features::FeatureType::StandardDeviation | 
                    crate::features::FeatureType::Histogram { .. } | crate::features::FeatureType::Percentile(_) => 
                        crate::consent::FeatureScope::DistributionAnalysis,
                    crate::features::FeatureType::Correlation { .. } => crate::consent::FeatureScope::CorrelationAnalysis,
                    _ => crate::consent::FeatureScope::BasicAggregation,
                };
                if let Err(e) = crate::consent::validate_consent_for_feature(token, &feature_scope) {
                    return Err(format!("Consent validation failed: {}", e));
                }
            }

            let result = extractor.extract_feature(column, feature_type)
                .map_err(|e| format!("Feature extraction failed: {:?}", e))?;

            results.push(result);
        }

        // Convert FeatureResult to serializable format
        let serializable_results: Vec<serde_json::Value> = results.iter().map(|fr| {
            serde_json::json!({
                "feature_type": format!("{:?}", fr.feature_type),
                "values": fr.values.iter().map(|v| format!("0x{:016x}", v.0)).collect::<Vec<_>>(),
                "confidence": fr.confidence.map(|(low, high)| {
                    serde_json::json!({
                        "low": format!("0x{:016x}", low.0),
                        "high": format!("0x{:016x}", high.0)
                    })
                }),
                "sample_size": fr.sample_size,
                "timestamp": fr.timestamp,
            })
        }).collect();

        serde_json::to_string(&serializable_results)
            .map_err(|e| format!("Serialization error: {}", e))
    }

    /// Grant consent for data sharing
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn grant_consent(
        &self,
        owner: &str,
        recipient: &str,
        features_json: &str,
        validity_days: u32,
    ) -> Result<String, String> {
        let features: Vec<String> = serde_json::from_str(features_json)
            .map_err(|e| format!("Invalid features JSON: {}", e))?;

        let feature_list: Vec<crate::consent::FeatureScope> = features
            .iter()
            .map(|f| match f.as_str() {
                "BasicAggregation" => crate::consent::FeatureScope::BasicAggregation,
                "DistributionAnalysis" => crate::consent::FeatureScope::DistributionAnalysis,
                "CorrelationAnalysis" => crate::consent::FeatureScope::CorrelationAnalysis,
                "TextEmbeddings" => crate::consent::FeatureScope::TextEmbeddings,
                "ImageFeatures" => crate::consent::FeatureScope::ImageFeatures,
                _ => crate::consent::FeatureScope::Custom(f.clone()),
            })
            .collect();

        let manager = crate::consent::get_consent_manager();
        let token = manager.grant_consent(
            owner,
            recipient,
            feature_list,
            validity_days,
            b"dummy_private_key", // In production, use proper crypto
        ).map_err(|e| format!("Consent grant failed: {:?}", e))?;

        serde_json::to_string(&token)
            .map_err(|e| format!("Serialization error: {}", e))
    }

    /// Verify consent for feature
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
    pub fn verify_consent(
        &self,
        consent_id: &str,
        feature: &str,
    ) -> Result<bool, String> {
        let feature_scope = match feature {
            "BasicAggregation" => crate::consent::FeatureScope::BasicAggregation,
            "DistributionAnalysis" => crate::consent::FeatureScope::DistributionAnalysis,
            "CorrelationAnalysis" => crate::consent::FeatureScope::CorrelationAnalysis,
            "TextEmbeddings" => crate::consent::FeatureScope::TextEmbeddings,
            "ImageFeatures" => crate::consent::FeatureScope::ImageFeatures,
            _ => crate::consent::FeatureScope::Custom(feature.to_string()),
        };

        let manager = crate::consent::get_consent_manager();
        manager.verify_consent(consent_id, &feature_scope)
            .map_err(|e| format!("Consent verification failed: {:?}", e))
    }
}

impl Default for ZkSqlEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Standalone WASM functions

/// Parse SQL and return AST as JSON
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn parse_sql(sql: &str) -> Result<String, String> {
    let query = SqlParser::parse(sql)
        .map_err(|e| format!("Parse error: {}", e))?;
    
    serde_json::to_string(&query)
        .map_err(|e| format!("Serialization error: {}", e))
}

/// Compute Poseidon hash of two field elements
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn poseidon_hash_two(left_low: u32, left_high: u32, right_low: u32, right_high: u32) -> Vec<u32> {
    let left = GoldilocksField::new(((left_high as u64) << 32) | (left_low as u64));
    let right = GoldilocksField::new(((right_high as u64) << 32) | (right_low as u64));
    
    let hash = PoseidonHasher::hash_two(left, right);
    
    vec![hash.0 as u32, (hash.0 >> 32) as u32]
}

/// Compute Poseidon hash of bytes
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn poseidon_hash_bytes(data: &[u8]) -> Vec<u32> {
    let hash = PoseidonHasher::hash_bytes(data);
    vec![hash.0 as u32, (hash.0 >> 32) as u32]
}

/// Field element addition (for WASM)
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn field_add(a_low: u32, a_high: u32, b_low: u32, b_high: u32) -> Vec<u32> {
    let a = GoldilocksField::new(((a_high as u64) << 32) | (a_low as u64));
    let b = GoldilocksField::new(((b_high as u64) << 32) | (b_low as u64));
    
    let result = a.add(&b);
    vec![result.0 as u32, (result.0 >> 32) as u32]
}

/// Field element multiplication (for WASM)
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn field_mul(a_low: u32, a_high: u32, b_low: u32, b_high: u32) -> Vec<u32> {
    let a = GoldilocksField::new(((a_high as u64) << 32) | (a_low as u64));
    let b = GoldilocksField::new(((b_high as u64) << 32) | (b_low as u64));
    
    let result = GoldilocksField::mul(&a, &b);
    vec![result.0 as u32, (result.0 >> 32) as u32]
}

/// Field element inverse (for WASM)
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn field_inverse(a_low: u32, a_high: u32) -> Vec<u32> {
    let a = GoldilocksField::new(((a_high as u64) << 32) | (a_low as u64));
    
    match a.inverse() {
        Some(inv) => vec![inv.0 as u32, (inv.0 >> 32) as u32],
        None => vec![0, 0], // Zero has no inverse
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_engine_creation() {
        let engine = ZkSqlEngine::new();
        assert!(engine.tables.is_empty());
    }

    #[test]
    fn test_create_table() {
        let mut engine = ZkSqlEngine::new();
        
        let schema = r#"{
            "name": "users",
            "columns": [
                {"name": "id", "data_type": "uint64", "index": 0},
                {"name": "age", "data_type": "uint64", "index": 1}
            ]
        }"#;

        let result = engine.create_table(schema);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "users");
    }

    #[test]
    fn test_insert_and_query() {
        let mut engine = ZkSqlEngine::new();
        
        let schema = r#"{
            "name": "test",
            "columns": [
                {"name": "id", "data_type": "uint64", "index": 0},
                {"name": "value", "data_type": "uint64", "index": 1}
            ]
        }"#;

        engine.create_table(schema).unwrap();
        engine.insert_row("test", "[1, 100]").unwrap();
        engine.insert_row("test", "[2, 200]").unwrap();

        let result = engine.execute_query("SELECT * FROM test").unwrap();
        let parsed: WasmQueryResult = serde_json::from_str(&result).unwrap();
        
        assert_eq!(parsed.total_count, 2);
    }

    #[test]
    fn test_get_commitment() {
        let mut engine = ZkSqlEngine::new();
        
        let schema = r#"{
            "name": "test",
            "columns": [
                {"name": "id", "data_type": "uint64", "index": 0}
            ]
        }"#;

        engine.create_table(schema).unwrap();
        engine.insert_row("test", "[1]").unwrap();

        let commitment = engine.get_commitment("test").unwrap();
        let parsed: WasmTableCommitment = serde_json::from_str(&commitment).unwrap();
        
        assert_eq!(parsed.table_name, "test");
        assert_eq!(parsed.num_rows, 1);
    }

    #[test]
    fn test_poseidon_hash_two() {
        let result = poseidon_hash_two(1, 0, 2, 0);
        assert_eq!(result.len(), 2);
        
        // Same inputs should give same output
        let result2 = poseidon_hash_two(1, 0, 2, 0);
        assert_eq!(result, result2);
    }

    #[test]
    fn test_field_operations() {
        // Test addition: 5 + 3 = 8
        let sum = field_add(5, 0, 3, 0);
        assert_eq!(sum[0], 8);
        assert_eq!(sum[1], 0);

        // Test multiplication: 5 * 3 = 15
        let product = field_mul(5, 0, 3, 0);
        assert_eq!(product[0], 15);
        assert_eq!(product[1], 0);
    }

    #[test]
    fn test_parse_sql_wasm() {
        let result = parse_sql("SELECT * FROM users WHERE id = 1");
        assert!(result.is_ok());
    }
}

