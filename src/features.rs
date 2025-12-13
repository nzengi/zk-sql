//! Feature Extraction Module
//!
//! Extracts statistical features from data for AI model training.
//! Features are computed locally and verified with ZK proofs.

use crate::data::poseidon::GoldilocksField;
use crate::data::table::Table;
use crate::error::{Result, ZkSqlError, DataError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Feature extraction result
#[derive(Debug, Clone)]
pub struct FeatureResult {
    /// Feature type
    pub feature_type: FeatureType,
    /// Computed value(s)
    pub values: Vec<GoldilocksField>,
    /// Confidence interval (if applicable)
    pub confidence: Option<(GoldilocksField, GoldilocksField)>,
    /// Sample size used
    pub sample_size: usize,
    /// Timestamp of computation
    pub timestamp: u64,
}

/// Types of features that can be extracted
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FeatureType {
    /// Basic aggregations
    Sum,
    Count,
    Average,
    Min,
    Max,
    /// Distribution features
    Percentile(f64), // 0.0 to 100.0
    Histogram { bins: usize },
    Variance,
    StandardDeviation,
    /// Correlation between two columns
    Correlation { col1: String, col2: String },
    /// Categorical features
    UniqueCount,
    Mode,
    /// Text features (simplified)
    TextLength,
    WordCount,
    /// Custom feature
    Custom(String),
}

/// Feature extractor for tabular data
pub struct FeatureExtractor {
    /// Table to extract features from
    table: Table,
}

impl FeatureExtractor {
    /// Create new feature extractor
    pub fn new(table: Table) -> Self {
        Self { table }
    }

    /// Extract single feature from column
    pub fn extract_feature(
        &self,
        column: &str,
        feature_type: FeatureType,
    ) -> Result<FeatureResult> {
        let col_idx = self.table.schema.column_index(column)
            .ok_or_else(|| ZkSqlError::Data(DataError::ColumnNotFound { 
                table: self.table.schema.name.clone(), 
                column: column.to_string() 
            }))?;

        let values: Vec<GoldilocksField> = self.table.rows.iter()
            .filter_map(|row| row.values.get(col_idx).copied())
            .collect();

        if values.is_empty() {
            return Err(ZkSqlError::Data(DataError::EmptyData { context: "No data in column".to_string() }));
        }

        let result = match feature_type {
            FeatureType::Sum => self.compute_sum(&values),
            FeatureType::Count => self.compute_count(&values),
            FeatureType::Average => self.compute_average(&values),
            FeatureType::Min => self.compute_min(&values),
            FeatureType::Max => self.compute_max(&values),
            FeatureType::Percentile(p) => self.compute_percentile(&values, p),
            FeatureType::Histogram { bins } => self.compute_histogram(&values, bins),
            FeatureType::Variance => self.compute_variance(&values),
            FeatureType::StandardDeviation => self.compute_std_dev(&values),
            FeatureType::UniqueCount => self.compute_unique_count(&values),
            FeatureType::Mode => self.compute_mode(&values),
            _ => return Err(ZkSqlError::Feature("Unsupported feature type".to_string())),
        };

        Ok(result)
    }

    /// Extract correlation between two columns
    pub fn extract_correlation(
        &self,
        col1: &str,
        col2: &str,
    ) -> Result<FeatureResult> {
        let idx1 = self.table.schema.column_index(col1)
            .ok_or_else(|| ZkSqlError::Data(DataError::ColumnNotFound { 
                table: self.table.schema.name.clone(), 
                column: col1.to_string() 
            }))?;
        let idx2 = self.table.schema.column_index(col2)
            .ok_or_else(|| ZkSqlError::Data(DataError::ColumnNotFound { 
                table: self.table.schema.name.clone(), 
                column: col2.to_string() 
            }))?;

        let mut pairs = Vec::new();
        for row in &self.table.rows {
            if let (Some(v1), Some(v2)) = (row.values.get(idx1), row.values.get(idx2)) {
                pairs.push((*v1, *v2));
            }
        }

        if pairs.is_empty() {
            return Err(ZkSqlError::Data(DataError::EmptyData { context: "No data pairs found".to_string() }));
        }

        Ok(self.compute_correlation(&pairs))
    }

    /// Extract multiple features at once
    pub fn extract_features(
        &self,
        requests: Vec<(String, FeatureType)>,
    ) -> Result<Vec<FeatureResult>> {
        let mut results = Vec::new();

        for (column, feature_type) in requests {
            if let FeatureType::Correlation { col1, col2 } = &feature_type {
                results.push(self.extract_correlation(col1, col2)?);
            } else {
                results.push(self.extract_feature(&column, feature_type)?);
            }
        }

        Ok(results)
    }

    // Private computation methods

    fn compute_sum(&self, values: &[GoldilocksField]) -> FeatureResult {
        let sum = values.iter().fold(GoldilocksField::ZERO, |acc, &v| acc.add(&v));
        FeatureResult {
            feature_type: FeatureType::Sum,
            values: vec![sum],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_count(&self, values: &[GoldilocksField]) -> FeatureResult {
        FeatureResult {
            feature_type: FeatureType::Count,
            values: vec![GoldilocksField::new(values.len() as u64)],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_average(&self, values: &[GoldilocksField]) -> FeatureResult {
        let sum = values.iter().fold(GoldilocksField::ZERO, |acc, &v| acc.add(&v));
        let count = GoldilocksField::new(values.len() as u64);
        let avg = if count.0 != 0 {
            // Simplified division - in practice use proper field inversion
            GoldilocksField::new(sum.0 / count.0)
        } else {
            GoldilocksField::ZERO
        };

        FeatureResult {
            feature_type: FeatureType::Average,
            values: vec![avg],
            confidence: None, // Could add statistical confidence intervals
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_min(&self, values: &[GoldilocksField]) -> FeatureResult {
        let min = values.iter().min_by_key(|v| v.0).copied().unwrap_or(GoldilocksField::ZERO);
        FeatureResult {
            feature_type: FeatureType::Min,
            values: vec![min],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_max(&self, values: &[GoldilocksField]) -> FeatureResult {
        let max = values.iter().max_by_key(|v| v.0).copied().unwrap_or(GoldilocksField::ZERO);
        FeatureResult {
            feature_type: FeatureType::Max,
            values: vec![max],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_percentile(&self, values: &[GoldilocksField], p: f64) -> FeatureResult {
        let mut sorted: Vec<u64> = values.iter().map(|v| v.0).collect();
        sorted.sort();

        let index = ((p / 100.0) * (sorted.len() - 1) as f64) as usize;
        let percentile = GoldilocksField::new(sorted[index]);

        FeatureResult {
            feature_type: FeatureType::Percentile(p),
            values: vec![percentile],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_histogram(&self, values: &[GoldilocksField], bins: usize) -> FeatureResult {
        if values.is_empty() {
            return FeatureResult {
                feature_type: FeatureType::Histogram { bins },
                values: vec![GoldilocksField::ZERO; bins],
                confidence: None,
                sample_size: 0,
                timestamp: current_timestamp(),
            };
        }

        let min_val = values.iter().map(|v| v.0).min().unwrap();
        let max_val = values.iter().map(|v| v.0).max().unwrap();
        let range = max_val - min_val;

        if range == 0 {
            // All values are the same
            let mut histogram = vec![GoldilocksField::ZERO; bins];
            histogram[0] = GoldilocksField::new(values.len() as u64);
            return FeatureResult {
                feature_type: FeatureType::Histogram { bins },
                values: histogram,
                confidence: None,
                sample_size: values.len(),
                timestamp: current_timestamp(),
            };
        }

        let mut histogram = vec![0u64; bins];
        let bin_width = range as f64 / bins as f64;

        for &value in values {
            let bin_idx = ((value.0 - min_val) as f64 / bin_width) as usize;
            let bin_idx = bin_idx.min(bins - 1);
            histogram[bin_idx] += 1;
        }

        let histogram_field: Vec<GoldilocksField> = histogram.iter()
            .map(|&count| GoldilocksField::new(count))
            .collect();

        FeatureResult {
            feature_type: FeatureType::Histogram { bins },
            values: histogram_field,
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_variance(&self, values: &[GoldilocksField]) -> FeatureResult {
        if values.len() < 2 {
            return FeatureResult {
                feature_type: FeatureType::Variance,
                values: vec![GoldilocksField::ZERO],
                confidence: None,
                sample_size: values.len(),
                timestamp: current_timestamp(),
            };
        }

        let mean = self.compute_average(values).values[0];
        let squared_diff_sum: u64 = values.iter()
            .map(|v| {
                let diff = v.0 as i64 - mean.0 as i64;
                (diff * diff) as u64
            })
            .sum();

        let variance = GoldilocksField::new(squared_diff_sum / (values.len() - 1) as u64);

        FeatureResult {
            feature_type: FeatureType::Variance,
            values: vec![variance],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_std_dev(&self, values: &[GoldilocksField]) -> FeatureResult {
        let variance_result = self.compute_variance(values);
        let std_dev = GoldilocksField::new((variance_result.values[0].0 as f64).sqrt() as u64);

        FeatureResult {
            feature_type: FeatureType::StandardDeviation,
            values: vec![std_dev],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_correlation(&self, pairs: &[(GoldilocksField, GoldilocksField)]) -> FeatureResult {
        if pairs.len() < 2 {
            return FeatureResult {
                feature_type: FeatureType::Correlation {
                    col1: "unknown".to_string(),
                    col2: "unknown".to_string(),
                },
                values: vec![GoldilocksField::ZERO],
                confidence: None,
                sample_size: pairs.len(),
                timestamp: current_timestamp(),
            };
        }

        // Compute means
        let sum_x: u64 = pairs.iter().map(|(x, _)| x.0).sum();
        let sum_y: u64 = pairs.iter().map(|(_, y)| y.0).sum();
        let n = pairs.len() as u64;
        let mean_x = sum_x / n;
        let mean_y = sum_y / n;

        // Compute correlation coefficient
        let mut numerator = 0i64;
        let mut sum_sq_x = 0i64;
        let mut sum_sq_y = 0i64;

        for (x, y) in pairs {
            let dx = x.0 as i64 - mean_x as i64;
            let dy = y.0 as i64 - mean_y as i64;
            numerator += dx * dy;
            sum_sq_x += dx * dx;
            sum_sq_y += dy * dy;
        }

        let denominator = ((sum_sq_x * sum_sq_y) as f64).sqrt() as i64;
        let correlation = if denominator != 0 {
            (numerator as f64 / denominator as f64).clamp(-1.0, 1.0)
        } else {
            0.0
        };

        // Convert to field element (simplified)
        let corr_field = GoldilocksField::new((correlation * 1000.0) as u64); // Scale by 1000

        FeatureResult {
            feature_type: FeatureType::Correlation {
                col1: "unknown".to_string(),
                col2: "unknown".to_string(),
            },
            values: vec![corr_field],
            confidence: None,
            sample_size: pairs.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_unique_count(&self, values: &[GoldilocksField]) -> FeatureResult {
        let mut unique = std::collections::HashSet::new();
        for &value in values {
            unique.insert(value.0);
        }

        FeatureResult {
            feature_type: FeatureType::UniqueCount,
            values: vec![GoldilocksField::new(unique.len() as u64)],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }

    fn compute_mode(&self, values: &[GoldilocksField]) -> FeatureResult {
        let mut counts = HashMap::new();
        for &value in values {
            *counts.entry(value.0).or_insert(0) += 1;
        }

        let mode = counts.iter()
            .max_by_key(|(_, &count)| count)
            .map(|(&value, _)| GoldilocksField::new(value))
            .unwrap_or(GoldilocksField::ZERO);

        FeatureResult {
            feature_type: FeatureType::Mode,
            values: vec![mode],
            confidence: None,
            sample_size: values.len(),
            timestamp: current_timestamp(),
        }
    }
}

/// Get current timestamp
fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::table::{Column, DataType, TableSchema};

    fn create_test_table() -> Table {
        let schema = TableSchema::new(
            "test_data",
            vec![
                Column::new("age", DataType::UInt64, 0),
                Column::new("income", DataType::UInt64, 1),
                Column::new("score", DataType::UInt64, 2),
            ],
        );

        let mut table = Table::new(schema);

        // Sample data: age, income, score
        let data = vec![
            vec![25, 50000, 85],
            vec![30, 60000, 90],
            vec![35, 70000, 95],
            vec![25, 55000, 80],
            vec![40, 80000, 100],
        ];

        for row in data {
            table.add_row(row.into_iter().map(|v| GoldilocksField::new(v)).collect()).unwrap();
        }

        table
    }

    #[test]
    fn test_extract_average() {
        let table = create_test_table();
        let extractor = FeatureExtractor::new(table);

        let result = extractor.extract_feature("age", FeatureType::Average).unwrap();
        assert_eq!(result.feature_type, FeatureType::Average);
        assert_eq!(result.sample_size, 5);
        // Average age: (25+30+35+25+40)/5 = 31
        assert_eq!(result.values[0].0, 31);
    }

    #[test]
    fn test_extract_sum() {
        let table = create_test_table();
        let extractor = FeatureExtractor::new(table);

        let result = extractor.extract_feature("income", FeatureType::Sum).unwrap();
        assert_eq!(result.feature_type, FeatureType::Sum);
        // Sum: 50000+60000+70000+55000+80000 = 315000
        assert_eq!(result.values[0].0, 315000);
    }

    #[test]
    fn test_extract_histogram() {
        let table = create_test_table();
        let extractor = FeatureExtractor::new(table);

        let result = extractor.extract_feature("age", FeatureType::Histogram { bins: 3 }).unwrap();
        assert_eq!(result.feature_type, FeatureType::Histogram { bins: 3 });
        assert_eq!(result.values.len(), 3);
        // Should have some distribution
        let total: u64 = result.values.iter().map(|v| v.0).sum();
        assert_eq!(total, 5); // Total count should be 5
    }

    #[test]
    fn test_extract_correlation() {
        let table = create_test_table();
        let extractor = FeatureExtractor::new(table);

        let result = extractor.extract_correlation("age", "income").unwrap();
        assert!(matches!(result.feature_type, FeatureType::Correlation { .. }));
        assert_eq!(result.sample_size, 5);
    }
}
