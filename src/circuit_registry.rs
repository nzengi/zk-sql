//! Circuit Registry for Production Deployment
//!
//! Manages ZK circuit templates, versions, and deployments.
//! Provides circuit discovery, validation, and optimization.

use crate::prover::proof::{CircuitType, SpecializedCircuit};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Circuit registry for managing ZK circuits
#[derive(Clone)]
pub struct CircuitRegistry {
    /// Registered circuits by type and version
    circuits: Arc<RwLock<HashMap<CircuitType, HashMap<String, CircuitTemplate>>>>,
    /// Active circuit versions
    active_versions: Arc<RwLock<HashMap<CircuitType, String>>>,
    /// Circuit usage statistics
    usage_stats: Arc<RwLock<HashMap<String, CircuitUsageStats>>>,
}

/// Circuit template with metadata
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CircuitTemplate {
    /// Circuit specification
    pub circuit: SpecializedCircuit,
    /// Version information
    pub version: CircuitVersion,
    /// Compatibility information
    pub compatibility: CircuitCompatibility,
    /// Performance characteristics
    pub performance: CircuitPerformance,
    /// Security properties
    pub security: CircuitSecurity,
    /// Creation timestamp
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Last modified timestamp
    pub modified_at: chrono::DateTime<chrono::Utc>,
}

/// Circuit version information
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CircuitVersion {
    /// Semantic version
    pub version: String,
    /// Git commit hash
    pub commit_hash: String,
    /// Build timestamp
    pub build_time: chrono::DateTime<chrono::Utc>,
    /// Build environment
    pub build_env: String,
}

/// Circuit compatibility information
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CircuitCompatibility {
    /// Minimum prover version required
    pub min_prover_version: String,
    /// Maximum prover version supported
    pub max_prover_version: Option<String>,
    /// Required hardware features
    pub required_features: Vec<String>,
    /// Supported platforms
    pub supported_platforms: Vec<String>,
}

/// Circuit performance characteristics
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CircuitPerformance {
    /// Estimated proof generation time (ms)
    pub proof_gen_time_ms: u64,
    /// Estimated proof verification time (ms)
    pub proof_verify_time_ms: u64,
    /// Proof size in bytes
    pub proof_size_bytes: usize,
    /// Memory usage during proving (MB)
    pub memory_usage_mb: usize,
    /// Circuit size (number of gates)
    pub circuit_size: usize,
    /// Optimization level
    pub optimization_level: OptimizationLevel,
}

/// Circuit security properties
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CircuitSecurity {
    /// Security level (bits)
    pub security_bits: usize,
    /// Trusted setup required
    pub trusted_setup_required: bool,
    /// Zero-knowledge properties
    pub zk_properties: Vec<ZKProperty>,
    /// Known vulnerabilities
    pub vulnerabilities: Vec<CircuitVulnerability>,
}

/// Zero-knowledge properties
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ZKProperty {
    /// Complete privacy (hiding all inputs)
    CompletePrivacy,
    /// Selective disclosure (hiding some inputs)
    SelectiveDisclosure,
    /// Soundness guarantee
    Soundness,
    /// Zero-knowledge guarantee
    ZeroKnowledge,
    /// Succinctness
    Succinctness,
}

/// Circuit vulnerabilities
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CircuitVulnerability {
    /// Vulnerability ID
    pub id: String,
    /// Severity level
    pub severity: VulnerabilitySeverity,
    /// Description
    pub description: String,
    /// Affected versions
    pub affected_versions: Vec<String>,
    /// Mitigation status
    pub mitigation: VulnerabilityMitigation,
}

/// Vulnerability severity
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum VulnerabilitySeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Vulnerability mitigation status
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum VulnerabilityMitigation {
    /// Not mitigated
    None,
    /// Mitigation in progress
    InProgress,
    /// Fully mitigated
    Mitigated,
    /// Won't be mitigated (accepted risk)
    Accepted,
}

/// Optimization levels
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum OptimizationLevel {
    /// No optimization
    None,
    /// Basic optimizations
    Basic,
    /// Advanced optimizations
    Advanced,
    /// Experimental optimizations
    Experimental,
}

/// Circuit usage statistics
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CircuitUsageStats {
    /// Circuit identifier
    pub circuit_id: String,
    /// Total proof generations
    pub total_proofs: u64,
    /// Successful proof generations
    pub successful_proofs: u64,
    /// Failed proof generations
    pub failed_proofs: u64,
    /// Average proof generation time (ms)
    pub avg_proof_time_ms: f64,
    /// Last used timestamp
    pub last_used: chrono::DateTime<chrono::Utc>,
    /// Error rate
    pub error_rate: f64,
}

impl CircuitRegistry {
    /// Create new circuit registry
    pub fn new() -> Self {
        Self {
            circuits: Arc::new(RwLock::new(HashMap::new())),
            active_versions: Arc::new(RwLock::new(HashMap::new())),
            usage_stats: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Register a circuit template
    pub async fn register_circuit(
        &self,
        circuit_type: CircuitType,
        template: CircuitTemplate,
    ) -> Result<(), CircuitRegistryError> {
        let mut circuits = self.circuits.write().await;
        let type_circuits = circuits.entry(circuit_type).or_insert_with(HashMap::new);

        // Check if version already exists
        if type_circuits.contains_key(&template.version.version) {
            return Err(CircuitRegistryError::VersionAlreadyExists(
                circuit_type,
                template.version.version,
            ));
        }

        // Validate circuit compatibility
        self.validate_compatibility(&template)?;

        // Register circuit
        let circuit_id = format!("{:?}_{}", circuit_type, template.version.version);
        let circuit_id_clone = circuit_id.clone();
        type_circuits.insert(template.version.version.clone(), template);

        // Initialize usage stats
        let mut usage_stats = self.usage_stats.write().await;
        usage_stats.insert(circuit_id, CircuitUsageStats {
            circuit_id: circuit_id_clone,
            total_proofs: 0,
            successful_proofs: 0,
            failed_proofs: 0,
            avg_proof_time_ms: 0.0,
            last_used: chrono::Utc::now(),
            error_rate: 0.0,
        });

        Ok(())
    }

    /// Get active circuit for a type
    pub async fn get_active_circuit(&self, circuit_type: CircuitType) -> Result<CircuitTemplate, CircuitRegistryError> {
        let active_versions = self.active_versions.read().await;
        let version = active_versions.get(&circuit_type)
            .ok_or_else(|| CircuitRegistryError::NoActiveVersion(circuit_type))?;

        self.get_circuit_version(circuit_type, version).await
    }

    /// Get specific circuit version
    pub async fn get_circuit_version(
        &self,
        circuit_type: CircuitType,
        version: &str,
    ) -> Result<CircuitTemplate, CircuitRegistryError> {
        let circuits = self.circuits.read().await;
        let type_circuits = circuits.get(&circuit_type)
            .ok_or_else(|| CircuitRegistryError::CircuitTypeNotFound(circuit_type))?;

        let template = type_circuits.get(version)
            .ok_or_else(|| CircuitRegistryError::VersionNotFound(circuit_type, version.to_string()))?;

        Ok(template.clone())
    }

    /// Set active version for a circuit type
    pub async fn set_active_version(
        &self,
        circuit_type: CircuitType,
        version: String,
    ) -> Result<(), CircuitRegistryError> {
        // Verify version exists
        self.get_circuit_version(circuit_type, &version).await?;

        let mut active_versions = self.active_versions.write().await;
        active_versions.insert(circuit_type, version);

        Ok(())
    }

    /// List available circuit types
    pub async fn list_circuit_types(&self) -> Vec<CircuitType> {
        let circuits = self.circuits.read().await;
        circuits.keys().cloned().collect()
    }

    /// List versions for a circuit type
    pub async fn list_versions(&self, circuit_type: CircuitType) -> Result<Vec<String>, CircuitRegistryError> {
        let circuits = self.circuits.read().await;
        let type_circuits = circuits.get(&circuit_type)
            .ok_or_else(|| CircuitRegistryError::CircuitTypeNotFound(circuit_type))?;

        let versions = type_circuits.keys().cloned().collect();
        Ok(versions)
    }

    /// Update circuit usage statistics
    pub async fn update_usage_stats(
        &self,
        circuit_id: &str,
        success: bool,
        proof_time_ms: u64,
    ) {
        let mut usage_stats = self.usage_stats.write().await;
        if let Some(stats) = usage_stats.get_mut(circuit_id) {
            stats.total_proofs += 1;
            stats.last_used = chrono::Utc::now();

            if success {
                stats.successful_proofs += 1;
                // Update rolling average
                let total_time = stats.avg_proof_time_ms * (stats.total_proofs - 1) as f64 + proof_time_ms as f64;
                stats.avg_proof_time_ms = total_time / stats.total_proofs as f64;
            } else {
                stats.failed_proofs += 1;
            }

            // Update error rate
            stats.error_rate = stats.failed_proofs as f64 / stats.total_proofs as f64;
        }
    }

    /// Get usage statistics
    pub async fn get_usage_stats(&self, circuit_id: &str) -> Option<CircuitUsageStats> {
        let usage_stats = self.usage_stats.read().await;
        usage_stats.get(circuit_id).cloned()
    }

    /// Validate circuit compatibility
    fn validate_compatibility(&self, template: &CircuitTemplate) -> Result<(), CircuitRegistryError> {
        // Check minimum prover version
        // In real implementation, this would check against current prover version

        // Check required hardware features
        for feature in &template.compatibility.required_features {
            match feature.as_str() {
                "zkp" | "poseidon" | "goldilocks" => {
                    // These are standard features, always available
                }
                "gpu" => {
                    // Check GPU availability
                    // In real implementation: check CUDA/OpenCL availability
                }
                "trusted_setup" => {
                    // Check if trusted setup is available
                    if template.security.trusted_setup_required {
                        // In real implementation: check trusted setup availability
                    }
                }
                _ => {
                    return Err(CircuitRegistryError::UnsupportedFeature(feature.clone()));
                }
            }
        }

        Ok(())
    }

    /// Find best circuit for given requirements
    pub async fn find_best_circuit(
        &self,
        circuit_type: CircuitType,
        requirements: CircuitRequirements,
    ) -> Result<CircuitTemplate, CircuitRegistryError> {
        let circuits = self.circuits.read().await;
        let type_circuits = circuits.get(&circuit_type)
            .ok_or_else(|| CircuitRegistryError::CircuitTypeNotFound(circuit_type))?;

        let mut best_circuit: Option<&CircuitTemplate> = None;
        let mut best_score = 0.0;

        for template in type_circuits.values() {
            let score = self.score_circuit_compatibility(template, &requirements);

            if score > best_score {
                best_score = score;
                best_circuit = Some(template);
            }
        }

        best_circuit
            .cloned()
            .ok_or_else(|| CircuitRegistryError::NoCompatibleCircuit(circuit_type))
    }

    /// Score circuit compatibility with requirements
    fn score_circuit_compatibility(&self, template: &CircuitTemplate, requirements: &CircuitRequirements) -> f64 {
        let mut score = 0.0;

        // Performance scoring
        if requirements.max_proof_time_ms >= template.performance.proof_gen_time_ms {
            score += 1.0;
        }

        if requirements.max_memory_mb >= template.performance.memory_usage_mb as u64 {
            score += 1.0;
        }

        // Security scoring
        if requirements.min_security_bits <= template.security.security_bits {
            score += 2.0; // Security is most important
        }

        // Compatibility scoring
        if requirements.require_gpu && template.compatibility.required_features.contains(&"gpu".to_string()) {
            score += 1.0;
        }

        score
    }

    /// Export circuit registry to JSON
    pub async fn export_to_json(&self) -> Result<String, CircuitRegistryError> {
        let circuits = self.circuits.read().await;
        let active_versions = self.active_versions.read().await;
        let usage_stats = self.usage_stats.read().await;

        let export_data = CircuitRegistryExport {
            circuits: circuits.clone(),
            active_versions: active_versions.clone(),
            usage_stats: usage_stats.clone(),
            export_time: chrono::Utc::now(),
        };

        serde_json::to_string_pretty(&export_data)
            .map_err(|e| CircuitRegistryError::SerializationError(e.to_string()))
    }

    /// Import circuit registry from JSON
    pub async fn import_from_json(&self, json_data: &str) -> Result<(), CircuitRegistryError> {
        let import_data: CircuitRegistryExport = serde_json::from_str(json_data)
            .map_err(|e| CircuitRegistryError::SerializationError(e.to_string()))?;

        let mut circuits = self.circuits.write().await;
        let mut active_versions = self.active_versions.write().await;
        let mut usage_stats = self.usage_stats.write().await;

        *circuits = import_data.circuits;
        *active_versions = import_data.active_versions;
        *usage_stats = import_data.usage_stats;

        Ok(())
    }
}

/// Circuit requirements for selection
#[derive(Debug, Clone)]
pub struct CircuitRequirements {
    /// Maximum acceptable proof generation time (ms)
    pub max_proof_time_ms: u64,
    /// Maximum memory usage (MB)
    pub max_memory_mb: u64,
    /// Minimum security level (bits)
    pub min_security_bits: usize,
    /// Require GPU acceleration
    pub require_gpu: bool,
    /// Preferred optimization level
    pub preferred_optimization: OptimizationLevel,
}

/// Export/import data structure
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CircuitRegistryExport {
    circuits: HashMap<CircuitType, HashMap<String, CircuitTemplate>>,
    active_versions: HashMap<CircuitType, String>,
    usage_stats: HashMap<String, CircuitUsageStats>,
    export_time: chrono::DateTime<chrono::Utc>,
}

/// Circuit registry errors
#[derive(Debug, thiserror::Error)]
pub enum CircuitRegistryError {
    #[error("Circuit type {0:?} not found")]
    CircuitTypeNotFound(CircuitType),

    #[error("Version {1} not found for circuit type {0:?}")]
    VersionNotFound(CircuitType, String),

    #[error("Version {1} already exists for circuit type {0:?}")]
    VersionAlreadyExists(CircuitType, String),

    #[error("No active version set for circuit type {0:?}")]
    NoActiveVersion(CircuitType),

    #[error("No compatible circuit found for type {0:?}")]
    NoCompatibleCircuit(CircuitType),

    #[error("Unsupported hardware feature: {0}")]
    UnsupportedFeature(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Validation error: {0}")]
    ValidationError(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_circuit_registration() {
        let registry = CircuitRegistry::new();

        let circuit = SpecializedCircuit {
            circuit_type: CircuitType::Aggregation,
            circuit_id: "test_v1.0.0".to_string(),
            size: 1024,
            num_public_inputs: 2,
            num_private_inputs: 10,
            expected_proof_size: 2048,
            config: crate::prover::proof::CircuitConfig::default(),
        };

        let template = CircuitTemplate {
            circuit,
            version: CircuitVersion {
                version: "1.0.0".to_string(),
                commit_hash: "abc123".to_string(),
                build_time: chrono::Utc::now(),
                build_env: "test".to_string(),
            },
            compatibility: CircuitCompatibility {
                min_prover_version: "0.1.0".to_string(),
                max_prover_version: None,
                required_features: vec!["zkp".to_string()],
                supported_platforms: vec!["linux".to_string(), "macos".to_string()],
            },
            performance: CircuitPerformance {
                proof_gen_time_ms: 1000,
                proof_verify_time_ms: 100,
                proof_size_bytes: 2048,
                memory_usage_mb: 512,
                circuit_size: 1024,
                optimization_level: OptimizationLevel::Basic,
            },
            security: CircuitSecurity {
                security_bits: 100,
                trusted_setup_required: false,
                zk_properties: vec![ZKProperty::ZeroKnowledge, ZKProperty::Soundness],
                vulnerabilities: vec![],
            },
            created_at: chrono::Utc::now(),
            modified_at: chrono::Utc::now(),
        };

        // Register circuit
        registry.register_circuit(CircuitType::Aggregation, template.clone()).await.unwrap();

        // Set as active
        registry.set_active_version(CircuitType::Aggregation, "1.0.0".to_string()).await.unwrap();

        // Get active circuit
        let active = registry.get_active_circuit(CircuitType::Aggregation).await.unwrap();
        assert_eq!(active.version.version, "1.0.0");
    }

    #[tokio::test]
    async fn test_usage_stats() {
        let registry = CircuitRegistry::new();

        let circuit_id = "test_circuit";
        registry.update_usage_stats(circuit_id, true, 1000).await;
        registry.update_usage_stats(circuit_id, false, 0).await;
        registry.update_usage_stats(circuit_id, true, 1200).await;

        let stats = registry.get_usage_stats(circuit_id).await.unwrap();
        assert_eq!(stats.total_proofs, 3);
        assert_eq!(stats.successful_proofs, 2);
        assert_eq!(stats.failed_proofs, 1);
        assert!((stats.avg_proof_time_ms - 1100.0).abs() < 1.0);
        assert!((stats.error_rate - (1.0 / 3.0)).abs() < 0.01);
    }

    #[tokio::test]
    async fn test_export_import() {
        let registry = CircuitRegistry::new();

        // Export empty registry
        let json_data = registry.export_to_json().await.unwrap();

        // Import back
        registry.import_from_json(&json_data).await.unwrap();

        // Verify it's still empty
        let circuit_types = registry.list_circuit_types().await;
        assert!(circuit_types.is_empty());
    }
}
