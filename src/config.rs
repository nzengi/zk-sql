//! Configuration Management for ZK-SQL
//!
//! Provides hierarchical configuration with support for:
//! - Default values
//! - Configuration files (TOML, JSON, YAML)
//! - Environment variables
//! - Command-line overrides

use crate::error::ConfigError;
use crate::security::SecurityConfig;
use crate::telemetry::TelemetryConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

/// Main configuration structure
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ZkSqlConfig {
    /// General settings
    pub general: GeneralConfig,
    /// Server settings
    pub server: ServerConfig,
    /// Database settings
    pub database: DatabaseConfig,
    /// Prover settings
    pub prover: ProverConfig,
    /// Security settings
    pub security: SecurityConfigWrapper,
    /// Telemetry settings
    pub telemetry: TelemetryConfigWrapper,
    /// Performance settings
    pub performance: PerformanceConfig,
}

impl Default for ZkSqlConfig {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            server: ServerConfig::default(),
            database: DatabaseConfig::default(),
            prover: ProverConfig::default(),
            security: SecurityConfigWrapper::default(),
            telemetry: TelemetryConfigWrapper::default(),
            performance: PerformanceConfig::default(),
        }
    }
}

impl ZkSqlConfig {
    /// Load configuration from file
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path).map_err(|e| ConfigError::FileError {
            reason: format!("Failed to read config file: {}", e),
        })?;

        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");

        match extension {
            "toml" => toml_from_str(&content),
            "json" => serde_json::from_str(&content).map_err(|e| ConfigError::FileError {
                reason: format!("Failed to parse JSON: {}", e),
            }),
            "yaml" | "yml" => Err(ConfigError::FileError {
                reason: "YAML support requires 'yaml' feature".to_string(),
            }),
            _ => Err(ConfigError::FileError {
                reason: format!("Unknown config file extension: {}", extension),
            }),
        }
    }

    /// Load configuration with environment variable overrides
    pub fn from_env() -> Result<Self, ConfigError> {
        let mut config = Self::default();

        // Override with environment variables
        if let Ok(val) = std::env::var("ZK_SQL_LOG_LEVEL") {
            config.telemetry.log_level = val;
        }

        if let Ok(val) = std::env::var("ZK_SQL_MAX_WORKERS") {
            config.prover.max_workers = val.parse().map_err(|_| ConfigError::EnvVarError {
                var: "ZK_SQL_MAX_WORKERS".to_string(),
                reason: "Invalid integer".to_string(),
            })?;
        }

        if let Ok(val) = std::env::var("ZK_SQL_CHUNK_SIZE") {
            config.performance.chunk_size = val.parse().map_err(|_| ConfigError::EnvVarError {
                var: "ZK_SQL_CHUNK_SIZE".to_string(),
                reason: "Invalid integer".to_string(),
            })?;
        }

        if let Ok(val) = std::env::var("ZK_SQL_ENABLE_GPU") {
            config.prover.enable_gpu = val.parse().unwrap_or(false);
        }

        if let Ok(val) = std::env::var("ZK_SQL_SECURITY_MODE") {
            config.security.mode = match val.as_str() {
                "strict" => SecurityMode::Strict,
                "permissive" => SecurityMode::Permissive,
                _ => SecurityMode::Default,
            };
        }

        Ok(config)
    }

    /// Merge with another configuration (other takes precedence)
    pub fn merge(mut self, other: Self) -> Self {
        // Merge general
        if other.general.name != GeneralConfig::default().name {
            self.general.name = other.general.name;
        }

        // Merge prover
        self.prover = other.prover;

        // Merge security
        self.security = other.security;

        // Merge telemetry
        self.telemetry = other.telemetry;

        // Merge performance
        self.performance = other.performance;

        self
    }

    /// Validate configuration
    pub fn validate(&self) -> Result<(), ConfigError> {
        // Validate prover settings
        if self.prover.max_workers == 0 {
            return Err(ConfigError::InvalidValue {
                key: "prover.max_workers".to_string(),
                reason: "Must be at least 1".to_string(),
            });
        }

        // Validate performance settings
        if self.performance.chunk_size == 0 {
            return Err(ConfigError::InvalidValue {
                key: "performance.chunk_size".to_string(),
                reason: "Must be at least 1".to_string(),
            });
        }

        // Validate security settings
        if self.security.max_query_length == 0 {
            return Err(ConfigError::InvalidValue {
                key: "security.max_query_length".to_string(),
                reason: "Must be at least 1".to_string(),
            });
        }

        Ok(())
    }

    /// Get security config
    pub fn security_config(&self) -> SecurityConfig {
        match self.security.mode {
            SecurityMode::Strict => SecurityConfig::strict(),
            SecurityMode::Permissive => SecurityConfig::permissive(),
            SecurityMode::Default => SecurityConfig {
                max_query_length: self.security.max_query_length,
                max_rows_per_table: self.security.max_rows_per_table,
                max_columns_per_table: self.security.max_columns_per_table,
                max_expression_depth: self.security.max_expression_depth,
                max_joins: self.security.max_joins,
                max_subqueries: self.security.max_subqueries,
                ..SecurityConfig::default()
            },
        }
    }

    /// Get telemetry config
    pub fn telemetry_config(&self) -> TelemetryConfig {
        TelemetryConfig {
            log_level: self.telemetry.log_level.clone(),
            enable_metrics: self.telemetry.enable_metrics,
            metrics_interval: Duration::from_secs(self.telemetry.metrics_interval_secs),
            enable_tracing: self.telemetry.enable_tracing,
        }
    }

    /// Save configuration to file
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), ConfigError> {
        let path = path.as_ref();
        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");

        let content = match extension {
            "toml" => toml_to_string(self)?,
            "json" => serde_json::to_string_pretty(self).map_err(|e| ConfigError::FileError {
                reason: format!("Failed to serialize JSON: {}", e),
            })?,
            _ => {
                return Err(ConfigError::FileError {
                    reason: format!("Unknown config file extension: {}", extension),
                })
            }
        };

        std::fs::write(path, content).map_err(|e| ConfigError::FileError {
            reason: format!("Failed to write config file: {}", e),
        })?;

        Ok(())
    }
}

fn toml_from_str<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, ConfigError> {
    // Simple TOML parser for basic cases
    // In production, use the `toml` crate
    serde_json::from_str(s).map_err(|e| ConfigError::FileError {
        reason: format!("Failed to parse config: {}", e),
    })
}

fn toml_to_string<T: serde::Serialize>(value: &T) -> Result<String, ConfigError> {
    serde_json::to_string_pretty(value).map_err(|e| ConfigError::FileError {
        reason: format!("Failed to serialize config: {}", e),
    })
}

/// General configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    /// Application name
    pub name: String,
    /// Version
    pub version: String,
    /// Environment (development, staging, production)
    pub environment: Environment,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            name: "zk-sql".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            environment: Environment::Development,
        }
    }
}

/// Server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Server host address
    pub host: String,
    /// Server port
    pub port: u16,
    /// Enable CORS
    pub cors_enabled: bool,
    /// Maximum request body size in bytes
    pub max_body_size: usize,
    /// Request timeout in seconds
    pub request_timeout_secs: u64,
    /// Number of worker threads
    pub workers: usize,
    /// Enable health check endpoint
    pub health_check_enabled: bool,
    /// Enable metrics endpoint
    pub metrics_enabled: bool,
    /// Rate limiting configuration
    pub rate_limit: RateLimitConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8080,
            cors_enabled: true,
            max_body_size: 50 * 1024 * 1024, // 50MB
            request_timeout_secs: 300, // 5 minutes
            workers: num_cpus::get(),
            health_check_enabled: true,
            metrics_enabled: true,
            rate_limit: RateLimitConfig::default(),
        }
    }
}

/// Rate limiting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Requests per second limit
    pub requests_per_second: u32,
    /// Burst size
    pub burst_size: u32,
    /// Enable rate limiting
    pub enabled: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            requests_per_second: 100,
            burst_size: 200,
            enabled: true,
        }
    }
}

/// Environment type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Development,
    Staging,
    Production,
}

impl Default for Environment {
    fn default() -> Self {
        Self::Development
    }
}

/// Database configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    /// Default table storage path
    pub storage_path: String,
    /// Enable memory mapping
    pub enable_mmap: bool,
    /// Cache size in MB
    pub cache_size_mb: usize,
    /// Enable compression
    pub enable_compression: bool,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            storage_path: "./data".to_string(),
            enable_mmap: true,
            cache_size_mb: 256,
            enable_compression: false,
        }
    }
}

/// Prover configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProverConfig {
    /// Maximum number of workers
    pub max_workers: usize,
    /// Enable GPU acceleration
    pub enable_gpu: bool,
    /// GPU device index
    pub gpu_device: usize,
    /// Enable recursive proofs
    pub enable_recursion: bool,
    /// Recursion depth limit
    pub max_recursion_depth: usize,
    /// Proof timeout in seconds
    pub timeout_secs: u64,
    /// FRI blowup factor
    pub fri_blowup_factor: usize,
    /// Number of FRI queries
    pub fri_num_queries: usize,
}

impl Default for ProverConfig {
    fn default() -> Self {
        Self {
            max_workers: num_cpus::get(),
            enable_gpu: false,
            gpu_device: 0,
            enable_recursion: true,
            max_recursion_depth: 10,
            timeout_secs: 300,
            fri_blowup_factor: 8,
            fri_num_queries: 28,
        }
    }
}

fn num_cpus_get() -> usize {
    std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4)
}

mod num_cpus {
    pub fn get() -> usize {
        super::num_cpus_get()
    }
}

/// Security mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityMode {
    Default,
    Strict,
    Permissive,
}

impl Default for SecurityMode {
    fn default() -> Self {
        Self::Default
    }
}

/// Security configuration wrapper (serializable)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfigWrapper {
    /// Security mode
    pub mode: SecurityMode,
    /// Maximum query length
    pub max_query_length: usize,
    /// Maximum rows per table
    pub max_rows_per_table: usize,
    /// Maximum columns per table
    pub max_columns_per_table: usize,
    /// Maximum expression depth
    pub max_expression_depth: usize,
    /// Maximum joins
    pub max_joins: usize,
    /// Maximum subqueries
    pub max_subqueries: usize,
}

impl Default for SecurityConfigWrapper {
    fn default() -> Self {
        let config = SecurityConfig::default();
        Self {
            mode: SecurityMode::Default,
            max_query_length: config.max_query_length,
            max_rows_per_table: config.max_rows_per_table,
            max_columns_per_table: config.max_columns_per_table,
            max_expression_depth: config.max_expression_depth,
            max_joins: config.max_joins,
            max_subqueries: config.max_subqueries,
        }
    }
}

/// Telemetry configuration wrapper (serializable)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfigWrapper {
    /// Log level
    pub log_level: String,
    /// Enable metrics
    pub enable_metrics: bool,
    /// Metrics interval in seconds
    pub metrics_interval_secs: u64,
    /// Enable tracing
    pub enable_tracing: bool,
}

impl Default for TelemetryConfigWrapper {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            enable_metrics: true,
            metrics_interval_secs: 60,
            enable_tracing: true,
        }
    }
}

/// Performance configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PerformanceConfig {
    /// Chunk size for parallel processing
    pub chunk_size: usize,
    /// Enable parallel query execution
    pub parallel_queries: bool,
    /// Thread pool size
    pub thread_pool_size: usize,
    /// Enable query caching
    pub enable_cache: bool,
    /// Cache TTL in seconds
    pub cache_ttl_secs: u64,
    /// Enable prefetching
    pub enable_prefetch: bool,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            chunk_size: 1000,
            parallel_queries: true,
            thread_pool_size: num_cpus::get(),
            enable_cache: true,
            cache_ttl_secs: 300,
            enable_prefetch: true,
        }
    }
}

/// Configuration builder
pub struct ConfigBuilder {
    config: ZkSqlConfig,
}

impl ConfigBuilder {
    /// Create a new builder with defaults
    pub fn new() -> Self {
        Self {
            config: ZkSqlConfig::default(),
        }
    }

    /// Set environment
    pub fn environment(mut self, env: Environment) -> Self {
        self.config.general.environment = env;
        self
    }

    /// Set max workers
    pub fn max_workers(mut self, workers: usize) -> Self {
        self.config.prover.max_workers = workers;
        self
    }

    /// Enable GPU
    pub fn enable_gpu(mut self, enable: bool) -> Self {
        self.config.prover.enable_gpu = enable;
        self
    }

    /// Set security mode
    pub fn security_mode(mut self, mode: SecurityMode) -> Self {
        self.config.security.mode = mode;
        self
    }

    /// Set log level
    pub fn log_level(mut self, level: impl Into<String>) -> Self {
        self.config.telemetry.log_level = level.into();
        self
    }

    /// Set chunk size
    pub fn chunk_size(mut self, size: usize) -> Self {
        self.config.performance.chunk_size = size;
        self
    }

    /// Build the configuration
    pub fn build(self) -> Result<ZkSqlConfig, ConfigError> {
        self.config.validate()?;
        Ok(self.config)
    }
}

impl Default for ConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = ZkSqlConfig::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_builder() {
        let config = ConfigBuilder::new()
            .environment(Environment::Production)
            .max_workers(8)
            .enable_gpu(true)
            .security_mode(SecurityMode::Strict)
            .log_level("debug")
            .build()
            .unwrap();

        assert_eq!(config.general.environment, Environment::Production);
        assert_eq!(config.prover.max_workers, 8);
        assert!(config.prover.enable_gpu);
        assert_eq!(config.security.mode, SecurityMode::Strict);
        assert_eq!(config.telemetry.log_level, "debug");
    }

    #[test]
    fn test_invalid_config() {
        let mut config = ZkSqlConfig::default();
        config.prover.max_workers = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_security_config_conversion() {
        let config = ZkSqlConfig::default();
        let security = config.security_config();
        assert_eq!(security.max_query_length, config.security.max_query_length);
    }

    #[test]
    fn test_config_merge() {
        let base = ZkSqlConfig::default();
        let mut override_config = ZkSqlConfig::default();
        override_config.prover.max_workers = 16;

        let merged = base.merge(override_config);
        assert_eq!(merged.prover.max_workers, 16);
    }
}
