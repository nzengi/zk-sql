//! Security Module for ZK-SQL
//!
//! Provides input validation, size limits, and security checks
//! to prevent DoS attacks and ensure safe operation.

use crate::error::{SecurityError, ZkSqlError};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Security configuration
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    /// Maximum query length in characters
    pub max_query_length: usize,
    /// Maximum number of rows per table
    pub max_rows_per_table: usize,
    /// Maximum number of columns per table
    pub max_columns_per_table: usize,
    /// Maximum depth of nested expressions
    pub max_expression_depth: usize,
    /// Maximum number of joins in a query
    pub max_joins: usize,
    /// Maximum number of subqueries
    pub max_subqueries: usize,
    /// Maximum witness size
    pub max_witness_size: usize,
    /// Maximum proof size in bytes
    pub max_proof_size: usize,
    /// Query timeout
    pub query_timeout: Duration,
    /// Proof generation timeout
    pub proof_timeout: Duration,
    /// Enable input sanitization
    pub sanitize_inputs: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_query_length: 10_000,
            max_rows_per_table: 1_000_000,
            max_columns_per_table: 100,
            max_expression_depth: 50,
            max_joins: 10,
            max_subqueries: 5,
            max_witness_size: 10_000_000,
            max_proof_size: 100_000_000, // 100MB
            query_timeout: Duration::from_secs(60),
            proof_timeout: Duration::from_secs(300),
            sanitize_inputs: true,
        }
    }
}

impl SecurityConfig {
    /// Create a strict security configuration
    pub fn strict() -> Self {
        Self {
            max_query_length: 1_000,
            max_rows_per_table: 100_000,
            max_columns_per_table: 50,
            max_expression_depth: 20,
            max_joins: 5,
            max_subqueries: 2,
            max_witness_size: 1_000_000,
            max_proof_size: 10_000_000,
            query_timeout: Duration::from_secs(30),
            proof_timeout: Duration::from_secs(60),
            sanitize_inputs: true,
        }
    }

    /// Create a permissive configuration (for testing)
    pub fn permissive() -> Self {
        Self {
            max_query_length: 1_000_000,
            max_rows_per_table: 100_000_000,
            max_columns_per_table: 1000,
            max_expression_depth: 1000,
            max_joins: 100,
            max_subqueries: 100,
            max_witness_size: 1_000_000_000,
            max_proof_size: 1_000_000_000,
            query_timeout: Duration::from_secs(3600),
            proof_timeout: Duration::from_secs(3600),
            sanitize_inputs: false,
        }
    }
}

/// Input validator
pub struct InputValidator {
    config: SecurityConfig,
}

impl InputValidator {
    /// Create a new input validator
    pub fn new(config: SecurityConfig) -> Self {
        Self { config }
    }

    /// Create with default configuration
    pub fn default_config() -> Self {
        Self::new(SecurityConfig::default())
    }

    /// Validate SQL query
    pub fn validate_query(&self, query: &str) -> Result<(), SecurityError> {
        // Check length
        if query.len() > self.config.max_query_length {
            return Err(SecurityError::SizeLimitExceeded {
                limit: self.config.max_query_length,
                actual: query.len(),
            });
        }

        // Check for dangerous patterns
        if self.config.sanitize_inputs {
            self.check_dangerous_patterns(query)?;
        }

        // Check expression depth
        let depth = self.calculate_expression_depth(query);
        if depth > self.config.max_expression_depth {
            return Err(SecurityError::DepthLimitExceeded {
                limit: self.config.max_expression_depth,
                actual: depth,
            });
        }

        // Count joins
        let join_count = query.to_uppercase().matches("JOIN").count();
        if join_count > self.config.max_joins {
            return Err(SecurityError::ValidationFailed {
                reason: format!(
                    "Too many JOINs: {} (max {})",
                    join_count, self.config.max_joins
                ),
            });
        }

        // Count subqueries
        let subquery_count = query.matches('(').count();
        if subquery_count > self.config.max_subqueries + 5 {
            // Allow some for expressions
            return Err(SecurityError::ValidationFailed {
                reason: format!(
                    "Too many nested expressions: {} (max {})",
                    subquery_count,
                    self.config.max_subqueries + 5
                ),
            });
        }

        Ok(())
    }

    /// Validate table size
    pub fn validate_table_size(&self, rows: usize, columns: usize) -> Result<(), SecurityError> {
        if rows > self.config.max_rows_per_table {
            return Err(SecurityError::SizeLimitExceeded {
                limit: self.config.max_rows_per_table,
                actual: rows,
            });
        }

        if columns > self.config.max_columns_per_table {
            return Err(SecurityError::SizeLimitExceeded {
                limit: self.config.max_columns_per_table,
                actual: columns,
            });
        }

        Ok(())
    }

    /// Validate witness size
    pub fn validate_witness_size(&self, size: usize) -> Result<(), SecurityError> {
        if size > self.config.max_witness_size {
            return Err(SecurityError::SizeLimitExceeded {
                limit: self.config.max_witness_size,
                actual: size,
            });
        }
        Ok(())
    }

    /// Validate proof size
    pub fn validate_proof_size(&self, size: usize) -> Result<(), SecurityError> {
        if size > self.config.max_proof_size {
            return Err(SecurityError::SizeLimitExceeded {
                limit: self.config.max_proof_size,
                actual: size,
            });
        }
        Ok(())
    }

    /// Check for dangerous SQL patterns
    fn check_dangerous_patterns(&self, query: &str) -> Result<(), SecurityError> {
        let upper = query.to_uppercase();

        // Check for comment injection
        if query.contains("--") || query.contains("/*") {
            return Err(SecurityError::ValidationFailed {
                reason: "SQL comments not allowed".to_string(),
            });
        }

        // Check for multiple statements
        let semicolon_count = query.matches(';').count();
        if semicolon_count > 1 {
            return Err(SecurityError::ValidationFailed {
                reason: "Multiple SQL statements not allowed".to_string(),
            });
        }

        // Check for dangerous keywords in ZK context
        let dangerous_keywords = [
            "DROP",
            "TRUNCATE",
            "ALTER",
            "CREATE INDEX",
            "GRANT",
            "REVOKE",
        ];
        for keyword in dangerous_keywords {
            if upper.contains(keyword) {
                return Err(SecurityError::ValidationFailed {
                    reason: format!("Dangerous keyword '{}' not allowed", keyword),
                });
            }
        }

        Ok(())
    }

    /// Calculate expression depth
    fn calculate_expression_depth(&self, query: &str) -> usize {
        let mut max_depth: usize = 0;
        let mut current_depth: usize = 0;

        for ch in query.chars() {
            match ch {
                '(' => {
                    current_depth += 1;
                    max_depth = max_depth.max(current_depth);
                }
                ')' => {
                    current_depth = current_depth.saturating_sub(1);
                }
                _ => {}
            }
        }

        max_depth
    }
}

/// Secure memory wrapper that zeroizes on drop
#[derive(Clone)]
pub struct SecureBuffer {
    data: Vec<u8>,
}

impl SecureBuffer {
    /// Create a new secure buffer
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Create from slice
    pub fn from_slice(slice: &[u8]) -> Self {
        Self {
            data: slice.to_vec(),
        }
    }

    /// Get reference to data
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Get mutable reference to data
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Get length
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

impl Drop for SecureBuffer {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl Zeroize for SecureBuffer {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

/// Timeout guard for operations
pub struct TimeoutGuard {
    start: Instant,
    timeout: Duration,
    operation: String,
}

impl TimeoutGuard {
    /// Create a new timeout guard
    pub fn new(timeout: Duration, operation: impl Into<String>) -> Self {
        Self {
            start: Instant::now(),
            timeout,
            operation: operation.into(),
        }
    }

    /// Check if timeout has been exceeded
    pub fn check(&self) -> Result<(), ZkSqlError> {
        if self.start.elapsed() > self.timeout {
            Err(ZkSqlError::Internal(format!(
                "Operation '{}' timed out after {:?}",
                self.operation, self.timeout
            )))
        } else {
            Ok(())
        }
    }

    /// Get elapsed time
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    /// Get remaining time
    pub fn remaining(&self) -> Duration {
        self.timeout.saturating_sub(self.start.elapsed())
    }
}

/// Rate limiter for operations
pub struct RateLimiter {
    max_requests: usize,
    window: Duration,
    requests: std::sync::Mutex<Vec<Instant>>,
}

impl RateLimiter {
    /// Create a new rate limiter
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            max_requests,
            window,
            requests: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Check if request is allowed
    pub fn check(&self) -> Result<(), SecurityError> {
        let mut requests = self.requests.lock().unwrap();
        let now = Instant::now();

        // Remove old requests
        requests.retain(|&t| now.duration_since(t) < self.window);

        if requests.len() >= self.max_requests {
            return Err(SecurityError::RateLimitExceeded);
        }

        requests.push(now);
        Ok(())
    }

    /// Get current request count
    pub fn current_count(&self) -> usize {
        let requests = self.requests.lock().unwrap();
        let now = Instant::now();
        requests
            .iter()
            .filter(|&&t| now.duration_since(t) < self.window)
            .count()
    }
}

/// Sanitize string input
pub fn sanitize_string(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_' || *c == ' ' || *c == '.')
        .collect()
}

/// Sanitize identifier (table/column name)
pub fn sanitize_identifier(input: &str) -> Result<String, SecurityError> {
    // Check length
    if input.is_empty() || input.len() > 128 {
        return Err(SecurityError::ValidationFailed {
            reason: "Identifier must be 1-128 characters".to_string(),
        });
    }

    // Check first character
    let first = input.chars().next().unwrap();
    if !first.is_alphabetic() && first != '_' {
        return Err(SecurityError::ValidationFailed {
            reason: "Identifier must start with letter or underscore".to_string(),
        });
    }

    // Check all characters
    for ch in input.chars() {
        if !ch.is_alphanumeric() && ch != '_' {
            return Err(SecurityError::ValidationFailed {
                reason: format!("Invalid character '{}' in identifier", ch),
            });
        }
    }

    Ok(input.to_string())
}

/// Validate numeric value is within field bounds
pub fn validate_field_value(value: u64) -> Result<(), SecurityError> {
    // Goldilocks field prime: 2^64 - 2^32 + 1
    const GOLDILOCKS_PRIME: u64 = 0xFFFFFFFF00000001;

    if value >= GOLDILOCKS_PRIME {
        return Err(SecurityError::ValidationFailed {
            reason: format!("Value {} exceeds field modulus", value),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_validation() {
        let validator = InputValidator::default_config();

        // Valid query
        assert!(validator.validate_query("SELECT * FROM users").is_ok());

        // Query too long
        let long_query = "SELECT ".to_string() + &"a".repeat(20_000);
        assert!(validator.validate_query(&long_query).is_err());
    }

    #[test]
    fn test_dangerous_patterns() {
        let validator = InputValidator::default_config();

        // SQL injection attempt
        assert!(validator
            .validate_query("SELECT * FROM users -- comment")
            .is_err());

        // Multiple statements
        assert!(validator
            .validate_query("SELECT *; DROP TABLE users;")
            .is_err());

        // Dangerous keywords
        assert!(validator.validate_query("DROP TABLE users").is_err());
    }

    #[test]
    fn test_expression_depth() {
        let validator = InputValidator::new(SecurityConfig {
            max_expression_depth: 5,
            ..Default::default()
        });

        // Within limit
        assert!(validator.validate_query("SELECT ((a + b))").is_ok());

        // Exceeds limit
        assert!(validator
            .validate_query("SELECT ((((((((a))))))))")
            .is_err());
    }

    #[test]
    fn test_secure_buffer() {
        let mut buffer = SecureBuffer::new(vec![1, 2, 3, 4, 5]);
        assert_eq!(buffer.len(), 5);
        assert_eq!(buffer.as_slice(), &[1, 2, 3, 4, 5]);

        buffer.zeroize();
        assert!(buffer.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_rate_limiter() {
        let limiter = RateLimiter::new(3, Duration::from_secs(1));

        assert!(limiter.check().is_ok());
        assert!(limiter.check().is_ok());
        assert!(limiter.check().is_ok());
        assert!(limiter.check().is_err()); // Rate limit exceeded
    }

    #[test]
    fn test_sanitize_identifier() {
        assert!(sanitize_identifier("valid_name").is_ok());
        assert!(sanitize_identifier("_also_valid").is_ok());
        assert!(sanitize_identifier("123invalid").is_err());
        assert!(sanitize_identifier("invalid-name").is_err());
        assert!(sanitize_identifier("").is_err());
    }

    #[test]
    fn test_timeout_guard() {
        let guard = TimeoutGuard::new(Duration::from_secs(10), "test");
        assert!(guard.check().is_ok());
        assert!(guard.remaining() > Duration::from_secs(9));
    }
}
