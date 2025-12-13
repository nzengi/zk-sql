//! Monitoring and Metrics for Production Deployment
//!
//! Comprehensive monitoring with Prometheus metrics, health checks,
//! and performance tracking for production deployments.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use prometheus::{Encoder, Gauge, Counter, Histogram, TextEncoder, register_gauge, register_counter, register_histogram};

/// Global metrics registry
#[derive(Clone)]
pub struct MetricsRegistry {
    /// Request counters
    pub requests_total: Counter,
    /// Request duration histogram
    pub request_duration: Histogram,
    /// Active connections gauge
    pub active_connections: Gauge,
    /// Proof generation counter
    pub proofs_generated: Counter,
    /// Proof verification counter
    pub proofs_verified: Counter,
    /// Feature extraction counter
    pub features_extracted: Counter,
    /// Error counter
    pub errors_total: Counter,
    /// Memory usage gauge
    pub memory_usage: Gauge,
    /// CPU usage gauge
    pub cpu_usage: Gauge,
    /// Custom metrics (stored as individual fields since prometheus::core::Metric can't be dyn)
    pub custom_counters: Arc<RwLock<HashMap<String, Counter>>>,
    pub custom_gauges: Arc<RwLock<HashMap<String, Gauge>>>,
    pub custom_histograms: Arc<RwLock<HashMap<String, Histogram>>>,
}

impl MetricsRegistry {
    /// Create new metrics registry
    pub fn new() -> Result<Self, prometheus::Error> {
        Ok(Self {
            requests_total: register_counter!("zk_sql_requests_total", "Total number of requests")?,
            request_duration: register_histogram!("zk_sql_request_duration_seconds", "Request duration in seconds")?,
            active_connections: register_gauge!("zk_sql_active_connections", "Number of active connections")?,
            proofs_generated: register_counter!("zk_sql_proofs_generated_total", "Total number of proofs generated")?,
            proofs_verified: register_counter!("zk_sql_proofs_verified_total", "Total number of proofs verified")?,
            features_extracted: register_counter!("zk_sql_features_extracted_total", "Total number of features extracted")?,
            errors_total: register_counter!("zk_sql_errors_total", "Total number of errors")?,
            memory_usage: register_gauge!("zk_sql_memory_usage_bytes", "Memory usage in bytes")?,
            cpu_usage: register_gauge!("zk_sql_cpu_usage_percent", "CPU usage percentage")?,
            custom_counters: Arc::new(RwLock::new(HashMap::new())),
            custom_gauges: Arc::new(RwLock::new(HashMap::new())),
            custom_histograms: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Get metrics in Prometheus format
    pub async fn gather(&self) -> Result<String, prometheus::Error> {
        let encoder = TextEncoder::new();
        let metric_families = prometheus::gather();
        let mut buffer = Vec::new();
        encoder.encode(&metric_families, &mut buffer)?;
        Ok(String::from_utf8(buffer).unwrap_or_default())
    }

    /// Record request
    pub fn record_request(&self, _method: &str, _endpoint: &str, _status: u16, duration: Duration) {
        self.requests_total.inc();
        self.request_duration.observe(duration.as_secs_f64());

        // Record method-specific metrics
        // In a real implementation, you might have separate counters for each endpoint
    }

    /// Record proof generation
    pub fn record_proof_generation(&self, _circuit_type: &str, _duration: Duration) {
        self.proofs_generated.inc();

        // Record circuit-specific metrics
        // Could add labels for circuit types
    }

    /// Record proof verification
    pub fn record_proof_verification(&self, success: bool, _duration: Duration) {
        self.proofs_verified.inc();

        if !success {
            self.errors_total.inc();
        }
    }

    /// Record feature extraction
    pub fn record_feature_extraction(&self, _feature_type: &str, _duration: Duration) {
        self.features_extracted.inc();

        // Could add feature-type specific metrics
    }

    /// Update system metrics
    pub async fn update_system_metrics(&self) {
        // Memory usage
        if let Ok(usage) = sys_info::mem_info() {
            self.memory_usage.set((usage.total - usage.free) as f64);
        }

        // CPU usage (simplified)
        // In production, you'd use a more sophisticated CPU monitoring library
        self.cpu_usage.set(50.0); // Mock value
    }

    /// Create custom metric
    pub async fn create_custom_metric(
        &self,
        name: String,
        help: String,
        metric_type: MetricType,
    ) -> Result<(), prometheus::Error> {
        match metric_type {
            MetricType::Counter => {
                let metric = register_counter!(name.clone(), help)?;
                let mut custom_counters = self.custom_counters.write().await;
                custom_counters.insert(name, metric);
            }
            MetricType::Gauge => {
                let metric = register_gauge!(name.clone(), help)?;
                let mut custom_gauges = self.custom_gauges.write().await;
                custom_gauges.insert(name, metric);
            }
            MetricType::Histogram => {
                let metric = register_histogram!(name.clone(), help)?;
                let mut custom_histograms = self.custom_histograms.write().await;
                custom_histograms.insert(name, metric);
            }
        };

        Ok(())
    }
}

/// Metric types
#[derive(Debug, Clone)]
pub enum MetricType {
    Counter,
    Gauge,
    Histogram,
}

/// Health checker for service health monitoring
#[derive(Clone)]
pub struct HealthChecker {
    /// Service components and their health status
    components: Arc<RwLock<HashMap<String, ComponentHealth>>>,
    /// Overall system health
    system_healthy: Arc<RwLock<bool>>,
}

#[derive(Debug, Clone)]
pub struct ComponentHealth {
    /// Component name
    pub name: String,
    /// Health status
    pub healthy: bool,
    /// Last check time
    pub last_check: Instant,
    /// Check interval
    pub check_interval: Duration,
    /// Error message (if unhealthy)
    pub error_message: Option<String>,
    /// Additional metadata
    pub metadata: HashMap<String, String>,
}

impl HealthChecker {
    /// Create new health checker
    pub fn new() -> Self {
        Self {
            components: Arc::new(RwLock::new(HashMap::new())),
            system_healthy: Arc::new(RwLock::new(true)),
        }
    }

    /// Register a health check component
    pub async fn register_component(
        &self,
        name: String,
        check_interval: Duration,
        metadata: HashMap<String, String>,
    ) {
        let component = ComponentHealth {
            name: name.clone(),
            healthy: true,
            last_check: Instant::now(),
            check_interval,
            error_message: None,
            metadata,
        };

        let mut components = self.components.write().await;
        components.insert(name, component);
    }

    /// Update component health
    pub async fn update_component_health(
        &self,
        name: &str,
        healthy: bool,
        error_message: Option<String>,
    ) {
        let mut components = self.components.write().await;
        if let Some(component) = components.get_mut(name) {
            component.healthy = healthy;
            component.last_check = Instant::now();
            component.error_message = error_message;
        }

        // Update overall system health
        let all_healthy = components.values().all(|c| c.healthy);
        let mut system_healthy = self.system_healthy.write().await;
        *system_healthy = all_healthy;
    }

    /// Get component health
    pub async fn get_component_health(&self, name: &str) -> Option<ComponentHealth> {
        let components = self.components.read().await;
        components.get(name).cloned()
    }

    /// Get all component health statuses
    pub async fn get_all_health(&self) -> HashMap<String, ComponentHealth> {
        self.components.read().await.clone()
    }

    /// Check if system is healthy
    pub async fn is_system_healthy(&self) -> bool {
        *self.system_healthy.read().await
    }

    /// Run health checks
    pub async fn run_health_checks(&self) {
        let components = self.components.read().await.clone();

        for (name, component) in components {
            if component.last_check.elapsed() >= component.check_interval {
                // Run actual health check (mock implementation)
                let healthy = self.perform_health_check(&name).await;
                let error_message = if healthy { None } else { Some(format!("{} is unhealthy", name)) };

                self.update_component_health(&name, healthy, error_message).await;
            }
        }
    }

    /// Perform health check for a component (mock implementation)
    async fn perform_health_check(&self, component_name: &str) -> bool {
        match component_name {
            "database" => {
                // Check database connectivity
                // In real implementation: ping database
                true
            }
            "prover" => {
                // Check prover functionality
                // In real implementation: try to create a small proof
                true
            }
            "verifier" => {
                // Check verifier functionality
                true
            }
            "api_server" => {
                // Check API server responsiveness
                true
            }
            _ => true,
        }
    }
}

/// Alert manager for production monitoring
#[derive(Clone)]
pub struct AlertManager {
    /// Alert rules
    rules: Arc<RwLock<Vec<AlertRule>>>,
    /// Active alerts
    active_alerts: Arc<RwLock<Vec<Alert>>>,
}

#[derive(Debug, Clone)]
pub struct AlertRule {
    /// Rule name
    pub name: String,
    /// Alert condition
    pub condition: AlertCondition,
    /// Severity level
    pub severity: AlertSeverity,
    /// Cooldown period
    pub cooldown: Duration,
    /// Last triggered
    pub last_triggered: Option<Instant>,
}

#[derive(Debug, Clone)]
pub struct Alert {
    /// Alert ID
    pub id: String,
    /// Rule name
    pub rule_name: String,
    /// Severity
    pub severity: AlertSeverity,
    /// Message
    pub message: String,
    /// Timestamp
    pub timestamp: Instant,
    /// Resolved status
    pub resolved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Debug, Clone)]
pub enum AlertCondition {
    /// Metric value above threshold
    MetricAbove { metric_name: String, threshold: f64 },
    /// Metric value below threshold
    MetricBelow { metric_name: String, threshold: f64 },
    /// Error rate above threshold
    ErrorRateAbove { rate: f64 },
    /// Component unhealthy
    ComponentUnhealthy { component_name: String },
}

impl AlertManager {
    /// Create new alert manager
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RwLock::new(Vec::new())),
            active_alerts: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Add alert rule
    pub async fn add_rule(&self, rule: AlertRule) {
        let mut rules = self.rules.write().await;
        rules.push(rule);
    }

    /// Evaluate alert rules
    pub async fn evaluate_rules(&self, metrics: &MetricsRegistry, health_checker: &HealthChecker) {
        let rules = self.rules.read().await.clone();

        for rule in rules {
            // Check cooldown
            if let Some(last_triggered) = rule.last_triggered {
                if last_triggered.elapsed() < rule.cooldown {
                    continue;
                }
            }

            // Evaluate condition
            let triggered = self.evaluate_condition(&rule.condition, metrics, health_checker).await;

            if triggered {
                self.trigger_alert(&rule).await;
            }
        }
    }

    /// Evaluate alert condition
    async fn evaluate_condition(
        &self,
        condition: &AlertCondition,
        _metrics: &MetricsRegistry,
        health_checker: &HealthChecker,
    ) -> bool {
        match condition {
            AlertCondition::MetricAbove { metric_name: _, threshold: _ } => {
                // In real implementation, query Prometheus metrics
                // Mock implementation
                false
            }
            AlertCondition::MetricBelow { metric_name: _, threshold: _ } => {
                false
            }
            AlertCondition::ErrorRateAbove { rate: _ } => {
                false
            }
            AlertCondition::ComponentUnhealthy { component_name } => {
                let health = health_checker.get_component_health(component_name).await;
                health.map(|h| !h.healthy).unwrap_or(false)
            }
        }
    }

    /// Trigger alert
    async fn trigger_alert(&self, rule: &AlertRule) {
        let alert = Alert {
            id: format!("alert_{}", uuid::Uuid::new_v4()),
            rule_name: rule.name.clone(),
            severity: rule.severity.clone(),
            message: format!("Alert triggered: {}", rule.name),
            timestamp: Instant::now(),
            resolved: false,
        };

        let mut active_alerts = self.active_alerts.write().await;
        active_alerts.push(alert);

        // In production, this would send notifications (email, Slack, PagerDuty, etc.)
        println!("🚨 ALERT: {}", rule.name);
    }

    /// Get active alerts
    pub async fn get_active_alerts(&self) -> Vec<Alert> {
        self.active_alerts.read().await.clone()
    }

    /// Resolve alert
    pub async fn resolve_alert(&self, alert_id: &str) {
        let mut active_alerts = self.active_alerts.write().await;
        if let Some(alert) = active_alerts.iter_mut().find(|a| a.id == alert_id) {
            alert.resolved = true;
        }
    }
}

/// Performance profiler for detailed performance analysis
pub struct PerformanceProfiler {
    /// Performance traces
    traces: Arc<RwLock<HashMap<String, PerformanceTrace>>>,
}

#[derive(Debug, Clone)]
pub struct PerformanceTrace {
    /// Trace ID
    pub id: String,
    /// Operation name
    pub operation: String,
    /// Start time
    pub start_time: Instant,
    /// End time
    pub end_time: Option<Instant>,
    /// Duration
    pub duration: Option<Duration>,
    /// Metadata
    pub metadata: HashMap<String, String>,
    /// Sub-traces
    pub sub_traces: Vec<PerformanceTrace>,
}

impl PerformanceProfiler {
    /// Create new profiler
    pub fn new() -> Self {
        Self {
            traces: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Start tracing operation
    pub async fn start_trace(&self, operation: &str, metadata: HashMap<String, String>) -> String {
        let trace_id = format!("trace_{}", uuid::Uuid::new_v4());

        let trace = PerformanceTrace {
            id: trace_id.clone(),
            operation: operation.to_string(),
            start_time: Instant::now(),
            end_time: None,
            duration: None,
            metadata,
            sub_traces: Vec::new(),
        };

        let mut traces = self.traces.write().await;
        traces.insert(trace_id.clone(), trace);

        trace_id
    }

    /// End tracing operation
    pub async fn end_trace(&self, trace_id: &str) {
        let mut traces = self.traces.write().await;
        if let Some(trace) = traces.get_mut(trace_id) {
            trace.end_time = Some(Instant::now());
            trace.duration = trace.end_time.map(|end| end.duration_since(trace.start_time));
        }
    }

    /// Add sub-trace
    pub async fn add_sub_trace(&self, parent_trace_id: &str, sub_trace: PerformanceTrace) {
        let mut traces = self.traces.write().await;
        if let Some(trace) = traces.get_mut(parent_trace_id) {
            trace.sub_traces.push(sub_trace);
        }
    }

    /// Get trace
    pub async fn get_trace(&self, trace_id: &str) -> Option<PerformanceTrace> {
        let traces = self.traces.read().await;
        traces.get(trace_id).cloned()
    }

    /// Get all traces
    pub async fn get_all_traces(&self) -> HashMap<String, PerformanceTrace> {
        self.traces.read().await.clone()
    }

    /// Clear old traces
    pub async fn clear_old_traces(&self, max_age: Duration) {
        let mut traces = self.traces.write().await;
        let now = Instant::now();

        traces.retain(|_, trace| {
            if let Some(end_time) = trace.end_time {
                now.duration_since(end_time) < max_age
            } else {
                // Keep active traces
                true
            }
        });
    }
}

/// Initialize monitoring system
pub async fn initialize_monitoring() -> Result<(MetricsRegistry, HealthChecker, AlertManager, PerformanceProfiler), Box<dyn std::error::Error>> {
    // Initialize metrics
    let metrics = MetricsRegistry::new()?;

    // Initialize health checker
    let health_checker = HealthChecker::new();

    // Register core components
    health_checker.register_component(
        "prover".to_string(),
        Duration::from_secs(30),
        HashMap::new(),
    ).await;

    health_checker.register_component(
        "verifier".to_string(),
        Duration::from_secs(30),
        HashMap::new(),
    ).await;

    health_checker.register_component(
        "api_server".to_string(),
        Duration::from_secs(60),
        HashMap::new(),
    ).await;

    // Initialize alert manager
    let alert_manager = AlertManager::new();

    // Add some default alert rules
    alert_manager.add_rule(AlertRule {
        name: "high_error_rate".to_string(),
        condition: AlertCondition::ErrorRateAbove { rate: 0.1 },
        severity: AlertSeverity::Warning,
        cooldown: Duration::from_secs(300),
        last_triggered: None,
    }).await;

    alert_manager.add_rule(AlertRule {
        name: "component_unhealthy".to_string(),
        condition: AlertCondition::ComponentUnhealthy { component_name: "prover".to_string() },
        severity: AlertSeverity::Error,
        cooldown: Duration::from_secs(60),
        last_triggered: None,
    }).await;

    // Initialize performance profiler
    let profiler = PerformanceProfiler::new();

    Ok((metrics, health_checker, alert_manager, profiler))
}

/// Monitoring middleware for HTTP requests
pub struct MonitoringMiddleware<S> {
    service: S,
    metrics: MetricsRegistry,
}

impl<S> MonitoringMiddleware<S> {
    pub fn new(service: S, metrics: MetricsRegistry) -> Self {
        Self { service, metrics }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_metrics_registry() {
        let metrics = MetricsRegistry::new().unwrap();

        // Record some metrics
        metrics.record_request("GET", "/health", 200, Duration::from_millis(10));
        metrics.record_proof_generation("aggregation", Duration::from_millis(100));

        // Gather metrics
        let output = metrics.gather().await.unwrap();
        assert!(!output.is_empty());
        assert!(output.contains("zk_sql_requests_total"));
    }

    #[tokio::test]
    async fn test_health_checker() {
        let health_checker = HealthChecker::new();

        // Register component
        health_checker.register_component(
            "test_component".to_string(),
            Duration::from_secs(1),
            HashMap::new(),
        ).await;

        // Update health
        health_checker.update_component_health("test_component", true, None).await;

        // Check health
        let health = health_checker.get_component_health("test_component").await.unwrap();
        assert!(health.healthy);
        assert!(health_checker.is_system_healthy().await);
    }

    #[tokio::test]
    async fn test_performance_profiler() {
        let profiler = PerformanceProfiler::new();

        // Start trace
        let trace_id = profiler.start_trace("test_operation", HashMap::new()).await;

        // Simulate some work
        tokio::time::sleep(Duration::from_millis(10)).await;

        // End trace
        profiler.end_trace(&trace_id).await;

        // Check trace
        let trace = profiler.get_trace(&trace_id).await.unwrap();
        assert_eq!(trace.operation, "test_operation");
        assert!(trace.duration.unwrap() >= Duration::from_millis(10));
    }
}
