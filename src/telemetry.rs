//! Telemetry Module for ZK-SQL
//!
//! Provides comprehensive logging, metrics collection, and tracing
//! for monitoring and debugging ZK-SQL operations.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, instrument, span, warn, Level};

/// Initialize the telemetry system
pub fn init_telemetry(config: &TelemetryConfig) {
    use tracing_subscriber::{fmt, prelude::*, EnvFilter};

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.log_level));

    let subscriber = tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_target(true).with_thread_ids(true));

    if let Err(e) = tracing::subscriber::set_global_default(subscriber) {
        eprintln!("Failed to set tracing subscriber: {}", e);
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "ZK-SQL telemetry initialized"
    );
}

/// Telemetry configuration
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// Log level (trace, debug, info, warn, error)
    pub log_level: String,
    /// Enable metrics collection
    pub enable_metrics: bool,
    /// Metrics export interval
    pub metrics_interval: Duration,
    /// Enable span tracing
    pub enable_tracing: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            enable_metrics: true,
            metrics_interval: Duration::from_secs(60),
            enable_tracing: true,
        }
    }
}

/// Metrics collector
#[derive(Default)]
pub struct Metrics {
    counters: RwLock<HashMap<String, AtomicU64>>,
    gauges: RwLock<HashMap<String, AtomicU64>>,
    histograms: RwLock<HashMap<String, Histogram>>,
}

impl Metrics {
    /// Create a new metrics collector
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment a counter
    pub fn increment(&self, name: &str) {
        self.increment_by(name, 1);
    }

    /// Increment a counter by a value
    pub fn increment_by(&self, name: &str, value: u64) {
        let counters = self.counters.read().unwrap();
        if let Some(counter) = counters.get(name) {
            counter.fetch_add(value, Ordering::Relaxed);
        } else {
            drop(counters);
            let mut counters = self.counters.write().unwrap();
            counters
                .entry(name.to_string())
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(value, Ordering::Relaxed);
        }
    }

    /// Get counter value
    pub fn get_counter(&self, name: &str) -> u64 {
        let counters = self.counters.read().unwrap();
        counters
            .get(name)
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Set a gauge value
    pub fn set_gauge(&self, name: &str, value: u64) {
        let gauges = self.gauges.read().unwrap();
        if let Some(gauge) = gauges.get(name) {
            gauge.store(value, Ordering::Relaxed);
        } else {
            drop(gauges);
            let mut gauges = self.gauges.write().unwrap();
            gauges
                .entry(name.to_string())
                .or_insert_with(|| AtomicU64::new(0))
                .store(value, Ordering::Relaxed);
        }
    }

    /// Get gauge value
    pub fn get_gauge(&self, name: &str) -> u64 {
        let gauges = self.gauges.read().unwrap();
        gauges
            .get(name)
            .map(|g| g.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Record a histogram value
    pub fn record_histogram(&self, name: &str, value: f64) {
        let histograms = self.histograms.read().unwrap();
        if let Some(histogram) = histograms.get(name) {
            histogram.record(value);
        } else {
            drop(histograms);
            let mut histograms = self.histograms.write().unwrap();
            let histogram = histograms
                .entry(name.to_string())
                .or_insert_with(Histogram::new);
            histogram.record(value);
        }
    }

    /// Record duration in milliseconds
    pub fn record_duration(&self, name: &str, duration: Duration) {
        self.record_histogram(name, duration.as_secs_f64() * 1000.0);
    }

    /// Get histogram statistics
    pub fn get_histogram_stats(&self, name: &str) -> Option<HistogramStats> {
        let histograms = self.histograms.read().unwrap();
        histograms.get(name).map(|h| h.stats())
    }

    /// Get all metrics as a report
    pub fn report(&self) -> MetricsReport {
        let counters = self.counters.read().unwrap();
        let gauges = self.gauges.read().unwrap();
        let histograms = self.histograms.read().unwrap();

        MetricsReport {
            counters: counters
                .iter()
                .map(|(k, v)| (k.clone(), v.load(Ordering::Relaxed)))
                .collect(),
            gauges: gauges
                .iter()
                .map(|(k, v)| (k.clone(), v.load(Ordering::Relaxed)))
                .collect(),
            histograms: histograms
                .iter()
                .map(|(k, v)| (k.clone(), v.stats()))
                .collect(),
        }
    }

    /// Reset all metrics
    pub fn reset(&self) {
        let counters = self.counters.write().unwrap();
        for counter in counters.values() {
            counter.store(0, Ordering::Relaxed);
        }

        let histograms = self.histograms.write().unwrap();
        for histogram in histograms.values() {
            histogram.reset();
        }
    }
}

/// Histogram for tracking distributions
pub struct Histogram {
    values: RwLock<Vec<f64>>,
    sum: AtomicU64,
    count: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self::new()
    }
}

impl Histogram {
    /// Create a new histogram
    pub fn new() -> Self {
        Self {
            values: RwLock::new(Vec::new()),
            sum: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Record a value
    pub fn record(&self, value: f64) {
        let mut values = self.values.write().unwrap();
        values.push(value);
        self.sum.fetch_add(value.to_bits(), Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Get statistics
    pub fn stats(&self) -> HistogramStats {
        let values = self.values.read().unwrap();
        if values.is_empty() {
            return HistogramStats::default();
        }

        let count = values.len();
        let sum: f64 = values.iter().sum();
        let mean = sum / count as f64;

        let mut sorted = values.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let min = sorted.first().copied().unwrap_or(0.0);
        let max = sorted.last().copied().unwrap_or(0.0);
        let p50 = percentile(&sorted, 50.0);
        let p90 = percentile(&sorted, 90.0);
        let p99 = percentile(&sorted, 99.0);

        HistogramStats {
            count,
            sum,
            mean,
            min,
            max,
            p50,
            p90,
            p99,
        }
    }

    /// Reset histogram
    pub fn reset(&self) {
        let mut values = self.values.write().unwrap();
        values.clear();
        self.sum.store(0, Ordering::Relaxed);
        self.count.store(0, Ordering::Relaxed);
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Histogram statistics
#[derive(Debug, Clone, Default)]
pub struct HistogramStats {
    pub count: usize,
    pub sum: f64,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
}

/// Metrics report
#[derive(Debug, Clone)]
pub struct MetricsReport {
    pub counters: HashMap<String, u64>,
    pub gauges: HashMap<String, u64>,
    pub histograms: HashMap<String, HistogramStats>,
}

/// Global metrics instance
lazy_static::lazy_static! {
    static ref GLOBAL_METRICS: Metrics = Metrics::new();
}

/// Get global metrics
pub fn metrics() -> &'static Metrics {
    &GLOBAL_METRICS
}

/// Timer for measuring operation duration
pub struct Timer {
    name: String,
    start: Instant,
    metrics: &'static Metrics,
}

impl Timer {
    /// Start a new timer
    pub fn start(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            start: Instant::now(),
            metrics: metrics(),
        }
    }

    /// Get elapsed time
    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    /// Stop timer and record duration
    pub fn stop(self) -> Duration {
        let duration = self.start.elapsed();
        self.metrics.record_duration(&self.name, duration);
        duration
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let duration = self.start.elapsed();
        self.metrics.record_duration(&self.name, duration);
    }
}

/// Span guard for tracing
pub struct SpanGuard {
    _span: tracing::span::EnteredSpan,
}

impl SpanGuard {
    /// Create a new span
    pub fn new(name: &'static str) -> Self {
        let span = span!(Level::INFO, "zk_sql", operation = name);
        Self {
            _span: span.entered(),
        }
    }
}

// Predefined metric names
pub mod metric_names {
    pub const QUERIES_TOTAL: &str = "zk_sql_queries_total";
    pub const QUERIES_FAILED: &str = "zk_sql_queries_failed";
    pub const PROOFS_GENERATED: &str = "zk_sql_proofs_generated";
    pub const PROOFS_VERIFIED: &str = "zk_sql_proofs_verified";
    pub const PROOFS_FAILED: &str = "zk_sql_proofs_failed";
    pub const ROWS_PROCESSED: &str = "zk_sql_rows_processed";
    pub const CONSTRAINTS_GENERATED: &str = "zk_sql_constraints_generated";
    pub const ACTIVE_WORKERS: &str = "zk_sql_active_workers";
    pub const QUERY_DURATION_MS: &str = "zk_sql_query_duration_ms";
    pub const PROOF_DURATION_MS: &str = "zk_sql_proof_duration_ms";
    pub const VERIFY_DURATION_MS: &str = "zk_sql_verify_duration_ms";
    pub const MERKLE_TREE_SIZE: &str = "zk_sql_merkle_tree_size";
    pub const WITNESS_SIZE: &str = "zk_sql_witness_size";
}

/// Log a query execution
#[instrument(skip(query), fields(query_hash))]
pub fn log_query_start(query: &str) {
    info!(query_length = query.len(), "Starting query execution");
    metrics().increment(metric_names::QUERIES_TOTAL);
}

/// Log query completion
pub fn log_query_complete(duration: Duration, rows: usize) {
    info!(
        duration_ms = duration.as_millis() as u64,
        rows_returned = rows,
        "Query completed"
    );
    metrics().record_duration(metric_names::QUERY_DURATION_MS, duration);
    metrics().increment_by(metric_names::ROWS_PROCESSED, rows as u64);
}

/// Log query error
pub fn log_query_error(error: &str) {
    error!(error = error, "Query failed");
    metrics().increment(metric_names::QUERIES_FAILED);
}

/// Log proof generation
pub fn log_proof_start(constraints: usize) {
    info!(constraints = constraints, "Starting proof generation");
}

/// Log proof completion
pub fn log_proof_complete(duration: Duration, proof_size: usize) {
    info!(
        duration_ms = duration.as_millis() as u64,
        proof_size_bytes = proof_size,
        "Proof generated"
    );
    metrics().increment(metric_names::PROOFS_GENERATED);
    metrics().record_duration(metric_names::PROOF_DURATION_MS, duration);
}

/// Log proof error
pub fn log_proof_error(error: &str) {
    error!(error = error, "Proof generation failed");
    metrics().increment(metric_names::PROOFS_FAILED);
}

/// Log verification
pub fn log_verification(success: bool, duration: Duration) {
    if success {
        info!(
            duration_ms = duration.as_millis() as u64,
            "Proof verified successfully"
        );
        metrics().increment(metric_names::PROOFS_VERIFIED);
    } else {
        warn!(
            duration_ms = duration.as_millis() as u64,
            "Proof verification failed"
        );
    }
    metrics().record_duration(metric_names::VERIFY_DURATION_MS, duration);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_counter() {
        let metrics = Metrics::new();
        metrics.increment("test_counter");
        metrics.increment("test_counter");
        assert_eq!(metrics.get_counter("test_counter"), 2);
    }

    #[test]
    fn test_metrics_gauge() {
        let metrics = Metrics::new();
        metrics.set_gauge("test_gauge", 100);
        assert_eq!(metrics.get_gauge("test_gauge"), 100);
        metrics.set_gauge("test_gauge", 200);
        assert_eq!(metrics.get_gauge("test_gauge"), 200);
    }

    #[test]
    fn test_histogram() {
        let histogram = Histogram::new();
        histogram.record(10.0);
        histogram.record(20.0);
        histogram.record(30.0);

        let stats = histogram.stats();
        assert_eq!(stats.count, 3);
        assert!((stats.mean - 20.0).abs() < 0.001);
        assert!((stats.min - 10.0).abs() < 0.001);
        assert!((stats.max - 30.0).abs() < 0.001);
    }

    #[test]
    fn test_timer() {
        let metrics = Metrics::new();
        let timer = Timer {
            name: "test_timer".to_string(),
            start: Instant::now(),
            metrics: Box::leak(Box::new(metrics)),
        };
        std::thread::sleep(Duration::from_millis(10));
        let duration = timer.stop();
        assert!(duration >= Duration::from_millis(10));
    }

    #[test]
    fn test_metrics_report() {
        let metrics = Metrics::new();
        metrics.increment("counter1");
        metrics.set_gauge("gauge1", 50);
        metrics.record_histogram("hist1", 100.0);

        let report = metrics.report();
        assert!(report.counters.contains_key("counter1"));
        assert!(report.gauges.contains_key("gauge1"));
        assert!(report.histograms.contains_key("hist1"));
    }
}
