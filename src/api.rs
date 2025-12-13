//! HTTP API Server
//!
//! RESTful API for ZK-SQL operations including feature extraction,
//! consent management, and proof verification for KVKK/GDPR-compliant AI data sharing.

use axum::{
    extract::{DefaultBodyLimit, Query, State},
    response::Json,
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use base64::Engine;

use crate::{
    consent::{ConsentManager, ConsentToken, FeatureScope},
    data::poseidon::GoldilocksField,
    error::{DataError, Result, ZkSqlError},
    features::{FeatureExtractor, FeatureType},
    prover::{Prover, Verifier, ZkProof},
};

/// Shared application state
#[derive(Clone)]
pub struct AppState {
    /// Feature extractor instance
    pub feature_extractor: Arc<RwLock<Option<FeatureExtractor>>>,
    /// ZK prover instance
    pub prover: Arc<RwLock<Prover>>,
    /// ZK verifier instance
    pub verifier: Arc<RwLock<Verifier>>,
    /// Consent manager
    pub consent_manager: Arc<RwLock<ConsentManager>>,
}

/// API response wrapper
#[derive(Serialize)]
struct ApiResponse<T> {
    success: bool,
    data: Option<T>,
    error: Option<String>,
    timestamp: u64,
}

/// API error response
#[derive(Serialize)]
struct ApiError {
    message: String,
    code: String,
}

/// Health check response
#[derive(Serialize)]
struct HealthResponse {
    status: String,
    version: String,
    uptime: u64,
}

/// Feature extraction request
#[derive(Deserialize)]
struct FeatureExtractionRequest {
    /// Table data as CSV string
    table_data: String,
    /// Feature specifications
    features: Vec<FeatureSpec>,
    /// Consent token ID
    consent_token: Option<String>,
}

/// Feature specification
#[derive(Deserialize)]
struct FeatureSpec {
    /// Column name
    column: String,
    /// Feature type
    feature_type: String,
    /// Additional parameters (e.g., bins for histogram)
    params: Option<HashMap<String, serde_json::Value>>,
}

/// Feature result DTO for API (serializable)
#[derive(Serialize)]
struct FeatureResultDto {
    /// Feature type
    feature_type: String,
    /// Computed values as hex strings
    values: Vec<String>,
    /// Confidence interval (if applicable) as hex strings
    confidence: Option<(String, String)>,
    /// Sample size used
    sample_size: usize,
    /// Timestamp of computation
    timestamp: u64,
}

/// Feature extraction response
#[derive(Serialize)]
struct FeatureExtractionResponse {
    /// Extracted features
    features: Vec<FeatureResultDto>,
    /// ZK proof for verification
    proof: Option<ProofData>,
    /// Processing time in milliseconds
    processing_time_ms: u64,
}

/// Proof data for API
#[derive(Serialize, Deserialize)]
struct ProofData {
    /// Base64 encoded proof bytes
    proof_bytes: String,
    /// Public inputs
    public_inputs: Vec<String>,
    /// Metadata
    metadata: ProofMetadataApi,
}

/// Proof metadata for API
#[derive(Serialize, Deserialize)]
struct ProofMetadataApi {
    circuit_size: usize,
    proof_size: usize,
    num_public_inputs: usize,
    proving_time_ms: u64,
    verification_time_ms: u64,
}

/// Consent grant request
#[derive(Deserialize)]
struct ConsentRequest {
    /// Data owner identifier
    data_owner: String,
    /// AI recipient identifier
    ai_recipient: String,
    /// Allowed features
    features: Vec<String>,
    /// Validity in days
    validity_days: u32,
}

/// Consent grant response
#[derive(Serialize)]
struct ConsentResponse {
    /// Consent token
    consent_token: ConsentToken,
    /// Expiration timestamp
    expires_at: u64,
}

/// Proof verification request
#[derive(Deserialize)]
struct ProofVerificationRequest {
    /// Proof data
    proof: ProofData,
    /// Circuit key
    circuit_key: String,
}

/// Proof verification response
#[derive(Serialize)]
struct ProofVerificationResponse {
    /// Verification result
    is_valid: bool,
    /// Verification time in milliseconds
    verification_time_ms: u64,
    /// Error message if verification failed
    error: Option<String>,
}

/// Metrics response
#[derive(Serialize)]
struct MetricsResponse {
    /// Total feature extractions
    total_feature_extractions: u64,
    /// Total proof generations
    total_proof_generations: u64,
    /// Total proof verifications
    total_proof_verifications: u64,
    /// Active consents
    active_consents: usize,
    /// Uptime in seconds
    uptime_seconds: u64,
}

/// Create the API router
pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health_check))
        .route("/metrics", get(get_metrics))
        .route("/extract-features", post(extract_features))
        .route("/grant-consent", post(grant_consent))
        .route("/verify-consent", get(verify_consent))
        .route("/verify-proof", post(verify_proof))
        .layer(DefaultBodyLimit::max(50 * 1024 * 1024)) // 50MB limit
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Health check endpoint
async fn health_check() -> Json<ApiResponse<HealthResponse>> {
    let response = HealthResponse {
        status: "healthy".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime: 0, // TODO: Track actual uptime
    };

    Json(ApiResponse {
        success: true,
        data: Some(response),
        error: None,
        timestamp: current_timestamp(),
    })
}

/// Get metrics endpoint
async fn get_metrics(State(_state): State<AppState>) -> Json<ApiResponse<MetricsResponse>> {
    // TODO: Implement actual metrics tracking
    let response = MetricsResponse {
        total_feature_extractions: 0,
        total_proof_generations: 0,
        total_proof_verifications: 0,
        active_consents: 0,
        uptime_seconds: 0,
    };

    Json(ApiResponse {
        success: true,
        data: Some(response),
        error: None,
        timestamp: current_timestamp(),
    })
}

/// Extract features endpoint
async fn extract_features(
    State(state): State<AppState>,
    Json(request): Json<FeatureExtractionRequest>,
) -> Json<ApiResponse<FeatureExtractionResponse>> {
    let start_time = std::time::Instant::now();

    // Parse table data (simplified CSV parsing)
    let table_data = match parse_csv_to_table(&request.table_data) {
        Ok(table) => table,
        Err(e) => {
            return Json(ApiResponse {
                success: false,
                data: None,
                error: Some(format!("Failed to parse table data: {}", e)),
                timestamp: current_timestamp(),
            });
        }
    };

    // Create feature extractor
    let extractor = FeatureExtractor::new(table_data);

    // Extract features
    let mut features = Vec::new();
    for spec in &request.features {
        let feature_type = match spec.feature_type.as_str() {
            "Average" => FeatureType::Average,
            "Sum" => FeatureType::Sum,
            "Count" => FeatureType::Count,
            "Min" => FeatureType::Min,
            "Max" => FeatureType::Max,
            "Variance" => FeatureType::Variance,
            "Histogram" => {
                let bins = spec.params
                    .as_ref()
                    .and_then(|p| p.get("bins"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(10) as usize;
                FeatureType::Histogram { bins }
            }
            _ => FeatureType::Average,
        };

        // Check consent if provided
        if let Some(token_id) = &request.consent_token {
            // Map FeatureType to FeatureScope for consent validation
            let feature_scope = match feature_type {
                FeatureType::Sum | FeatureType::Count | FeatureType::Average | 
                FeatureType::Min | FeatureType::Max => crate::consent::FeatureScope::BasicAggregation,
                FeatureType::Variance | FeatureType::StandardDeviation | 
                FeatureType::Histogram { .. } | FeatureType::Percentile(_) => 
                    crate::consent::FeatureScope::DistributionAnalysis,
                FeatureType::Correlation { .. } => crate::consent::FeatureScope::CorrelationAnalysis,
                _ => crate::consent::FeatureScope::BasicAggregation,
            };
            if let Err(e) = crate::consent::validate_consent_for_feature(token_id, &feature_scope) {
                return Json(ApiResponse {
                    success: false,
                    data: None,
                    error: Some(format!("Consent validation failed: {}", e)),
                    timestamp: current_timestamp(),
                });
            }
        }

        match extractor.extract_feature(&spec.column, feature_type) {
            Ok(result) => features.push(result),
            Err(e) => {
                return Json(ApiResponse {
                    success: false,
                    data: None,
                    error: Some(format!("Feature extraction failed: {}", e)),
                    timestamp: current_timestamp(),
                });
            }
        }
    }

    // Convert FeatureResult to FeatureResultDto for serialization
    let feature_dtos: Vec<FeatureResultDto> = features.iter().map(|fr| {
        FeatureResultDto {
            feature_type: format!("{:?}", fr.feature_type),
            values: fr.values.iter().map(|v| format!("0x{:016x}", v.0)).collect(),
            confidence: fr.confidence.map(|(low, high)| (
                format!("0x{:016x}", low.0),
                format!("0x{:016x}", high.0)
            )),
            sample_size: fr.sample_size,
            timestamp: fr.timestamp,
        }
    }).collect();

    // Generate ZK proof if requested
    let proof = if !features.is_empty() {
        // Create dummy commitment root for now
        let commitment_root = GoldilocksField::new(12345);

        let mut prover = state.prover.write().await;
        match prover.prove_feature_extraction(&features, commitment_root) {
            Ok(result) => Some(ProofData {
                proof_bytes: base64::engine::general_purpose::STANDARD.encode(&result.proof.proof_bytes),
                public_inputs: result.proof.public_inputs.iter()
                    .map(|f| format!("0x{:016x}", f.0))
                    .collect(),
                metadata: ProofMetadataApi {
                    circuit_size: result.proof.metadata.circuit_size,
                    proof_size: result.proof_size,
                    num_public_inputs: result.proof.metadata.num_public_inputs,
                    proving_time_ms: result.proof.metadata.proving_time_ms,
                    verification_time_ms: result.proof.metadata.verification_time_ms,
                },
            }),
            Err(e) => {
                return Json(ApiResponse {
                    success: false,
                    data: None,
                    error: Some(format!("Proof generation failed: {:?}", e)),
                    timestamp: current_timestamp(),
                });
            }
        }
    } else {
        None
    };

    let processing_time = start_time.elapsed().as_millis() as u64;

    let response = FeatureExtractionResponse {
        features: feature_dtos,
        proof,
        processing_time_ms: processing_time,
    };

    Json(ApiResponse {
        success: true,
        data: Some(response),
        error: None,
        timestamp: current_timestamp(),
    })
}

/// Grant consent endpoint
async fn grant_consent(
    State(state): State<AppState>,
    Json(request): Json<ConsentRequest>,
) -> Json<ApiResponse<ConsentResponse>> {
    // Parse features
    let feature_list: Vec<FeatureScope> = request.features
        .iter()
        .map(|f| match f.as_str() {
            "BasicAggregation" => FeatureScope::BasicAggregation,
            "DistributionAnalysis" => FeatureScope::DistributionAnalysis,
            "CorrelationAnalysis" => FeatureScope::CorrelationAnalysis,
            "TextEmbeddings" => FeatureScope::TextEmbeddings,
            "ImageFeatures" => FeatureScope::ImageFeatures,
            _ => FeatureScope::Custom(f.clone()),
        })
        .collect();

    // Grant consent
    let mut manager = state.consent_manager.write().await;
    match manager.grant_consent(
        &request.data_owner,
        &request.ai_recipient,
        feature_list,
        request.validity_days,
        b"api_generated_key", // In production, use proper key management
    ) {
        Ok(token) => {
            let response = ConsentResponse {
                consent_token: token.clone(),
                expires_at: token.expires_at,
            };

            Json(ApiResponse {
                success: true,
                data: Some(response),
                error: None,
                timestamp: current_timestamp(),
            })
        }
        Err(e) => Json(ApiResponse {
            success: false,
            data: None,
            error: Some(format!("Consent grant failed: {:?}", e)),
            timestamp: current_timestamp(),
        }),
    }
}

/// Verify consent endpoint
async fn verify_consent(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Json<ApiResponse<bool>> {
    let consent_id = match params.get("consent_id") {
        Some(id) => id,
        None => {
            return Json(ApiResponse {
                success: false,
                data: None,
                error: Some("consent_id parameter required".to_string()),
                timestamp: current_timestamp(),
            });
        }
    };

    let feature = match params.get("feature") {
        Some(f) => f,
        None => {
            return Json(ApiResponse {
                success: false,
                data: None,
                error: Some("feature parameter required".to_string()),
                timestamp: current_timestamp(),
            });
        }
    };

    let feature_scope = match feature.as_str() {
        "BasicAggregation" => FeatureScope::BasicAggregation,
        "DistributionAnalysis" => FeatureScope::DistributionAnalysis,
        "CorrelationAnalysis" => FeatureScope::CorrelationAnalysis,
        "TextEmbeddings" => FeatureScope::TextEmbeddings,
        "ImageFeatures" => FeatureScope::ImageFeatures,
        _ => FeatureScope::Custom(feature.clone()),
    };

    let manager = state.consent_manager.read().await;
    match manager.verify_consent(consent_id, &feature_scope) {
        Ok(is_valid) => Json(ApiResponse {
            success: true,
            data: Some(is_valid),
            error: None,
            timestamp: current_timestamp(),
        }),
        Err(e) => Json(ApiResponse {
            success: false,
            data: None,
            error: Some(format!("Consent verification failed: {:?}", e)),
            timestamp: current_timestamp(),
        }),
    }
}

/// Verify proof endpoint
async fn verify_proof(
    State(state): State<AppState>,
    Json(request): Json<ProofVerificationRequest>,
) -> Json<ApiResponse<ProofVerificationResponse>> {
    // Decode proof
    let proof_bytes = match base64::engine::general_purpose::STANDARD.decode(&request.proof.proof_bytes) {
        Ok(bytes) => bytes,
        Err(e) => {
            return Json(ApiResponse {
                success: false,
                data: None,
                error: Some(format!("Failed to decode proof: {}", e)),
                timestamp: current_timestamp(),
            });
        }
    };

    // Convert public inputs
    let public_inputs: Vec<GoldilocksField> = request.proof.public_inputs
        .iter()
        .filter_map(|s| {
            if let Ok(val) = u64::from_str_radix(s.trim_start_matches("0x"), 16) {
                Some(GoldilocksField::new(val))
            } else {
                None
            }
        })
        .collect();

    let proof = ZkProof {
        proof_bytes,
        public_inputs,
        metadata: request.proof.metadata.into(),
    };

    // Verify proof
    let mut verifier = state.verifier.write().await;
    let result = verifier.verify_proof(&proof, &request.circuit_key);

    let response = ProofVerificationResponse {
        is_valid: result.is_valid,
        verification_time_ms: result.verification_time.as_millis() as u64,
        error: result.error,
    };

    Json(ApiResponse {
        success: true,
        data: Some(response),
        error: None,
        timestamp: current_timestamp(),
    })
}

/// Parse CSV string to table (simplified implementation)
fn parse_csv_to_table(csv_data: &str) -> Result<crate::data::table::Table> {
    // This is a simplified CSV parser
    // In production, use a proper CSV library
    let lines: Vec<&str> = csv_data.lines().collect();
    if lines.is_empty() {
        return Err(ZkSqlError::Data(DataError::EmptyData { 
            context: "CSV data is empty".to_string() 
        }));
    }

    // Assume first line is header
    let headers: Vec<String> = lines[0]
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();

    if headers.is_empty() {
        return Err(ZkSqlError::Data(DataError::EmptyData { 
            context: "No columns found in CSV header".to_string() 
        }));
    }

    // Create table schema
    let columns: Vec<crate::data::table::Column> = headers
        .iter()
        .enumerate()
        .map(|(i, name)| {
            crate::data::table::Column::new(name, crate::data::table::DataType::UInt64, i)
        })
        .collect();

    let schema = crate::data::table::TableSchema::new("api_table", columns);
    let mut table = crate::data::table::Table::new(schema);

    // Parse data rows
    for line in &lines[1..] {
        if line.trim().is_empty() {
            continue;
        }

        let values: Vec<GoldilocksField> = line
            .split(',')
            .filter_map(|s| {
                s.trim().parse::<u64>().ok().map(GoldilocksField::new)
            })
            .collect();

        if values.len() == headers.len() {
            table.add_row(values).map_err(|e| ZkSqlError::Data(DataError::from(e)))?;
        }
    }

    Ok(table)
}

/// Get current timestamp
fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Convert ProofMetadataApi to ProofMetadata
impl From<ProofMetadataApi> for crate::prover::ProofMetadata {
    fn from(api: ProofMetadataApi) -> Self {
        crate::prover::ProofMetadata {
            circuit_size: api.circuit_size,
            proof_size: api.proof_size,
            num_public_inputs: api.num_public_inputs,
            proving_time_ms: api.proving_time_ms,
            verification_time_ms: api.verification_time_ms,
        }
    }
}

/// Start the HTTP server
pub async fn start_server(addr: &str, state: AppState) -> Result<()> {
    let app = create_router(state);

    println!("🚀 Starting ZK-SQL API server on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await
        .map_err(|e| ZkSqlError::Internal(format!("Failed to bind to {}: {}", addr, e)))?;

    axum::serve(listener, app).await
        .map_err(|e| ZkSqlError::Internal(format!("Server error: {}", e)))?;

    Ok(())
}
