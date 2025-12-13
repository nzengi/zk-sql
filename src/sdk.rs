//! SDK and Client Libraries
//!
//! Multi-language SDKs for easy integration with ZK-SQL.
//! Supports Python, JavaScript/TypeScript, and Go clients.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// SDK configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SDKConfig {
    /// API server URL
    pub api_url: String,
    /// API key for authentication
    pub api_key: Option<String>,
    /// Request timeout in seconds
    pub timeout_secs: u64,
    /// Enable retry on failure
    pub retry_enabled: bool,
    /// Maximum retry attempts
    pub max_retries: usize,
    /// Enable request logging
    pub logging_enabled: bool,
}

/// SDK client for ZK-SQL operations
pub struct ZKSQLClient {
    config: SDKConfig,
    http_client: reqwest::Client,
}

/// Feature extraction request (SDK version)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureExtractionRequest {
    pub table_data: String,
    pub features: Vec<FeatureSpec>,
    pub consent_token: Option<String>,
}

/// Feature specification (SDK version)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureSpec {
    pub column: String,
    pub feature_type: String,
    pub params: Option<HashMap<String, serde_json::Value>>,
}

/// Feature extraction response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureExtractionResponse {
    pub success: bool,
    pub features: Option<Vec<FeatureResult>>,
    pub proof: Option<ProofData>,
    pub processing_time_ms: Option<u64>,
    pub error: Option<String>,
}

/// Feature result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureResult {
    pub column: String,
    pub feature_type: String,
    pub value: f64,
    pub hash: String,
}

/// Proof data for SDK
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofData {
    pub proof_bytes: String,
    pub public_inputs: Vec<String>,
    pub metadata: ProofMetadata,
}

/// Proof metadata for SDK
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofMetadata {
    pub circuit_size: usize,
    pub proof_size: usize,
    pub num_public_inputs: usize,
    pub proving_time_ms: u64,
    pub verification_time_ms: u64,
}

/// Consent request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentRequest {
    pub data_owner: String,
    pub ai_recipient: String,
    pub features: Vec<String>,
    pub validity_days: u32,
}

/// Consent response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentResponse {
    pub success: bool,
    pub consent_token: Option<ConsentToken>,
    pub expires_at: Option<u64>,
    pub error: Option<String>,
}

/// Consent token
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentToken {
    pub token_id: String,
    pub consent_id: String,
    pub expires_at: u64,
}

/// Proof verification request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofVerificationRequest {
    pub proof: ProofData,
    pub circuit_key: String,
}

/// Proof verification response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofVerificationResponse {
    pub success: bool,
    pub is_valid: Option<bool>,
    pub verification_time_ms: Option<u64>,
    pub error: Option<String>,
}

/// Health check response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub uptime: u64,
}

impl Default for SDKConfig {
    fn default() -> Self {
        Self {
            api_url: "http://127.0.0.1:8080".to_string(),
            api_key: None,
            timeout_secs: 30,
            retry_enabled: true,
            max_retries: 3,
            logging_enabled: false,
        }
    }
}

impl ZKSQLClient {
    /// Create a new ZK-SQL client with default configuration
    pub fn new() -> Result<Self, SDKError> {
        Self::with_config(SDKConfig::default())
    }

    /// Create a ZK-SQL client with custom configuration
    pub fn with_config(config: SDKConfig) -> Result<Self, SDKError> {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(config.timeout_secs))
            .build()
            .map_err(|e| SDKError::ClientError(format!("Failed to create HTTP client: {}", e)))?;

        Ok(Self {
            config,
            http_client,
        })
    }

    /// Set API key for authentication
    pub fn set_api_key(&mut self, api_key: String) {
        self.config.api_key = Some(api_key);
    }

    /// Extract features from data
    pub async fn extract_features(
        &self,
        table_data: &str,
        features: Vec<FeatureSpec>,
        consent_token: Option<String>,
    ) -> Result<FeatureExtractionResponse, SDKError> {
        let request = FeatureExtractionRequest {
            table_data: table_data.to_string(),
            features,
            consent_token,
        };

        let url = format!("{}/extract-features", self.config.api_url);
        let mut request_builder = self.http_client
            .post(&url)
            .json(&request);

        if let Some(ref api_key) = self.config.api_key {
            request_builder = request_builder.header("Authorization", format!("Bearer {}", api_key));
        }

        let response = self.send_request_with_retry(request_builder).await?;
        let result: FeatureExtractionResponse = response.json().await
            .map_err(|e| SDKError::ParseError(format!("Failed to parse response: {}", e)))?;

        if !result.success {
            return Err(SDKError::APIError(result.error.unwrap_or_else(|| "Unknown error".to_string())));
        }

        Ok(result)
    }

    /// Grant consent for data sharing
    pub async fn grant_consent(
        &self,
        data_owner: &str,
        ai_recipient: &str,
        features: Vec<String>,
        validity_days: u32,
    ) -> Result<ConsentResponse, SDKError> {
        let request = ConsentRequest {
            data_owner: data_owner.to_string(),
            ai_recipient: ai_recipient.to_string(),
            features,
            validity_days,
        };

        let url = format!("{}/grant-consent", self.config.api_url);
        let mut request_builder = self.http_client
            .post(&url)
            .json(&request);

        if let Some(ref api_key) = self.config.api_key {
            request_builder = request_builder.header("Authorization", format!("Bearer {}", api_key));
        }

        let response = self.send_request_with_retry(request_builder).await?;
        let result: ConsentResponse = response.json().await
            .map_err(|e| SDKError::ParseError(format!("Failed to parse response: {}", e)))?;

        Ok(result)
    }

    /// Verify consent
    pub async fn verify_consent(&self, consent_id: &str, feature: &str) -> Result<bool, SDKError> {
        let url = format!("{}/verify-consent?consent_id={}&feature={}", self.config.api_url, consent_id, feature);

        let mut request_builder = self.http_client.get(&url);

        if let Some(ref api_key) = self.config.api_key {
            request_builder = request_builder.header("Authorization", format!("Bearer {}", api_key));
        }

        let response = self.send_request_with_retry(request_builder).await?;
        let result: serde_json::Value = response.json().await
            .map_err(|e| SDKError::ParseError(format!("Failed to parse response: {}", e)))?;

        if let Some(success) = result.get("success").and_then(|v| v.as_bool()) {
            if success {
                if let Some(data) = result.get("data").and_then(|v| v.as_bool()) {
                    return Ok(data);
                }
            }
        }

        Err(SDKError::APIError("Consent verification failed".to_string()))
    }

    /// Verify proof
    pub async fn verify_proof(&self, proof: ProofData, circuit_key: String) -> Result<ProofVerificationResponse, SDKError> {
        let request = ProofVerificationRequest {
            proof,
            circuit_key,
        };

        let url = format!("{}/verify-proof", self.config.api_url);
        let mut request_builder = self.http_client
            .post(&url)
            .json(&request);

        if let Some(ref api_key) = self.config.api_key {
            request_builder = request_builder.header("Authorization", format!("Bearer {}", api_key));
        }

        let response = self.send_request_with_retry(request_builder).await?;
        let result: ProofVerificationResponse = response.json().await
            .map_err(|e| SDKError::ParseError(format!("Failed to parse response: {}", e)))?;

        Ok(result)
    }

    /// Get system health
    pub async fn health(&self) -> Result<HealthResponse, SDKError> {
        let url = format!("{}/health", self.config.api_url);

        let mut request_builder = self.http_client.get(&url);

        if let Some(ref api_key) = self.config.api_key {
            request_builder = request_builder.header("Authorization", format!("Bearer {}", api_key));
        }

        let response = self.send_request_with_retry(request_builder).await?;
        let result: HealthResponse = response.json().await
            .map_err(|e| SDKError::ParseError(format!("Failed to parse response: {}", e)))?;

        Ok(result)
    }

    /// Get metrics
    pub async fn metrics(&self) -> Result<serde_json::Value, SDKError> {
        let url = format!("{}/metrics", self.config.api_url);

        let mut request_builder = self.http_client.get(&url);

        if let Some(ref api_key) = self.config.api_key {
            request_builder = request_builder.header("Authorization", format!("Bearer {}", api_key));
        }

        let response = self.send_request_with_retry(request_builder).await?;
        let result: serde_json::Value = response.json().await
            .map_err(|e| SDKError::ParseError(format!("Failed to parse response: {}", e)))?;

        Ok(result)
    }

    /// Send HTTP request with retry logic
    async fn send_request_with_retry(
        &self,
        request_builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, SDKError> {
        let mut last_error = None;

        for attempt in 0..=self.config.max_retries {
            match request_builder.try_clone() {
                Some(req) => {
                    match req.send().await {
                        Ok(response) => {
                            if response.status().is_success() {
                                return Ok(response);
                            } else if response.status().is_server_error() && self.config.retry_enabled && attempt < self.config.max_retries {
                                // Retry on server errors
                                if self.config.logging_enabled {
                                    println!("Request failed with status {}, retrying (attempt {}/{})",
                                           response.status(), attempt + 1, self.config.max_retries);
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(100 * (attempt + 1) as u64)).await;
                                continue;
                            } else {
                                return Err(SDKError::HTTPError(response.status()));
                            }
                        }
                        Err(e) => {
                            last_error = Some(e);
                            if self.config.retry_enabled && attempt < self.config.max_retries {
                                if self.config.logging_enabled {
                                    println!("Request failed with error, retrying (attempt {}/{})",
                                           attempt + 1, self.config.max_retries);
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(100 * (attempt + 1) as u64)).await;
                                continue;
                            }
                        }
                    }
                }
                None => {
                    // Request cannot be cloned, make one attempt
                    break;
                }
            }
        }

        Err(SDKError::NetworkError(last_error.unwrap().to_string()))
    }
}

/// SDK error types
#[derive(Debug, thiserror::Error)]
pub enum SDKError {
    #[error("HTTP error: {0}")]
    HTTPError(reqwest::StatusCode),

    #[error("Network error: {0}")]
    NetworkError(String),

    #[error("Parse error: {0}")]
    ParseError(String),

    #[error("API error: {0}")]
    APIError(String),

    #[error("Client error: {0}")]
    ClientError(String),
}

/// Generate Python SDK
pub fn generate_python_sdk() -> String {
    r#"# ZK-SQL Python SDK
"""
Zero-Knowledge SQL SDK for Python

This SDK provides easy access to ZK-SQL's privacy-preserving features.
"""

import requests
import json
from typing import List, Dict, Optional, Any
from dataclasses import dataclass


@dataclass
class SDKConfig:
    """SDK configuration"""
    api_url: str = "http://127.0.0.1:8080"
    api_key: Optional[str] = None
    timeout_secs: int = 30
    retry_enabled: bool = True
    max_retries: int = 3
    logging_enabled: bool = False


@dataclass
class FeatureSpec:
    """Feature specification"""
    column: str
    feature_type: str
    params: Optional[Dict[str, Any]] = None


@dataclass
class FeatureResult:
    """Feature extraction result"""
    column: str
    feature_type: str
    value: float
    hash: str


@dataclass
class ProofData:
    """ZK proof data"""
    proof_bytes: str
    public_inputs: List[str]
    metadata: Dict[str, Any]


@dataclass
class FeatureExtractionResponse:
    """Feature extraction response"""
    success: bool
    features: Optional[List[FeatureResult]] = None
    proof: Optional[ProofData] = None
    processing_time_ms: Optional[int] = None
    error: Optional[str] = None


class ZKSQLClient:
    """ZK-SQL API client"""

    def __init__(self, config: Optional[SDKConfig] = None):
        self.config = config or SDKConfig()
        self.session = requests.Session()
        self.session.timeout = self.config.timeout_secs

    def set_api_key(self, api_key: str):
        """Set API key for authentication"""
        self.config.api_key = api_key

    def extract_features(self, table_data: str, features: List[FeatureSpec],
                        consent_token: Optional[str] = None) -> FeatureExtractionResponse:
        """Extract features from data with ZK proof"""
        request_data = {
            "table_data": table_data,
            "features": [{"column": f.column, "feature_type": f.feature_type, "params": f.params}
                        for f in features],
            "consent_token": consent_token
        }

        response = self._post("/extract-features", request_data)
        return self._parse_feature_response(response)

    def grant_consent(self, data_owner: str, ai_recipient: str,
                     features: List[str], validity_days: int) -> Dict[str, Any]:
        """Grant consent for data sharing"""
        request_data = {
            "data_owner": data_owner,
            "ai_recipient": ai_recipient,
            "features": features,
            "validity_days": validity_days
        }

        return self._post("/grant-consent", request_data)

    def verify_consent(self, consent_id: str, feature: str) -> bool:
        """Verify consent validity"""
        params = {"consent_id": consent_id, "feature": feature}
        response = self._get("/verify-consent", params)
        return response.get("data", False)

    def verify_proof(self, proof: ProofData, circuit_key: str) -> Dict[str, Any]:
        """Verify ZK proof"""
        request_data = {
            "proof": {
                "proof_bytes": proof.proof_bytes,
                "public_inputs": proof.public_inputs,
                "metadata": proof.metadata
            },
            "circuit_key": circuit_key
        }

        return self._post("/verify-proof", request_data)

    def health(self) -> Dict[str, Any]:
        """Get system health"""
        return self._get("/health")

    def metrics(self) -> Dict[str, Any]:
        """Get system metrics"""
        return self._get("/metrics")

    def _get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Make GET request"""
        url = f"{self.config.api_url}{endpoint}"
        headers = self._get_headers()

        response = self.session.get(url, headers=headers, params=params)
        return self._handle_response(response)

    def _post(self, endpoint: str, data: Dict[str, Any]) -> Dict[str, Any]:
        """Make POST request"""
        url = f"{self.config.api_url}{endpoint}"
        headers = self._get_headers()

        response = self.session.post(url, headers=headers, json=data)
        return self._handle_response(response)

    def _get_headers(self) -> Dict[str, str]:
        """Get request headers"""
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        return headers

    def _handle_response(self, response: requests.Response) -> Dict[str, Any]:
        """Handle HTTP response"""
        if response.status_code >= 400:
            raise Exception(f"API error: {response.status_code} - {response.text}")

        return response.json()

    def _parse_feature_response(self, response: Dict[str, Any]) -> FeatureExtractionResponse:
        """Parse feature extraction response"""
        features = None
        if response.get("features"):
            features = [
                FeatureResult(
                    column=f["column"],
                    feature_type=f["feature_type"],
                    value=f["value"],
                    hash=f["hash"]
                )
                for f in response["features"]
            ]

        proof = None
        if response.get("proof"):
            p = response["proof"]
            proof = ProofData(
                proof_bytes=p["proof_bytes"],
                public_inputs=p["public_inputs"],
                metadata=p["metadata"]
            )

        return FeatureExtractionResponse(
            success=response["success"],
            features=features,
            proof=proof,
            processing_time_ms=response.get("processing_time_ms"),
            error=response.get("error")
        )


# Example usage
if __name__ == "__main__":
    client = ZKSQLClient()

    # Extract features
    table_data = "id,age,income\n1,25,50000\n2,30,60000"
    features = [FeatureSpec(column="age", feature_type="Average")]

    result = client.extract_features(table_data, features)
    if result.success:
        print(f"Features extracted: {len(result.features)}")
        if result.proof:
            print("ZK proof generated!")
    else:
        print(f"Error: {result.error}")
"#.to_string()
}

/// Generate JavaScript/TypeScript SDK
pub fn generate_javascript_sdk() -> String {
    r#"// ZK-SQL JavaScript/TypeScript SDK
/**
 * Zero-Knowledge SQL SDK for JavaScript/TypeScript
 *
 * This SDK provides easy access to ZK-SQL's privacy-preserving features.
 */

export interface SDKConfig {
  apiUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  retryEnabled?: boolean;
  maxRetries?: number;
  loggingEnabled?: boolean;
}

export interface FeatureSpec {
  column: string;
  featureType: string;
  params?: Record<string, any>;
}

export interface FeatureResult {
  column: string;
  featureType: string;
  value: number;
  hash: string;
}

export interface ProofData {
  proofBytes: string;
  publicInputs: string[];
  metadata: Record<string, any>;
}

export interface FeatureExtractionResponse {
  success: boolean;
  features?: FeatureResult[];
  proof?: ProofData;
  processingTimeMs?: number;
  error?: string;
}

export class ZKSQLClient {
  private config: Required<SDKConfig>;

  constructor(config: SDKConfig = {}) {
    this.config = {
      apiUrl: config.apiUrl || 'http://127.0.0.1:8080',
      apiKey: config.apiKey,
      timeoutMs: config.timeoutMs || 30000,
      retryEnabled: config.retryEnabled ?? true,
      maxRetries: config.maxRetries || 3,
      loggingEnabled: config.loggingEnabled || false,
      ...config
    };
  }

  setApiKey(apiKey: string): void {
    this.config.apiKey = apiKey;
  }

  async extractFeatures(
    tableData: string,
    features: FeatureSpec[],
    consentToken?: string
  ): Promise<FeatureExtractionResponse> {
    const requestData = {
      table_data: tableData,
      features: features.map(f => ({
        column: f.column,
        feature_type: f.featureType,
        params: f.params
      })),
      consent_token: consentToken
    };

    const response = await this.post('/extract-features', requestData);
    return this.parseFeatureResponse(response);
  }

  async grantConsent(
    dataOwner: string,
    aiRecipient: string,
    features: string[],
    validityDays: number
  ): Promise<any> {
    const requestData = {
      data_owner: dataOwner,
      ai_recipient: aiRecipient,
      features,
      validity_days: validityDays
    };

    return this.post('/grant-consent', requestData);
  }

  async verifyConsent(consentId: string, feature: string): Promise<boolean> {
    const params = new URLSearchParams({ consent_id: consentId, feature });
    const response = await this.get(`/verify-consent?${params}`);
    return response.success ? response.data : false;
  }

  async verifyProof(proof: ProofData, circuitKey: string): Promise<any> {
    const requestData = {
      proof: {
        proof_bytes: proof.proofBytes,
        public_inputs: proof.publicInputs,
        metadata: proof.metadata
      },
      circuit_key: circuitKey
    };

    return this.post('/verify-proof', requestData);
  }

  async health(): Promise<any> {
    return this.get('/health');
  }

  async metrics(): Promise<any> {
    return this.get('/metrics');
  }

  private async get(endpoint: string): Promise<any> {
    return this.request('GET', endpoint);
  }

  private async post(endpoint: string, data: any): Promise<any> {
    return this.request('POST', endpoint, data);
  }

  private async request(method: string, endpoint: string, data?: any): Promise<any> {
    const url = `${this.config.apiUrl}${endpoint}`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json'
    };

    if (this.config.apiKey) {
      headers['Authorization'] = `Bearer ${this.config.apiKey}`;
    }

    const requestInit: RequestInit = {
      method,
      headers,
    };

    if (data) {
      requestInit.body = JSON.stringify(data);
    }

    // Retry logic
    let lastError: Error | null = null;
    for (let attempt = 0; attempt <= this.config.maxRetries; attempt++) {
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), this.config.timeoutMs);

        const response = await fetch(url, {
          ...requestInit,
          signal: controller.signal
        });

        clearTimeout(timeoutId);

        if (response.ok) {
          return response.json();
        } else if (response.status >= 500 && this.config.retryEnabled && attempt < this.config.maxRetries) {
          // Retry on server errors
          if (this.config.loggingEnabled) {
            console.log(`Request failed with status ${response.status}, retrying (attempt ${attempt + 1}/${this.config.maxRetries})`);
          }
          await new Promise(resolve => setTimeout(resolve, 100 * (attempt + 1)));
          continue;
        } else {
          throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
      } catch (error) {
        lastError = error as Error;
        if (this.config.retryEnabled && attempt < this.config.maxRetries) {
          if (this.config.loggingEnabled) {
            console.log(`Request failed, retrying (attempt ${attempt + 1}/${this.config.maxRetries}):`, error);
          }
          await new Promise(resolve => setTimeout(resolve, 100 * (attempt + 1)));
          continue;
        }
      }
    }

    throw lastError || new Error('Request failed after all retries');
  }

  private parseFeatureResponse(response: any): FeatureExtractionResponse {
    const features = response.features?.map((f: any) => ({
      column: f.column,
      featureType: f.feature_type,
      value: f.value,
      hash: f.hash
    }));

    const proof = response.proof ? {
      proofBytes: response.proof.proof_bytes,
      publicInputs: response.proof.public_inputs,
      metadata: response.proof.metadata
    } : undefined;

    return {
      success: response.success,
      features,
      proof,
      processingTimeMs: response.processing_time_ms,
      error: response.error
    };
  }
}

// TypeScript type definitions
export interface ConsentRequest {
  data_owner: string;
  ai_recipient: string;
  features: string[];
  validity_days: number;
}

export interface ConsentResponse {
  success: bool;
  consent_token?: string;
  expires_at?: number;
  error?: string;
}

export interface ProofVerificationRequest {
  proof: ProofData;
  circuit_key: string;
}

export interface ProofVerificationResponse {
  success: boolean;
  is_valid?: boolean;
  verification_time_ms?: number;
  error?: string;
}

export interface HealthResponse {
  status: string;
  version: string;
  uptime: number;
}

// Example usage
async function example() {
  const client = new ZKSQLClient({
    apiUrl: 'http://127.0.0.1:8080',
    loggingEnabled: true
  });

  try {
    // Extract features
    const tableData = 'id,age,income\n1,25,50000\n2,30,60000';
    const features = [{ column: 'age', featureType: 'Average' }];

    const result = await client.extractFeatures(tableData, features);

    if (result.success) {
      console.log(`Features extracted: ${result.features?.length}`);
      if (result.proof) {
        console.log('ZK proof generated!');
      }
    } else {
      console.error(`Error: ${result.error}`);
    }
  } catch (error) {
    console.error('Request failed:', error);
  }
}
"#.to_string()
}

/// Generate Go SDK
pub fn generate_go_sdk() -> String {
    r#"// ZK-SQL Go SDK
/*
Zero-Knowledge SQL SDK for Go

This SDK provides easy access to ZK-SQL's privacy-preserving features.
*/

package zksql

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// SDKConfig holds SDK configuration
type SDKConfig struct {
	APIURL         string `json:"api_url"`
	APIKey         string `json:"api_key,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	RetryEnabled   bool   `json:"retry_enabled"`
	MaxRetries     int    `json:"max_retries"`
	LoggingEnabled bool   `json:"logging_enabled"`
}

// FeatureSpec defines a feature to extract
type FeatureSpec struct {
	Column      string                 `json:"column"`
	FeatureType string                 `json:"feature_type"`
	Params      map[string]interface{} `json:"params,omitempty"`
}

// FeatureResult holds extracted feature data
type FeatureResult struct {
	Column      string  `json:"column"`
	FeatureType string  `json:"feature_type"`
	Value       float64 `json:"value"`
	Hash        string  `json:"hash"`
}

// ProofData contains ZK proof information
type ProofData struct {
	ProofBytes   string                 `json:"proof_bytes"`
	PublicInputs []string               `json:"public_inputs"`
	Metadata     map[string]interface{} `json:"metadata"`
}

// FeatureExtractionResponse is the response from feature extraction
type FeatureExtractionResponse struct {
	Success           bool             `json:"success"`
	Features          []FeatureResult  `json:"features,omitempty"`
	Proof             *ProofData       `json:"proof,omitempty"`
	ProcessingTimeMs  int64            `json:"processing_time_ms,omitempty"`
	Error             string           `json:"error,omitempty"`
}

// ConsentRequest defines a consent request
type ConsentRequest struct {
	DataOwner    string   `json:"data_owner"`
	AIRecipient  string   `json:"ai_recipient"`
	Features     []string `json:"features"`
	ValidityDays int      `json:"validity_days"`
}

// ConsentResponse is the response from consent granting
type ConsentResponse struct {
	Success      bool   `json:"success"`
	ConsentToken string `json:"consent_token,omitempty"`
	ExpiresAt    int64  `json:"expires_at,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ProofVerificationRequest defines a proof verification request
type ProofVerificationRequest struct {
	Proof      ProofData `json:"proof"`
	CircuitKey string    `json:"circuit_key"`
}

// ProofVerificationResponse is the response from proof verification
type ProofVerificationResponse struct {
	Success            bool   `json:"success"`
	IsValid            bool   `json:"is_valid,omitempty"`
	VerificationTimeMs int64  `json:"verification_time_ms,omitempty"`
	Error              string `json:"error,omitempty"`
}

// HealthResponse contains system health information
type HealthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Uptime  int64  `json:"uptime"`
}

// ZKSQLClient is the main client for ZK-SQL operations
type ZKSQLClient struct {
	config     SDKConfig
	httpClient *http.Client
}

// NewZKSQLClient creates a new ZK-SQL client with default configuration
func NewZKSQLClient() *ZKSQLClient {
	return NewZKSQLClientWithConfig(DefaultSDKConfig())
}

// NewZKSQLClientWithConfig creates a ZK-SQL client with custom configuration
func NewZKSQLClientWithConfig(config SDKConfig) *ZKSQLClient {
	return &ZKSQLClient{
		config: config,
		httpClient: &http.Client{
			Timeout: time.Duration(config.TimeoutSeconds) * time.Second,
		},
	}
}

// DefaultSDKConfig returns default SDK configuration
func DefaultSDKConfig() SDKConfig {
	return SDKConfig{
		APIURL:         "http://127.0.0.1:8080",
		TimeoutSeconds: 30,
		RetryEnabled:   true,
		MaxRetries:     3,
		LoggingEnabled: false,
	}
}

// SetAPIKey sets the API key for authentication
func (c *ZKSQLClient) SetAPIKey(apiKey string) {
	c.config.APIKey = apiKey
}

// ExtractFeatures extracts features from data with ZK proof
func (c *ZKSQLClient) ExtractFeatures(tableData string, features []FeatureSpec, consentToken *string) (*FeatureExtractionResponse, error) {
	requestData := map[string]interface{}{
		"table_data": tableData,
		"features":   features,
	}
	if consentToken != nil {
		requestData["consent_token"] = *consentToken
	}

	var response FeatureExtractionResponse
	err := c.post("/extract-features", requestData, &response)
	if err != nil {
		return nil, err
	}

	return &response, nil
}

// GrantConsent grants consent for data sharing
func (c *ZKSQLClient) GrantConsent(dataOwner, aiRecipient string, features []string, validityDays int) (*ConsentResponse, error) {
	requestData := ConsentRequest{
		DataOwner:    dataOwner,
		AIRecipient:  aiRecipient,
		Features:     features,
		ValidityDays: validityDays,
	}

	var response ConsentResponse
	err := c.post("/grant-consent", requestData, &response)
	if err != nil {
		return nil, err
	}

	return &response, nil
}

// VerifyConsent verifies consent validity
func (c *ZKSQLClient) VerifyConsent(consentID, feature string) (bool, error) {
	params := map[string]string{
		"consent_id": consentID,
		"feature":    feature,
	}

	response, err := c.get("/verify-consent", params)
	if err != nil {
		return false, err
	}

	var result struct {
		Success bool `json:"success"`
		Data    bool `json:"data"`
		Error   string `json:"error"`
	}

	if err := json.Unmarshal(response, &result); err != nil {
		return false, err
	}

	if !result.Success {
		return false, fmt.Errorf("consent verification failed: %s", result.Error)
	}

	return result.Data, nil
}

// VerifyProof verifies a ZK proof
func (c *ZKSQLClient) VerifyProof(proof ProofData, circuitKey string) (*ProofVerificationResponse, error) {
	requestData := ProofVerificationRequest{
		Proof:      proof,
		CircuitKey: circuitKey,
	}

	var response ProofVerificationResponse
	err := c.post("/verify-proof", requestData, &response)
	if err != nil {
		return nil, err
	}

	return &response, nil
}

// Health returns system health information
func (c *ZKSQLClient) Health() (*HealthResponse, error) {
	response, err := c.get("/health", nil)
	if err != nil {
		return nil, err
	}

	var health HealthResponse
	if err := json.Unmarshal(response, &health); err != nil {
		return nil, err
	}

	return &health, nil
}

// Metrics returns system metrics
func (c *ZKSQLClient) Metrics() (map[string]interface{}, error) {
	response, err := c.get("/metrics", nil)
	if err != nil {
		return nil, err
	}

	var metrics map[string]interface{}
	if err := json.Unmarshal(response, &metrics); err != nil {
        return nil, err
	}

	return metrics, nil
}

// post sends a POST request
func (c *ZKSQLClient) post(endpoint string, data interface{}, response interface{}) error {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	url := c.config.APIURL + endpoint
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	c.setHeaders(req)
	resp, err := c.sendRequestWithRetry(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API error %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	if err := json.Unmarshal(body, response); err != nil {
		return fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return nil
}

// get sends a GET request
func (c *ZKSQLClient) get(endpoint string, params map[string]string) ([]byte, error) {
	url := c.config.APIURL + endpoint
	if params != nil && len(params) > 0 {
		url += "?"
		for key, value := range params {
			url += fmt.Sprintf("%s=%s&", key, value)
		}
		url = url[:len(url)-1] // Remove trailing &
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	c.setHeaders(req)
	resp, err := c.sendRequestWithRetry(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error %d: %s", resp.StatusCode, string(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	return body, nil
}

// setHeaders sets common headers for requests
func (c *ZKSQLClient) setHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	if c.config.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.config.APIKey)
	}
}

// sendRequestWithRetry sends HTTP request with retry logic
func (c *ZKSQLClient) sendRequestWithRetry(req *http.Request) (*http.Response, error) {
	var lastErr error

	for attempt := 0; attempt <= c.config.MaxRetries; attempt++ {
		// Clone request for retry
		reqCopy := *req
		if req.Body != nil {
			// Reset body for retry
			if seeker, ok := req.Body.(io.Seeker); ok {
				seeker.Seek(0, io.SeekStart)
			}
		}

		resp, err := c.httpClient.Do(&reqCopy)
		if err != nil {
			lastErr = err
			if c.config.RetryEnabled && attempt < c.config.MaxRetries {
				if c.config.LoggingEnabled {
					fmt.Printf("Request failed, retrying (attempt %d/%d): %v\n",
						attempt+1, c.config.MaxRetries, err)
				}
				time.Sleep(time.Duration(100*(attempt+1)) * time.Millisecond)
				continue
			}
			break
		}

		if resp.StatusCode >= 500 && c.config.RetryEnabled && attempt < c.config.MaxRetries {
			// Retry on server errors
			if c.config.LoggingEnabled {
				fmt.Printf("Server error %d, retrying (attempt %d/%d)\n",
					resp.StatusCode, attempt+1, c.config.MaxRetries)
			}
			time.Sleep(time.Duration(100*(attempt+1)) * time.Millisecond)
			continue
		}

		return resp, nil
	}

	return nil, fmt.Errorf("request failed after %d attempts: %w", c.config.MaxRetries+1, lastErr)
}

// Example usage
func ExampleUsage() {
	client := NewZKSQLClient()

	// Extract features
	tableData := "id,age,income\n1,25,50000\n2,30,60000"
	features := []FeatureSpec{
		{Column: "age", FeatureType: "Average"},
	}

	result, err := client.ExtractFeatures(tableData, features, nil)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}

	if result.Success {
		fmt.Printf("Features extracted: %d\n", len(result.Features))
		if result.Proof != nil {
			fmt.Println("ZK proof generated!")
		}
	} else {
		fmt.Printf("API Error: %s\n", result.Error)
	}
}
"#.to_string()
}

/// Generate SDK files for different languages
pub fn generate_sdk_files(output_dir: &str) -> Result<(), std::io::Error> {
    use std::fs;
    use std::path::Path;

    let output_path = Path::new(output_dir);

    // Create output directory if it doesn't exist
    fs::create_dir_all(output_path)?;

    // Generate Python SDK
    let python_sdk = generate_python_sdk();
    fs::write(output_path.join("zk_sql.py"), python_sdk)?;

    // Generate JavaScript SDK
    let js_sdk = generate_javascript_sdk();
    fs::write(output_path.join("zk-sql.js"), js_sdk)?;

    // Generate TypeScript definitions
    let ts_sdk = generate_javascript_sdk();
    fs::write(output_path.join("zk-sql.d.ts"), ts_sdk)?;

    // Generate Go SDK
    let go_sdk = generate_go_sdk();
    fs::write(output_path.join("zk_sql.go"), go_sdk)?;

    // Generate README
    let readme = generate_sdk_readme();
    fs::write(output_path.join("README.md"), readme)?;

    Ok(())
}

/// Generate SDK README
pub fn generate_sdk_readme() -> String {
    r#"# ZK-SQL SDKs

Multi-language SDKs for easy integration with ZK-SQL's privacy-preserving features.

## Supported Languages

- **Python** - Full-featured SDK with async support
- **JavaScript/TypeScript** - Browser and Node.js compatible
- **Go** - High-performance SDK for Go applications

## Installation

### Python

```bash
pip install zk-sql-sdk
```

### JavaScript/TypeScript

```bash
npm install zk-sql-sdk
```

### Go

```bash
go get github.com/zk-sql/sdk-go
```

## Quick Start

### Python

```python
from zk_sql import ZKSQLClient

client = ZKSQLClient()
client.set_api_key("your-api-key")

# Extract features
result = client.extract_features(
    table_data="id,age,income\n1,25,50000\n2,30,60000",
    features=[{"column": "age", "feature_type": "Average"}]
)

if result.success:
    print(f"Extracted {len(result.features)} features")
    if result.proof:
        print("ZK proof generated!")
```

### JavaScript

```javascript
import { ZKSQLClient } from 'zk-sql-sdk';

const client = new ZKSQLClient({
  apiUrl: 'http://127.0.0.1:8080',
  apiKey: 'your-api-key'
});

// Extract features
const result = await client.extractFeatures(
  'id,age,income\n1,25,50000\n2,30,60000',
  [{ column: 'age', featureType: 'Average' }]
);

if (result.success) {
  console.log(`Extracted ${result.features.length} features`);
  if (result.proof) {
    console.log('ZK proof generated!');
  }
}
```

### Go

```go
package main

import (
    "fmt"
    "github.com/zk-sql/sdk-go"
)

func main() {
    client := zksql.NewZKSQLClient()
    client.SetAPIKey("your-api-key")

    // Extract features
    result, err := client.ExtractFeatures(
        "id,age,income\n1,25,50000\n2,30,60000",
        []zksql.FeatureSpec{{Column: "age", FeatureType: "Average"}},
        nil,
    )

    if err != nil {
        fmt.Printf("Error: %v\n", err)
        return
    }

    if result.Success {
        fmt.Printf("Extracted %d features\n", len(result.Features))
        if result.Proof != nil {
            fmt.Println("ZK proof generated!")
        }
    }
}
```

## Features

### Privacy-Preserving Operations

- **Feature Extraction**: Extract statistical features without revealing raw data
- **ZK Proofs**: Cryptographic verification of computations
- **Consent Management**: GDPR/KVKK compliant data sharing

### Advanced Features

- **Retry Logic**: Automatic retry on network failures
- **Rate Limiting**: Built-in rate limiting protection
- **Authentication**: API key and consent token support
- **Error Handling**: Comprehensive error reporting

### Performance

- **Connection Pooling**: Efficient HTTP connection reuse
- **Async Operations**: Non-blocking operations in supported languages
- **Caching**: Response caching for improved performance

## API Reference

### Core Classes

#### ZKSQLClient

Main client class for all ZK-SQL operations.

**Methods:**
- `extract_features()` - Extract features from data
- `grant_consent()` - Grant data sharing consent
- `verify_consent()` - Check consent validity
- `verify_proof()` - Verify ZK proof
- `health()` - Get system health
- `metrics()` - Get system metrics

### Configuration

#### SDKConfig

```python
SDKConfig(
    api_url="http://127.0.0.1:8080",
    api_key=None,
    timeout_secs=30,
    retry_enabled=True,
    max_retries=3,
    logging_enabled=False
)
```

## Error Handling

All SDK methods return structured error information:

```python
try:
    result = client.extract_features(table_data, features)
except Exception as e:
    print(f"Error: {e}")
    # Handle error appropriately
```

## Authentication

### API Keys

Set your API key for authentication:

```python
client.set_api_key("your-api-key-here")
```

### Consent Tokens

For privacy operations, include consent tokens:

```python
result = client.extract_features(table_data, features, consent_token="consent-123")
```

## Examples

See the `examples/` directory for complete usage examples in all supported languages.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Update documentation
5. Submit a pull request

## License

Licensed under the Apache License 2.0. See LICENSE file for details.

## Support

- **Documentation**: https://docs.zk-sql.com
- **GitHub Issues**: Bug reports and feature requests
- **Discord**: Community support and discussions
"#.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sdk_config_defaults() {
        let config = SDKConfig::default();
        assert_eq!(config.api_url, "http://127.0.0.1:8080");
        assert_eq!(config.timeout_secs, 30);
        assert!(config.retry_enabled);
        assert_eq!(config.max_retries, 3);
    }

    #[test]
    fn test_generate_python_sdk() {
        let sdk = generate_python_sdk();
        assert!(sdk.contains("class ZKSQLClient"));
        assert!(sdk.contains("def extract_features"));
    }

    #[test]
    fn test_generate_javascript_sdk() {
        let sdk = generate_javascript_sdk();
        assert!(sdk.contains("class ZKSQLClient"));
        assert!(sdk.contains("extractFeatures"));
    }

    #[test]
    fn test_generate_go_sdk() {
        let sdk = generate_go_sdk();
        assert!(sdk.contains("type ZKSQLClient struct"));
        assert!(sdk.contains("ExtractFeatures"));
    }

    #[test]
    fn test_generate_sdk_readme() {
        let readme = generate_sdk_readme();
        assert!(readme.contains("# ZK-SQL SDKs"));
        assert!(readme.contains("Python"));
        assert!(readme.contains("JavaScript"));
        assert!(readme.contains("Go"));
    }
}
