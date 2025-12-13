# ZK-SQL API Documentation

## Overview

ZK-SQL provides a RESTful HTTP API for **KVKK/GDPR-compliant AI data sharing** using zero-knowledge proofs. The API allows data owners to share privacy-preserving features with AI models without revealing raw data.

## Core Principles

- **Data Never Leaves**: Raw data stays on the client's device
- **Privacy by Default**: All operations use zero-knowledge proofs
- **Consent Management**: GDPR/KVKK compliance built-in
- **Verifiable Computation**: Cryptographic guarantees for data integrity

## Quick Start

```bash
# Start the API server
zk-sql serve --addr 0.0.0.0:8080

# Server will be available at http://localhost:8080
```

## API Endpoints

### Health Check

```http
GET /health
```

**Response:**
```json
{
  "success": true,
  "data": {
    "status": "healthy",
    "version": "0.1.0",
    "uptime": 1234
  },
  "error": null,
  "timestamp": 1703123456
}
```

### Feature Extraction

Extract privacy-preserving features from your data with ZK proofs.

```http
POST /extract-features
Content-Type: application/json
```

**Request:**
```json
{
  "table_data": "id,age,income\n1,25,50000\n2,30,60000\n3,35,70000",
  "features": [
    {
      "column": "age",
      "feature_type": "Average"
    },
    {
      "column": "income",
      "feature_type": "Histogram",
      "params": {
        "bins": "5"
      }
    }
  ],
  "consent_token": "optional_consent_token_id"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "features": [
      {
        "column": "age",
        "feature_type": "Average",
        "value": 30.0,
        "hash": "0x123456789abcdef..."
      }
    ],
    "proof": {
      "proof_bytes": "base64_encoded_proof",
      "public_inputs": ["0x1", "0x2"],
      "metadata": {
        "circuit_size": 1024,
        "proof_size": 2048,
        "num_public_inputs": 2,
        "proving_time_ms": 1500,
        "verification_time_ms": 100
      }
    },
    "processing_time_ms": 1600
  }
}
```

### Grant Consent

Grant consent for data sharing with specific AI recipients.

```http
POST /grant-consent
Content-Type: application/json
```

**Request:**
```json
{
  "data_owner": "user123",
  "ai_recipient": "ai_model_xyz",
  "features": ["BasicAggregation", "DistributionAnalysis"],
  "validity_days": 30
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "consent_token": "consent_abc123",
    "expires_at": 1705718400
  }
}
```

### Verify Consent

Check if a consent token is still valid for a specific feature.

```http
GET /verify-consent?consent_id=consent_abc123&feature=BasicAggregation
```

**Response:**
```json
{
  "success": true,
  "data": true
}
```

### Verify Proof

Verify a zero-knowledge proof cryptographically.

```http
POST /verify-proof
Content-Type: application/json
```

**Request:**
```json
{
  "proof": {
    "proof_bytes": "base64_encoded_proof",
    "public_inputs": ["0x1", "0x2"],
    "metadata": {
      "circuit_size": 1024,
      "proof_size": 2048,
      "num_public_inputs": 2,
      "proving_time_ms": 1500,
      "verification_time_ms": 100
    }
  },
  "circuit_key": "feature_extraction"
}
```

**Response:**
```json
{
  "success": true,
  "data": {
    "is_valid": true,
    "verification_time_ms": 120,
    "error": null
  }
}
```

### Metrics

Get server metrics and statistics.

```http
GET /metrics
```

**Response:**
```json
{
  "success": true,
  "data": {
    "total_feature_extractions": 1250,
    "total_proof_generations": 1200,
    "total_proof_verifications": 800,
    "active_consents": 45,
    "uptime_seconds": 86400
  }
}
```

## Feature Types

### Aggregation Features
- `Average`: Mean value of a column
- `Sum`: Total sum of a column
- `Count`: Number of rows
- `Min`: Minimum value
- `Max`: Maximum value
- `Variance`: Statistical variance

### Distribution Features
- `Histogram`: Binned frequency distribution
- `Percentile`: Nth percentile value
- `Median`: 50th percentile

### Advanced Features
- `Correlation`: Pearson correlation coefficient
- `Regression`: Simple linear regression parameters

## Error Handling

All API responses include error information:

```json
{
  "success": false,
  "data": null,
  "error": "Feature extraction failed: Invalid column name",
  "timestamp": 1703123456
}
```

Common error codes:
- `400`: Bad Request (invalid input)
- `401`: Unauthorized (missing consent)
- `403`: Forbidden (consent expired)
- `500`: Internal Server Error

## Security Features

### Consent Management
- **GDPR/KVKK Compliance**: All data sharing requires explicit consent
- **Feature-Level Granularity**: Consent can be granted for specific features
- **Time-Bound**: Consents have expiration dates
- **Revocable**: Users can revoke consent at any time

### Zero-Knowledge Proofs
- **Cryptographic Verification**: Mathematical guarantees of correctness
- **Privacy Preservation**: No raw data is shared
- **Non-Interactive**: Proofs can be verified without prover interaction
- **Fast Verification**: Sub-second verification times

### Rate Limiting
- **Configurable Limits**: RPS and burst size controls
- **Fair Usage**: Prevents abuse while maintaining performance

## Configuration

Server configuration via `config.toml`:

```toml
[server]
host = "0.0.0.0"
port = 8080
cors_enabled = true
max_body_size = 52428800  # 50MB
request_timeout_secs = 300
workers = 4

[server.rate_limit]
requests_per_second = 100
burst_size = 200
enabled = true
```

## Client Libraries

### JavaScript/TypeScript

```typescript
import { ZkSqlClient } from 'zk-sql-client';

const client = new ZkSqlClient('http://localhost:8080');

// Extract features with ZK proof
const result = await client.extractFeatures({
  tableData: csvData,
  features: [
    { column: 'age', featureType: 'Average' },
    { column: 'income', featureType: 'Histogram', params: { bins: 5 } }
  ]
});

// Verify proof
const isValid = await client.verifyProof(result.proof);
```

### Python

```python
from zk_sql import Client

client = Client("http://localhost:8080")

# Grant consent
consent = client.grant_consent(
    data_owner="user123",
    ai_recipient="ai_model_xyz",
    features=["BasicAggregation"],
    validity_days=30
)

# Extract features
result = client.extract_features(
    table_data=csv_data,
    features=[
        {"column": "age", "feature_type": "Average"},
        {"column": "income", "feature_type": "Histogram", "params": {"bins": 5}}
    ],
    consent_token=consent.token_id
)
```

## Use Cases

### AI Model Training
1. Data owner grants consent for specific features
2. AI provider requests feature extraction with ZK proof
3. Data owner runs extraction locally, generates proof
4. Proof is verified without revealing raw data
5. AI model trains on privacy-preserving features

### Federated Learning
1. Multiple data owners participate in federated learning
2. Each generates ZK proofs of their local computations
3. Coordinator aggregates proofs without seeing raw data
4. Global model updates are cryptographically verified

### Data Marketplace
1. Data owners list available features (not raw data)
2. Buyers request features with consent
3. ZK proofs ensure data integrity and privacy
4. Payments are processed based on verified proofs

## Performance

### Benchmarks (estimated)
- **Feature Extraction**: 50-200ms per feature
- **Proof Generation**: 1-5 seconds per proof
- **Proof Verification**: 100-500ms per proof
- **Concurrent Requests**: 100+ RPS with proper configuration

### Scaling
- **Horizontal Scaling**: Multiple server instances
- **GPU Acceleration**: Optional CUDA/OpenCL support for faster proving
- **Caching**: Circuit and proof caching for repeated operations

## Troubleshooting

### Common Issues

**"Consent validation failed"**
- Ensure consent token is valid and not expired
- Check that requested features are allowed by the consent

**"Proof verification failed"**
- Verify the proof was generated with the correct circuit
- Check that all public inputs match expectations

**"Feature extraction failed"**
- Validate CSV format and column names
- Ensure data types are compatible with requested features

### Logging

Enable debug logging:
```bash
RUST_LOG=debug zk-sql serve
```

### Health Monitoring

Monitor key metrics:
- Proof generation/verification success rates
- Average processing times
- Consent validation failures
- Rate limiting hits

---

## Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Data Owner    │───▶│   ZK-SQL API   │───▶│   AI Provider   │
│                 │    │                 │    │                 │
│ • Raw Data      │    │ • Feature       │    │ • AI Model      │
│ • Consent       │    │   Extraction    │    │ • Training      │
│ • Local Proof   │    │ • ZK Proof Gen  │    │ • Inference     │
│   Generation    │    │ • Verification  │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         ▲                       ▲                       │
         │                       │                       │
         └───────────────────────┼───────────────────────┘
                                 ▼
                    ┌─────────────────┐
                    │   Blockchain    │
                    │   (Optional)    │
                    │ • Audit Trail   │
                    │ • Transparency  │
                    └─────────────────┘
```

The API ensures **privacy by design** while enabling powerful AI applications through zero-knowledge proofs.
