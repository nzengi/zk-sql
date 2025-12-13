# ZK-SQL SDKs

Multi-language SDKs for easy integration with ZK-SQL's privacy-preserving features.

## Supported Languages

- **Python** - Full-featured SDK with async support
- **JavaScript/TypeScript** - Browser and Node.js compatible
- **Go** - High-performance SDK for Go applications

## Quick Start

### Generate SDK Files

```bash
# Generate all SDKs
zk-sql generate-sdk --output ./sdks

# Generate specific languages
zk-sql generate-sdk --languages python,javascript --output ./sdks
```

### Python Example

```python
from zk_sql import ZKSQLClient

# Initialize client
client = ZKSQLClient({
    "api_url": "http://127.0.0.1:8080",
    "api_key": "your-api-key"
})

# Extract features with ZK proof
result = client.extract_features(
    table_data="id,age,income\n1,25,50000\n2,30,60000",
    features=[{"column": "age", "feature_type": "Average"}]
)

if result.success:
    print(f"✅ Extracted {len(result.features)} features")
    if result.proof:
        print("🔐 ZK proof generated!")
```

### JavaScript Example

```javascript
import { ZKSQLClient } from './zk-sql.js';

const client = new ZKSQLClient({
  apiUrl: 'http://127.0.0.1:8080',
  apiKey: 'your-api-key'
});

const result = await client.extractFeatures(
  'id,age,income\n1,25,50000\n2,30,60000',
  [{ column: 'age', featureType: 'Average' }]
);

if (result.success) {
  console.log(`✅ Extracted ${result.features.length} features`);
  if (result.proof) console.log('🔐 ZK proof generated!');
}
```

### Go Example

```go
package main

import (
    "fmt"
    zksql "path/to/zk_sql"
)

func main() {
    client := zksql.NewZKSQLClient()
    client.SetAPIKey("your-api-key")

    result, err := client.ExtractFeatures(
        "id,age,income\n1,25,50000\n2,30,60000",
        []zksql.FeatureSpec{{Column: "age", FeatureType: "Average"}},
        nil,
    )

    if err != nil {
        fmt.Printf("❌ Error: %v\n", err)
        return
    }

    if result.Success {
        fmt.Printf("✅ Extracted %d features\n", len(result.Features))
        if result.Proof != nil {
            fmt.Println("🔐 ZK proof generated!")
        }
    }
}
```

## Features

### Privacy-Preserving Operations

- **Feature Extraction**: Extract statistical features without revealing raw data
- **ZK Proofs**: Cryptographic verification of computations
- **Consent Management**: GDPR/KVKK compliant data sharing

### Available Features

#### Aggregation Features
- `Average` - Mean value
- `Sum` - Total sum
- `Count` - Number of rows
- `Min` - Minimum value
- `Max` - Maximum value
- `Variance` - Statistical variance

#### Distribution Features
- `Histogram` - Binned frequency distribution
- `Percentile` - Nth percentile value
- `Median` - 50th percentile (Median)

### Advanced Features

- **Retry Logic**: Automatic retry on network failures
- **Rate Limiting**: Built-in rate limiting protection
- **Authentication**: API key and consent token support
- **Error Handling**: Comprehensive error reporting

## Configuration

### SDK Configuration Options

```python
config = {
    "api_url": "http://127.0.0.1:8080",  # API server URL
    "api_key": "your-api-key",           # Authentication key
    "timeout_secs": 30,                  # Request timeout
    "retry_enabled": True,               # Enable retries
    "max_retries": 3,                    # Maximum retry attempts
    "logging_enabled": False             # Enable debug logging
}
```

## API Reference

### Core Classes

#### ZKSQLClient

Main client class for all ZK-SQL operations.

**Methods:**
- `extract_features(table_data, features, consent_token?)` - Extract features from data
- `grant_consent(data_owner, ai_recipient, features, validity_days)` - Grant data sharing consent
- `verify_consent(consent_id, feature)` - Check consent validity
- `verify_proof(proof, circuit_key)` - Verify ZK proof
- `health()` - Get system health
- `metrics()` - Get system metrics

### Data Structures

#### FeatureSpec
```python
{
    "column": "age",           # Column name
    "feature_type": "Average", # Feature type
    "params": {                # Optional parameters
        "bins": 10            # For histogram
    }
}
```

#### FeatureResult
```python
{
    "column": "age",
    "feature_type": "Average",
    "value": 27.5,            # Computed value
    "hash": "0x123..."        # Privacy-preserving hash
}
```

#### ProofData
```python
{
    "proof_bytes": "base64...",     # ZK proof
    "public_inputs": ["0x1", "0x2"], # Public inputs
    "metadata": {                   # Proof metadata
        "circuit_size": 1024,
        "proof_size": 2048,
        "proving_time_ms": 1500,
        "verification_time_ms": 100
    }
}
```

## Authentication

### API Keys

Set your API key for authentication:

```python
client.set_api_key("sk-1234567890abcdef")
```

### Consent Tokens

For privacy operations, include consent tokens:

```python
result = client.extract_features(
    table_data=csv_data,
    features=features,
    consent_token="consent-token-123"
)
```

## Error Handling

All SDK methods return structured error information:

### Python
```python
try:
    result = client.extract_features(table_data, features)
    if not result.success:
        print(f"API Error: {result.error}")
except Exception as e:
    print(f"Network Error: {e}")
```

### JavaScript
```javascript
try {
    const result = await client.extractFeatures(tableData, features);
    if (!result.success) {
        console.error(`API Error: ${result.error}`);
    }
} catch (error) {
    console.error(`Network Error: ${error}`);
}
```

### Go
```go
result, err := client.ExtractFeatures(tableData, features, nil)
if err != nil {
    fmt.Printf("Network Error: %v\n", err)
    return
}
if !result.Success {
    fmt.Printf("API Error: %s\n", result.Error)
    return
}
```

## Performance Optimization

### Connection Pooling

SDKs automatically manage HTTP connection pooling for optimal performance.

### Response Caching

Frequently accessed data can be cached to reduce API calls.

### Batch Operations

For high-volume operations, consider batching requests:

```python
# Instead of multiple individual calls
results = []
for feature in features:
    result = client.extract_features(table_data, [feature])
    results.append(result)

# Use batch processing when available
# (Future feature - batch API endpoint)
```

## Security Considerations

### Data Privacy
- Raw data never leaves your application
- All computations happen server-side with ZK proofs
- End-to-end encryption for all communications

### Authentication
- Use strong API keys
- Rotate keys regularly
- Store keys securely (environment variables, key management services)

### Network Security
- Use HTTPS in production
- Implement proper firewall rules
- Monitor for suspicious activity

## Troubleshooting

### Common Issues

#### Connection Refused
```bash
# Check if API server is running
curl http://127.0.0.1:8080/health

# Verify SDK configuration
print(client.config)
```

#### Authentication Failed
```bash
# Check API key
curl -H "Authorization: Bearer your-key" http://127.0.0.1:8080/health

# Verify key format and permissions
```

#### Timeout Errors
```python
# Increase timeout
client = ZKSQLClient({
    "timeout_secs": 60,
    "retry_enabled": True,
    "max_retries": 5
})
```

#### Invalid Feature Types
```python
# Check supported feature types
print("Supported features: Average, Sum, Count, Min, Max, Variance, Histogram")
```

## Advanced Usage

### Custom Feature Types

```python
# Define custom feature specifications
custom_features = [
    {
        "column": "income",
        "feature_type": "Histogram",
        "params": {"bins": 20}
    },
    {
        "column": "age",
        "feature_type": "Percentile",
        "params": {"percentile": 95}
    }
]

result = client.extract_features(table_data, custom_features)
```

### Consent Workflow

```python
# 1. Grant consent
consent = client.grant_consent(
    data_owner="user123",
    ai_recipient="ai-model-456",
    features=["BasicAggregation", "DistributionAnalysis"],
    validity_days=30
)

# 2. Use consent token for operations
result = client.extract_features(
    table_data=csv_data,
    features=features,
    consent_token=consent.consent_token
)

# 3. Verify consent (optional)
is_valid = client.verify_consent(consent.consent_token, "BasicAggregation")
```

### Proof Verification

```python
# Verify a proof independently
verification = client.verify_proof(result.proof, "aggregation")

if verification.success and verification.is_valid:
    print("✅ Proof verified successfully!")
else:
    print(f"❌ Proof verification failed: {verification.error}")
```

## Examples Directory

See the `examples/` directory for complete usage examples:

- `examples/python/` - Python examples
- `examples/javascript/` - JavaScript/TypeScript examples
- `examples/go/` - Go examples

## Contributing

1. **Test Changes**: Ensure all SDKs work with your changes
2. **Update Documentation**: Keep README and examples current
3. **Add Tests**: Include unit tests for new functionality
4. **Version Compatibility**: Test against multiple API versions

## License

Licensed under the Apache License 2.0. See LICENSE file for details.

## Support

- **Documentation**: Full API docs available
- **GitHub Issues**: Bug reports and feature requests
- **Community Forum**: SDK-specific discussions
- **Enterprise Support**: Priority support for commercial users
