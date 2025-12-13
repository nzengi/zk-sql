//! Consent Management Module
//!
//! Manages digital consent for KVKK/GDPR-compliant data sharing.
//! Provides fine-grained permissions for feature extraction and AI usage.

use crate::data::poseidon::PoseidonHasher;
use crate::error::{Result, ZkSqlError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Consent token with cryptographic signature
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentToken {
    /// Unique consent ID
    pub consent_id: String,
    /// Data owner's identifier
    pub data_owner: String,
    /// AI model/organization identifier
    pub ai_recipient: String,
    /// Allowed feature types
    pub allowed_features: Vec<FeatureScope>,
    /// Consent expiration timestamp
    pub expires_at: u64,
    /// Digital signature
    pub signature: Vec<u8>,
    /// Consent metadata
    pub metadata: HashMap<String, String>,
}

/// Feature scope for consent
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum FeatureScope {
    /// Basic aggregations (sum, count, avg)
    BasicAggregation,
    /// Distribution analysis (histogram, percentile)
    DistributionAnalysis,
    /// Correlation analysis (between features)
    CorrelationAnalysis,
    /// Text embeddings (for NLP models)
    TextEmbeddings,
    /// Image features (for CV models)
    ImageFeatures,
    /// Custom feature type
    Custom(String),
}

/// Consent manager for KVKK/GDPR compliance
pub struct ConsentManager {
    /// Active consent tokens
    tokens: HashMap<String, ConsentToken>,
    /// Revoked consent IDs
    revoked: std::collections::HashSet<String>,
}

impl ConsentManager {
    /// Create new consent manager
    pub fn new() -> Self {
        Self {
            tokens: HashMap::new(),
            revoked: std::collections::HashSet::new(),
        }
    }

    /// Grant consent for specific features
    pub fn grant_consent(
        &mut self,
        data_owner: &str,
        ai_recipient: &str,
        features: Vec<FeatureScope>,
        validity_days: u32,
        private_key: &[u8],
    ) -> Result<ConsentToken> {
        let consent_id = format!("consent_{}_{}", data_owner, ai_recipient);
        let expires_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() + (validity_days * 24 * 3600) as u64;

        let mut token = ConsentToken {
            consent_id: consent_id.clone(),
            data_owner: data_owner.to_string(),
            ai_recipient: ai_recipient.to_string(),
            allowed_features: features,
            expires_at,
            signature: Vec::new(),
            metadata: HashMap::new(),
        };

        // Generate signature (simplified - in production use proper crypto)
        let token_data = serde_json::to_string(&token)?;
        token.signature = PoseidonHasher::hash_bytes(token_data.as_bytes()).0.to_le_bytes().to_vec();

        self.tokens.insert(consent_id, token.clone());
        Ok(token)
    }

    /// Verify consent for specific feature
    pub fn verify_consent(&self, consent_id: &str, feature: &FeatureScope) -> Result<bool> {
        // Check if revoked
        if self.revoked.contains(consent_id) {
            return Ok(false);
        }

        // Check if token exists and is valid
        let token = self.tokens.get(consent_id).ok_or_else(|| {
            ZkSqlError::Consent("Consent token not found".to_string())
        })?;

        // Check expiration
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        if now > token.expires_at {
            return Ok(false);
        }

        // Check if feature is allowed
        Ok(token.allowed_features.contains(feature))
    }

    /// Revoke consent
    pub fn revoke_consent(&mut self, consent_id: &str) -> Result<()> {
        self.revoked.insert(consent_id.to_string());
        Ok(())
    }

    /// Get active consents for data owner
    pub fn get_active_consents(&self, data_owner: &str) -> Vec<&ConsentToken> {
        self.tokens
            .values()
            .filter(|token| token.data_owner == data_owner && !self.revoked.contains(&token.consent_id))
            .collect()
    }

    /// Audit trail - get consent history
    pub fn get_consent_history(&self, data_owner: &str) -> Vec<&ConsentToken> {
        self.tokens
            .values()
            .filter(|token| token.data_owner == data_owner)
            .collect()
    }
}

impl Default for ConsentManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Global consent manager instance
static mut CONSENT_MANAGER: Option<ConsentManager> = None;

/// Initialize global consent manager
pub fn init_consent_manager() -> Result<()> {
    unsafe {
        CONSENT_MANAGER = Some(ConsentManager::new());
    }
    Ok(())
}

/// Get global consent manager (unsafe - use carefully)
pub fn get_consent_manager() -> &'static mut ConsentManager {
    unsafe {
        CONSENT_MANAGER.as_mut().expect("Consent manager not initialized")
    }
}

/// Validate consent for feature extraction
pub fn validate_consent_for_feature(
    consent_id: &str,
    feature: &FeatureScope,
) -> Result<()> {
    let manager = get_consent_manager();
    if !manager.verify_consent(consent_id, feature)? {
        return Err(ZkSqlError::Consent(
            format!("Consent not granted for feature: {:?}", feature)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_consent_grant_and_verify() {
        let mut manager = ConsentManager::new();

        let token = manager.grant_consent(
            "user123",
            "ai_model_xyz",
            vec![FeatureScope::BasicAggregation, FeatureScope::DistributionAnalysis],
            30,
            b"dummy_key",
        ).unwrap();

        assert!(manager.verify_consent(&token.consent_id, &FeatureScope::BasicAggregation).unwrap());
        assert!(!manager.verify_consent(&token.consent_id, &FeatureScope::TextEmbeddings).unwrap());
    }

    #[test]
    fn test_consent_revoke() {
        let mut manager = ConsentManager::new();

        let token = manager.grant_consent(
            "user123",
            "ai_model_xyz",
            vec![FeatureScope::BasicAggregation],
            30,
            b"dummy_key",
        ).unwrap();

        assert!(manager.verify_consent(&token.consent_id, &FeatureScope::BasicAggregation).unwrap());

        manager.revoke_consent(&token.consent_id).unwrap();

        assert!(!manager.verify_consent(&token.consent_id, &FeatureScope::BasicAggregation).unwrap());
    }
}
