use serde::{Deserialize, Serialize};

/// A decrypted backup object and the SHA-256 of its exact stored encrypted envelope.
/// This is a local read observation, not a signed server receipt or migration
/// authorization. Store IDs alone do not identify an authenticated principal.
/// Callers must retain their original wallet/endpoint identity and revalidate it
/// before using the observation. Do not log this record or its plaintext value.
#[derive(Clone)]
pub struct VssReadReceipt {
    pub key: String,
    pub value: Vec<u8>,
    pub store_id: String,
    pub storage_key: String,
    /// Lowercase, 64-character hexadecimal SHA-256 of exact stored envelope bytes.
    pub envelope_sha256: String,
    /// Actual outer server version, not the legacy envelope's embedded -1 sentinel.
    pub version: i64,
}

/// What an exported observation read, without its plaintext, so printing this
/// record (Kotlin data classes print every field) exposes no backup. Its store ID
/// and keys still identify the wallet: do not log it.
/// Read the plaintext with `BackupReadObservation.value()`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BackupReadDetails {
    pub key: String,
    pub store_id: String,
    pub storage_key: String,
    /// Lowercase, 64-character hexadecimal SHA-256 of exact stored envelope bytes.
    pub envelope_sha256: String,
    /// Actual outer server version, not the legacy envelope's embedded -1 sentinel.
    pub version: i64,
}

impl From<&VssReadReceipt> for BackupReadDetails {
    fn from(receipt: &VssReadReceipt) -> Self {
        Self {
            key: receipt.key.clone(),
            store_id: receipt.store_id.clone(),
            storage_key: receipt.storage_key.clone(),
            envelope_sha256: receipt.envelope_sha256.clone(),
            version: receipt.version,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record, Serialize, Deserialize)]
pub struct VssItem {
    pub key: String,
    pub value: Vec<u8>,
    pub version: i64,
}

#[derive(Debug, Clone, uniffi::Record, Serialize, Deserialize)]
pub struct KeyValue {
    pub key: String,
    pub value: Vec<u8>,
}

/// An encrypted write conditioned on the server's current key version.
/// Use zero to create a key that must not exist. Existing keys require their
/// positive version from `vss_get`; unconditional writes are not accepted.
#[derive(Debug, Clone, uniffi::Record, Serialize, Deserialize)]
pub struct ConditionalKeyValue {
    pub key: String,
    pub value: Vec<u8>,
    pub expected_version: i64,
}

#[derive(Debug, Clone, uniffi::Record, Serialize, Deserialize)]
pub struct ListKeyVersionsResponse {
    pub key_versions: Vec<KeyVersion>,
}

#[derive(Debug, Clone, uniffi::Record, Serialize, Deserialize)]
pub struct KeyVersion {
    pub key: String,
    pub version: i64,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum VssFilterType {
    Prefix,
    Exact,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum LdkNamespace {
    Default,
    Monitors,
    MonitorUpdates { monitor_id: String },
    ArchivedMonitors,
}

impl LdkNamespace {
    pub fn primary(&self) -> &str {
        match self {
            LdkNamespace::Default => "",
            LdkNamespace::Monitors => "monitors",
            LdkNamespace::MonitorUpdates { .. } => "monitor_updates",
            LdkNamespace::ArchivedMonitors => "archived_monitors",
        }
    }

    pub fn secondary(&self) -> &str {
        match self {
            LdkNamespace::MonitorUpdates { monitor_id } => monitor_id,
            _ => "",
        }
    }
}
