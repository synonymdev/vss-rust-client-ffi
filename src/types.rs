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

/// What ldk-node's wallet data in VSS says about one on-chain account. A read returns one
/// record for every account that was asked for, in the order asked.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LdkOnchainRevealIndex {
    /// The account, as ldk-node names its storage: `legacy`, `nested_segwit`, `native_segwit`
    /// or `taproot` for account 0, and `<type>_<n>` for account `n`.
    pub storage_suffix: String,
    pub state: LdkOnchainIndexState,
}

/// The outcome of reading one account's stored address indexes. An index is the last one
/// revealed, counted from 0: `None` means the keychain revealed no address, `Some(0)` that it
/// revealed the first one.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LdkOnchainIndexState {
    /// The stored value was read.
    Read {
        /// Receive keychain (`m/purpose'/coin'/account'/0/index`).
        receive_index: Option<u32>,
        /// Change keychain (`m/purpose'/coin'/account'/1/index`).
        change_index: Option<u32>,
        /// The highest index stored for a keychain that is neither of the two above. ldk-node
        /// writes no such entry, so this is `None` for its stores. If it is ever set, treat it
        /// as a receive index too: revealing too many addresses is safe, too few is not.
        unidentified_index: Option<u32>,
    },
    /// The server holds no value for the account: ldk-node revealed no address for it.
    Absent,
    /// What the server holds for the account cannot be read, and reading again will give the
    /// same: its value does not decrypt or decode or holds an index no address can have, or
    /// the store's schema version, which every account's read depends on, is unreadable or
    /// unknown. How far ldk-node went for this account is not known.
    Unreadable {
        /// For logs only. The wording is not part of the interface: do not match on it. It
        /// holds no key, seed or index.
        reason: String,
    },
}
