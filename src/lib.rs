mod auth;
mod backup_session;
mod conditional;
mod errors;
#[cfg(test)]
mod ffi_tests;
mod implementation;
mod ldk_client;
mod ldk_onchain;
mod lnurl_auth;
mod merge;
mod migration_status;
mod receipt;
mod rules;
mod slots;
mod tests;
mod types;

pub use backup_session::{
    BackupDomain, BackupReadConfig, BackupReadError, BackupReadObservation, BackupReadSession,
    BackupReadTarget, MigrationArchiveInfo, MigrationHeadInput, MigrationObjectInfo,
    MigrationObservation, MigrationPolicyInfo, MigrationPreparation, MigrationPreparationError,
    MigrationPreparationInput, MigrationReconciliation, MigrationReconciliationError,
    MigrationStateInfo, PreparedMigration, PreparedMigrationContent, PreparedMigrationHead,
    PreparedMigrationHeadInfo, PreparedMigrationInfo, PreparedMigrationStore,
    PreparedMigrationStoreInfo,
};
pub use errors::*;
pub use implementation::{derive_vss_store_id, VssClient};
pub use ldk_client::LdkVssClient;
pub use merge::{
    is_new_version, VssMergeError, VssMergeHandler, VssMergeHandlerError, VssMerged, LEGACY_VERSION,
};
pub use migration_status::{
    CommittedMigration, MigrationArchive, MigrationObject, MigrationPolicy, MigrationState,
};
pub use rules::vss_merge_json;
pub use slots::VssSlot;
pub use types::*;

uniffi::setup_scaffolding!();

use bip39::Mnemonic;
use once_cell::sync::OnceCell;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tokio::runtime::Runtime;

static RUNTIME: OnceCell<Runtime> = OnceCell::new();
static VSS_CLIENT: OnceCell<Arc<Mutex<Option<VssClient>>>> = OnceCell::new();
#[cfg(test)]
static FFI_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

static LDK_CLIENT: OnceCell<Arc<Mutex<Option<LdkVssClient>>>> = OnceCell::new();

// Helper macro to handle async execution in both test and production environments
macro_rules! execute_async {
    ($async_block:expr) => {{
        if tokio::runtime::Handle::try_current().is_ok() {
            // We're already in an async context (e.g., during tests)
            $async_block.await
        } else {
            // Normal case - use our runtime
            let rt = $crate::ensure_runtime();
            rt.block_on($async_block)
        }
    }};
}
pub(crate) use execute_async;

fn ensure_runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Failed to create Tokio runtime")
    })
}

/// Blocks on one request. Never call it from inside the runtime.
pub(crate) fn block_on<F: std::future::Future>(future: F) -> F::Output {
    ensure_runtime().block_on(future)
}

fn get_vss_client() -> &'static Arc<Mutex<Option<VssClient>>> {
    VSS_CLIENT.get_or_init(|| Arc::new(Mutex::new(None)))
}

fn try_get_client() -> Result<VssClient, VssError> {
    let storage = get_vss_client();
    let guard = storage.lock().unwrap();
    guard
        .as_ref()
        .ok_or(VssError::ConnectionError {
            error_details:
                "VSS client not initialized. Call vss_new_client_with_lnurl_auth() first."
                    .to_string(),
        })
        .cloned()
}

/// Creates a new VSS client without authentication.
///
/// This constructor is rejected. Unauthenticated VSS previously encrypted
/// application data with a public all-zero key, which provides no confidentiality.
/// Use [`vss_new_client_with_lnurl_auth`] so backup data is encrypted with a
/// seed-derived key.
///
/// # Returns
/// Always returns [`VssError::AuthError`].
#[uniffi::export]
pub async fn vss_new_client(base_url: String, store_id: String) -> Result<(), VssError> {
    execute_async!(async move {
        let client = VssClient::new(base_url, store_id).await?;

        let storage = get_vss_client();
        let mut guard = storage.lock().unwrap();
        *guard = Some(client);
        drop(guard);

        Ok(())
    })
}

/// Creates a new VSS (Versioned Storage Service) client with LNURL-auth using a BIP39 mnemonic.
///
/// This function establishes a connection to a VSS server using LNURL-auth
/// for authentication.
///
/// # Parameters
/// - `base_url`: The base URL of the VSS server
/// - `store_id`: A unique identifier for the storage namespace/keyspace
/// - `mnemonic`: BIP39 mnemonic phrase (12 or 24 words)
/// - `passphrase`: Optional BIP39 passphrase
/// - `lnurl_auth_server_url`: The LNURL-auth server URL for authentication
/// - `key_domain`: Optional domain to derive the LNURL-auth linking key for, in place of
///   the returned LNURL's domain; the signed callback then goes to the server URL's host
///
/// # Returns
/// Ok(()) if the client was created successfully, or a VssError if the client creation fails.
///
/// # Example
/// ```
/// vss_new_client_with_lnurl_auth(
///     "https://vss.example.com".to_string(),
///     "my-app-store".to_string(),
///     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
///     None,
///     "https://auth.example.com/lnurl".to_string(),
///     None,
/// ).await?;
/// ```
#[uniffi::export(default(key_domain = None))]
pub async fn vss_new_client_with_lnurl_auth(
    base_url: String,
    store_id: String,
    mnemonic: String,
    passphrase: Option<String>,
    lnurl_auth_server_url: String,
    key_domain: Option<String>,
) -> Result<(), VssError> {
    execute_async!(async move {
        let mnemonic = Mnemonic::from_str(&mnemonic).map_err(|e| VssError::ConnectionError {
            error_details: format!("Invalid mnemonic: {}", e),
        })?;

        let seed = match passphrase {
            Some(passphrase) => mnemonic.to_seed(&passphrase),
            None => mnemonic.to_seed(""),
        };

        let client = VssClient::new_with_lnurl_auth(
            base_url,
            store_id,
            seed,
            lnurl_auth_server_url,
            key_domain,
        )
        .await?;

        let storage = get_vss_client();
        let mut guard = storage.lock().unwrap();
        *guard = Some(client);
        drop(guard);

        Ok(())
    })
}

/// Stores a key-value pair in the VSS server.
///
/// This function writes data to the VSS server. The server automatically
/// manages versioning, incrementing the version number with each update.
///
/// # Parameters
/// - `key`: The unique key identifier for the data
/// - `value`: The binary data to store
///
/// # Returns
/// A VssItem containing the stored key, value, and version number,
/// or a VssError if the operation fails.
///
/// # Example
/// ```
/// let item = vss_store(
///     "user-settings".to_string(),
///     vec![1, 2, 3, 4]
/// ).await?;
/// println!("Stored at version: {}", item.version);
/// ```
#[uniffi::export]
pub async fn vss_store(key: String, value: Vec<u8>) -> Result<VssItem, VssError> {
    execute_async!(async move {
        let client = try_get_client()?;
        client.store(key, value).await
    })
}

/// Retrieves a value by key from the VSS server.
///
/// This function fetches the current version of the data associated with the given key.
/// Returns None if the key does not exist.
///
/// # Parameters
/// - `key`: The key to retrieve
///
/// # Returns
/// An Option containing the VssItem if found, None if the key doesn't exist,
/// or a VssError if the operation fails.
///
/// # Example
/// ```
/// match vss_get("user-settings".to_string()).await? {
///     Some(item) => println!("Found data with version: {}", item.version),
///     None => println!("Key not found")
/// }
/// ```
#[uniffi::export]
pub async fn vss_get(key: String) -> Result<Option<VssItem>, VssError> {
    execute_async!(async move {
        let client = try_get_client()?;
        client.get(key).await
    })
}

/// Lists all items in the store, optionally filtered by key prefix.
///
/// This function retrieves both keys and their associated values/versions.
/// It's useful for browsing stored data but can be expensive for large datasets.
///
/// # Parameters
/// - `prefix`: Optional key prefix filter (e.g., "user/" to get all user keys).
///   If None or empty, returns all items.
///
/// # Returns
/// A vector of VssItems containing all matching key-value pairs,
/// or a VssError if the operation fails.
///
/// # Example
/// ```
/// // List all items with keys starting with "config/"
/// let items = vss_list(Some("config/".to_string())).await?;
/// for item in items {
///     println!("Key: {}, Version: {}", item.key, item.version);
/// }
/// ```
#[uniffi::export]
pub async fn vss_list(prefix: Option<String>) -> Result<Vec<VssItem>, VssError> {
    execute_async!(async move {
        let client = try_get_client()?;
        client.list(prefix).await
    })
}

/// Lists keys and their versions without retrieving the actual values.
///
/// This function is more efficient than `vss_list` when you only need to know
/// what keys exist and their versions, without downloading the actual data.
///
/// # Parameters
/// - `prefix`: Optional key prefix filter (e.g., "user/" to get all user keys).
///   If None or empty, returns all keys.
///
/// # Returns
/// A vector of KeyVersion structs containing key names and version numbers,
/// or a VssError if the operation fails.
///
/// # Example
/// ```
/// // List all keys starting with "temp/"
/// let keys = vss_list_keys(Some("temp/".to_string())).await?;
/// for kv in keys {
///     println!("Key: {} is at version: {}", kv.key, kv.version);
/// }
/// ```
#[uniffi::export]
pub async fn vss_list_keys(prefix: Option<String>) -> Result<Vec<KeyVersion>, VssError> {
    execute_async!(async move {
        let client = try_get_client()?;
        client.list_keys(prefix).await
    })
}

/// Stores multiple key-value pairs in a single atomic transaction.
///
/// This function allows batch storage of multiple items. All items will be
/// stored together or the entire operation will fail, ensuring data consistency.
///
/// # Parameters
/// - `items`: A vector of KeyValue pairs to store
///
/// # Returns
/// A vector of VssItems representing the stored data with their assigned versions,
/// or a VssError if the operation fails.
///
/// # Example
/// ```
/// let items_to_store = vec![
///     KeyValue { key: "config/theme".to_string(), value: vec![1, 0] },
///     KeyValue { key: "config/lang".to_string(), value: vec![2, 0] },
/// ];
/// let stored_items = vss_put_with_key_prefix(items_to_store).await?;
/// println!("Stored {} items", stored_items.len());
/// ```
#[uniffi::export]
pub async fn vss_put_with_key_prefix(items: Vec<KeyValue>) -> Result<Vec<VssItem>, VssError> {
    execute_async!(async move {
        let client = try_get_client()?;
        client.put_with_key_prefix(items).await
    })
}

/// Atomically writes encrypted values if all supplied key versions still match.
/// Returns the acknowledged resulting versions (expected + 1). Sends at most
/// one mutation request, without redirects or automatic transport retries.
///
/// Persist candidate values and expected versions before calling. On an unknown
/// outcome or cancellation, read and compare the exact candidate before retrying;
/// never replace it with newly captured state and call that a retry. A conflict
/// requires reconciliation, not an unconditional overwrite.
///
/// Only use keys whose writers all follow conditional versioning and never
/// delete/recreate them: legacy unconditional writes reset versions to one.
/// This API does not enforce backup migration or exclude legacy clients.
#[uniffi::export]
pub async fn vss_put_conditional(
    items: Vec<ConditionalKeyValue>,
) -> Result<Vec<KeyVersion>, ConditionalWriteError> {
    execute_async!(async move {
        let client = try_get_client().map_err(|_| ConditionalWriteError::ClientNotInitialized)?;
        client.put_conditional(items).await
    })
}

/// Reads an app object and hashes the exact encrypted `KeyValue.value` bytes
/// before decoding, without changing encryption, keys, or server data.
///
/// Only a typed HTTP 404 `NoSuchKeyException` returns `None`. Empty, malformed,
/// unauthenticated, oversized, or mismatched responses are errors. The byte
/// limit includes the complete protobuf response and must be 1..=64 MiB.
/// The storage request is attempted once, without redirects; credentials may
/// be obtained by the captured client's existing header provider. The ten-second
/// deadline includes credential acquisition and reading the bounded response.
///
/// Captures one client before awaiting; replacing the singleton cannot retarget
/// this read. It does not prevent an old read completing after shutdown. The
/// caller must reject stale-owner completions. This observation neither proves
/// freshness/absence against a malicious server nor fences legacy readers or
/// writers, authorizes migration, or makes a multi-object snapshot coherent.
///
/// Rust source API only. Exporting this through UniFFI requires a coordinated
/// release of the generated interfaces and their matching native binaries.
pub async fn vss_get_with_receipt(
    key: String,
    max_response_bytes: u32,
) -> Result<Option<VssReadReceipt>, VssError> {
    execute_async!(async move {
        let client = try_get_client()?;
        client.get_with_receipt(key, max_response_bytes).await
    })
}

/// Writes `key` after merging a stored copy this phone hasn't seen, and returns the
/// written version. Pass the version the last merge or write returned as `seen_version`
/// (zero when none); save the returned one for the next call.
///
/// Reads the stored copy and hands it to the handler unless this phone holds it: its
/// digest is `seen_digest`, or one this client wrote or merged since it started. The
/// handler then builds the value, written conditionally at the version read. A conflict
/// starts over, up to five times. A stored copy that doesn't decrypt or decode, or that
/// the handler reports `Undecodable`, is written over. Save the returned version and
/// digest and pass them on the next call. Without a saved digest, as on the first write
/// after an upgrade, a copy at `seen_version` other than version one isn't downloaded.
///
/// The copy is read again just before the write, but an older app's unconditional write
/// that lands between that read and the write, at the version read, isn't seen: the
/// conditional write checks only the version.
///
/// Blocking: call it off the main thread. The handler runs with no runtime held, so it
/// may call this client, from any thread.
#[uniffi::export]
pub fn vss_put_merged(
    key: String,
    seen_version: i64,
    seen_digest: Option<Vec<u8>>,
    handler: Arc<dyn VssMergeHandler>,
) -> Result<VssMerged, VssMergeError> {
    let client = try_get_client().map_err(|_| VssMergeError::ClientNotInitialized)?;
    merge::put_merged(
        &client,
        &key,
        seen_version,
        seen_digest.as_deref(),
        handler.as_ref(),
    )
}

/// Merges a stored copy of `key` this phone doesn't hold, without writing. Returns the
/// stored copy's version and digest to save for the next call, or `None` when nothing
/// new is stored. Blocking, like [`vss_put_merged`].
#[uniffi::export]
pub fn vss_merge_stored(
    key: String,
    seen_version: i64,
    seen_digest: Option<Vec<u8>>,
    handler: Arc<dyn VssMergeHandler>,
) -> Result<Option<VssMerged>, VssMergeError> {
    let client = try_get_client().map_err(|_| VssMergeError::ClientNotInitialized)?;
    merge::merge_stored(
        &client,
        &key,
        seen_version,
        seen_digest.as_deref(),
        handler.as_ref(),
    )
}

/// Records `value` as a copy of `key` this phone holds, such as one it restored, so
/// later merges skip it. A new client starts with none: to keep a restored copy known
/// after a restart, save its SHA-256 as the next `seen_digest`.
#[uniffi::export]
pub fn vss_mark_seen(key: String, value: Vec<u8>) -> Result<(), VssError> {
    try_get_client()?.seen.mark(&key, &value);
    Ok(())
}

/// Writes this phone's copy of `key` in its own slot, `<key>.<phone_id>`, which only this
/// phone writes. The write is conditional and steps back when the slot holds a copy
/// stamped later but not past the clock, so a delayed write never lands over a newer one;
/// a copy stamped past the clock, left by a clock that ran ahead, is written over. A
/// restore reads the newest slot with [`vss_get_newest_slot`]. Blocking, like
/// [`vss_put_merged`].
#[uniffi::export]
pub fn vss_put_slot(key: String, phone_id: String, value: Vec<u8>) -> Result<(), VssMergeError> {
    let client = try_get_client().map_err(|_| VssMergeError::ClientNotInitialized)?;
    slots::put_slot(&client, &key, &phone_id, &value, slots::now_ms())
}

/// Reads the slot of `key` written last, by the writing phone's clock, or `None`.
/// Slots this build can't read are skipped.
#[uniffi::export]
pub async fn vss_get_newest_slot(key: String) -> Result<Option<VssSlot>, VssError> {
    execute_async!(async move {
        let client = try_get_client()?;
        client.newest_slot(&key).await
    })
}

/// Deletes a key-value pair from the VSS server.
///
/// This function removes the specified key and its associated data from storage.
/// The operation is idempotent - deleting a non-existent key will not cause an error.
///
/// # Parameters
/// - `key`: The key to delete
///
/// # Returns
/// `true` if the key was found and deleted, `false` if the key didn't exist,
/// or a VssError if the operation fails.
///
/// # Example
/// ```
/// let was_deleted = vss_delete("temp-data".to_string()).await?;
/// if was_deleted {
///     println!("Key was successfully deleted");
/// } else {
///     println!("Key did not exist");
/// }
/// ```
#[uniffi::export]
pub async fn vss_delete(key: String) -> Result<bool, VssError> {
    execute_async!(async move {
        let client = try_get_client()?;
        client.delete(key).await
    })
}

/// Derives a deterministic VSS store ID from a mnemonic and optional passphrase.
///
/// This function creates a consistent store ID that can be used across devices for the same wallet.
/// The store ID is derived using BIP32 key derivation at a specific VSS path, ensuring it's
/// cryptographically secure and deterministic.
///
/// # Parameters
/// - `prefix`: A prefix to include in the store ID (e.g., "bitkit_v1_regtest")
/// - `mnemonic`: BIP39 mnemonic phrase (12 or 24 words)
/// - `passphrase`: Optional BIP39 passphrase
///
/// # Returns
/// A deterministic store ID string that combines the prefix with a derived identifier.
///
/// # Example
/// ```
/// let store_id = vss_derive_store_id(
///     "bitkit_v1_regtest".to_string(),
///     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
///     None
/// )?;
/// println!("Store ID: {}", store_id);
/// ```
#[uniffi::export]
pub fn vss_derive_store_id(
    prefix: String,
    mnemonic: String,
    passphrase: Option<String>,
) -> Result<String, VssError> {
    derive_vss_store_id(prefix, mnemonic, passphrase)
}

/// Shuts down the VSS client and clears the global client state.
///
/// This function is optional but recommended for clean shutdown in applications
/// that want to explicitly release resources.
///
/// # Example
/// ```
/// vss_shutdown_client();
/// ```
#[uniffi::export]
pub fn vss_shutdown_client() {
    if let Some(client_storage) = VSS_CLIENT.get() {
        let mut guard = client_storage.lock().unwrap();
        *guard = None;
    }
}

// --- Dedicated LDK client ---

fn get_ldk_client() -> &'static Arc<Mutex<Option<LdkVssClient>>> {
    LDK_CLIENT.get_or_init(|| Arc::new(Mutex::new(None)))
}

fn try_get_ldk_client() -> Result<LdkVssClient, VssError> {
    let storage = get_ldk_client();
    let guard = storage.lock().unwrap();
    guard
        .as_ref()
        .ok_or(VssError::ConnectionError {
            error_details:
                "LDK VSS client not initialized. Call vss_new_ldk_client_with_lnurl_auth() first."
                    .to_string(),
        })
        .cloned()
}

/// Creates a new dedicated LDK VSS client with LNURL-auth.
///
/// This client uses ONLY ldk-node's key derivation chain (full 64-byte seed),
/// completely separate from the app backup client.
#[uniffi::export(default(key_domain = None))]
pub async fn vss_new_ldk_client_with_lnurl_auth(
    base_url: String,
    store_id: String,
    mnemonic: String,
    passphrase: Option<String>,
    lnurl_auth_server_url: String,
    key_domain: Option<String>,
) -> Result<(), VssError> {
    execute_async!(async move {
        let mnemonic = Mnemonic::from_str(&mnemonic).map_err(|e| VssError::ConnectionError {
            error_details: format!("Invalid mnemonic: {}", e),
        })?;

        let seed = match passphrase {
            Some(passphrase) => mnemonic.to_seed(&passphrase),
            None => mnemonic.to_seed(""),
        };

        let client = LdkVssClient::new_with_lnurl_auth(
            base_url,
            store_id,
            seed,
            lnurl_auth_server_url,
            key_domain,
        )
        .await?;

        let storage = get_ldk_client();
        let mut guard = storage.lock().unwrap();
        *guard = Some(client);
        drop(guard);

        Ok(())
    })
}

/// Shuts down the dedicated LDK VSS client.
#[uniffi::export]
pub fn vss_shutdown_ldk_client() {
    if let Some(client_storage) = LDK_CLIENT.get() {
        let mut guard = client_storage.lock().unwrap();
        *guard = None;
    }
}

/// Retrieves a value by key using the dedicated LDK client.
#[uniffi::export]
pub async fn vss_ldk_get(
    key: String,
    namespace: LdkNamespace,
) -> Result<Option<VssItem>, VssError> {
    execute_async!(async move {
        let client = try_get_ldk_client()?;
        client.get(key, &namespace).await
    })
}

/// Stores a key-value pair using the dedicated LDK client.
#[uniffi::export]
pub async fn vss_ldk_store(
    key: String,
    value: Vec<u8>,
    namespace: LdkNamespace,
) -> Result<VssItem, VssError> {
    execute_async!(async move {
        let client = try_get_ldk_client()?;
        client.store(key, value, &namespace).await
    })
}

/// Deletes a key-value pair using the dedicated LDK client.
#[uniffi::export]
pub async fn vss_ldk_delete(key: String, namespace: LdkNamespace) -> Result<bool, VssError> {
    execute_async!(async move {
        let client = try_get_ldk_client()?;
        client.delete(key, &namespace).await
    })
}

/// Lists keys in a namespace using the dedicated LDK client.
#[uniffi::export]
pub async fn vss_ldk_list_keys(namespace: LdkNamespace) -> Result<Vec<KeyVersion>, VssError> {
    execute_async!(async move {
        let client = try_get_ldk_client()?;
        client.list_keys(&namespace).await
    })
}

/// Lists all LDK keys across all namespaces using the dedicated LDK client.
#[uniffi::export]
pub async fn vss_ldk_list_all_keys() -> Result<Vec<KeyVersion>, VssError> {
    execute_async!(async move {
        let client = try_get_ldk_client()?;
        client.list_all_keys().await
    })
}

/// Reads the highest address indexes ldk-node revealed for the given on-chain accounts, from
/// the wallet data ldk-node keeps in VSS. It needs no running node and writes nothing.
///
/// `storage_suffixes` names the accounts as ldk-node does: `legacy`, `nested_segwit`,
/// `native_segwit` or `taproot` for account 0, and `<type>_<n>` for account `n` from 1.
///
/// `mnemonic` and `passphrase` must be the ones the LDK client was created with. They tell the
/// receive keychain from the change keychain. This call's copies of the mnemonic, the
/// passphrase, the seed and the wallet keys derived from it are overwritten before the first
/// request is sent, as far as the types allow, and this call adds no key to the client. The
/// client still holds what it has held since it was created: the store's data encryption key
/// and key obfuscator, and the LNURL-auth key.
///
/// `Ok` holds one record for every account asked for, in the order asked, a repeated suffix
/// once. Its `state` is one of:
/// - `Read`: the stored indexes.
/// - `Absent`: the server holds no value for the account, so ldk-node revealed no address for
///   it. Every account is `Absent` when ldk-node never wrote to this store.
/// - `Unreadable`: the server holds something for the account that cannot be decrypted or
///   decoded, or that holds an index no address can have. Every account is `Unreadable` when
///   the store's schema version cannot be read or is unknown, because no value can then be
///   located. Asking again gives the same, so the caller must not wait for it; how far
///   ldk-node went for the account stays unknown. The other accounts are still answered.
///
/// All accounts `Absent` does not prove that the wallet is new. A wrong store ID, or a client
/// created with another wallet's mnemonic, addresses a store that holds nothing for this
/// wallet and gives the same answer. The caller must know from elsewhere that it is asking the
/// store this wallet's ldk-node used.
///
/// `Err` is for what another try or another call can change, and it never stands for an
/// absent or an unreadable account: no connection, a rejected login, a server error, a get
/// answered without a value or for another key, a key listing that is not complete, an unknown suffix, an empty
/// list or a mnemonic that is not the client's. An `Err` gives no account.
#[uniffi::export(default(passphrase = None))]
pub async fn vss_ldk_onchain_reveal_indexes(
    storage_suffixes: Vec<String>,
    mnemonic: String,
    passphrase: Option<String>,
) -> Result<Vec<LdkOnchainRevealIndex>, VssError> {
    use zeroize::{Zeroize, Zeroizing};

    let mnemonic = Zeroizing::new(mnemonic);
    let passphrase = Zeroizing::new(passphrase.unwrap_or_default());
    execute_async!(async move {
        let client = try_get_ldk_client()?;
        // Everything that needs the secrets happens here, before any request, and they are
        // dropped (and so overwritten) at the end of this block.
        let accounts = {
            let (mnemonic, passphrase) = (mnemonic, passphrase);
            // The parse error can quote a word of the phrase, so it is dropped.
            let mut parsed = Mnemonic::from_str(&mnemonic).map_err(|_| VssError::InvalidData {
                error_details: "invalid mnemonic".to_string(),
            })?;
            let seed = Zeroizing::new(parsed.to_seed(passphrase.as_str()));
            parsed.zeroize();
            client.onchain_accounts(storage_suffixes, &seed)?
        };
        client.onchain_reveal_indexes(accounts).await
    })
}
