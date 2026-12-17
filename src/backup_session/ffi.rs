//! UniFFI surface of the read session. Observations stay opaque objects, so the
//! revocation check keeps running here; only accessor results cross into Swift
//! and Kotlin as values. Releasing the session revokes it.

use super::*;
use crate::BackupReadDetails;

#[uniffi::export]
impl BackupReadSession {
    /// Builds both original-domain clients from the 64-byte BIP39 seed. Named
    /// `connect`, not `new`: Kotlin bindings drop an async primary constructor.
    /// `key_domain` signs LNURL-auth for that domain, as the clients' constructors do.
    #[uniffi::constructor(name = "connect", default(key_domain = None))]
    pub async fn ffi_new(
        base_url: String,
        store_id: String,
        lnurl_auth_server_url: String,
        seed: Vec<u8>,
        key_domain: Option<String>,
    ) -> Result<Arc<Self>, BackupReadError> {
        let seed: [u8; 64] = seed.try_into().map_err(|_| VssError::InvalidData {
            error_details: "The seed must be 64 bytes".into(),
        })?;
        let config = BackupReadConfig {
            base_url,
            store_id,
            lnurl_auth_server_url,
            key_domain,
        };
        crate::execute_async!(async move { Ok(Arc::new(Self::new(config, seed).await?)) })
    }

    /// Permanent: rejects new reads and discards pending results.
    #[uniffi::method(name = "revoke")]
    pub fn ffi_revoke(&self) {
        self.revoke();
    }

    /// One bounded read of `target`, bound to this session.
    #[uniffi::method(name = "read")]
    pub async fn ffi_read(
        self: Arc<Self>,
        target: BackupReadTarget,
        max_response_bytes: u32,
    ) -> Result<Arc<BackupReadObservation>, BackupReadError> {
        crate::execute_async!(
            async move { Ok(Arc::new(self.read(target, max_response_bytes).await?)) }
        )
    }
}

/// Lookups live on the observation, so the generated bindings guard it against use
/// after `close()`/`destroy()`. Both fail once the session that read it is revoked.
#[uniffi::export]
impl BackupReadObservation {
    /// What was read, or None for an explicit missing key. Holds no plaintext.
    #[uniffi::method(name = "details")]
    pub fn ffi_details(&self) -> Result<Option<BackupReadDetails>, BackupReadError> {
        Ok(self.checked_receipt()?.map(BackupReadDetails::from))
    }

    /// The decrypted plaintext, or None for an explicit missing key. Never log it.
    #[uniffi::method(name = "value")]
    pub fn ffi_value(&self) -> Result<Option<Vec<u8>>, BackupReadError> {
        Ok(self.checked_receipt()?.map(|receipt| receipt.value.clone()))
    }
}
