//! UniFFI surface of the read session. Observations stay opaque objects, so the
//! ownership and revocation checks keep running here; only accessor results cross
//! into Swift and Kotlin as values.

use super::*;

#[uniffi::export]
impl BackupReadSession {
    /// Builds both original-domain clients from the 64-byte BIP39 seed. Named
    /// `connect`, not `new`: Kotlin bindings drop an async primary constructor.
    #[uniffi::constructor(name = "connect")]
    pub async fn ffi_new(
        base_url: String,
        store_id: String,
        lnurl_auth_server_url: String,
        seed: Vec<u8>,
    ) -> Result<Arc<Self>, BackupReadError> {
        let seed: [u8; 64] = seed.try_into().map_err(|_| VssError::InvalidData {
            error_details: "The seed must be 64 bytes".into(),
        })?;
        let config = BackupReadConfig {
            base_url,
            store_id,
            lnurl_auth_server_url,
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

    /// The observation's receipt, or None for an explicit missing key. Fails once
    /// revoked or for another session's observation. Never log the returned value.
    #[uniffi::method(name = "receipt")]
    pub fn ffi_receipt(
        &self,
        observation: Arc<BackupReadObservation>,
    ) -> Result<Option<VssReadReceipt>, BackupReadError> {
        Ok(self.receipt(&observation)?.cloned())
    }
}
