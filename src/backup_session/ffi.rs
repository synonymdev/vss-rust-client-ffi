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

/// Status reported by one original provider, as values. Digests are lowercase hex.
#[derive(uniffi::Record)]
pub struct MigrationStateInfo {
    pub effective_principal: String,
    pub store_id: String,
    pub policy: MigrationPolicyInfo,
}

#[derive(uniffi::Enum)]
pub enum MigrationPolicyInfo {
    Legacy,
    Committed {
        migration_id: String,
        proposal_sha256: String,
        archive: Option<MigrationArchiveInfo>,
        initial_head: Option<MigrationObjectInfo>,
        objects: Vec<MigrationObjectInfo>,
    },
}

/// `ciphertext_sha256` None is an explicit protected absence, not a failed read.
#[derive(uniffi::Record)]
pub struct MigrationArchiveInfo {
    pub key: String,
    pub ciphertext_sha256: Option<String>,
}

#[derive(uniffi::Record)]
pub struct MigrationObjectInfo {
    pub key: String,
    pub ciphertext_sha256: String,
}

/// What `prepareMigration` freezes, besides the initial head's plaintext, which is
/// its own argument so printing this record exposes no backup. The observations
/// stay objects of this session. Do not dispose this record (Kotlin `use`/`destroy`)
/// while you still need its observations: that destroys them too, and the record
/// owns nothing else to free.
#[derive(uniffi::Record)]
pub struct MigrationPreparationInput {
    /// A fresh lowercase UUID (Swift's `UUID().uuidString` is uppercase).
    pub migration_id: String,
    /// This session's latest App and LDK status observations.
    pub app_status: Arc<MigrationObservation>,
    pub ldk_status: Arc<MigrationObservation>,
    /// The App `WALLET` read.
    pub archive: Arc<BackupReadObservation>,
    pub initial_head_key: String,
    /// Reads that are already safe to make immutable: this is not checked here.
    pub components: Vec<Arc<BackupReadObservation>>,
}

#[derive(uniffi::Record)]
pub struct PreparedMigrationInfo {
    pub migration_id: String,
    pub proposal_sha256: String,
    pub stores: Vec<PreparedMigrationStoreInfo>,
}

#[derive(uniffi::Record)]
pub struct PreparedMigrationStoreInfo {
    pub domains: Vec<BackupDomain>,
    pub effective_principal: String,
    pub store_id: String,
    pub archive: Option<MigrationArchiveInfo>,
    pub initial_head: Option<PreparedMigrationHeadInfo>,
    pub objects: Vec<MigrationObjectInfo>,
}

#[derive(uniffi::Record)]
pub struct PreparedMigrationHeadInfo {
    pub key: String,
    pub encrypted_value: Vec<u8>,
}

#[uniffi::export]
impl BackupReadSession {
    /// One status read through the original provider of `domain`. Starting it
    /// invalidates preparation from this domain's earlier observations.
    #[uniffi::method(name = "read_migration_state")]
    pub async fn ffi_read_migration_state(
        self: Arc<Self>,
        domain: BackupDomain,
    ) -> Result<Arc<MigrationObservation>, BackupReadError> {
        crate::execute_async!(async move { Ok(Arc::new(self.read_migration_state(domain).await?)) })
    }

    /// Encrypts the initial head once and freezes the proposal. Performs no I/O.
    #[uniffi::method(name = "prepare_migration")]
    pub fn ffi_prepare_migration(
        &self,
        input: MigrationPreparationInput,
        initial_head_value: Vec<u8>,
    ) -> Result<Arc<PreparedMigration>, MigrationPreparationError> {
        let components: Vec<&BackupReadObservation> =
            input.components.iter().map(|c| c.as_ref()).collect();
        let prepared = self.prepare_migration(MigrationPreparation {
            migration_id: &input.migration_id,
            app_status: &input.app_status,
            ldk_status: &input.ldk_status,
            archive: &input.archive,
            initial_head: MigrationHeadInput {
                key: &input.initial_head_key,
                value: &initial_head_value,
            },
            components: &components,
        })?;
        Ok(Arc::new(prepared))
    }

    /// The frozen content, while this session owns it and no newer status read
    /// superseded it. Not execution authority.
    #[uniffi::method(name = "prepared_migration")]
    pub fn ffi_prepared_migration(
        &self,
        prepared: Arc<PreparedMigration>,
    ) -> Result<PreparedMigrationInfo, MigrationPreparationError> {
        let content = self.prepared_migration(&prepared)?;
        Ok(PreparedMigrationInfo {
            migration_id: content.migration_id().to_owned(),
            proposal_sha256: hex(content.proposal_sha256()),
            stores: content
                .stores()
                .iter()
                .map(|s| PreparedMigrationStoreInfo {
                    domains: s.domains().to_vec(),
                    effective_principal: s.effective_principal().to_owned(),
                    store_id: s.store_id().to_owned(),
                    archive: s.archive().map(archive_info),
                    initial_head: s.initial_head().map(|h| PreparedMigrationHeadInfo {
                        key: h.key().to_owned(),
                        encrypted_value: h.encrypted_value().to_vec(),
                    }),
                    objects: s.objects().iter().map(object_info).collect(),
                })
                .collect(),
        })
    }

    /// Compares the retained attempt with one fresh status read per original provider.
    #[uniffi::method(name = "reconcile_migration")]
    pub async fn ffi_reconcile_migration(
        self: Arc<Self>,
        prepared: Arc<PreparedMigration>,
    ) -> Result<MigrationReconciliation, MigrationReconciliationError> {
        crate::execute_async!(async move { self.reconcile_migration(&prepared).await })
    }
}

fn hex(digest: &[u8; 32]) -> String {
    use bitcoin::hex::DisplayHex;
    digest.to_lower_hex_string()
}

fn archive_info(archive: &crate::MigrationArchive) -> MigrationArchiveInfo {
    MigrationArchiveInfo {
        key: archive.key.clone(),
        ciphertext_sha256: archive.ciphertext_sha256.as_ref().map(hex),
    }
}

fn object_info(object: &crate::MigrationObject) -> MigrationObjectInfo {
    MigrationObjectInfo {
        key: object.key.clone(),
        ciphertext_sha256: hex(&object.ciphertext_sha256),
    }
}

/// Lives on the observation, so the generated bindings guard it against use after
/// `close()`/`destroy()`.
#[uniffi::export]
impl MigrationObservation {
    /// The observed state. Fails once the session that read it is revoked, or released
    /// with no read pending: call `revoke()` before releasing the session (Kotlin
    /// `close()`) to end it at once.
    #[uniffi::method(name = "state")]
    pub fn ffi_state(&self) -> Result<MigrationStateInfo, BackupReadError> {
        if *self.owner.borrow() {
            return Err(BackupReadError::Revoked);
        }
        let state = &self.state;
        Ok(MigrationStateInfo {
            effective_principal: state.effective_principal.clone(),
            store_id: state.store_id.clone(),
            policy: match &state.policy {
                crate::MigrationPolicy::Legacy => MigrationPolicyInfo::Legacy,
                crate::MigrationPolicy::Committed(c) => MigrationPolicyInfo::Committed {
                    migration_id: c.migration_id.clone(),
                    proposal_sha256: hex(&c.proposal_sha256),
                    archive: c.archive.as_ref().map(archive_info),
                    initial_head: c.initial_head.as_ref().map(object_info),
                    objects: c.objects.iter().map(object_info).collect(),
                },
            },
        })
    }
}
