//! Merge-before-write for keys that several phones of one wallet write.
//!
//! Each write first reads the stored copy, merges it unless this phone already holds it
//! (by digest), then writes conditionally at the version it read and retries on a
//! conflict. The app keeps the digest of the copy it last wrote or merged, since a
//! version alone can come round again after an older app resets the key.
//! The app's handler runs with no runtime held, so it may call this client again.

use crate::{ConditionalKeyValue, ConditionalWriteError, VssClient, VssError};
use bitcoin::hashes::{sha256, Hash};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// The version older apps leave behind: their unconditional writes reset a key to one,
/// so a copy at this version may hold another phone's changes whatever was seen before.
pub const LEGACY_VERSION: i64 = 1;
const MERGE_ATTEMPTS: usize = 5;

/// Whether a copy stored at `stored` may hold changes this phone has not seen at `seen`.
pub fn is_new_version(stored: i64, seen: i64) -> bool {
    stored != seen || stored == LEGACY_VERSION
}

/// Merges a stored copy into the app's state and builds the value to write.
#[uniffi::export(with_foreign)]
pub trait VssMergeHandler: Send + Sync {
    /// Applies a stored copy another phone wrote. Return `Undecodable` for a copy this
    /// build cannot read, so the write replaces it; any other error stops the write.
    fn merge(&self, stored: Vec<u8>) -> Result<(), VssMergeHandlerError>;
    /// Builds the value to write, after any merge.
    fn build(&self) -> Result<Vec<u8>, VssMergeHandlerError>;
}

#[derive(Error, Debug, uniffi::Error)]
pub enum VssMergeHandlerError {
    #[error("The stored copy cannot be decoded: {reason}")]
    Undecodable { reason: String },
    #[error("The merge failed: {reason}")]
    Failed { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for VssMergeHandlerError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed {
            reason: error.reason,
        }
    }
}

/// The copy this phone holds after a merge or write: its version and digest, which the
/// app saves and passes back as `seen_version` and `seen_digest`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct VssMerged {
    pub version: i64,
    pub digest: Vec<u8>,
}

/// Nothing was written unless the call returned a version, except `OutcomeUnknown`.
#[derive(Error, Debug, uniffi::Error)]
pub enum VssMergeError {
    #[error("VSS client is not initialized")]
    ClientNotInitialized,
    #[error("Invalid merge: {reason}")]
    InvalidInput { reason: String },
    #[error("The merge handler failed: {reason}")]
    Handler { reason: String },
    /// The stored copy can't be read: retrying won't help.
    #[error("Reading the stored copy failed: {error_details}")]
    Read { error_details: String },
    /// The server could not be reached or failed for now: retry later.
    #[error("The server is unavailable: {error_details}")]
    Unavailable { error_details: String },
    #[error("Another phone kept writing; retry later")]
    Conflict,
    #[error("The server rejected the write")]
    Rejected,
    #[error("The write outcome is unknown; merge again before the next write")]
    OutcomeUnknown,
}

impl From<VssMergeHandlerError> for VssMergeError {
    fn from(error: VssMergeHandlerError) -> Self {
        Self::Handler {
            reason: error.to_string(),
        }
    }
}

impl From<VssError> for VssMergeError {
    fn from(error: VssError) -> Self {
        let error_details = error.to_string();
        match error {
            // An auth failure is often the auth host being down for now, so it's retried too.
            VssError::ConnectionError { .. }
            | VssError::NetworkError { .. }
            | VssError::StoreError { .. }
            | VssError::PutError { .. }
            | VssError::AuthError { .. }
            | VssError::UnknownError { .. } => Self::Unavailable { error_details },
            VssError::GetError { .. }
            | VssError::ListError { .. }
            | VssError::DeleteError { .. }
            | VssError::InvalidData { .. } => Self::Read { error_details },
        }
    }
}

/// Digests of the copies this client wrote, merged or restored, per key, so a phone
/// never merges its own copy back over what changed here since.
#[derive(Clone, Default)]
pub(crate) struct SeenDigests(Arc<Mutex<HashMap<String, HashSet<[u8; 32]>>>>);

impl SeenDigests {
    pub(crate) fn contains(&self, key: &str, value: &[u8]) -> bool {
        let seen = self.0.lock().unwrap();
        seen.get(key)
            .is_some_and(|digests| digests.contains(&digest(value)))
    }

    pub(crate) fn mark(&self, key: &str, value: &[u8]) {
        self.mark_digest(key, digest(value));
    }

    fn mark_digest(&self, key: &str, digest: [u8; 32]) {
        let mut seen = self.0.lock().unwrap();
        seen.entry(key.to_owned()).or_default().insert(digest);
    }

    /// Adds the digest the app saved, so a copy this phone held before a restart is known.
    fn mark_saved(&self, key: &str, saved: Option<&[u8]>) -> Result<(), VssMergeError> {
        let Some(saved) = saved else { return Ok(()) };
        let digest = saved.try_into().map_err(|_| VssMergeError::InvalidInput {
            reason: "A digest is 32 bytes".into(),
        })?;
        self.mark_digest(key, digest);
        Ok(())
    }
}

fn digest(value: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(value).to_byte_array()
}

pub(crate) enum Stored {
    Missing,
    Value {
        value: Vec<u8>,
        version: i64,
    },
    /// Present, but its bytes don't decrypt or decode with this build.
    Unreadable,
}

/// The store operations the loop needs; each one blocks only for its own request.
pub(crate) trait MergeStore {
    fn listed_version(&self, key: &str) -> Result<Option<i64>, VssError>;
    fn read(&self, key: &str) -> Result<Stored, VssError>;
    fn put(&self, item: ConditionalKeyValue) -> Result<i64, VssMergeError>;
    fn seen(&self) -> &SeenDigests;
}

pub(crate) fn put_merged(
    store: &impl MergeStore,
    key: &str,
    seen_version: i64,
    seen_digest: Option<&[u8]>,
    handler: &dyn VssMergeHandler,
) -> Result<VssMerged, VssMergeError> {
    validate_key(key)?;
    store.seen().mark_saved(key, seen_digest)?;
    // Without a saved digest (first write after an upgrade) the version rule decides. After
    // a conflict any listed version may be another phone's, even the seen one: an older app
    // can reset the key to one, and a racing phone then writes the seen version.
    let mut version_rule = seen_digest.is_none().then_some(seen_version);
    for _ in 0..MERGE_ATTEMPTS {
        let mut read_copy = false;
        let (expected_version, stored) = match store.listed_version(key)? {
            None => (0, None),
            Some(listed) if version_rule.is_some_and(|seen| !is_new_version(listed, seen)) => {
                (listed, None)
            }
            Some(listed) => match store.read(key)? {
                Stored::Missing => (0, None),
                Stored::Value { value, version } => {
                    read_copy = true;
                    (version, Some(value))
                }
                // Written over at the version listed before the read.
                Stored::Unreadable => {
                    read_copy = true;
                    (listed, None)
                }
            },
        };
        let read_digest = stored.as_deref().map(digest);
        if let Some(value) = stored.filter(|value| !store.seen().contains(key, value)) {
            match handler.merge(value.clone()) {
                Ok(()) => store.seen().mark(key, &value),
                Err(VssMergeHandlerError::Undecodable { .. }) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let value = handler.build()?;
        // An older app's unconditional write resets the key to version one, and another
        // phone's write can then bring it back to the version read, so the write below
        // wouldn't conflict: read again and start over if the copy changed meanwhile.
        if read_copy && stored_digest(store, key)? != read_digest {
            version_rule = None;
            continue;
        }
        store.seen().mark(key, &value);
        let written = digest(&value).to_vec();
        let item = ConditionalKeyValue {
            key: key.to_owned(),
            value,
            expected_version,
        };
        match store.put(item) {
            Ok(version) => {
                return Ok(VssMerged {
                    version,
                    digest: written,
                })
            }
            Err(VssMergeError::Conflict) => version_rule = None,
            Err(error) => return Err(error),
        }
    }
    Err(VssMergeError::Conflict)
}

/// Merges a stored copy without writing. Returns the stored copy once merged or already
/// held, or `None` when nothing new is stored.
pub(crate) fn merge_stored(
    store: &impl MergeStore,
    key: &str,
    seen_version: i64,
    seen_digest: Option<&[u8]>,
    handler: &dyn VssMergeHandler,
) -> Result<Option<VssMerged>, VssMergeError> {
    validate_key(key)?;
    store.seen().mark_saved(key, seen_digest)?;
    match store.listed_version(key)? {
        None => return Ok(None),
        Some(listed) if seen_digest.is_none() && !is_new_version(listed, seen_version) => {
            return Ok(None)
        }
        Some(_) => {}
    }
    let (value, version) = match store.read(key)? {
        Stored::Missing => return Ok(None),
        Stored::Unreadable => {
            return Err(VssMergeError::Read {
                error_details: "The stored copy cannot be decrypted or decoded".into(),
            })
        }
        Stored::Value { value, version } => (value, version),
    };
    let stored_digest = digest(&value);
    // Nothing new only when the app already saved this very copy; otherwise it gets the digest.
    if version == seen_version && seen_digest == Some(&stored_digest[..]) {
        return Ok(None);
    }
    if !store.seen().contains(key, &value) {
        handler.merge(value.clone())?;
        store.seen().mark(key, &value);
    }
    Ok(Some(VssMerged {
        version,
        digest: stored_digest.to_vec(),
    }))
}

fn stored_digest(store: &impl MergeStore, key: &str) -> Result<Option<[u8; 32]>, VssError> {
    Ok(match store.read(key)? {
        Stored::Value { value, .. } => Some(digest(&value)),
        Stored::Missing | Stored::Unreadable => None,
    })
}

fn validate_key(key: &str) -> Result<(), VssMergeError> {
    if key.is_empty() {
        return Err(VssMergeError::InvalidInput {
            reason: "The key must be nonempty".into(),
        });
    }
    Ok(())
}

impl From<ConditionalWriteError> for VssMergeError {
    fn from(error: ConditionalWriteError) -> Self {
        match error {
            ConditionalWriteError::ClientNotInitialized => Self::ClientNotInitialized,
            ConditionalWriteError::InvalidInput { reason } => Self::InvalidInput { reason },
            ConditionalWriteError::Conflict => Self::Conflict,
            ConditionalWriteError::Rejected => Self::Rejected,
            ConditionalWriteError::OutcomeUnknown => Self::OutcomeUnknown,
        }
    }
}

/// Runs each request on the shared runtime alone, so the runtime is free while the
/// handler runs and the handler may call this client again from any thread.
impl MergeStore for VssClient {
    fn listed_version(&self, key: &str) -> Result<Option<i64>, VssError> {
        let listed = crate::block_on(self.list_keys(Some(key.to_owned())))?;
        Ok(listed
            .into_iter()
            .find(|item| item.key == key)
            .map(|item| item.version))
    }

    fn read(&self, key: &str) -> Result<Stored, VssError> {
        match crate::block_on(self.get(key.to_owned())) {
            Ok(None) => Ok(Stored::Missing),
            Ok(Some(item)) => Ok(Stored::Value {
                value: item.value,
                version: item.version,
            }),
            // Decrypt and decode failures; transport failures map to other variants.
            Err(VssError::GetError { .. }) => Ok(Stored::Unreadable),
            Err(error) => Err(error),
        }
    }

    fn put(&self, item: ConditionalKeyValue) -> Result<i64, VssMergeError> {
        let written = crate::block_on(
            self.send_conditional(vec![item], crate::conditional::classify_merge_write),
        )?;
        Ok(written[0].version)
    }

    fn seen(&self) -> &SeenDigests {
        &self.seen
    }
}

#[cfg(test)]
mod tests;
