//! Strict, read-only snapshots of the encrypted objects stored by VSS.

use crate::implementation::RandEntropySource;
use crate::{LdkNamespace, LdkVssClient, VssClient, VssError, VssReadReceipt};
use bitcoin::hashes::{sha256, Hash};
use prost::{
    encoding::{decode_key, decode_varint, skip_field, DecodeContext, WireType},
    Message,
};
use std::{sync::Arc, time::Duration};
use vss_client_ng::util::storable_builder::StorableBuilder;
use vss_client_ng::{
    headers::{VssHeaderProvider, VssHeaderProviderError},
    types::{ErrorCode, ErrorResponse, GetObjectRequest, GetObjectResponse, Storable},
};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: u32 = 64 * 1024 * 1024;

pub(crate) struct ReceiptReader {
    http: reqwest::Client,
    base_url: String,
    headers: Arc<dyn VssHeaderProvider>,
}

impl ReceiptReader {
    pub(crate) fn new(
        base_url: &str,
        headers: Arc<dyn VssHeaderProvider>,
    ) -> Result<Self, VssError> {
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            // The apps drive each call on a runtime that sleeps between calls, so a
            // pooled connection the server closed meanwhile looks alive and the single
            // attempt fails. A fresh storage connection per read avoids that.
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|_| network_error())?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            headers,
        })
    }

    async fn read(
        &self,
        request: GetObjectRequest,
        limit: u32,
    ) -> Result<Option<vss_client_ng::types::KeyValue>, VssError> {
        let (status, bytes) = self
            .post("getObject", request.encode_to_vec(), limit)
            .await?;
        decode_response(status, &bytes)
    }

    /// One bounded storage request under this client's original provider.
    pub(crate) async fn post(
        &self,
        route: &str,
        body: Vec<u8>,
        limit: u32,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), VssError> {
        if limit == 0 || limit > MAX_RESPONSE_BYTES {
            return Err(invalid(
                "Response limit must be between 1 and 67108864 bytes",
            ));
        }
        within_deadline(self.request(route, body, limit as usize)).await
    }

    async fn request(
        &self,
        route: &str,
        body: Vec<u8>,
        limit: usize,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), VssError> {
        // The login provider keeps its own pooled client, so a token renewal can hit
        // a connection the auth server closed while idle. One more try covers that;
        // the storage request below is still sent once. A login the server answered,
        // such as a throttled one, is not tried again.
        let headers = match self.headers.get_headers(&body).await {
            Err(VssHeaderProviderError::RequestError { error }) if never_sent(&error) => {
                self.headers.get_headers(&body).await
            }
            result => result,
        }
        .map_err(credential_error)?;
        let mut request = self
            .http
            .post(format!("{}/{route}", self.base_url))
            .header("Content-Type", "application/octet-stream");
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request
            .body(body)
            .send()
            .await
            .map_err(|_| network_error())?;
        let status = response.status();
        let bytes = bounded_body(response, limit).await?;
        Ok((status, bytes))
    }
}

/// Whether a login provider's request error is a request that got no answer. Both
/// providers report that with reqwest's wording; an answered login fails otherwise,
/// such as a throttled callback whose body is not JSON.
fn never_sent(error: &str) -> bool {
    error.starts_with("error sending request")
}

impl VssClient {
    /// Reads one app object without following redirects or retrying the storage request.
    /// See [`crate::vss_get_with_receipt`] for the receipt's limits.
    pub async fn get_with_receipt(
        &self,
        key: String,
        max_response_bytes: u32,
    ) -> Result<Option<VssReadReceipt>, VssError> {
        if key.is_empty() {
            return Err(invalid("The key must not be empty"));
        }
        let storage_key = self.build_key(&key);
        let request = GetObjectRequest {
            store_id: self.store_id.clone(),
            key: storage_key.clone(),
        };
        let Some(stored) = self
            .receipt_reader
            .read(request, max_response_bytes)
            .await?
        else {
            return Ok(None);
        };
        ReceiptDecoder {
            store_id: &self.store_id,
            builder: &self.storable_builder,
            encryption_key: &self.app_data_encryption_key,
        }
        .decode(stored, key, storage_key)
        .map(Some)
    }
}

impl LdkVssClient {
    /// Reads one V1-namespaced LDK object with the same strict limits as app receipts.
    /// This Rust source API does not affect the running ldk-node or its admission.
    pub async fn get_with_receipt(
        &self,
        key: String,
        namespace: &LdkNamespace,
        max_response_bytes: u32,
    ) -> Result<Option<VssReadReceipt>, VssError> {
        if key.is_empty() {
            return Err(invalid("The key must not be empty"));
        }
        let storage_key = self.build_key(&key, namespace);
        let request = GetObjectRequest {
            store_id: self.store_id.clone(),
            key: storage_key.clone(),
        };
        let Some(stored) = self
            .receipt_reader
            .read(request, max_response_bytes)
            .await?
        else {
            return Ok(None);
        };
        ReceiptDecoder {
            store_id: &self.store_id,
            builder: &self.storable_builder,
            encryption_key: &self.data_encryption_key,
        }
        .decode(stored, key, storage_key)
        .map(Some)
    }
}

struct ReceiptDecoder<'a> {
    store_id: &'a str,
    builder: &'a StorableBuilder<RandEntropySource>,
    encryption_key: &'a [u8; 32],
}

impl ReceiptDecoder<'_> {
    fn decode(
        &self,
        stored: vss_client_ng::types::KeyValue,
        key: String,
        storage_key: String,
    ) -> Result<VssReadReceipt, VssError> {
        if stored.key != storage_key || stored.version <= 0 {
            return Err(invalid("The response key or server version is invalid"));
        }
        // Hash before decoding: protobuf re-encoding can discard unknown fields.
        let envelope_sha256 = sha256::Hash::hash(&stored.value).to_string();
        let storable = Storable::decode(stored.value.as_slice())
            .map_err(|_| invalid("Cannot decode the stored envelope"))?;
        if !storable
            .encryption_metadata
            .as_ref()
            .is_some_and(|metadata| metadata.cipher_format == "ChaCha20Poly1305")
        {
            return Err(invalid("Unsupported encrypted backup format"));
        }
        let (value, embedded_version) = self
            .builder
            .deconstruct(storable, self.encryption_key, storage_key.as_bytes())
            .map_err(|_| invalid("Cannot authenticate the stored envelope"))?;
        if embedded_version != -1 && embedded_version != stored.version {
            return Err(invalid(
                "The encrypted version does not match the server version",
            ));
        }
        Ok(VssReadReceipt {
            key,
            value,
            store_id: self.store_id.to_owned(),
            storage_key,
            envelope_sha256,
            version: stored.version,
        })
    }
}

async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, VssError> {
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(invalid(
            "The backup response exceeds the requested byte limit",
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| network_error())? {
        if chunk.len() > limit - bytes.len() {
            return Err(invalid(
                "The backup response exceeds the requested byte limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn decode_response(
    status: reqwest::StatusCode,
    bytes: &[u8],
) -> Result<Option<vss_client_ng::types::KeyValue>, VssError> {
    if status == reqwest::StatusCode::NOT_FOUND && is_missing_key_response(bytes)? {
        return Ok(None);
    }
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(VssError::AuthError {
            error_details: "Backup read was not authorized".into(),
        });
    }
    if status != reqwest::StatusCode::OK {
        return Err(VssError::GetError {
            error_details: "Backup read did not return an object".into(),
        });
    }
    GetObjectResponse::decode(bytes)
        .map_err(|_| invalid("Invalid backup response"))?
        .value
        .map(Some)
        .ok_or_else(|| invalid("A successful backup response omitted its object"))
}

fn is_missing_key_response(mut bytes: &[u8]) -> Result<bool, VssError> {
    let malformed = || invalid("Invalid missing-key response");
    // Validate the known string field too, but do not trust the enum's narrowing
    // conversion from a wire u64 to i32 when deciding that backup data is absent.
    ErrorResponse::decode(bytes).map_err(|_| malformed())?;
    let mut code = None;
    while !bytes.is_empty() {
        let (tag, wire) = decode_key(&mut bytes).map_err(|_| malformed())?;
        if tag == 1 {
            if wire != WireType::Varint || code.is_some() {
                return Err(malformed());
            }
            code = Some(decode_varint(&mut bytes).map_err(|_| malformed())?);
        } else {
            skip_field(wire, tag, &mut bytes, DecodeContext::default()).map_err(|_| malformed())?;
        }
    }
    Ok(code == Some(ErrorCode::NoSuchKeyException as u64))
}

fn invalid(details: &str) -> VssError {
    VssError::InvalidData {
        error_details: details.into(),
    }
}

/// Bounds a request by `TIMEOUT`. A reply that completes on a poll after the
/// deadline still arrived late, so it is refused too.
async fn within_deadline<T>(
    request: impl std::future::Future<Output = Result<T, VssError>>,
) -> Result<T, VssError> {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let result = tokio::time::timeout_at(deadline, request)
        .await
        .map_err(|_| network_error())?;
    if tokio::time::Instant::now() >= deadline {
        return Err(network_error());
    }
    result
}

fn network_error() -> VssError {
    VssError::NetworkError {
        error_details: "Backup receipt transport failed or timed out".into(),
    }
}

fn credential_error(error: VssHeaderProviderError) -> VssError {
    match error {
        VssHeaderProviderError::AuthorizationError { .. } => VssError::AuthError {
            error_details: "Backup read credentials were not authorized".into(),
        },
        VssHeaderProviderError::RequestError { .. } => network_error(),
        _ => invalid("Cannot obtain valid backup read credentials"),
    }
}

#[cfg(test)]
mod tests;
