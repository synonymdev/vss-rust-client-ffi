use async_trait::async_trait;
use std::{collections::HashMap, sync::Arc, time::Duration};
use vss_client_ng::headers::{VssHeaderProvider, VssHeaderProviderError};

const AUTH_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct AuthHeaderProvider(pub(crate) Arc<dyn VssHeaderProvider>);

#[async_trait]
impl VssHeaderProvider for AuthHeaderProvider {
    async fn get_headers(
        &self,
        request: &[u8],
    ) -> Result<HashMap<String, String>, VssHeaderProviderError> {
        // The VSS request timeout starts after headers; bound both auth legs and their bodies.
        // Await directly so expiry drops this attempt before any VSS request can be sent.
        tokio::time::timeout(AUTH_TIMEOUT, self.0.get_headers(request))
            .await
            .map_err(|_| VssHeaderProviderError::RequestError {
                error: "LNURL authentication timed out".into(),
            })?
            .map_err(without_url)
    }
}

/// The error with any request URL cut out, since the signed callback URL carries the
/// signature and error text reaches the apps' logs.
fn without_url(error: VssHeaderProviderError) -> VssHeaderProviderError {
    use VssHeaderProviderError::*;
    match error {
        InvalidData { error } => InvalidData {
            error: strip_url(error),
        },
        RequestError { error } => RequestError {
            error: strip_url(error),
        },
        AuthorizationError { error } => AuthorizationError {
            error: strip_url(error),
        },
        InternalError { error } => InternalError {
            error: strip_url(error),
        },
    }
}

/// Cuts the `for url (...)` a request error's text names, up to the last `)`, since a
/// URL may hold one.
fn strip_url(mut text: String) -> String {
    if let Some(start) = text.find(" for url (") {
        let end = text
            .rfind(')')
            .filter(|&close| close > start)
            .map_or(text.len(), |close| close + 1);
        text.replace_range(start..end, "");
    }
    text
}

#[cfg(test)]
mod tests;
