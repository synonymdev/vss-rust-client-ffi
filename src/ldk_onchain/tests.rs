//! The stores and decoder inputs in `vectors.json` were written by ldk-node's own store,
//! wallet and serializer code at v0.7.0-rc.94 (`scripts/ldk_onchain_vectors/generate.sh`), with
//! what ldk-node itself then reported for each. The encoders in this file only build broken
//! input.

use super::*;
use crate::ldk_client::ldk_store_keys;
use base64::Engine;
use serde_json::Value;
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use vss_client_ng::types::{
    ErrorCode, ErrorResponse, GetObjectResponse, KeyValue, ListKeyVersionsResponse,
};
use vss_client_ng::util::retry::{ExponentialBackoffRetryPolicy, MaxAttemptsRetryPolicy};

type Retry = MaxAttemptsRetryPolicy<ExponentialBackoffRetryPolicy<ExternalVssError>>;
type Kvs = BTreeMap<(String, String), Vec<u8>>;

const ALL_TYPES: [&str; 4] = ["legacy", "nested_segwit", "native_segwit", "taproot"];

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors.json")).unwrap()
}

fn stores() -> Vec<Value> {
    vectors()["stores"].as_array().unwrap().clone()
}

fn store(store_id: &str) -> Value {
    stores()
        .into_iter()
        .find(|store| store["store_id"] == store_id)
        .unwrap()
}

/// The test wallet with a passphrase: its seed and the store keys derived from it.
struct Wallet {
    seed: [u8; 64],
    store: LdkStoreKeys,
}

impl std::ops::Deref for Wallet {
    type Target = LdkStoreKeys;
    fn deref(&self) -> &LdkStoreKeys {
        &self.store
    }
}

fn keys(passphrase: &str) -> Wallet {
    let mnemonic = bip39::Mnemonic::from_str(vectors()["mnemonic"].as_str().unwrap()).unwrap();
    let seed = mnemonic.to_seed(passphrase);
    Wallet {
        seed,
        store: ldk_store_keys(&seed).unwrap(),
    }
}

fn keys_of(store: &Value) -> Wallet {
    keys(store["passphrase"].as_str().unwrap())
}

/// Every stored object of the vectors, as the VSS server held it.
fn vector_kvs() -> Kvs {
    let mut kvs = Kvs::new();
    for store in stores() {
        for kv in store["kvs"].as_array().unwrap() {
            let value = base64::engine::general_purpose::STANDARD
                .decode(kv[1].as_str().unwrap())
                .unwrap();
            let key = (
                store["store_id"].as_str().unwrap().to_string(),
                kv[0].as_str().unwrap().to_string(),
            );
            kvs.insert(key, value);
        }
    }
    kvs
}

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    ServerError,
    AuthError,
    Hangup,
    NoValue,
    NotAResponse,
}

/// How the server answers a key listing.
#[derive(Clone, Copy, PartialEq, Default)]
enum Listing {
    /// As the VSS server does: the store version on the first page, an end mark on a page
    /// without keys.
    #[default]
    AsTheServer,
    /// 200 with no body, which decodes as a reply with no field set.
    EmptyBody,
    /// A complete reply but for the store version.
    NoStoreVersion,
    /// This many pages without keys and with a token to a next page, then as the server.
    EmptyPagesFirst(usize),
    /// A page without keys and without an end mark.
    NoEndMark,
    /// Every page is empty and points to another.
    Endless,
    /// Every page is empty and points to itself.
    SamePage,
}

#[derive(Default)]
struct State {
    listing: Listing,
    kvs: Kvs,
    /// The path of every request received.
    requests: Vec<String>,
    /// Fails the request with this number, counted from 0, and with `fault_onwards` every
    /// later one too.
    fault: Option<(usize, Fault)>,
    fault_onwards: bool,
}

struct Server {
    url: String,
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    async fn new(kvs: Kvs) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State {
            kvs,
            ..State::default()
        }));
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (path, body) = read_request(&mut stream).await;
                let reply = reply(&shared, path, body);
                match reply {
                    Some((status, body)) => respond(&mut stream, status, body).await,
                    None => drop(stream),
                }
            }
        });
        Self { url, state, task }
    }

    async fn with_vectors() -> Self {
        Self::new(vector_kvs()).await
    }

    fn client(&self) -> ExternalVssClient<Retry> {
        let retry = ExponentialBackoffRetryPolicy::new(std::time::Duration::from_millis(1))
            .with_max_attempts(1);
        ExternalVssClient::new(self.url.clone(), retry)
    }

    async fn read(
        &self,
        store_id: &str,
        keys: &Wallet,
        suffixes: &[&str],
    ) -> Result<Vec<LdkOnchainRevealIndex>, VssError> {
        let suffixes = suffixes.iter().map(|suffix| suffix.to_string()).collect();
        let accounts = accounts_to_read(&keys.seed, suffixes)?;
        read_reveal_indexes(&self.client(), store_id, keys, accounts).await
    }

    fn list(&self, listing: Listing) {
        let mut state = self.state.lock().unwrap();
        state.requests.clear();
        state.listing = listing;
    }

    fn fail(&self, request: usize, fault: Fault, onwards: bool) {
        let mut state = self.state.lock().unwrap();
        state.requests.clear();
        state.fault = Some((request, fault));
        state.fault_onwards = onwards;
    }

    fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().requests.clone()
    }

    fn put(&self, store_id: &str, key: &str, value: Vec<u8>) {
        let key = (store_id.to_string(), key.to_string());
        self.state.lock().unwrap().kvs.insert(key, value);
    }

    fn get(&self, store_id: &str, key: &str) -> Vec<u8> {
        let key = (store_id.to_string(), key.to_string());
        self.state.lock().unwrap().kvs.get(&key).unwrap().clone()
    }
}

fn reply(state: &Mutex<State>, path: String, body: Vec<u8>) -> Option<(u16, Vec<u8>)> {
    let mut state = state.lock().unwrap();
    let number = state.requests.len();
    state.requests.push(path.clone());
    let fault = state.fault.and_then(|(at, fault)| {
        (number == at || (state.fault_onwards && number > at)).then_some(fault)
    });
    let error = |code: ErrorCode| {
        ErrorResponse {
            error_code: code.into(),
            message: String::new(),
        }
        .encode_to_vec()
    };
    match fault {
        Some(Fault::ServerError) => return Some((500, error(ErrorCode::InternalServerException))),
        Some(Fault::AuthError) => return Some((401, error(ErrorCode::AuthException))),
        Some(Fault::Hangup) => return None,
        Some(Fault::NotAResponse) => return Some((200, vec![0xff; 7])),
        Some(Fault::NoValue) | None => {}
    }
    if path.ends_with("/getObject") {
        let request = GetObjectRequest::decode(body.as_slice()).unwrap();
        if fault == Some(Fault::NoValue) {
            return Some((200, GetObjectResponse { value: None }.encode_to_vec()));
        }
        let value = state
            .kvs
            .get(&(request.store_id, request.key.clone()))
            .cloned();
        Some(match value {
            Some(value) => {
                let value = Some(KeyValue {
                    key: request.key,
                    version: 1,
                    value,
                });
                (200, GetObjectResponse { value }.encode_to_vec())
            }
            None => (404, error(ErrorCode::NoSuchKeyException)),
        })
    } else if path.ends_with("/listKeyVersions") {
        let request = ListKeyVersionsRequest::decode(body.as_slice()).unwrap();
        // A token is either one of this mock's empty pages or, as on the VSS server, the last
        // key of the page before.
        let after_key = request
            .page_token
            .clone()
            .filter(|token| !token.starts_with("page"));
        let page: usize = match &request.page_token {
            Some(token) if after_key.is_none() => token[4..].parse().unwrap(),
            _ => 0,
        };
        let first_page_version = request.page_token.is_none().then_some(0);
        let empty_page = |next: Option<String>| ListKeyVersionsResponse {
            key_versions: vec![],
            next_page_token: next,
            global_version: first_page_version,
        };
        let next = Some(format!("page{}", page + 1));
        match state.listing {
            Listing::EmptyBody => return Some((200, vec![])),
            Listing::NoEndMark => return Some((200, empty_page(None).encode_to_vec())),
            Listing::Endless => return Some((200, empty_page(next).encode_to_vec())),
            Listing::SamePage => {
                let same = Some("page7".to_string());
                return Some((200, empty_page(same).encode_to_vec()));
            }
            Listing::EmptyPagesFirst(pages) if page < pages => {
                return Some((200, empty_page(next).encode_to_vec()))
            }
            _ => {}
        }
        let prefix = request.key_prefix.unwrap_or_default();
        let key_versions: Vec<KeyValue> = state
            .kvs
            .keys()
            .filter(|(store, key)| *store == request.store_id && key.starts_with(&prefix))
            .filter(|(_, key)| after_key.as_ref().is_none_or(|after| key > after))
            .map(|(_, key)| KeyValue {
                key: key.clone(),
                version: 1,
                value: vec![],
            })
            .collect();
        // The server's token is the last key of a page that has keys, and empty otherwise.
        let next_page_token = key_versions
            .last()
            .map_or(String::new(), |kv| kv.key.clone());
        let response = ListKeyVersionsResponse {
            key_versions,
            next_page_token: Some(next_page_token),
            global_version: match state.listing {
                Listing::NoStoreVersion => None,
                _ => first_page_version,
            },
        };
        Some((200, response.encode_to_vec()))
    } else {
        // A write or a delete. The path stays in `requests` for the test to find.
        Some((500, error(ErrorCode::InternalServerException)))
    }
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = vec![];
    let header_end = loop {
        let mut chunk = [0; 4096];
        let count = stream.read(&mut chunk).await.unwrap();
        assert_ne!(count, 0);
        bytes.extend_from_slice(&chunk[..count]);
        if let Some(index) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let headers = std::str::from_utf8(&bytes[..header_end]).unwrap();
    let path = headers.split_whitespace().nth(1).unwrap().to_owned();
    let length: usize = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    while bytes.len() < header_end + length {
        let mut chunk = [0; 4096];
        let count = stream.read(&mut chunk).await.unwrap();
        assert_ne!(count, 0);
        bytes.extend_from_slice(&chunk[..count]);
    }
    (path, bytes[header_end..header_end + length].to_vec())
}

async fn respond(stream: &mut TcpStream, status: u16, body: Vec<u8>) {
    let header = format!(
        "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        body.len()
    );
    stream.write_all(header.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
}

fn index(value: &Value) -> Option<u32> {
    value.as_u64().map(|index| u32::try_from(index).unwrap())
}

/// What ldk-node reported for the store's accounts, in the order of `suffixes`. An account
/// that revealed nothing has no stored index and so no record.
fn expected(store: &Value, suffixes: &[&str]) -> Vec<LdkOnchainRevealIndex> {
    let accounts = store["accounts"].as_array().unwrap();
    suffixes
        .iter()
        .filter_map(|suffix| {
            let account = accounts
                .iter()
                .find(|account| account["storage_suffix"] == *suffix)?;
            let receive_index = index(&account["receive_index"]);
            let change_index = index(&account["change_index"]);
            (receive_index.is_some() || change_index.is_some()).then(|| LdkOnchainRevealIndex {
                storage_suffix: suffix.to_string(),
                receive_index,
                change_index,
                unidentified_index: None,
            })
        })
        .collect()
}

/// The four account-0 suffixes, the store's own accounts and two accounts it never had.
fn suffixes_for(store: &Value) -> Vec<String> {
    let mut suffixes: Vec<String> = ALL_TYPES.iter().map(|s| s.to_string()).collect();
    for account in store["accounts"].as_array().unwrap() {
        let suffix = account["storage_suffix"].as_str().unwrap().to_string();
        if !suffixes.contains(&suffix) {
            suffixes.push(suffix);
        }
    }
    suffixes.push("taproot_9".to_string());
    suffixes.push("legacy_2147483647".to_string());
    suffixes
}

fn record(suffix: &str, receive: Option<u32>, change: Option<u32>) -> LdkOnchainRevealIndex {
    LdkOnchainRevealIndex {
        storage_suffix: suffix.to_string(),
        receive_index: receive,
        change_index: change,
        unidentified_index: None,
    }
}

#[test]
fn the_vectors_come_from_the_pinned_ldk_node() {
    let vectors = vectors();
    assert_eq!(vectors["ldk_node_tag"], "0.7.0-rc.94");
    assert_eq!(
        vectors["ldk_node_commit"],
        "54d4435b0a66c130464e17487597b55747659377"
    );
    let ids: Vec<String> = stores()
        .iter()
        .map(|store| store["store_id"].as_str().unwrap().to_string())
        .collect();
    for wanted in [
        "v1_receive_only",
        "v1_change_only",
        "v1_both",
        "v1_mainnet",
        "v1_passphrase",
        "v1_index_zero",
        "v1_nothing_revealed",
        "v0_both",
        "v1_legacy_only",
        "v1_legacy_upgraded",
        "v0_legacy_only",
        "v0_legacy_upgraded",
        "v1_no_wallet",
    ] {
        assert!(ids.contains(&wanted.to_string()), "{} is missing", wanted);
    }
}

#[tokio::test]
async fn every_store_gives_the_indexes_ldk_node_reported() {
    let server = Server::with_vectors().await;
    let before = server.state.lock().unwrap().kvs.clone();
    for store in stores() {
        let store_id = store["store_id"].as_str().unwrap();
        let suffixes = suffixes_for(&store);
        let suffixes: Vec<&str> = suffixes.iter().map(String::as_str).collect();
        let read = server
            .read(store_id, &keys_of(&store), &suffixes)
            .await
            .unwrap_or_else(|e| panic!("{}: {}", store_id, e));
        assert_eq!(read, expected(&store, &suffixes), "{}", store_id);
    }

    // Read only: nothing but gets and lists was sent, and the server holds what it held.
    let requests = server.requests();
    assert!(!requests.is_empty());
    for path in requests {
        assert!(
            path.ends_with("/getObject") || path.ends_with("/listKeyVersions"),
            "{}",
            path
        );
    }
    assert_eq!(server.state.lock().unwrap().kvs, before);
}

#[tokio::test]
async fn the_named_cases_read_as_expected() {
    let server = Server::with_vectors().await;
    let read = |store_id: &'static str, suffixes: &'static [&'static str]| {
        let server = &server;
        async move {
            server
                .read(store_id, &keys_of(&store(store_id)), suffixes)
                .await
                .unwrap()
        }
    };
    let native = &["native_segwit"];

    assert_eq!(
        read("v1_receive_only", native).await,
        [record("native_segwit", Some(19), None)]
    );
    assert_eq!(
        read("v1_change_only", native).await,
        [record("native_segwit", None, Some(4))]
    );
    // The change index is above the receive index and is not taken for it.
    assert_eq!(
        read(
            "v1_both",
            &["native_segwit", "taproot_7", "native_segwit_1"]
        )
        .await,
        [
            record("native_segwit", Some(19), Some(30)),
            record("taproot_7", Some(19), None),
            record("native_segwit_1", Some(999), None),
        ]
    );
    assert_eq!(
        read("v1_index_zero", &["native_segwit", "taproot"]).await,
        [
            record("native_segwit", Some(0), None),
            record("taproot", None, Some(0)),
        ]
    );
    assert_eq!(read("v1_nothing_revealed", &ALL_TYPES).await, []);
    assert_eq!(read("v1_no_wallet", &ALL_TYPES).await, []);
    assert_eq!(
        read("v0_both", &["legacy", "native_segwit", "native_segwit_7"]).await,
        [
            record("legacy", None, Some(2)),
            record("native_segwit", Some(19), Some(5)),
            record("native_segwit_7", Some(19), Some(1)),
        ]
    );
    // Only the empty-namespace key exists: native segwit account 0 falls back to it, and no
    // other account does.
    for legacy in ["v1_legacy_only", "v0_legacy_only"] {
        let change = index(&store(legacy)["accounts"][0]["change_index"]);
        assert_eq!(
            read(legacy, &ALL_TYPES).await,
            [record("native_segwit", Some(19), change)],
        );
        assert_eq!(read(legacy, &["native_segwit_1", "taproot"]).await, []);
    }
    // Both keys exist: the namespaced one is newer and wins.
    for upgraded in ["v1_legacy_upgraded", "v0_legacy_upgraded"] {
        let change = index(&store(upgraded)["accounts"][0]["change_index"]);
        assert_eq!(
            read(upgraded, native).await,
            [record("native_segwit", Some(42), change)],
        );
    }
    // A repeated suffix is answered once.
    assert_eq!(
        read("v1_receive_only", &["native_segwit", "native_segwit"]).await,
        [record("native_segwit", Some(19), None)]
    );
}

/// `reveal_receive_addresses_to(type, index)` in bitkit-core reveals the receive keychain up to
/// and including `index`, as ldk-node's `last_revealed` counts. So the address ldk-node has at
/// its last revealed receive index must be the one bitkit-core has at that index. These are
/// bitkit-core's own pinned addresses for the same mnemonic at index 19
/// (`src/modules/onchain_wallet/tests/vectors.rs` at v0.8.0-bdk.1).
#[test]
fn the_address_at_the_last_revealed_index_is_bitkit_cores_address_at_that_index() {
    #[rustfmt::skip]
    const BITKIT_CORE_RECEIVE_19: &[(&str, &str, &str, &str)] = &[
        ("bitcoin", "", "legacy", "19hp5PzFjsD6z1hwMucUbLHAYeYDWdvB1B"),
        ("bitcoin", "", "nested_segwit", "3FsmoJ9P2eUrKjd2ooa8UJVAeyMVPNkvp2"),
        ("bitcoin", "", "native_segwit", "bc1q27yd7vz8m5kz230wuyncfe3pyazez6ah58yzy0"),
        ("bitcoin", "", "native_segwit_7", "bc1q0s35u2tuqm9vlr8m98epn9v5ahc9d7gzlukhat"),
        ("bitcoin", "", "taproot", "bc1pd6nqrg63ex4025vaw89l9xke00zqjm5vdgm88us6036yqugpfdcq0dfmeg"),
        ("bitcoin", "", "taproot_7", "bc1pgmwmklqllsngu0laehka8tpltut29kfzmrv5jh7m3v854fld2eashqxuq7"),
        ("regtest", "", "legacy", "n3Zb38sLaM21q8dwDNZq7AsJda9omg6PuP"),
        ("regtest", "", "legacy_7", "n3ZMXzNbrUDJwzZWFaVfqRXwwLELG64ZtA"),
        ("regtest", "", "nested_segwit", "2MtpC7u3H88WHwMDRsDitc5YnAv12ZWGQzm"),
        ("regtest", "", "nested_segwit_7", "2MvD51jxvQP62qDWK38XXDwi5MaC4RAn13i"),
        ("regtest", "", "native_segwit", "bcrt1q4kestxh2w7r7h5hxvn4pn2qv2dldvylgsnj8p2"),
        ("regtest", "", "native_segwit_7", "bcrt1qud8awzx9e8qtfcpggvafmtmpayvnnnza8ld8dc"),
        ("regtest", "", "taproot", "bcrt1p20gfetp0fhwrp739uqsknzc5vzjrcxdau0jqsg8nl3tmc8ypashslhmdhk"),
        ("regtest", "", "taproot_7", "bcrt1p7yekl0uvjpmspjhhvztrj80h3dy0xd3vjcdkux3z4dx0xpmyma3qtc49dm"),
        ("regtest", "TREZOR", "native_segwit", "bcrt1qy2vxlahjztufyhf5yls3j82qgvcjxqzxwvczsq"),
        ("regtest", "TREZOR", "taproot", "bcrt1p5g3x8rfxqcjrrccl2yzk39e7dn0jjsfaf2x45ndn876llvm3h0pspxga09"),
    ];

    let mut compared = std::collections::BTreeSet::new();
    for store in stores() {
        for account in store["accounts"].as_array().unwrap() {
            if account["receive_index"] != 19 {
                continue;
            }
            let found = BITKIT_CORE_RECEIVE_19
                .iter()
                .position(|(network, passphrase, suffix, _)| {
                    store["network"] == *network
                        && store["passphrase"] == *passphrase
                        && account["storage_suffix"] == *suffix
                })
                .unwrap_or_else(|| panic!("no pinned address for {}", account));
            assert_eq!(
                account["receive_address_at_index"],
                BITKIT_CORE_RECEIVE_19[found].3
            );
            compared.insert(found);
        }
    }
    assert_eq!(compared.len(), BITKIT_CORE_RECEIVE_19.len());
}

#[tokio::test]
async fn a_store_ldk_node_never_wrote_to_is_empty_and_not_an_error() {
    let server = Server::with_vectors().await;
    assert_eq!(
        server
            .read("never_used", &keys(""), &ALL_TYPES)
            .await
            .unwrap(),
        []
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].ends_with("/getObject"));
    assert!(requests[1].ends_with("/listKeyVersions"));
}

#[tokio::test]
async fn a_failed_request_is_an_error_whichever_request_fails() {
    for store_id in [
        "v1_both",
        "v0_both",
        "v1_legacy_only",
        "v0_legacy_only",
        "v1_nothing_revealed",
        "never_used",
    ] {
        let store_keys = keys("");
        let server = Server::with_vectors().await;
        server
            .read(store_id, &store_keys, &ALL_TYPES)
            .await
            .unwrap();
        let total = server.requests().len();
        assert!(total >= 2, "{}", store_id);
        for fault in [
            Fault::ServerError,
            Fault::AuthError,
            Fault::Hangup,
            Fault::NoValue,
            Fault::NotAResponse,
        ] {
            for request in 0..total {
                server.fail(request, fault, false);
                let result = server.read(store_id, &store_keys, &ALL_TYPES).await;
                // A get answered without a value only happens to gets.
                let is_get = server.requests()[request].ends_with("/getObject");
                if fault == Fault::NoValue && !is_get {
                    continue;
                }
                assert!(result.is_err(), "{} request {}", store_id, request);
            }
        }
    }
}

#[tokio::test]
async fn failures_keep_their_kind() {
    let server = Server::with_vectors().await;
    let store_keys = keys("");

    server.fail(0, Fault::AuthError, true);
    let auth = server.read("v1_both", &store_keys, &ALL_TYPES).await;
    assert!(
        matches!(auth, Err(VssError::AuthError { .. })),
        "{:?}",
        auth
    );

    server.fail(0, Fault::ServerError, true);
    let down = server.read("v1_both", &store_keys, &ALL_TYPES).await;
    assert!(
        matches!(down, Err(VssError::NetworkError { .. })),
        "{:?}",
        down
    );

    // Nothing listens on this port.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let retry = ExponentialBackoffRetryPolicy::new(std::time::Duration::from_millis(1))
        .with_max_attempts(1);
    let client: ExternalVssClient<Retry> = ExternalVssClient::new(url, retry);
    let accounts = accounts_to_read(&store_keys.seed, vec!["native_segwit".to_string()]).unwrap();
    let offline = read_reveal_indexes(&client, "v1_both", &store_keys, accounts).await;
    assert!(offline.is_err());
}

#[tokio::test]
async fn another_seed_sees_no_wallet_data() {
    let server = Server::with_vectors().await;
    // The store ID comes from the seed, so this only happens with a wrong store ID. Every key
    // name is obfuscated with the seed, so another seed finds no key it could ask for.
    assert_eq!(
        server
            .read("v1_both", &keys("other"), &ALL_TYPES)
            .await
            .unwrap(),
        []
    );
    assert_eq!(
        server
            .read("v0_both", &keys("other"), &ALL_TYPES)
            .await
            .unwrap(),
        []
    );
}

/// The storage key of a V1 value, built by this file and compared with ldk-node's keys below.
fn v1_key(keys: &LdkStoreKeys, secondary_namespace: &str, key: &str) -> String {
    format!(
        "{}#{}",
        keys.key_obfuscator
            .obfuscate(&format!("bdk_wallet#{}", secondary_namespace)),
        keys.key_obfuscator.obfuscate(key)
    )
}

fn schema_key(keys: &LdkStoreKeys) -> String {
    format!(
        "{}#{}",
        keys.key_obfuscator.obfuscate("#"),
        keys.key_obfuscator.obfuscate("vss_schema_version")
    )
}

fn encrypt(keys: &LdkStoreKeys, plaintext: &[u8], associated_data: &[u8]) -> Vec<u8> {
    StorableBuilder::new(RandEntropySource)
        .build(
            plaintext.to_vec(),
            -1,
            &keys.data_encryption_key,
            associated_data,
        )
        .encode_to_vec()
}

fn decrypt(keys: &LdkStoreKeys, stored: &[u8], associated_data: &[u8]) -> Vec<u8> {
    let storable = Storable::decode(stored).unwrap();
    StorableBuilder::new(RandEntropySource)
        .deconstruct(storable, &keys.data_encryption_key, associated_data)
        .unwrap()
        .0
}

fn assert_invalid(result: Result<Vec<LdkOnchainRevealIndex>, VssError>, text: &str) {
    match result {
        Err(VssError::InvalidData { error_details }) => {
            assert!(error_details.contains(text), "{}", error_details)
        }
        other => panic!("expected invalid data ({}), got {:?}", text, other),
    }
}

#[tokio::test]
async fn ldk_node_keys_and_schema_version_are_what_the_reader_builds() {
    let server = Server::with_vectors().await;
    let store_keys = keys("");
    let kvs = vector_kvs();
    let has = |store_id: &str, key: &str| kvs.contains_key(&(store_id.to_string(), key.into()));

    assert!(has("v1_both", &v1_key(&store_keys, "taproot_7", "indexer")));
    assert!(has("v1_legacy_only", &v1_key(&store_keys, "", "indexer")));
    assert!(!has(
        "v1_legacy_only",
        &v1_key(&store_keys, "native_segwit", "indexer")
    ));
    let v0_key = |namespace: &str| {
        format!(
            "bdk_wallet#{}#{}",
            namespace,
            store_keys.key_obfuscator.obfuscate("indexer")
        )
    };
    assert!(has("v0_both", &v0_key("native_segwit_7")));
    assert!(has("v0_legacy_only", &v0_key("")));
    assert!(has("v0_legacy_upgraded", &v0_key("")));
    assert!(has("v0_legacy_upgraded", &v0_key("native_segwit")));

    // What ldk-node stores as schema version V1, and no version key in a V0 store.
    let key = schema_key(&store_keys);
    let stored = server.get("v1_no_wallet", &key);
    assert_eq!(decrypt(&store_keys, &stored, key.as_bytes()), [1, 0]);
    assert!(!has("v0_both", &key));
}

#[tokio::test]
async fn an_unknown_or_unreadable_schema_version_is_an_error() {
    let store_keys = keys("");
    let key = schema_key(&store_keys);
    let valid = [vec![1, 0], vec![0, 0], vec![1, 2, 1, 0]];
    for plaintext in valid {
        let server = Server::with_vectors().await;
        server.put(
            "fresh",
            &key,
            encrypt(&store_keys, &plaintext, key.as_bytes()),
        );
        assert_eq!(
            server.read("fresh", &store_keys, &ALL_TYPES).await.unwrap(),
            []
        );
    }
    let invalid: [&[u8]; 7] = [
        &[2, 0],
        &[255, 0],
        &[],
        &[1],
        &[1, 0, 0],
        &[1, 1],
        &[1, 2, 2, 0],
    ];
    for plaintext in invalid {
        let server = Server::with_vectors().await;
        server.put(
            "v1_both",
            &key,
            encrypt(&store_keys, plaintext, key.as_bytes()),
        );
        let result = server.read("v1_both", &store_keys, &ALL_TYPES).await;
        assert_invalid(result, "schema version");
    }

    // Encrypted for another key name, with another seed, or not an encrypted object at all.
    let server = Server::with_vectors().await;
    server.put("v1_both", &key, encrypt(&store_keys, &[1, 0], b"elsewhere"));
    assert_invalid(
        server.read("v1_both", &store_keys, &ALL_TYPES).await,
        "decrypt",
    );
    server.put(
        "v1_both",
        &key,
        encrypt(&keys("other"), &[1, 0], key.as_bytes()),
    );
    assert_invalid(
        server.read("v1_both", &store_keys, &ALL_TYPES).await,
        "decrypt",
    );
    server.put("v1_both", &key, vec![0xff; 40]);
    assert_invalid(
        server.read("v1_both", &store_keys, &ALL_TYPES).await,
        "stored object",
    );
    server.put("v1_both", &key, vec![]);
    assert_invalid(
        server.read("v1_both", &store_keys, &ALL_TYPES).await,
        "decrypt",
    );
}

#[tokio::test]
async fn a_stored_index_that_cannot_be_read_is_an_error() {
    let store_keys = keys("");
    let native = v1_key(&store_keys, "native_segwit", "indexer");
    let taproot = v1_key(&store_keys, "taproot", "indexer");
    let read = |server: &Server| {
        let client = server.client();
        let store_keys = keys("");
        async move {
            let suffixes = vec!["native_segwit".to_string(), "taproot".to_string()];
            let accounts = accounts_to_read(&store_keys.seed, suffixes).unwrap();
            read_reveal_indexes(&client, "v1_both", &store_keys, accounts).await
        }
    };

    // One flipped bit anywhere in the stored object, or a cut: an error, or (where the bit is
    // in a field that decryption does not use) the unchanged answer. Never another answer.
    let server = Server::with_vectors().await;
    let original = server.get("v1_both", &native);
    let untouched = read(&server).await.unwrap();
    let mut refused = 0;
    let damaged = (0..original.len())
        .map(|position| {
            let mut flipped = original.clone();
            flipped[position] ^= 0x01;
            flipped
        })
        .chain((0..original.len()).map(|length| original[..length].to_vec()));
    for value in damaged {
        server.put("v1_both", &native, value);
        match read(&server).await {
            Ok(answer) => assert_eq!(answer, untouched),
            Err(_) => refused += 1,
        }
    }
    assert!(refused > original.len());

    // A valid value of another account stored under this key.
    server.put("v1_both", &native, server.get("v1_both", &taproot));
    assert_invalid(read(&server).await, "decrypt");

    // A value that decrypts and is not a change set of the known version.
    let plaintext = decrypt(&store_keys, &original, native.as_bytes());
    assert_eq!(decode_indexer(&plaintext).unwrap().len(), 2);
    let mut versions = plaintext.clone();
    versions[0] = 2;
    let mut trailing = plaintext.clone();
    trailing.push(0);
    for broken in [&versions[..], &trailing[..], &plaintext[..10], &[]] {
        server.put(
            "v1_both",
            &native,
            encrypt(&store_keys, broken, native.as_bytes()),
        );
        assert_invalid(
            read(&server).await,
            "on-chain wallet index of native_segwit",
        );
    }

    // The error of one account is not turned into an answer for the others.
    server.put("v1_both", &native, original);
    assert_eq!(read(&server).await.unwrap().len(), 2);
    server.put("v1_both", &taproot, vec![1, 2, 3]);
    assert!(read(&server).await.is_err());
}

#[tokio::test]
async fn a_v0_value_is_not_read_with_v1_rules_or_the_other_way_round() {
    let store_keys = keys("");
    let server = Server::with_vectors().await;
    // A V0 store that gains a V1 version key: its values sit under other keys, so nothing is
    // found, and a V0 value placed under the V1 key fails to decrypt (no associated data).
    let v0_native = format!(
        "bdk_wallet#native_segwit#{}",
        store_keys.key_obfuscator.obfuscate("indexer")
    );
    let v0_value = server.get("v0_both", &v0_native);
    let v1_native = v1_key(&store_keys, "native_segwit", "indexer");
    server.put("v1_no_wallet", &v1_native, v0_value);
    let result = server
        .read("v1_no_wallet", &store_keys, &["native_segwit"])
        .await;
    assert_invalid(result, "decrypt");
}

/// ldk-node writes the version key only for V1, but its reader also knows the value V0. A
/// store that says V0 is read with the V0 rules.
#[tokio::test]
async fn a_stored_schema_version_v0_reads_the_v0_layout() {
    let store_keys = keys("");
    let server = Server::with_vectors().await;
    let suffixes = ["legacy", "native_segwit", "taproot", "native_segwit_7"];
    let before = server
        .read("v0_both", &store_keys, &suffixes)
        .await
        .unwrap();
    assert_eq!(before.len(), 4);
    let key = schema_key(&store_keys);
    server.put(
        "v0_both",
        &key,
        encrypt(&store_keys, &[0, 0], key.as_bytes()),
    );
    let after = server
        .read("v0_both", &store_keys, &suffixes)
        .await
        .unwrap();
    assert_eq!(after, before);
    // Only the version key was read to find the schema: no listing.
    assert!(server
        .requests()
        .iter()
        .rev()
        .take(5)
        .all(|path| path.ends_with("/getObject")));
}

#[tokio::test]
async fn an_entry_of_no_known_keychain_is_reported_apart() {
    let store_keys = keys("");
    let server = Server::with_vectors().await;
    // Taproot's entries under the native segwit key: valid data, another account's keychains.
    let taproot = v1_key(&store_keys, "taproot", "indexer");
    let native = v1_key(&store_keys, "native_segwit", "indexer");
    let plaintext = decrypt(
        &store_keys,
        &server.get("v1_both", &taproot),
        taproot.as_bytes(),
    );
    server.put(
        "v1_both",
        &native,
        encrypt(&store_keys, &plaintext, native.as_bytes()),
    );
    let read = server
        .read("v1_both", &store_keys, &["native_segwit"])
        .await
        .unwrap();
    assert_eq!(
        read,
        [LdkOnchainRevealIndex {
            storage_suffix: "native_segwit".to_string(),
            receive_index: None,
            change_index: None,
            unidentified_index: Some(19),
        }]
    );
}

#[tokio::test]
async fn suffixes_are_checked_before_anything_is_read() {
    let server = Server::with_vectors().await;
    let store_keys = keys("");
    for bad in [
        "",
        "segwit",
        "Taproot",
        "taproot ",
        "taproot_",
        "taproot_0",
        "taproot_01",
        "taproot_+1",
        "taproot_-1",
        "taproot_1_2",
        "taproot_2147483648",
        "taproot_99999999999999999999",
        "native_segwit/1",
        "taproot#",
        "bdk_wallet",
    ] {
        let result = server
            .read("v1_both", &store_keys, &["native_segwit", bad])
            .await;
        assert_invalid(result, "storage suffix");
    }
    assert_invalid(
        server.read("v1_both", &store_keys, &[]).await,
        "no storage suffix",
    );
    assert!(server.requests().is_empty());

    for (good, account_index) in [
        ("taproot", 0),
        ("legacy_1", 1),
        ("nested_segwit_2147483647", (1 << 31) - 1),
    ] {
        assert_eq!(
            parse_storage_suffix(good).unwrap().account_index,
            account_index
        );
    }
}

fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// The decoder against ldk-node's reader on the same bytes: it refuses what ldk-node refuses,
/// and where ldk-node accepts it returns the same entries. The one input it refuses that
/// ldk-node accepts is a repeated descriptor id, which ldk-node's writer cannot produce.
#[test]
fn the_decoder_agrees_with_ldk_node_on_every_case() {
    let vectors = vectors();
    let cases = vectors["decode_cases"].as_array().unwrap();
    assert!(cases.len() > 250);
    let (mut accepted, mut refused) = (0, 0);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let decoded = decode_indexer(&from_hex(case["bytes"].as_str().unwrap()));
        if !case["ldk_node_accepts"].as_bool().unwrap() {
            assert!(decoded.is_err(), "{} should be refused", name);
            refused += 1;
            continue;
        }
        if name == "duplicate_id" {
            assert_eq!(decoded, Err(Malformed("descriptor id repeated")));
            continue;
        }
        let mut decoded = decoded.unwrap_or_else(|e| panic!("{}: {}", name, e.0));
        decoded.sort();
        let mut entries: Vec<([u8; 32], u32)> = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let id = <[u8; 32]>::try_from(from_hex(entry[0].as_str().unwrap())).unwrap();
                (id, index(&entry[1]).unwrap())
            })
            .collect();
        entries.sort();
        assert_eq!(decoded, entries, "{}", name);
        accepted += 1;
    }
    assert!(accepted > 100 && refused > 100, "{} {}", accepted, refused);

    // Named cases, so a changed generator cannot quietly drop them.
    let verdict = |name: &str| {
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        decode_indexer(&from_hex(case["bytes"].as_str().unwrap())).map(|entries| entries.len())
    };
    assert_eq!(verdict("base"), Ok(2));
    assert_eq!(verdict("empty_map"), Ok(0));
    assert_eq!(verdict("one_entry_max_index"), Ok(1));
    assert_eq!(verdict("trailing_odd_record"), Ok(2));
    assert_eq!(verdict("odd_record_inside_entry"), Ok(2));
    for refused in [
        "no_bytes",
        "version_only",
        "truncated_to_89",
        "trailing_zero_byte",
        "trailing_ff_byte",
        "trailing_even_record",
        "trailing_record_out_of_order",
        "trailing_record_too_long",
        "trailing_record_with_huge_length",
        "huge_entry_count",
        "non_minimal_entry_count",
        "extra_byte_after_last_entry",
        "extra_byte_after_hash",
        "extra_byte_after_index",
        "index_of_three_bytes",
        "entry_without_index",
        "entry_without_id",
        "map_record_twice",
        "entry_records_swapped",
        "xor_01_at_0",
    ] {
        assert!(verdict(refused).is_err(), "{}", refused);
    }
}

/// Random damage to valid bytes, and random bytes, must end in a value or an error.
#[test]
fn the_decoders_never_panic() {
    let vectors = vectors();
    let base = from_hex(vectors["decode_cases"][0]["bytes"].as_str().unwrap());
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..200_000 {
        let mut bytes = if round % 4 == 0 {
            (0..next() % 120).map(|_| next() as u8).collect()
        } else {
            base.clone()
        };
        for _ in 0..(next() % 4) {
            if bytes.is_empty() {
                break;
            }
            let position = (next() % bytes.len() as u64) as usize;
            match next() % 4 {
                0 => bytes[position] = next() as u8,
                1 => bytes[position] = [0xfd, 0xfe, 0xff, 0x00][(next() % 4) as usize],
                2 => bytes.truncate(position),
                _ => bytes.insert(position, next() as u8),
            }
        }
        let _ = decode_indexer(&bytes);
        let _ = decode_schema_version(&bytes);
    }
}

#[tokio::test]
async fn errors_name_no_key_and_no_secret() {
    let store_keys = keys("");
    let server = Server::with_vectors().await;
    let native = v1_key(&store_keys, "native_segwit", "indexer");
    let mut errors = Vec::new();
    server.put("v1_both", &native, vec![1, 2, 3]);
    errors.push(
        server
            .read("v1_both", &store_keys, &["native_segwit"])
            .await,
    );
    server.put(
        "v1_both",
        &native,
        encrypt(&store_keys, &[9], native.as_bytes()),
    );
    errors.push(
        server
            .read("v1_both", &store_keys, &["native_segwit"])
            .await,
    );
    server.put("v1_both", &native, encrypt(&store_keys, &[1], b""));
    errors.push(
        server
            .read("v1_both", &store_keys, &["native_segwit"])
            .await,
    );
    errors.push(
        server
            .read("v1_both", &store_keys, &["xprv_not_a_suffix"])
            .await,
    );
    server.fail(0, Fault::ServerError, true);
    errors.push(
        server
            .read("v1_both", &store_keys, &["native_segwit"])
            .await,
    );

    let secrets = [
        native.clone(),
        store_keys.key_obfuscator.obfuscate("indexer"),
        Xpriv::new_master(bitcoin::Network::Bitcoin, &store_keys.seed)
            .unwrap()
            .to_string(),
        "abandon".to_string(),
        "xprv".to_string(),
    ];
    for error in errors {
        let text = format!("{0} {0:?}", error.unwrap_err());
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{}", text);
        }
    }
}

/// The reply to the key listing decides between a schema V0 store and a store ldk-node never
/// used. Only a complete listing may say "never used".
#[tokio::test]
async fn only_a_complete_key_listing_says_that_the_store_is_unused() {
    let store_keys = keys("");
    let server = Server::with_vectors().await;
    let read = |store_id: &'static str| server.read(store_id, &store_keys, &ALL_TYPES);

    // A real empty store, as the VSS server answers for it.
    assert_eq!(read("never_used").await.unwrap(), []);

    // 200 with an empty body, and a reply without the store version.
    for listing in [Listing::EmptyBody, Listing::NoStoreVersion] {
        server.list(listing);
        assert_invalid(read("never_used").await, "not a first page");
        assert_invalid(read("v0_both").await, "not a first page");
    }

    // Empty pages that point on are followed: to the keys of a V0 store, or to the end.
    server.list(Listing::EmptyPagesFirst(3));
    assert_eq!(read("v0_both").await.unwrap().len(), 3);
    let listed = |server: &Server| {
        let paths = server.requests();
        paths
            .iter()
            .filter(|path| path.ends_with("/listKeyVersions"))
            .count()
    };
    server.list(Listing::EmptyPagesFirst(3));
    assert_eq!(read("never_used").await.unwrap(), []);
    assert_eq!(listed(&server), 4);

    // A listing that never proves its end.
    server.list(Listing::NoEndMark);
    assert_invalid(read("never_used").await, "no end mark");
    server.list(Listing::SamePage);
    assert_invalid(read("never_used").await, "repeats a page");
    server.list(Listing::Endless);
    assert_invalid(read("never_used").await, "does not end");
    assert_eq!(listed(&server), 100);

    // A store with a version key is not listed at all.
    server.list(Listing::EmptyBody);
    assert_eq!(read("v1_receive_only").await.unwrap().len(), 1);
}

#[tokio::test]
async fn an_index_no_address_can_have_is_an_error() {
    let store_keys = keys("");
    let server = Server::with_vectors().await;
    let native = v1_key(&store_keys, "native_segwit", "indexer");
    let plaintext = decrypt(
        &store_keys,
        &server.get("v1_receive_only", &native),
        native.as_bytes(),
    );
    assert_eq!(plaintext.len(), 47);
    let with_index = |index: u32| {
        let mut bytes = plaintext.clone();
        bytes[43..47].copy_from_slice(&index.to_be_bytes());
        encrypt(&store_keys, &bytes, native.as_bytes())
    };

    server.put("v1_receive_only", &native, with_index((1 << 31) - 1));
    assert_eq!(
        server
            .read("v1_receive_only", &store_keys, &["native_segwit"])
            .await
            .unwrap(),
        [record("native_segwit", Some((1 << 31) - 1), None)]
    );
    for index in [1 << 31, u32::MAX] {
        server.put("v1_receive_only", &native, with_index(index));
        let result = server
            .read("v1_receive_only", &store_keys, &["native_segwit"])
            .await;
        assert_invalid(result, "index out of range");
    }
}

#[test]
fn the_seed_is_checked_against_the_client_and_no_wallet_key_is_kept() {
    let wallet = keys("");
    assert!(seed_matches(&wallet, &wallet.seed).unwrap());
    assert!(!seed_matches(&wallet, &keys("other").seed).unwrap());

    // What is kept of the seed for the read is the ids alone, and they are script hashes.
    let accounts = accounts_to_read(&wallet.seed, vec!["native_segwit".to_string()]).unwrap();
    let first_receive_script =
        bitcoin::Address::from_str("bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk")
            .unwrap()
            .assume_checked()
            .script_pubkey();
    assert_eq!(
        accounts[0].ids[1].receive,
        sha256::Hash::hash(first_receive_script.as_bytes()).to_byte_array()
    );
}

/// 80,000 entries took 14.6 s in a debug build while repeated ids were searched for in a list.
#[test]
fn many_entries_decode_quickly() {
    let count: u32 = 80_000;
    let mut map = vec![0xfe];
    map.extend_from_slice(&count.to_be_bytes());
    for entry in 0..count {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&entry.to_be_bytes());
        map.extend_from_slice(&[42, 0, 34, 0, 32]);
        map.extend_from_slice(&id);
        map.extend_from_slice(&[2, 4, 0, 0, 0, 1]);
    }
    let mut bytes = vec![1, 0, 0xfe];
    bytes.extend_from_slice(&(map.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&map);

    let started = std::time::Instant::now();
    assert_eq!(decode_indexer(&bytes).unwrap().len(), count as usize);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));

    // The repeated id is still found, at the very end.
    let last = bytes.len() - 43;
    let first_entry = bytes[12..55].to_vec();
    bytes[last..].copy_from_slice(&first_entry);
    assert_eq!(
        decode_indexer(&bytes),
        Err(Malformed("descriptor id repeated"))
    );
}

/// Compares this file's vectors with a fresh run of the generator, given in
/// `VSS_VECTORS_COMPARE`. Stored values are encrypted with a random nonce, so they are compared
/// after decryption; everything else must be equal as it is.
#[test]
#[ignore = "needs a second vectors file from scripts/ldk_onchain_vectors/generate.sh"]
fn a_fresh_run_of_the_generator_gives_the_same_vectors() {
    let path = std::env::var("VSS_VECTORS_COMPARE").expect("set VSS_VECTORS_COMPARE");
    let fresh: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let committed = vectors();

    let plain = |vectors: &Value| {
        let mut vectors = vectors.clone();
        let mut objects = 0;
        for store in vectors["stores"].as_array_mut().unwrap() {
            let wallet = keys(store["passphrase"].as_str().unwrap());
            let v0 = store["schema"] == "V0";
            for kv in store["kvs"].as_array_mut().unwrap() {
                let key = kv[0].as_str().unwrap().to_string();
                let stored = base64::engine::general_purpose::STANDARD
                    .decode(kv[1].as_str().unwrap())
                    .unwrap();
                let associated_data = if v0 { &[][..] } else { key.as_bytes() };
                kv[1] = Value::String(format!(
                    "{:02x?}",
                    decrypt(&wallet, &stored, associated_data)
                ));
                objects += 1;
            }
        }
        (vectors, objects)
    };
    let (committed, committed_objects) = plain(&committed);
    let (fresh, fresh_objects) = plain(&fresh);
    assert!(committed_objects > 150);
    assert_eq!(committed_objects, fresh_objects);
    assert!(committed == fresh, "the vectors differ from a fresh run");
}

#[tokio::test]
async fn the_exported_call_needs_the_ldk_client() {
    let _guard = crate::FFI_TEST_LOCK.lock().await;
    crate::vss_shutdown_ldk_client();
    let mnemonic = vectors()["mnemonic"].as_str().unwrap().to_string();
    let result =
        crate::vss_ldk_onchain_reveal_indexes(vec!["native_segwit".to_string()], mnemonic, None)
            .await;
    assert!(matches!(result, Err(VssError::ConnectionError { .. })));
}
