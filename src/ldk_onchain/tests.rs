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
    /// A get answered with another key of the store and that key's value.
    OtherKey,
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
        Some(Fault::NoValue) | Some(Fault::OtherKey) | None => {}
    }
    if path.ends_with("/getObject") {
        let request = GetObjectRequest::decode(body.as_slice()).unwrap();
        if fault == Some(Fault::NoValue) {
            return Some((200, GetObjectResponse { value: None }.encode_to_vec()));
        }
        if fault == Some(Fault::OtherKey) {
            // Of the same store when it has one, else of any store.
            let mut others: Vec<_> = state
                .kvs
                .iter()
                .filter(|((_, key), _)| *key != request.key)
                .collect();
            others.sort_by_key(|((store_id, _), _)| *store_id != request.store_id);
            let ((_, key), value) = others[0];
            let value = Some(KeyValue {
                key: key.clone(),
                version: 1,
                value: value.clone(),
            });
            return Some((200, GetObjectResponse { value }.encode_to_vec()));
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
/// that revealed nothing, or that the store never had, has no stored index and is absent.
fn expected(store: &Value, suffixes: &[&str]) -> Vec<LdkOnchainRevealIndex> {
    let accounts = store["accounts"].as_array().unwrap();
    suffixes
        .iter()
        .map(|suffix| {
            let indexes = accounts
                .iter()
                .find(|account| account["storage_suffix"] == *suffix)
                .map(|account| {
                    (
                        index(&account["receive_index"]),
                        index(&account["change_index"]),
                    )
                });
            match indexes {
                Some((receive, change)) if receive.is_some() || change.is_some() => {
                    record(suffix, receive, change)
                }
                _ => absent(suffix),
            }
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
        state: LdkOnchainIndexState::Read {
            receive_index: receive,
            change_index: change,
            unidentified_index: None,
        },
    }
}

fn absent(suffix: &str) -> LdkOnchainRevealIndex {
    LdkOnchainRevealIndex {
        storage_suffix: suffix.to_string(),
        state: LdkOnchainIndexState::Absent,
    }
}

fn all_absent(suffixes: &[&str]) -> Vec<LdkOnchainRevealIndex> {
    suffixes.iter().map(|suffix| absent(suffix)).collect()
}

fn is_read(record: &LdkOnchainRevealIndex) -> bool {
    matches!(record.state, LdkOnchainIndexState::Read { .. })
}

fn read_count(records: &[LdkOnchainRevealIndex]) -> usize {
    records.iter().filter(|record| is_read(record)).count()
}

/// The record must be for `suffix` and unreadable, with a reason that contains `text`.
#[track_caller]
fn assert_unreadable(record: &LdkOnchainRevealIndex, suffix: &str, text: &str) {
    assert_eq!(record.storage_suffix, suffix);
    match &record.state {
        LdkOnchainIndexState::Unreadable { reason } => {
            assert!(reason.contains(text), "{}", reason)
        }
        other => panic!(
            "{}: expected unreadable ({}), got {:?}",
            suffix, text, other
        ),
    }
}

/// The call succeeds with one unreadable record per suffix, in order.
#[track_caller]
fn assert_all_unreadable(
    result: Result<Vec<LdkOnchainRevealIndex>, VssError>,
    suffixes: &[&str],
    text: &str,
) {
    let records = result.unwrap();
    assert_eq!(records.len(), suffixes.len());
    for (record, suffix) in records.iter().zip(suffixes) {
        assert_unreadable(record, suffix, text);
    }
}

/// The storage key of a V0 value: the namespaces in clear.
fn v0_key(keys: &LdkStoreKeys, secondary_namespace: &str, key: &str) -> String {
    format!(
        "bdk_wallet#{}#{}",
        secondary_namespace,
        keys.key_obfuscator.obfuscate(key)
    )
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
        // One record for every account asked for, in the order asked.
        let answered: Vec<&str> = read.iter().map(|r| r.storage_suffix.as_str()).collect();
        assert_eq!(answered, suffixes, "{}", store_id);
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
    assert_eq!(
        read("v1_nothing_revealed", &ALL_TYPES).await,
        all_absent(&ALL_TYPES)
    );
    assert_eq!(
        read("v1_no_wallet", &ALL_TYPES).await,
        all_absent(&ALL_TYPES)
    );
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
            [
                absent("legacy"),
                absent("nested_segwit"),
                record("native_segwit", Some(19), change),
                absent("taproot"),
            ],
        );
        assert_eq!(
            read(legacy, &["native_segwit_1", "taproot"]).await,
            all_absent(&["native_segwit_1", "taproot"])
        );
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
async fn a_store_ldk_node_never_wrote_to_has_no_account_and_is_not_an_error() {
    let server = Server::with_vectors().await;
    assert_eq!(
        server
            .read("never_used", &keys(""), &ALL_TYPES)
            .await
            .unwrap(),
        all_absent(&ALL_TYPES)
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
            Fault::OtherKey,
        ] {
            for request in 0..total {
                server.fail(request, fault, false);
                let result = server.read(store_id, &store_keys, &ALL_TYPES).await;
                // A get answered without a value only happens to gets.
                let is_get = server.requests()[request].ends_with("/getObject");
                if matches!(fault, Fault::NoValue | Fault::OtherKey) && !is_get {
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
        all_absent(&ALL_TYPES)
    );
    assert_eq!(
        server
            .read("v0_both", &keys("other"), &ALL_TYPES)
            .await
            .unwrap(),
        all_absent(&ALL_TYPES)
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

/// The schema version decides where every value is and how it decrypts. When it cannot be
/// read, no account can be, and no later try changes that: every account is unreadable, none
/// is absent, and the call does not fail.
#[tokio::test]
async fn an_unknown_or_unreadable_schema_version_makes_every_account_unreadable() {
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
            all_absent(&ALL_TYPES)
        );
    }
    // Accounts with a value and accounts without one.
    let asked = ["native_segwit", "taproot_9", "taproot", "legacy_3"];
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
        // A version key added to a V0 store counts as much as one in a V1 store.
        for store_id in ["v1_both", "v0_both"] {
            let server = Server::with_vectors().await;
            server.put(
                store_id,
                &key,
                encrypt(&store_keys, plaintext, key.as_bytes()),
            );
            let result = server.read(store_id, &store_keys, &asked).await;
            assert_all_unreadable(result, &asked, "schema version");
            // Nothing else was asked of the server.
            assert_eq!(server.requests().len(), 1);
        }
    }

    // Encrypted for another key name, with another seed, or not an encrypted object at all.
    let server = Server::with_vectors().await;
    server.put("v1_both", &key, encrypt(&store_keys, &[1, 0], b"elsewhere"));
    assert_all_unreadable(
        server.read("v1_both", &store_keys, &asked).await,
        &asked,
        "could not decrypt ldk-node's schema version",
    );
    server.put(
        "v1_both",
        &key,
        encrypt(&keys("other"), &[1, 0], key.as_bytes()),
    );
    assert_all_unreadable(
        server.read("v1_both", &store_keys, &asked).await,
        &asked,
        "decrypt",
    );
    server.put("v1_both", &key, vec![0xff; 40]);
    assert_all_unreadable(
        server.read("v1_both", &store_keys, &asked).await,
        &asked,
        "stored object",
    );
    server.put("v1_both", &key, vec![]);
    assert_all_unreadable(
        server.read("v1_both", &store_keys, &asked).await,
        &asked,
        "decrypt",
    );

    // A version key that cannot be fetched is a failure of the call, not an unreadable store.
    for fault in [
        Fault::ServerError,
        Fault::AuthError,
        Fault::Hangup,
        Fault::NoValue,
        Fault::NotAResponse,
        Fault::OtherKey,
    ] {
        server.fail(0, fault, false);
        assert!(server.read("v1_both", &store_keys, &asked).await.is_err());
    }
}

#[tokio::test]
async fn a_stored_index_that_cannot_be_read_is_unreadable_and_the_others_are_read() {
    let store_keys = keys("");
    let native = v1_key(&store_keys, "native_segwit", "indexer");
    let taproot = v1_key(&store_keys, "taproot", "indexer");
    let read = |server: &Server| {
        let client = server.client();
        let store_keys = keys("");
        async move {
            let suffixes = vec!["native_segwit".to_string(), "taproot".to_string()];
            let accounts = accounts_to_read(&store_keys.seed, suffixes).unwrap();
            read_reveal_indexes(&client, "v1_both", &store_keys, accounts)
                .await
                .unwrap()
        }
    };

    // One flipped bit anywhere in the stored object, or a cut: unreadable, or (where the bit
    // is in a field that decryption does not use) the unchanged answer. Never another answer,
    // never absent, and taproot's answer is the same throughout.
    let server = Server::with_vectors().await;
    let original = server.get("v1_both", &native);
    let untouched = read(&server).await;
    assert_eq!(read_count(&untouched), 2);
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
        let answer = read(&server).await;
        assert_eq!(answer.len(), 2);
        assert_eq!(answer[1], untouched[1]);
        if answer[0] != untouched[0] {
            assert_unreadable(
                &answer[0],
                "native_segwit",
                "ldk-node's on-chain wallet index",
            );
            refused += 1;
        }
    }
    assert!(refused > original.len());

    // A valid value of another account stored under this key.
    server.put("v1_both", &native, server.get("v1_both", &taproot));
    let answer = read(&server).await;
    assert_unreadable(&answer[0], "native_segwit", "could not decrypt");
    assert_eq!(answer[1], untouched[1]);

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
        let answer = read(&server).await;
        assert_unreadable(
            &answer[0],
            "native_segwit",
            "could not read ldk-node's on-chain wallet index: ",
        );
        assert_eq!(answer[1], untouched[1]);
    }

    // The other way round: the damage follows the key, not the position in the request.
    server.put("v1_both", &native, original);
    assert_eq!(read(&server).await, untouched);
    server.put("v1_both", &taproot, vec![1, 2, 3]);
    let answer = read(&server).await;
    assert_eq!(answer[0], untouched[0]);
    assert_unreadable(&answer[1], "taproot", "is not a stored object");
}

/// Every way a stored value can be unreadable, each next to a read account and an absent one,
/// in a V1 and in a V0 store.
#[tokio::test]
async fn read_absent_and_unreadable_accounts_come_back_side_by_side() {
    let store_keys = keys("");
    for (store_id, v0) in [("v1_both", false), ("v0_both", true)] {
        let key_of = |suffix: &str| {
            if v0 {
                v0_key(&store_keys, suffix, "indexer")
            } else {
                v1_key(&store_keys, suffix, "indexer")
            }
        };
        let aad_of = |key: &str| {
            if v0 {
                Vec::new()
            } else {
                key.as_bytes().to_vec()
            }
        };
        // Three accounts the store has, one it never had, in an order that is not the
        // store's. `native_segwit_7` exists in both stores.
        let asked = ["native_segwit_7", "taproot_9", "native_segwit", "legacy"];
        let server = Server::with_vectors().await;
        let untouched = server.read(store_id, &store_keys, &asked).await.unwrap();
        assert_eq!(
            untouched,
            expected(&store(store_id), &asked),
            "{}",
            store_id
        );
        assert!(is_read(&untouched[0]) && is_read(&untouched[2]) && is_read(&untouched[3]));
        assert_eq!(untouched[1], absent("taproot_9"));

        let native = key_of("native_segwit");
        let original = server.get(store_id, &native);
        let plaintext = decrypt(&store_keys, &original, &aad_of(&native));
        let entries = decode_indexer(&plaintext).unwrap();
        assert!(!entries.is_empty());
        // The stored index sits in the last four bytes of the last entry.
        let mut out_of_range = plaintext.clone();
        let end = out_of_range.len();
        assert_eq!(
            out_of_range[end - 4..],
            entries.last().unwrap().1.to_be_bytes()
        );
        out_of_range[end - 4..].copy_from_slice(&(1u32 << 31).to_be_bytes());
        let mut unknown_version = plaintext.clone();
        unknown_version[0] = 2;

        let damaged: [(Vec<u8>, &str); 6] = [
            (vec![0xff; 40], "is not a stored object"),
            (vec![], "could not decrypt"),
            (
                encrypt(&keys("other"), &plaintext, &aad_of(&native)),
                "could not decrypt",
            ),
            (
                encrypt(&store_keys, &unknown_version, &aad_of(&native)),
                "unknown change set version",
            ),
            (
                encrypt(
                    &store_keys,
                    &plaintext[..plaintext.len() - 1],
                    &aad_of(&native),
                ),
                "could not read",
            ),
            (
                encrypt(&store_keys, &out_of_range, &aad_of(&native)),
                "index out of range",
            ),
        ];
        for (value, text) in damaged {
            server.put(store_id, &native, value);
            let answer = server.read(store_id, &store_keys, &asked).await.unwrap();
            assert_eq!(answer.len(), 4, "{} {}", store_id, text);
            assert_eq!(answer[0], untouched[0], "{} {}", store_id, text);
            assert_eq!(answer[1], untouched[1], "{} {}", store_id, text);
            assert_unreadable(&answer[2], "native_segwit", text);
            assert_eq!(answer[3], untouched[3], "{} {}", store_id, text);
        }

        // Two unreadable accounts, each for its own reason, and the rest as before.
        server.put(store_id, &native, vec![0xff; 40]);
        server.put(store_id, &key_of("legacy"), vec![]);
        let answer = server.read(store_id, &store_keys, &asked).await.unwrap();
        assert_eq!(answer[0], untouched[0]);
        assert_eq!(answer[1], untouched[1]);
        assert_unreadable(&answer[2], "native_segwit", "is not a stored object");
        assert_unreadable(&answer[3], "legacy", "could not decrypt");

        // Every account that has a value unreadable: still no error, and the account without
        // a value is still absent, not unreadable.
        server.put(store_id, &key_of("native_segwit_7"), vec![7]);
        let sent_before = server.requests().len();
        let answer = server.read(store_id, &store_keys, &asked).await.unwrap();
        assert_eq!(read_count(&answer), 0);
        assert_unreadable(
            &answer[0],
            "native_segwit_7",
            "ldk-node's on-chain wallet index",
        );
        assert_eq!(answer[1], absent("taproot_9"));

        // An unreadable value does not hide a failed request: with the first account
        // unreadable, each later request in turn fails, and the call fails with it.
        let total = server.requests().len() - sent_before;
        assert!(total >= 5, "{}", store_id);
        for fault in [
            Fault::ServerError,
            Fault::AuthError,
            Fault::Hangup,
            Fault::NoValue,
            Fault::NotAResponse,
            Fault::OtherKey,
        ] {
            for request in 0..total {
                server.fail(request, fault, false);
                let result = server.read(store_id, &store_keys, &asked).await;
                let is_get = server.requests()[request].ends_with("/getObject");
                if matches!(fault, Fault::NoValue | Fault::OtherKey) && !is_get {
                    continue;
                }
                assert!(result.is_err(), "{} request {}", store_id, request);
            }
        }
    }
}

/// An account never gets the index of another account. Under V1 a value moved to another
/// account's key does not decrypt. Under V0 nothing ties a value to its key, so it decrypts:
/// its entries are then of no keychain of this account and are reported as unidentified, never
/// as its receive or change index.
#[tokio::test]
async fn a_value_of_another_account_is_never_this_accounts_index() {
    let store_keys = keys("");
    let asked = ["native_segwit", "native_segwit_7", "legacy"];
    let server = Server::with_vectors().await;

    let untouched = server.read("v1_both", &store_keys, &asked).await.unwrap();
    let from = v1_key(&store_keys, "native_segwit_1", "indexer");
    let to = v1_key(&store_keys, "native_segwit", "indexer");
    server.put("v1_both", &to, server.get("v1_both", &from));
    let answer = server.read("v1_both", &store_keys, &asked).await.unwrap();
    assert_unreadable(&answer[0], "native_segwit", "could not decrypt");
    assert_eq!(answer[1..], untouched[1..]);

    let untouched = server.read("v0_both", &store_keys, &asked).await.unwrap();
    let from = v0_key(&store_keys, "native_segwit_7", "indexer");
    let to = v0_key(&store_keys, "native_segwit", "indexer");
    let moved = decode_indexer(&decrypt(&store_keys, &server.get("v0_both", &from), &[])).unwrap();
    let highest = moved.iter().map(|(_, index)| *index).max().unwrap();
    server.put("v0_both", &to, server.get("v0_both", &from));
    let answer = server.read("v0_both", &store_keys, &asked).await.unwrap();
    assert_eq!(
        answer[0],
        LdkOnchainRevealIndex {
            storage_suffix: "native_segwit".to_string(),
            state: LdkOnchainIndexState::Read {
                receive_index: None,
                change_index: None,
                unidentified_index: Some(highest),
            },
        }
    );
    assert_eq!(answer[1..], untouched[1..]);
}

/// Native segwit account 0 may be read from the empty-namespace key, but only when the server
/// says its own key does not exist. An unreadable value under either key is unreadable: the
/// older index does not stand in for it, and it is not taken for "no index".
#[tokio::test]
async fn the_fallback_never_covers_an_unreadable_value() {
    let store_keys = keys("");
    for (v0, upgraded, legacy_only) in [
        (false, "v1_legacy_upgraded", "v1_legacy_only"),
        (true, "v0_legacy_upgraded", "v0_legacy_only"),
    ] {
        let key_of = |suffix: &str| {
            if v0 {
                v0_key(&store_keys, suffix, "indexer")
            } else {
                v1_key(&store_keys, suffix, "indexer")
            }
        };
        let server = Server::with_vectors().await;

        // Both keys exist and the namespaced one is damaged. The stale index (19) is not used.
        assert!(is_read(
            &server
                .read(upgraded, &store_keys, &ALL_TYPES)
                .await
                .unwrap()[2]
        ));
        server.put(upgraded, &key_of("native_segwit"), vec![0xff; 40]);
        let sent_before = server.requests().len();
        let answer = server
            .read(upgraded, &store_keys, &ALL_TYPES)
            .await
            .unwrap();
        assert_eq!(answer[0], absent("legacy"));
        assert_eq!(answer[1], absent("nested_segwit"));
        assert_unreadable(&answer[2], "native_segwit", "is not a stored object");
        assert_eq!(answer[3], absent("taproot"));
        // The empty-namespace key was not asked for: schema lookup, then one get per account.
        let gets = server.requests()[sent_before..]
            .iter()
            .filter(|path| path.ends_with("/getObject"))
            .count();
        assert_eq!(gets, 5, "{}", upgraded);

        // Only the empty-namespace key exists and it is damaged: unreadable, not absent, and
        // only for native segwit account 0.
        server.put(legacy_only, &key_of(""), vec![]);
        let asked = ["native_segwit", "native_segwit_1", "taproot"];
        let answer = server.read(legacy_only, &store_keys, &asked).await.unwrap();
        assert_unreadable(&answer[0], "native_segwit", "could not decrypt");
        assert_eq!(answer[1..], all_absent(&asked[1..]));
    }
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
    assert_all_unreadable(result, &["native_segwit"], "decrypt");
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
    assert_eq!(read_count(&before), 4);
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
            state: LdkOnchainIndexState::Read {
                receive_index: None,
                change_index: None,
                unidentified_index: Some(19),
            },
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
async fn errors_and_reasons_name_no_key_and_no_secret() {
    let store_keys = keys("");
    let server = Server::with_vectors().await;
    let native = v1_key(&store_keys, "native_segwit", "indexer");
    let schema = schema_key(&store_keys);
    let read = |suffix: &'static str| {
        let server = &server;
        let store_keys = &store_keys;
        async move { server.read("v1_both", store_keys, &[suffix]).await }
    };
    // Each answer as text, with the number of unreadable accounts it holds.
    let mut texts: Vec<(String, usize)> = Vec::new();
    let mut keep = |result: Result<Vec<LdkOnchainRevealIndex>, VssError>| {
        texts.push(match result {
            Ok(records) => (
                format!("{:?}", records),
                records
                    .iter()
                    .filter(|r| matches!(r.state, LdkOnchainIndexState::Unreadable { .. }))
                    .count(),
            ),
            Err(error) => (format!("{0} {0:?}", error), 0),
        });
    };
    server.put("v1_both", &native, vec![1, 2, 3]);
    keep(read("native_segwit").await);
    server.put(
        "v1_both",
        &native,
        encrypt(&store_keys, &[9], native.as_bytes()),
    );
    keep(read("native_segwit").await);
    server.put("v1_both", &native, encrypt(&store_keys, &[1], b""));
    keep(read("native_segwit").await);
    let stored_schema = server.get("v1_both", &schema);
    server.put("v1_both", &schema, vec![1, 2, 3]);
    keep(read("native_segwit").await);
    server.put(
        "v1_both",
        &schema,
        encrypt(&store_keys, &[9], schema.as_bytes()),
    );
    keep(read("native_segwit").await);
    server.put("v1_both", &schema, stored_schema);
    keep(read("xprv_not_a_suffix").await);
    server.fail(0, Fault::ServerError, true);
    keep(read("native_segwit").await);
    server.fail(1, Fault::NoValue, false);
    keep(read("native_segwit").await);
    server.fail(1, Fault::OtherKey, false);
    keep(read("native_segwit").await);

    let secrets = [
        native.clone(),
        schema.clone(),
        store_keys.key_obfuscator.obfuscate("indexer"),
        store_keys.key_obfuscator.obfuscate("vss_schema_version"),
        Xpriv::new_master(bitcoin::Network::Bitcoin, &store_keys.seed)
            .unwrap()
            .to_string(),
        "abandon".to_string(),
        "xprv".to_string(),
    ];
    let unreadable: Vec<usize> = texts.iter().map(|(_, count)| *count).collect();
    assert_eq!(unreadable, [1, 1, 1, 1, 1, 0, 0, 0, 0]);
    for (text, _) in texts {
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
    assert_eq!(read("never_used").await.unwrap(), all_absent(&ALL_TYPES));

    // 200 with an empty body, and a reply without the store version.
    for listing in [Listing::EmptyBody, Listing::NoStoreVersion] {
        server.list(listing);
        assert_invalid(read("never_used").await, "not a first page");
        assert_invalid(read("v0_both").await, "not a first page");
    }

    // Empty pages that point on are followed: to the keys of a V0 store, or to the end.
    server.list(Listing::EmptyPagesFirst(3));
    assert_eq!(read_count(&read("v0_both").await.unwrap()), 3);
    let listed = |server: &Server| {
        let paths = server.requests();
        paths
            .iter()
            .filter(|path| path.ends_with("/listKeyVersions"))
            .count()
    };
    server.list(Listing::EmptyPagesFirst(3));
    assert_eq!(read("never_used").await.unwrap(), all_absent(&ALL_TYPES));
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
    assert_eq!(read_count(&read("v1_receive_only").await.unwrap()), 1);
}

#[tokio::test]
async fn an_index_no_address_can_have_makes_the_account_unreadable() {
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
            .read(
                "v1_receive_only",
                &store_keys,
                &["native_segwit", "taproot"],
            )
            .await
            .unwrap();
        assert_unreadable(&result[0], "native_segwit", "index out of range");
        assert_eq!(result[1], absent("taproot"));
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

/// The VSS server answers a get with the row it selected by the key, key included. A reply
/// that names another key is not the account's value. It is an error of the call, which a
/// later try can get past, and neither an answer nor a final "unreadable".
#[tokio::test]
async fn a_reply_for_another_key_is_an_error_of_the_call() {
    let store_keys = keys("");
    let asked = ["native_segwit", "taproot", "legacy"];
    // In a V0 store another account's value decrypts, so only the key tells it apart.
    for store_id in ["v0_both", "v1_both", "v1_legacy_only", "v0_legacy_only"] {
        let server = Server::with_vectors().await;
        let untouched = server.read(store_id, &store_keys, &asked).await.unwrap();
        let total = server.requests().len();
        let mut gets = 0;
        for request in 0..total {
            server.fail(request, Fault::OtherKey, false);
            let result = server.read(store_id, &store_keys, &asked).await;
            if !server.requests()[request].ends_with("/getObject") {
                continue;
            }
            gets += 1;
            match result {
                Err(VssError::InvalidData { error_details }) => {
                    assert!(error_details.contains("another key"), "{}", error_details)
                }
                other => panic!("{} request {}: {:?}", store_id, request, other),
            }
        }
        assert!(gets >= 3, "{}", store_id);
        // The fault is gone with the next read.
        server.fail(usize::MAX, Fault::OtherKey, false);
        assert_eq!(
            server.read(store_id, &store_keys, &asked).await.unwrap(),
            untouched
        );
    }
}

/// The mnemonic given to the call must be the one the LDK client was made with. With another
/// one the store's values would still decrypt, with the client's key, but the keychains
/// derived from the mnemonic would match no stored entry: every index would come back as
/// unidentified. So it is refused before anything is asked of the server.
#[tokio::test]
async fn a_mnemonic_that_is_not_the_clients_is_refused_before_any_request() {
    let _guard = crate::FFI_TEST_LOCK.lock().await;
    let server = Server::with_vectors().await;
    let mnemonic = vectors()["mnemonic"].as_str().unwrap().to_string();
    let other = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let suffixes = || vec!["native_segwit".to_string(), "taproot".to_string()];
    let seed_of = |mnemonic: &str, passphrase: &str| {
        bip39::Mnemonic::from_str(mnemonic)
            .unwrap()
            .to_seed(passphrase)
    };

    // The client method the exported call uses.
    let client = crate::ldk_client::LdkVssClient::new_with_lnurl_auth(
        server.url.clone(),
        "v1_both".to_string(),
        seed_of(&mnemonic, ""),
        "http://127.0.0.1:1/auth".to_string(),
        None,
    )
    .await
    .unwrap();
    let accounts = client
        .onchain_accounts(suffixes(), &seed_of(&mnemonic, ""))
        .unwrap();
    assert_eq!(accounts.len(), 2);
    for wrong in [seed_of(other, ""), seed_of(&mnemonic, "passphrase")] {
        match client.onchain_accounts(suffixes(), &wrong) {
            Err(VssError::InvalidData { error_details }) => {
                assert!(error_details.contains("not the one"), "{}", error_details)
            }
            _ => panic!("another seed was accepted"),
        }
    }

    // The exported call itself, with the client set up as the apps do.
    crate::vss_new_ldk_client_with_lnurl_auth(
        server.url.clone(),
        "v1_both".to_string(),
        mnemonic.clone(),
        None,
        "http://127.0.0.1:1/auth".to_string(),
        None,
    )
    .await
    .unwrap();
    for (wrong_mnemonic, passphrase) in [
        (other.to_string(), None),
        (mnemonic.clone(), Some("passphrase".to_string())),
    ] {
        let result =
            crate::vss_ldk_onchain_reveal_indexes(suffixes(), wrong_mnemonic, passphrase).await;
        match result {
            Err(VssError::InvalidData { error_details }) => {
                assert!(error_details.contains("not the one"), "{}", error_details)
            }
            other => panic!("another mnemonic was accepted: {:?}", other),
        }
    }
    let not_a_mnemonic =
        crate::vss_ldk_onchain_reveal_indexes(suffixes(), "abandon abandon".to_string(), None)
            .await;
    match not_a_mnemonic {
        Err(VssError::InvalidData { error_details }) => {
            assert_eq!(error_details, "invalid mnemonic")
        }
        other => panic!("{:?}", other),
    }
    crate::vss_shutdown_ldk_client();
    // None of these calls reached the server.
    assert!(server.requests().is_empty());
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
