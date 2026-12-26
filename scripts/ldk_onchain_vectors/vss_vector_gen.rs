// Test vectors for vss-rust-client-ffi's `vss_ldk_onchain_reveal_indexes`.
//
// `generate.sh` copies this file into an export of ldk-node at the pinned tag as a test module
// of `src/builder.rs` and runs it there. Every stored key and value comes from ldk-node's own
// code: `VssStore` builds the keys and encrypts, `KVStoreWalletPersister` and
// `get_or_create_wallet_for_account` create the wallets, and `ChangeSetSerWrapper` serializes.
// The VSS server is a small in-memory one in this file that keeps what the store sends.
//
// Not part of ldk-node. Only the test mnemonic below is used.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use base64::Engine;
use bdk_chain::indexer::keychain_txout::ChangeSet as BdkIndexerChangeSet;
use bdk_chain::DescriptorId;
use bdk_wallet::KeychainKind;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::Network;
use lightning::util::persist::KVStoreSync;
use lightning::util::ser::{Readable, Writeable};
use prost::Message;
use serde_json::{json, Value};
use vss_client::headers::FixedHeaders;
use vss_client::types::{
	DeleteObjectRequest, ErrorCode, ErrorResponse, GetObjectRequest, GetObjectResponse, KeyValue,
	ListKeyVersionsRequest, ListKeyVersionsResponse, PutObjectRequest,
};

use super::{derive_xprv, get_or_create_wallet_for_account, VSS_HARDENED_CHILD_INDEX};
use crate::config::{AddressType, Config, OnchainWalletAccount};
use crate::io::vss_store::VssStore;
use crate::logger::Logger;
use crate::types::DynStore;
use crate::wallet::persist::KVStoreWalletPersister;
use crate::wallet::ser::{ChangeSetDeserWrapper, ChangeSetSerWrapper};

const MNEMONIC: &str =
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

// (store id, key) -> (version, value), as the server holds it.
type Kvs = Arc<Mutex<BTreeMap<(String, String), (i64, Vec<u8>)>>>;

fn serve(kvs: Kvs) -> String {
	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let url = format!("http://{}", listener.local_addr().unwrap());
	std::thread::spawn(move || {
		for stream in listener.incoming() {
			let stream = stream.unwrap();
			let kvs = Arc::clone(&kvs);
			std::thread::spawn(move || serve_connection(stream, kvs));
		}
	});
	url
}

fn serve_connection(stream: std::net::TcpStream, kvs: Kvs) {
	let mut reader = BufReader::new(stream.try_clone().unwrap());
	let mut stream = stream;
	loop {
		let mut request_line = String::new();
		if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
			return;
		}
		let mut content_length = 0;
		loop {
			let mut header = String::new();
			if reader.read_line(&mut header).unwrap_or(0) == 0 {
				return;
			}
			if header == "\r\n" {
				break;
			}
			if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
				content_length = value.trim().parse().unwrap();
			}
		}
		let mut body = vec![0; content_length];
		reader.read_exact(&mut body).unwrap();

		let mut kvs = kvs.lock().unwrap();
		let (status, response) = if request_line.contains("/getObject") {
			let request = GetObjectRequest::decode(&body[..]).unwrap();
			match kvs.get(&(request.store_id, request.key.clone())) {
				Some((version, value)) => {
					let value =
						KeyValue { key: request.key, version: *version, value: value.clone() };
					("200 OK", GetObjectResponse { value: Some(value) }.encode_to_vec())
				},
				None => {
					let error = ErrorResponse {
						error_code: ErrorCode::NoSuchKeyException.into(),
						message: String::new(),
					};
					("404 Not Found", error.encode_to_vec())
				},
			}
		} else if request_line.contains("/listKeyVersions") {
			let request = ListKeyVersionsRequest::decode(&body[..]).unwrap();
			let prefix = request.key_prefix.unwrap_or_default();
			let key_versions = kvs
				.iter()
				.filter(|((store, key), _)| *store == request.store_id && key.starts_with(&prefix))
				.map(|((_, key), (version, _))| KeyValue {
					key: key.clone(),
					version: *version,
					value: vec![],
				})
				.collect();
			let list = ListKeyVersionsResponse {
				key_versions,
				next_page_token: Some(String::new()),
				global_version: None,
			};
			("200 OK", list.encode_to_vec())
		} else if request_line.contains("/putObjects") {
			let request = PutObjectRequest::decode(&body[..]).unwrap();
			for item in request.transaction_items {
				let key = (request.store_id.clone(), item.key);
				let version = kvs.get(&key).map_or(1, |(version, _)| version + 1);
				kvs.insert(key, (version, item.value));
			}
			for item in request.delete_items {
				kvs.remove(&(request.store_id.clone(), item.key));
			}
			("200 OK", vec![])
		} else if request_line.contains("/deleteObject") {
			let request = DeleteObjectRequest::decode(&body[..]).unwrap();
			if let Some(item) = request.key_value {
				kvs.remove(&(request.store_id, item.key));
			}
			("200 OK", vec![])
		} else {
			panic!("unexpected request: {}", request_line);
		};
		drop(kvs);
		let head = format!("HTTP/1.1 {}\r\nContent-Length: {}\r\n\r\n", status, response.len());
		stream.write_all(head.as_bytes()).unwrap();
		stream.write_all(&response).unwrap();
	}
}

struct Gen {
	url: String,
	kvs: Kvs,
	logger: Arc<Logger>,
	stores: Vec<Value>,
}

/// What one wallet account does in a scenario: reveal up to these indexes, if any.
struct Account {
	address_type: AddressType,
	account_index: u32,
	receive: Option<u32>,
	change: Option<u32>,
}

fn account(
	address_type: AddressType, account_index: u32, receive: Option<u32>, change: Option<u32>,
) -> Account {
	Account { address_type, account_index, receive, change }
}

impl Gen {
	fn seed(passphrase: &str) -> [u8; 64] {
		bip39::Mnemonic::parse(MNEMONIC).unwrap().to_seed(passphrase)
	}

	/// Opens the store as ldk-node's builder does: the VSS seed is the key at `m/877'`.
	fn open_store(&self, store_id: &str, network: Network, passphrase: &str) -> Arc<DynStore> {
		let mut config = Config::default();
		config.network = network;
		let vss_xprv = derive_xprv(
			Arc::new(config),
			&Self::seed(passphrase),
			VSS_HARDENED_CHILD_INDEX,
			Arc::clone(&self.logger),
		)
		.unwrap();
		let headers = Arc::new(FixedHeaders::new(std::collections::HashMap::new()));
		let store = VssStore::new(
			self.url.clone(),
			store_id.to_string(),
			vss_xprv.private_key.secret_bytes(),
			headers,
			Arc::clone(&self.logger),
		)
		.unwrap();
		Arc::new(store)
	}

	/// Loads or creates the account's wallet through ldk-node's persister, reveals, persists
	/// and returns what the wallet itself reports afterwards.
	fn run_account(
		&self, store: &Arc<DynStore>, network: Network, passphrase: &str, account: &Account,
		expect_loaded: Option<bool>,
	) -> Value {
		let master = bitcoin::bip32::Xpriv::new_master(network, &Self::seed(passphrase)).unwrap();
		let wallet_account = OnchainWalletAccount {
			address_type: account.address_type,
			account_index: account.account_index,
		};
		let mut persister = KVStoreWalletPersister::new(
			Arc::clone(store),
			Arc::clone(&self.logger),
			wallet_account,
		);
		let (mut wallet, loaded) =
			get_or_create_wallet_for_account(wallet_account, master, network, &mut persister, None)
				.unwrap();
		if let Some(expect_loaded) = expect_loaded {
			assert_eq!(loaded, expect_loaded);
		}
		let loaded_receive = wallet.derivation_index(KeychainKind::External);
		let loaded_change = wallet.derivation_index(KeychainKind::Internal);
		if let Some(index) = account.receive {
			let _ = wallet.reveal_addresses_to(KeychainKind::External, index).count();
		}
		if let Some(index) = account.change {
			let _ = wallet.reveal_addresses_to(KeychainKind::Internal, index).count();
		}
		wallet.persist(&mut persister).unwrap();

		let receive = wallet.derivation_index(KeychainKind::External);
		let change = wallet.derivation_index(KeychainKind::Internal);
		let address = |keychain, index: Option<u32>| {
			index.map(|index| wallet.peek_address(keychain, index).address.to_string())
		};
		json!({
			"storage_suffix": wallet_account.storage_suffix(),
			"loaded_from_store": loaded,
			"loaded_receive_index": loaded_receive,
			"loaded_change_index": loaded_change,
			"receive_index": receive,
			"change_index": change,
			"receive_address_at_index": address(KeychainKind::External, receive),
			"change_address_at_index": address(KeychainKind::Internal, change),
		})
	}

	/// Reads the account back with a fresh persister, as a restart of ldk-node would, and
	/// checks that ldk-node sees the indexes the scenario recorded.
	fn check_reload(
		&self, store: &Arc<DynStore>, network: Network, passphrase: &str, expected: &Value,
		account: &Account,
	) {
		let reread = account_noop(account);
		let seen = self.run_account(store, network, passphrase, &reread, Some(true));
		assert_eq!(seen["receive_index"], expected["receive_index"]);
		assert_eq!(seen["change_index"], expected["change_index"]);
	}

	fn dump(&self, store_id: &str) -> Vec<Value> {
		let kvs = self.kvs.lock().unwrap();
		kvs.iter()
			.filter(|((store, _), _)| store == store_id)
			.map(|((_, key), (_, value))| {
				json!([key, base64::engine::general_purpose::STANDARD.encode(value)])
			})
			.collect()
	}

	fn finish(
		&mut self, store_id: &str, schema: &str, network: Network, passphrase: &str, note: &str,
		accounts: Vec<Value>,
	) {
		let kvs = self.dump(store_id);
		// A V0 store has no schema version key: every key starts with the clear prefix.
		if schema == "V0" {
			assert!(kvs.iter().all(|kv| kv[0].as_str().unwrap().starts_with("bdk_wallet#")));
		}
		self.stores.push(json!({
			"store_id": store_id,
			"schema": schema,
			"network": network.to_string(),
			"passphrase": passphrase,
			"note": note,
			"accounts": accounts,
			"kvs": kvs,
		}));
	}

	/// Makes ldk-node treat a store that does not exist yet as schema V0: it does so when it
	/// finds no schema version key and at least one key under the clear `bdk_wallet#` prefix.
	/// The marker is removed once the store holds real wallet keys.
	fn mark_v0(&self, store_id: &str) {
		let key = (store_id.to_string(), "bdk_wallet#marker#marker".to_string());
		self.kvs.lock().unwrap().insert(key, (1, vec![]));
	}

	fn unmark_v0(&self, store_id: &str) {
		let key = (store_id.to_string(), "bdk_wallet#marker#marker".to_string());
		self.kvs.lock().unwrap().remove(&key);
	}

	fn scenario(
		&mut self, store_id: &str, schema: &str, network: Network, passphrase: &str, note: &str,
		accounts: &[Account],
	) {
		if schema == "V0" {
			self.mark_v0(store_id);
		}
		let store = self.open_store(store_id, network, passphrase);
		let mut results = Vec::new();
		for account in accounts {
			let result = self.run_account(&store, network, passphrase, account, Some(false));
			assert_eq!(result["receive_index"], json!(account.receive));
			assert_eq!(result["change_index"], json!(account.change));
			results.push(result);
		}
		drop(store);
		if schema == "V0" {
			self.unmark_v0(store_id);
		}
		// A second ldk-node start reads the same indexes back.
		let store = self.open_store(store_id, network, passphrase);
		for (account, result) in accounts.iter().zip(results.iter()) {
			self.check_reload(&store, network, passphrase, result, account);
		}
		drop(store);
		self.finish(store_id, schema, network, passphrase, note, results);
	}

	/// A store as ldk-node wrote it before v0.7.0-rc.20: one native segwit wallet whose keys
	/// have an empty secondary namespace. The pinned tag no longer writes that layout, so the
	/// wallet is written to a scratch store first and each value is then written again, through
	/// the same store code, under the empty namespace. That is the call the older versions made:
	/// `KVStoreSync::write(store, "bdk_wallet", "", key, ChangeSetSerWrapper(value).encode())`.
	fn legacy_scenario(
		&mut self, store_id: &str, schema: &str, note: &str, first_receive: u32,
		first_change: Option<u32>, upgraded_receive: Option<u32>,
	) {
		let network = Network::Regtest;
		let scratch_id = format!("{}_scratch", store_id);
		let first = account(AddressType::NativeSegwit, 0, Some(first_receive), first_change);
		let scratch = self.open_store(&scratch_id, network, "");
		self.run_account(&scratch, network, "", &first, Some(false));

		if schema == "V0" {
			self.mark_v0(store_id);
		}
		let store = self.open_store(store_id, network, "");
		let keys = KVStoreSync::list(&*scratch, "bdk_wallet", "native_segwit").unwrap();
		assert!(keys.contains(&"indexer".to_string()));
		assert!(keys.contains(&"descriptor".to_string()));
		for key in keys {
			let value = KVStoreSync::read(&*scratch, "bdk_wallet", "native_segwit", &key).unwrap();
			KVStoreSync::write(&*store, "bdk_wallet", "", &key, value).unwrap();
		}
		drop(scratch);
		if schema == "V0" {
			self.unmark_v0(store_id);
		}

		// ldk-node at the pinned tag loads that wallet through its fallback read.
		let upgrade = account(AddressType::NativeSegwit, 0, upgraded_receive, None);
		let reopened = if upgraded_receive.is_some() {
			drop(store);
			self.open_store(store_id, network, "")
		} else {
			store
		};
		let result = if upgraded_receive.is_some() {
			let result = self.run_account(&reopened, network, "", &upgrade, Some(true));
			assert_eq!(result["loaded_receive_index"], json!(first_receive));
			result
		} else {
			// Reading only: nothing is written to the namespaced keys.
			let result = self.run_account(&reopened, network, "", &upgrade, Some(true));
			assert_eq!(result["receive_index"], json!(first_receive));
			assert!(KVStoreSync::list(&*reopened, "bdk_wallet", "native_segwit")
				.unwrap()
				.is_empty());
			result
		};
		assert_eq!(result["change_index"], json!(first_change));
		drop(reopened);
		self.finish(store_id, schema, network, "", note, vec![result]);
	}
}

fn account_noop(account: &Account) -> Account {
	Account {
		address_type: account.address_type,
		account_index: account.account_index,
		receive: None,
		change: None,
	}
}

/// Inputs for the indexer decoder, each with what ldk-node's own reader makes of it.
fn decode_cases() -> Vec<Value> {
	let id = |byte: u8| DescriptorId(sha256::Hash::from_byte_array([byte; 32]));
	let mut change_set = BdkIndexerChangeSet::default();
	change_set.last_revealed.insert(id(0x11), 19);
	change_set.last_revealed.insert(id(0xee), 0x0102_0304);
	let base = ChangeSetSerWrapper(&change_set).encode();
	assert_eq!(base.len(), 90);

	let mut inputs: Vec<(String, Vec<u8>)> = vec![("base".to_string(), base.clone())];
	let empty = ChangeSetSerWrapper(&BdkIndexerChangeSet::default()).encode();
	inputs.push(("empty_map".to_string(), empty));
	let mut one = BdkIndexerChangeSet::default();
	one.last_revealed.insert(id(0x22), u32::MAX);
	inputs.push(("one_entry_max_index".to_string(), ChangeSetSerWrapper(&one).encode()));

	for len in 0..base.len() {
		inputs.push((format!("truncated_to_{}", len), base[..len].to_vec()));
	}
	for (position, mask) in (0..base.len()).flat_map(|p| [(p, 0x01u8), (p, 0x80u8)]) {
		let mut bytes = base.clone();
		bytes[position] ^= mask;
		inputs.push((format!("xor_{:02x}_at_{}", mask, position), bytes));
	}
	let with_suffix = |suffix: &[u8]| [&base[..], suffix].concat();
	inputs.push(("trailing_zero_byte".to_string(), with_suffix(&[0x00])));
	inputs.push(("trailing_ff_byte".to_string(), with_suffix(&[0xff])));
	inputs.push(("trailing_odd_record".to_string(), with_suffix(&[0x01, 0x00])));
	inputs.push(("trailing_odd_record_with_value".to_string(), with_suffix(&[0x03, 0x02, 0xaa, 0xbb])));
	inputs.push(("trailing_even_record".to_string(), with_suffix(&[0x02, 0x00])));
	inputs.push(("trailing_record_out_of_order".to_string(), with_suffix(&[0x00, 0x00])));
	inputs.push(("trailing_record_too_long".to_string(), with_suffix(&[0x01, 0x05, 0x00])));
	inputs.push((
		"trailing_record_with_huge_length".to_string(),
		with_suffix(&[0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
	));
	// The entry count claims more entries than the value holds.
	let mut huge_count = vec![base[0], 0x00, 0x09];
	huge_count.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
	inputs.push(("huge_entry_count".to_string(), huge_count));
	// A count written in a longer form than needed.
	let mut padded_count = vec![base[0], 0x00, 0x59, 0xfd, 0x00, 0x02];
	padded_count.extend_from_slice(&base[4..]);
	inputs.push(("non_minimal_entry_count".to_string(), padded_count));
	// The second entry repeats the first one's descriptor id with another index.
	let mut duplicate = base.clone();
	let (first, second) = duplicate.split_at_mut(4 + 43);
	second[..37].copy_from_slice(&first[4..4 + 37]);
	inputs.push(("duplicate_id".to_string(), duplicate));
	// The layout of `base`: version, record type 0, its length (87), the entry count, then two
	// entries of 43 bytes. An entry is its length (42), the id record (type 0, length 34,
	// holding type 0, length 32 and the hash at 9..41) and the index record (type 2, length 4,
	// the index at 43..47).
	let craft = |head: &[u8], parts: &[&[u8]]| [head, &parts.concat()[..]].concat();
	// One byte too many inside a record whose length says so: after the last entry of the map,
	// after the hash of an id, and after an index.
	inputs.push((
		"extra_byte_after_last_entry".to_string(),
		craft(&[base[0], 0x00, 0x58], &[&base[3..], &[0x00]]),
	));
	inputs.push((
		"extra_byte_after_hash".to_string(),
		craft(
			&[base[0], 0x00, 0x58, 0x02, 0x2b, 0x00, 0x23, 0x00, 0x21],
			&[&base[9..41], &[0x00], &base[41..]],
		),
	));
	inputs.push((
		"extra_byte_after_index".to_string(),
		craft(
			&[base[0], 0x00, 0x58, 0x02, 0x2b],
			&[&base[5..41], &[0x02, 0x05], &base[43..47], &[0x00], &base[47..]],
		),
	));
	inputs.push((
		"index_of_three_bytes".to_string(),
		craft(
			&[base[0], 0x00, 0x56, 0x02, 0x29],
			&[&base[5..41], &[0x02, 0x03], &base[43..46], &base[47..]],
		),
	));
	// An entry that lacks its index, and one that lacks its id.
	inputs.push((
		"entry_without_index".to_string(),
		craft(&[base[0], 0x00, 0x51, 0x02, 0x24], &[&base[5..41], &base[47..]]),
	));
	inputs.push((
		"entry_without_id".to_string(),
		craft(&[base[0], 0x00, 0x33, 0x02, 0x06], &[&base[41..]]),
	));
	// An odd record the reader does not know, between the two records of an entry.
	inputs.push((
		"odd_record_inside_entry".to_string(),
		craft(
			&[base[0], 0x00, 0x59, 0x02, 0x2c],
			&[&base[5..41], &[0x01, 0x00], &base[41..]],
		),
	));
	// Well-formed records in an order, or a number, the reader does not allow: the map record
	// twice, and an entry with its index before its id.
	inputs.push(("map_record_twice".to_string(), craft(&base, &[&base[1..]])));
	inputs.push((
		"entry_records_swapped".to_string(),
		craft(&base[..5], &[&base[41..47], &base[5..41], &base[47..]]),
	));
	inputs.push(("version_only".to_string(), vec![base[0]]));
	inputs.push(("no_bytes".to_string(), vec![]));

	inputs
		.into_iter()
		.map(|(name, bytes)| {
			let read: Result<ChangeSetDeserWrapper<BdkIndexerChangeSet>, _> =
				Readable::read(&mut lightning::io::Cursor::new(&bytes));
			let entries = read.as_ref().ok().map(|change_set| {
				change_set
					.0
					.last_revealed
					.iter()
					.map(|(id, index)| json!([hex(&id.0.to_byte_array()), index]))
					.collect::<Vec<_>>()
			});
			json!({
				"name": name,
				"bytes": hex(&bytes),
				"ldk_node_accepts": read.is_ok(),
				"entries": entries,
			})
		})
		.collect()
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|byte| format!("{:02x}", byte)).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generate_vss_onchain_vectors() {
	use AddressType::{Legacy, NativeSegwit, NestedSegwit, Taproot};

	let out = std::env::var("VSS_VECTORS_OUT").expect("set VSS_VECTORS_OUT to the output file");
	let commit = std::env::var("VSS_VECTORS_LDK_NODE_COMMIT").unwrap_or_default();
	let kvs: Kvs = Arc::new(Mutex::new(BTreeMap::new()));
	let url = serve(Arc::clone(&kvs));
	let mut gen =
		Gen { url, kvs, logger: Arc::new(Logger::new_log_facade()), stores: Vec::new() };
	let regtest = Network::Regtest;

	gen.scenario(
		"v1_receive_only",
		"V1",
		regtest,
		"",
		"only receive addresses revealed",
		&[account(NativeSegwit, 0, Some(19), None)],
	);
	gen.scenario(
		"v1_change_only",
		"V1",
		regtest,
		"",
		"only change addresses revealed",
		&[account(NativeSegwit, 0, None, Some(4))],
	);
	gen.scenario(
		"v1_both",
		"V1",
		regtest,
		"",
		"every address type, and accounts above 0, with both keychains",
		&[
			account(Legacy, 0, Some(19), Some(3)),
			account(NestedSegwit, 0, Some(19), Some(4)),
			account(NativeSegwit, 0, Some(19), Some(30)),
			account(Taproot, 0, Some(19), Some(6)),
			account(Legacy, 7, Some(19), Some(1)),
			account(NestedSegwit, 7, Some(19), Some(1)),
			account(NativeSegwit, 7, Some(19), Some(2)),
			account(Taproot, 7, Some(19), None),
			account(NativeSegwit, 1, Some(999), None),
		],
	);
	gen.scenario(
		"v1_mainnet",
		"V1",
		Network::Bitcoin,
		"",
		"mainnet derivation paths (coin type 0)",
		&[
			account(Legacy, 0, Some(19), Some(1)),
			account(NestedSegwit, 0, Some(19), Some(1)),
			account(NativeSegwit, 0, Some(19), Some(1)),
			account(Taproot, 0, Some(19), Some(1)),
			account(NativeSegwit, 7, Some(19), None),
			account(Taproot, 7, Some(19), Some(1)),
		],
	);
	gen.scenario(
		"v1_passphrase",
		"V1",
		regtest,
		"TREZOR",
		"a BIP 39 passphrase",
		&[account(NativeSegwit, 0, Some(19), Some(1)), account(Taproot, 0, Some(19), None)],
	);
	gen.scenario(
		"v1_index_zero",
		"V1",
		regtest,
		"",
		"index 0 revealed is not the same as nothing revealed",
		&[account(NativeSegwit, 0, Some(0), None), account(Taproot, 0, None, Some(0))],
	);
	gen.scenario(
		"v1_nothing_revealed",
		"V1",
		regtest,
		"",
		"wallets that exist and revealed no address",
		&[account(NativeSegwit, 0, None, None), account(Taproot, 0, None, None)],
	);
	gen.scenario(
		"v0_both",
		"V0",
		regtest,
		"",
		"schema V0: clear namespaces, no associated data, no schema version key",
		&[
			account(NativeSegwit, 0, Some(19), Some(5)),
			account(Taproot, 0, Some(19), None),
			account(Legacy, 0, None, Some(2)),
			account(NativeSegwit, 7, Some(19), Some(1)),
		],
	);
	gen.legacy_scenario(
		"v1_legacy_only",
		"V1",
		"keys with an empty secondary namespace only",
		19,
		Some(3),
		None,
	);
	gen.legacy_scenario(
		"v1_legacy_upgraded",
		"V1",
		"empty-namespace keys, then a newer ldk-node revealed more: the stale legacy indexer stays",
		19,
		Some(3),
		Some(42),
	);
	gen.legacy_scenario(
		"v0_legacy_only",
		"V0",
		"schema V0 with empty-namespace keys only, as before v0.7.0-rc.0",
		19,
		None,
		None,
	);
	gen.legacy_scenario(
		"v0_legacy_upgraded",
		"V0",
		"schema V0 with empty-namespace keys, then a newer ldk-node revealed more",
		19,
		Some(2),
		Some(42),
	);

	// A store ldk-node opened and wrote no wallet to: only the schema version key.
	let store = gen.open_store("v1_no_wallet", regtest, "");
	drop(store);
	gen.finish("v1_no_wallet", "V1", regtest, "", "opened by ldk-node, no wallet written", vec![]);

	let stores = std::mem::take(&mut gen.stores);
	let vectors = json!({
		"about": "Written by scripts/ldk_onchain_vectors/generate.sh. Do not edit.",
		"ldk_node_tag": env!("CARGO_PKG_VERSION"),
		"ldk_node_commit": commit,
		"mnemonic": MNEMONIC,
		"stores": stores,
		"decode_cases": decode_cases(),
	});
	std::fs::write(out, serde_json::to_string_pretty(&vectors).unwrap() + "\n").unwrap();
}
