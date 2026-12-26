//! Reads the address indexes ldk-node revealed, straight from the BDK wallet data it keeps in
//! VSS, without building a node. Read only: it gets objects and lists keys, nothing else.
//!
//! Checked against ldk-node v0.7.0-rc.94 (54d4435), the version the Bitkit apps pin:
//! - location: primary namespace `bdk_wallet`, secondary namespace the account's storage
//!   suffix, key `indexer` (`src/io/mod.rs`, `src/io/utils.rs`, `src/config.rs`);
//! - fallback: native segwit account 0 falls back to the empty secondary namespace, where
//!   ldk-node kept its only wallet before v0.7.0-rc.20 (`src/io/utils.rs`);
//! - value: `ChangeSetSerWrapper<BdkIndexerChangeSet>` (`src/wallet/ser.rs`), unchanged since
//!   ldk-node moved to BDK 2.0;
//! - keys and encryption per schema version (`src/io/vss_store.rs`).
//!
//! The stored map is keyed by BDK descriptor id, which is the SHA-256 of the script at index 0
//! of the keychain. This module derives those scripts from the wallet seed to tell the receive
//! entry from the change entry. The seed is given for the call. The ids are hashes of public
//! scripts and are all that the read itself uses; the private keys derived for them are
//! overwritten first, as far as their `Copy` types allow.

use crate::errors::VssError;
use crate::implementation::{convert_error, RandEntropySource};
use crate::types::{LdkOnchainIndexState, LdkOnchainRevealIndex};
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::{CompressedPublicKey, ScriptBuf, XOnlyPublicKey};
use prost::Message;
use std::collections::HashSet;
use vss_client_ng::client::VssClient as ExternalVssClient;
use vss_client_ng::error::VssError as ExternalVssError;
use vss_client_ng::types::{GetObjectRequest, ListKeyVersionsRequest, Storable};
use vss_client_ng::util::key_obfuscator::KeyObfuscator;
use vss_client_ng::util::retry::RetryPolicy;
use vss_client_ng::util::storable_builder::StorableBuilder;
use zeroize::Zeroizing;

const WALLET_NAMESPACE: &str = "bdk_wallet";
const INDEXER_KEY: &str = "indexer";
/// How a stored index is named in errors and reasons.
const INDEX_NAME: &str = "ldk-node's on-chain wallet index";
const SCHEMA_VERSION_KEY: &str = "vss_schema_version";
/// The clear key prefix by which ldk-node recognises a schema V0 store.
const V0_WALLET_PREFIX: &str = "bdk_wallet#";
/// The only account whose data may sit under the empty secondary namespace.
const LEGACY_FALLBACK_SUFFIX: &str = "native_segwit";
const CHANGE_SET_VERSION: u8 = 1;
/// ldk-node's `MAX_ONCHAIN_WALLET_ACCOUNT_INDEX`.
const MAX_ACCOUNT_INDEX: u32 = (1 << 31) - 1;
/// The highest index of a normal (unhardened) BIP 32 child, so of any address.
const MAX_ADDRESS_INDEX: u32 = (1 << 31) - 1;
/// Only pages without keys are followed, and the server sends none that points on. Past this
/// many the listing is given up as an error.
const MAX_LIST_PAGES: usize = 100;

/// The keys of ldk-node's VSS store. Neither can spend. No `Debug`: never print them.
pub(crate) struct LdkStoreKeys {
    pub(crate) data_encryption_key: [u8; 32],
    pub(crate) key_obfuscator: KeyObfuscator,
}

/// How ldk-node lays out and encrypts a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Schema {
    /// Namespaces in clear, no associated data, no schema version key.
    V0,
    /// Namespaces obfuscated, the stored key as associated data.
    V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressType {
    Legacy,
    NestedSegwit,
    NativeSegwit,
    Taproot,
}

impl AddressType {
    fn bip_purpose(self) -> u32 {
        match self {
            AddressType::Legacy => 44,
            AddressType::NestedSegwit => 49,
            AddressType::NativeSegwit => 84,
            AddressType::Taproot => 86,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Account {
    address_type: AddressType,
    account_index: u32,
}

/// Parses a storage suffix exactly as ldk-node writes it: the address type for account 0, and
/// `<type>_<n>` for account `n` from 1.
fn parse_storage_suffix(suffix: &str) -> Option<Account> {
    const TYPES: [(&str, AddressType); 4] = [
        ("legacy", AddressType::Legacy),
        ("nested_segwit", AddressType::NestedSegwit),
        ("native_segwit", AddressType::NativeSegwit),
        ("taproot", AddressType::Taproot),
    ];
    for (name, address_type) in TYPES {
        let Some(rest) = suffix.strip_prefix(name) else {
            continue;
        };
        if rest.is_empty() {
            return Some(Account {
                address_type,
                account_index: 0,
            });
        }
        let digits = rest.strip_prefix('_')?;
        // Only the form `{}` prints: no sign, no leading zero, and never account 0.
        if digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let account_index: u32 = digits.parse().ok()?;
        if account_index > MAX_ACCOUNT_INDEX {
            return None;
        }
        return Some(Account {
            address_type,
            account_index,
        });
    }
    None
}

/// The BDK descriptor ids of an account's two keychains. Hashes of public scripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeychainIds {
    receive: [u8; 32],
    change: [u8; 32],
}

/// An account to read: its storage suffix and its descriptor ids for both coin types, mainnet
/// (`0'`) and every test network (`1'`). The client is not told the network, and an id of one
/// never equals an id of the other.
pub(crate) struct AccountToRead {
    storage_suffix: String,
    ids: [KeychainIds; 2],
}

/// Checks the suffixes and derives each account's descriptor ids from the seed. The master key
/// and each derived key are overwritten before this returns; copies made inside the derivation
/// are not reached.
pub(crate) fn accounts_to_read(
    seed: &[u8; 64],
    storage_suffixes: Vec<String>,
) -> Result<Vec<AccountToRead>, VssError> {
    if storage_suffixes.is_empty() {
        return Err(invalid("no storage suffix given"));
    }
    let mut parsed: Vec<(String, Account)> = Vec::new();
    for suffix in storage_suffixes {
        let account = parse_storage_suffix(&suffix)
            .ok_or_else(|| invalid("not a storage suffix of an ldk-node on-chain account"))?;
        if !parsed.iter().any(|(seen, _)| *seen == suffix) {
            parsed.push((suffix, account));
        }
    }

    let secp = Secp256k1::new();
    let mut master = Xpriv::new_master(bitcoin::Network::Bitcoin, seed)
        .map_err(|_| invalid("the seed gives no master key"))?;
    let accounts: Result<Vec<AccountToRead>, VssError> = parsed
        .into_iter()
        .map(|(storage_suffix, account)| {
            Ok(AccountToRead {
                storage_suffix,
                ids: keychain_ids(&secp, &master, account)?,
            })
        })
        .collect();
    master.private_key.non_secure_erase();
    accounts
}

fn keychain_ids(
    secp: &Secp256k1<All>,
    master: &Xpriv,
    account: Account,
) -> Result<[KeychainIds; 2], VssError> {
    let id = |coin_type: u32, keychain: u32| -> Result<[u8; 32], VssError> {
        let derivation = || -> Option<[ChildNumber; 5]> {
            Some([
                ChildNumber::from_hardened_idx(account.address_type.bip_purpose()).ok()?,
                ChildNumber::from_hardened_idx(coin_type).ok()?,
                ChildNumber::from_hardened_idx(account.account_index).ok()?,
                ChildNumber::from_normal_idx(keychain).ok()?,
                ChildNumber::from_normal_idx(0).ok()?,
            ])
        };
        let mut key = derivation()
            .and_then(|path| master.derive_priv(secp, &path).ok())
            .ok_or_else(|| invalid("could not derive the wallet keys of an on-chain account"))?;
        let script = script_pubkey(secp, account.address_type, &key);
        key.private_key.non_secure_erase();
        Ok(sha256::Hash::hash(script.as_bytes()).to_byte_array())
    };
    let ids = |coin_type: u32| -> Result<KeychainIds, VssError> {
        Ok(KeychainIds {
            receive: id(coin_type, 0)?,
            change: id(coin_type, 1)?,
        })
    };
    Ok([ids(0)?, ids(1)?])
}

/// Whether the seed is the one the store keys were derived from.
pub(crate) fn seed_matches(keys: &LdkStoreKeys, seed: &[u8; 64]) -> Result<bool, VssError> {
    let of_seed = Zeroizing::new(crate::ldk_client::ldk_store_keys(seed)?.data_encryption_key);
    Ok(*of_seed == keys.data_encryption_key)
}

/// The script of the single-key descriptors ldk-node builds: `pkh`, `sh(wpkh)`, `wpkh` and a
/// key-path-only `tr`.
fn script_pubkey(secp: &Secp256k1<All>, address_type: AddressType, key: &Xpriv) -> ScriptBuf {
    let public_key = key.private_key.public_key(secp);
    let compressed = CompressedPublicKey(public_key);
    match address_type {
        AddressType::Legacy => ScriptBuf::new_p2pkh(&compressed.pubkey_hash()),
        AddressType::NestedSegwit => {
            ScriptBuf::new_p2sh(&ScriptBuf::new_p2wpkh(&compressed.wpubkey_hash()).script_hash())
        }
        AddressType::NativeSegwit => ScriptBuf::new_p2wpkh(&compressed.wpubkey_hash()),
        AddressType::Taproot => ScriptBuf::new_p2tr(secp, XOnlyPublicKey::from(public_key), None),
    }
}

fn invalid(reason: &str) -> VssError {
    VssError::InvalidData {
        error_details: reason.to_string(),
    }
}

// --- Decoding ---------------------------------------------------------------------------------
//
// The decoders follow LDK's TLV rules, as ldk-node's own reader does: sizes in their shortest
// form, record types strictly increasing, an unknown even type refused, an unknown odd type
// skipped, and every record read to its exact end. They never index or allocate by a length
// taken from the data: each length is checked against the bytes that are left.

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Malformed(&'static str);

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], Malformed> {
        let len = usize::try_from(len).map_err(|_| Malformed("length exceeds the data"))?;
        if len > self.0.len() {
            return Err(Malformed("length exceeds the data"));
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let bytes = self.take(N as u64)?;
        <[u8; N]>::try_from(bytes).map_err(|_| Malformed("length exceeds the data"))
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    /// Lightning's `BigSize`, refused when not in its shortest form.
    fn big_size(&mut self) -> Result<u64, Malformed> {
        let (value, minimum) = match self.u8()? {
            0xff => (u64::from_be_bytes(self.array()?), 0x1_0000_0000),
            0xfe => (u64::from(u32::from_be_bytes(self.array()?)), 0x1_0000),
            0xfd => (u64::from(u16::from_be_bytes(self.array()?)), 0xfd),
            byte => (u64::from(byte), 0),
        };
        if value < minimum {
            return Err(Malformed("size is not in its shortest form"));
        }
        Ok(value)
    }

    /// Reads a whole TLV stream and hands each record of a type in `known` to `on_record`.
    fn tlv_stream(
        mut self,
        known: &[u64],
        mut on_record: impl FnMut(u64, Bytes<'a>) -> Result<(), Malformed>,
    ) -> Result<(), Malformed> {
        let mut last_type = None;
        while !self.is_empty() {
            let record_type = self.big_size()?;
            if last_type.is_some_and(|last| record_type <= last) {
                return Err(Malformed("record types are not increasing"));
            }
            last_type = Some(record_type);
            let length = self.big_size()?;
            let value = Bytes(self.take(length)?);
            if known.contains(&record_type) {
                on_record(record_type, value)?;
            } else if record_type % 2 == 0 {
                return Err(Malformed("unknown required record"));
            }
        }
        Ok(())
    }

    fn end(&self) -> Result<(), Malformed> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Malformed("unexpected bytes after the value"))
        }
    }
}

/// Decodes ldk-node's stored indexer change set into its `(descriptor id, last revealed index)`
/// entries, in stored order.
pub(crate) fn decode_indexer(bytes: &[u8]) -> Result<Vec<([u8; 32], u32)>, Malformed> {
    let mut bytes = Bytes(bytes);
    if bytes.u8()? != CHANGE_SET_VERSION {
        return Err(Malformed("unknown change set version"));
    }
    let mut entries: Option<Vec<([u8; 32], u32)>> = None;
    bytes.tlv_stream(&[0], |_, mut map| {
        let count = map.big_size()?;
        let mut decoded = Vec::new();
        let mut seen = HashSet::new();
        for _ in 0..count {
            let length = map.big_size()?;
            let entry = decode_entry(Bytes(map.take(length)?))?;
            // ldk-node keeps a map, so its writer cannot repeat an id.
            if !seen.insert(entry.0) {
                return Err(Malformed("descriptor id repeated"));
            }
            decoded.push(entry);
        }
        map.end()?;
        entries = Some(decoded);
        Ok(())
    })?;
    entries.ok_or(Malformed("last revealed map missing"))
}

fn decode_entry(entry: Bytes<'_>) -> Result<([u8; 32], u32), Malformed> {
    let mut descriptor_id = None;
    let mut last_revealed = None;
    entry.tlv_stream(&[0, 2], |record_type, mut value| {
        if record_type == 0 {
            // The id is itself a TLV stream holding the 32-byte hash.
            Bytes(value.0).tlv_stream(&[0], |_, mut hash| {
                descriptor_id = Some(hash.array::<32>()?);
                hash.end()
            })?;
            if descriptor_id.is_none() {
                return Err(Malformed("descriptor id missing"));
            }
            Ok(())
        } else {
            last_revealed = Some(u32::from_be_bytes(value.array()?));
            value.end()
        }
    })?;
    match (descriptor_id, last_revealed) {
        (Some(descriptor_id), Some(last_revealed)) => Ok((descriptor_id, last_revealed)),
        _ => Err(Malformed("entry is missing a field")),
    }
}

/// Decodes the stored schema version: a variant byte, then an empty length-prefixed TLV stream.
fn decode_schema_version(bytes: &[u8]) -> Result<Schema, Malformed> {
    let mut bytes = Bytes(bytes);
    let schema = match bytes.u8()? {
        0 => Schema::V0,
        1 => Schema::V1,
        _ => return Err(Malformed("unknown schema version")),
    };
    let length = bytes.big_size()?;
    Bytes(bytes.take(length)?).tlv_stream(&[], |_, _| Ok(()))?;
    bytes.end()?;
    Ok(schema)
}

/// Sorts the entries into the account's receive and change keychains. An entry of neither is
/// reported apart, so that it is never lost and never taken for one of them.
fn attribute(entries: &[([u8; 32], u32)], ids: &[KeychainIds; 2]) -> LdkOnchainIndexState {
    let (mut receive_index, mut change_index, mut unidentified_index) = (None, None, None);
    for (descriptor_id, index) in entries {
        let slot = if ids.iter().any(|ids| ids.receive == *descriptor_id) {
            &mut receive_index
        } else if ids.iter().any(|ids| ids.change == *descriptor_id) {
            &mut change_index
        } else {
            &mut unidentified_index
        };
        *slot = Some(slot.map_or(*index, |highest: u32| highest.max(*index)));
    }
    LdkOnchainIndexState::Read {
        receive_index,
        change_index,
        unidentified_index,
    }
}

// --- Reading ----------------------------------------------------------------------------------

struct StoreReader<'a, R: RetryPolicy<E = ExternalVssError>> {
    client: &'a ExternalVssClient<R>,
    store_id: &'a str,
    keys: &'a LdkStoreKeys,
}

/// What the server holds under one key.
enum Stored {
    /// The server says the key does not exist.
    Absent,
    /// The decrypted value.
    Value(Vec<u8>),
    /// The server holds a value that is not an encrypted object or does not decrypt. Asking
    /// again gives the same bytes, so this is not a failure of the call.
    Unreadable(String),
}

/// What the store says about its layout.
enum StoreSchema {
    /// ldk-node never wrote to this store.
    Unused,
    Known(Schema),
    /// The version key holds something that cannot be read, or a version this reader does not
    /// know. No value of the store can then be located or decrypted.
    Unreadable(String),
}

impl<R: RetryPolicy<E = ExternalVssError>> StoreReader<'_, R> {
    fn storage_key(&self, schema: Schema, secondary_namespace: &str, key: &str) -> String {
        let obfuscated_key = self.keys.key_obfuscator.obfuscate(key);
        match schema {
            Schema::V1 => {
                let prefix = format!("{}#{}", WALLET_NAMESPACE, secondary_namespace);
                let obfuscated_prefix = self.keys.key_obfuscator.obfuscate(&prefix);
                format!("{}#{}", obfuscated_prefix, obfuscated_key)
            }
            Schema::V0 => format!(
                "{}#{}#{}",
                WALLET_NAMESPACE, secondary_namespace, obfuscated_key
            ),
        }
    }

    /// `Absent` only when the server says the key does not exist, and `Unreadable` only for
    /// bytes the server stores. Every failure of the request itself, a reply without a value
    /// included, is an `Err`: another try may succeed. `what` names the value.
    async fn read(
        &self,
        storage_key: String,
        associated_data: &[u8],
        what: &str,
    ) -> Result<Stored, VssError> {
        let request = GetObjectRequest {
            store_id: self.store_id.to_string(),
            key: storage_key,
        };
        let response = match self.client.get_object(&request).await {
            Ok(response) => response,
            Err(ExternalVssError::NoSuchKeyError(_)) => return Ok(Stored::Absent),
            Err(e) => return Err(convert_error(e, "ldk_onchain_reveal_indexes")),
        };
        let stored = response
            .value
            .ok_or_else(|| invalid(&format!("the server sent no value for {}", what)))?;
        // The VSS server selects the row by the key and sends the row's key back. A reply for
        // another key is not this account's value, whatever it decrypts to, and it is the
        // reply that is wrong, not what is stored.
        if stored.key != request.key {
            return Err(invalid(&format!(
                "the server answered with another key for {}",
                what
            )));
        }
        let Ok(storable) = Storable::decode(&stored.value[..]) else {
            return Ok(Stored::Unreadable(format!(
                "{} is not a stored object",
                what
            )));
        };
        Ok(
            match StorableBuilder::new(RandEntropySource).deconstruct(
                storable,
                &self.keys.data_encryption_key,
                associated_data,
            ) {
                Ok((value, _)) => Stored::Value(value),
                Err(_) => Stored::Unreadable(format!("could not decrypt {}", what)),
            },
        )
    }

    /// Finds the schema as ldk-node does at start, except that it writes nothing.
    async fn schema(&self) -> Result<StoreSchema, VssError> {
        let obfuscator = &self.keys.key_obfuscator;
        let storage_key = format!(
            "{}#{}",
            obfuscator.obfuscate("#"),
            obfuscator.obfuscate(SCHEMA_VERSION_KEY)
        );
        let associated_data = storage_key.clone();
        let what = "ldk-node's schema version";
        match self
            .read(storage_key, associated_data.as_bytes(), what)
            .await?
        {
            Stored::Absent => {}
            Stored::Unreadable(reason) => return Ok(StoreSchema::Unreadable(reason)),
            Stored::Value(value) => {
                return Ok(match decode_schema_version(&value) {
                    Ok(schema) => StoreSchema::Known(schema),
                    Err(e) => StoreSchema::Unreadable(format!("could not read {}: {}", what, e.0)),
                })
            }
        }

        // No version key: a store older than the key, which holds wallet keys under the clear
        // prefix, or a store ldk-node never used. ldk-node decides on the first page alone.
        // Here "never used" has a cost, so it takes a listing that is proven complete: a first
        // page as the server builds it, and every page followed to the last. The VSS server
        // (Rust `postgres_store.rs`, Java `PostgresBackendImpl.java`) sets `global_version` on
        // every first page, 0 for a store without one, and sets `next_page_token` on every
        // page, empty on the page that has no keys. A reply without them, such as an empty
        // body, is not an answer about the store.
        let mut page_token: Option<String> = None;
        for page in 0..MAX_LIST_PAGES {
            let request = ListKeyVersionsRequest {
                store_id: self.store_id.to_string(),
                key_prefix: Some(V0_WALLET_PREFIX.to_string()),
                page_token: page_token.clone(),
                page_size: None,
            };
            let response = self
                .client
                .list_key_versions(&request)
                .await
                .map_err(|e| convert_error(e, "ldk_onchain_reveal_indexes"))?;
            if page == 0 && response.global_version.is_none() {
                return Err(invalid(
                    "the server's key listing is not a first page: no store version",
                ));
            }
            if !response.key_versions.is_empty() {
                return Ok(StoreSchema::Known(Schema::V0));
            }
            match response.next_page_token {
                Some(token) if token.is_empty() => return Ok(StoreSchema::Unused),
                Some(token) if page_token.as_ref() != Some(&token) => page_token = Some(token),
                Some(_) => return Err(invalid("the server's key listing repeats a page")),
                None => return Err(invalid("the server's key listing has no end mark")),
            }
        }
        Err(invalid("the server's key listing does not end"))
    }

    async fn indexer(&self, schema: Schema, secondary_namespace: &str) -> Result<Stored, VssError> {
        let storage_key = self.storage_key(schema, secondary_namespace, INDEXER_KEY);
        let associated_data = match schema {
            Schema::V1 => storage_key.clone().into_bytes(),
            Schema::V0 => Vec::new(),
        };
        self.read(storage_key, &associated_data, INDEX_NAME).await
    }

    /// One account's state. An `Err` is a failure of a request, never of the stored value.
    async fn account(
        &self,
        schema: Schema,
        account: &AccountToRead,
    ) -> Result<LdkOnchainIndexState, VssError> {
        let suffix = account.storage_suffix.as_str();
        let mut stored = self.indexer(schema, suffix).await?;
        // Only a key the server says is missing falls back. A value that is there and cannot
        // be read is the account's value, and the older one must not stand in for it.
        if matches!(stored, Stored::Absent) && suffix == LEGACY_FALLBACK_SUFFIX {
            stored = self.indexer(schema, "").await?;
        }
        let unreadable = |reason: String| LdkOnchainIndexState::Unreadable { reason };
        Ok(match stored {
            Stored::Absent => LdkOnchainIndexState::Absent,
            Stored::Unreadable(reason) => unreadable(reason),
            Stored::Value(value) => match decode_indexer(&value) {
                Err(e) => unreadable(format!("could not read {}: {}", INDEX_NAME, e.0)),
                // ldk-node's reader takes any u32, but no address has an index above this.
                Ok(entries) if entries.iter().any(|(_, index)| *index > MAX_ADDRESS_INDEX) => {
                    unreadable(format!("could not read {}: index out of range", INDEX_NAME))
                }
                Ok(entries) => attribute(&entries, &account.ids),
            },
        })
    }
}

/// See `vss_ldk_onchain_reveal_indexes`. One record per account, in the order given.
pub(crate) async fn read_reveal_indexes<R: RetryPolicy<E = ExternalVssError>>(
    client: &ExternalVssClient<R>,
    store_id: &str,
    keys: &LdkStoreKeys,
    accounts: Vec<AccountToRead>,
) -> Result<Vec<LdkOnchainRevealIndex>, VssError> {
    let reader = StoreReader {
        client,
        store_id,
        keys,
    };
    let schema = reader.schema().await?;
    let mut results = Vec::with_capacity(accounts.len());
    for account in accounts {
        let state = match &schema {
            StoreSchema::Unused => LdkOnchainIndexState::Absent,
            StoreSchema::Unreadable(reason) => LdkOnchainIndexState::Unreadable {
                reason: reason.clone(),
            },
            StoreSchema::Known(schema) => reader.account(*schema, &account).await?,
        };
        results.push(LdkOnchainRevealIndex {
            storage_suffix: account.storage_suffix,
            state,
        });
    }
    Ok(results)
}

#[cfg(test)]
mod tests;
