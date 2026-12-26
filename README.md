# VSS Rust Client FFI

Cross-platform FFI bindings for the [VSS (Versioned Storage Service) Rust Client](https://github.com/lightningdevkit/vss-server), providing a simple interface for mobile applications to interact with VSS servers.

## Installation

### Prerequisites

- Rust 1.75+
- `uniffi-bindgen` for generating bindings

### Building

```bash
# Basic build
cargo build --release

# Generate iOS and Android bindings
./build.sh all

# Generate Swift bindings for iOS
./build_ios.sh

# Generate Kotlin bindings for Android  
./build_android.sh
```

## Usage Examples

### Merging Bitkit backups

Save merged changes before `merge` returns success, including settlements
and renames for IDs the phone already knows. Return `Failed` if saving
fails. The client remembers a successful merge even if the subsequent
write fails. A retry or a later upload with a known digest can call
`build` without `merge`, including after a restart.

For `WALLET`, a settled transfer replaces a pending row with the same `id`,
including its settlement details. Combine `presentedProposalIds` and
`notifiedRequestIds` across copies. A local empty `unannouncedOfferIds`
list still clears dismissed offers.

Handle `groups`, `journal`, `autoPaidRequestIds` and `autoPaidSatsByAllowance`
independently for each allowance identity. Keep imported history in a
separate backup copy scoped to that wallet. Never process another phone's
journal as local payments.

1. Pass the phone's own collections to `vss_merge_json(category, local, stored)`.
   A nonempty local collection wins. Keep missing local history empty here
   so a saved copy cannot override a newer collection from storage.
2. When the phone lacks a collection, refresh its backup copy from a nonempty
   merged result. If the result is empty or missing, retain the last saved
   value. Older writers can upload empty lists or maps.
3. In every `build`, use each nonempty local collection and fill each gap
   from the saved copy. Adding a local group must still preserve an imported
   journal, request IDs and totals.

Test consecutive uploads with the saved digest and a same-process retry
after a rejected first write. Both must preserve settlements and history.
Then test a newer upload from the other phone, an empty legacy upload and
the first local group. Check each collection separately.

The existing payment recovery rule remains in place. If the local active
on-chain attempt is missing or null, the merge can recover a stored attempt
with its matching proof. Absence alone cannot establish that a payment ended.
Clients need an explicit resolution signal to retire an attempt safely and
must distinguish restoring a lost wallet from importing another phone's live
send state. See [#57](https://github.com/synonymdev/vss-rust-client-ffi/issues/57).

For `METADATA`, keep `hwWalletNames` as a map of wallet IDs to strings.
Store each rename as a name and Unix time in milliseconds together in
`hwWalletRenames`. An older writer can forward the record while changing the
legacy name. The next merge uses the name in the record.

```json
{
  "hwWalletNames": {"w1": "Cold wallet"},
  "hwWalletRenames": {"w1": {"name": "Cold wallet", "updatedAt": 1797500000000}}
}
```

An edit requires a string name, an unsigned integer time and a string entry
for that wallet in the same copy's legacy map. The latest valid edit wins per
wallet and updates both maps. Equal times favor the local edit. Without valid
edits the local name wins when present.

Both apps must save and apply the merged records. On a rename, advance the
wallet's last known time even if the clock moved backwards. Use the greater
of the current time and the previous time plus one millisecond, checking for
overflow. Never advance the time for unrelated writes. This cannot order
unseen concurrent edits reliably across skewed clocks. Older clients that
drop unknown fields can still lose rename history.

### Conditional backup transactions

`vss_put_conditional` (Swift `vssPutConditional`, Kotlin `vssPutConditional`)
accepts `ConditionalKeyValue` records with a key, plaintext value and expected
server version. Zero creates a key that must not exist; a positive version from
`vss_get` updates an existing key. Every key must match or the server rejects the
whole transaction. The acknowledged result contains each key's resulting version
(expected version plus one). Values use the existing seed-derived encryption and
key-bound authentication.

Save the complete candidate values and expected versions durably before sending.
This operation makes one mutation attempt, with transport retries and redirects
disabled. `Conflict` means a version did not match, while `OutcomeUnknown` means
the transaction may have committed. Cancellation also leaves an uncertain outcome.
After uncertainty, read and compare the retained candidate under the original
wallet identity before deciding whether to retry. Never replace the candidate
with newly captured data or fall back to an unconditional write. A client replacement
does not transfer an in-flight transaction to the replacement client's store.

Use this API only for keys whose writers consistently use conditional versions
and do not delete/recreate those keys. Legacy unconditional writes reset key
versions to one, so conditional writes alone cannot safely migrate a legacy wallet
or exclude old clients. Migration policy, immutable component references, causal
snapshot consistency and restore gates are application/server responsibilities.
This API does not enable a new Bitkit backup format.

### Exact encrypted-object read observations (Rust source API)

`vss_get_with_receipt(key, max_response_bytes)` returns the decrypted app object,
logical and opaque storage keys, configured store ID, actual outer server version,
and a lowercase SHA-256 digest of the exact encrypted `KeyValue.value` bytes. The
hash is computed before protobuf decoding, including any unknown envelope fields.
Legacy unconditional envelopes with embedded version `-1` remain readable; other
embedded versions must match the positive outer version. Key derivation and
key-bound authentication are unchanged.

The storage request is made once without redirects. Only an explicit typed HTTP
404 missing-key response returns `None`; an empty success, malformed response,
authentication failure, wrong key/version, or exceeded limit is an error. The
caller chooses a complete protobuf response limit between 1 byte and 64 MiB. The
ten-second deadline includes credential acquisition and response reading; the
byte limit applies to the storage response, not the existing credential provider's
separate requests. Authentic encrypted empty plaintext remains a valid object.

This is a local observation, not a signed server receipt or proof of freshness,
principal identity, migration authority, or multi-object coherence. Keep the
original wallet and endpoint context, reject stale-owner completions, and never
log the receipt or its plaintext. Replacing or shutting down the global client
does not retarget or necessarily cancel an in-flight read. No backup format,
reader/writer fence, or app activation is enabled by this API.

`vss_get_with_receipt` stays a Rust source API, not exported through UniFFI.
The apps read through the exported `BackupReadSession` below.

### Retained backup read session (exported)

`BackupReadSession` constructs the app and dedicated LDK clients from one full
wallet seed and one endpoint/store/auth configuration. It preserves the truncated
app derivation and full-seed LDK derivation. It never combines separately replaced
global clients. `read(BackupReadTarget, byte_limit)` produces an opaque observation;
`receipt(&observation)` checks its original session and revocation state. Even a
second session with identical wallet arguments cannot adopt that observation.
Typed absence retains the original logical target and owner as well.

`revoke()` permanently closes local read admission and wakes pending reads. A
cancelled/dropped read schedules no retry. Revocation cannot retract an already
admitted network request, previously borrowed data or copied plaintext. A receipt
check is valid only at that instant; it grants no later mutation authority. The
storage response is capped, while the inherited credential provider's separate
responses are not. The ten-second deadline covers both credential acquisition and
storage. No lock is held across a network await.

LDK receipts use the dedicated client's existing V1 namespace/AAD and full-seed
encryption. A V1 missing-key result says nothing about older V0 objects. This client
does not control a separately running ldk-node. Equal store IDs do not establish
physical principal identity, and sequential reads do not prove a coherent archive.
App lifecycle drains, authoritative principal mapping, old-reader/writer exclusion
and conditional migration remain separate prerequisites.

The session is exported through UniFFI as the `BackupReadSession` object: the async
`connect` constructor (`BackupReadSession.connect(...)` in Swift and Kotlin) taking
the base URL, store ID, LNURL-auth URL, the 64-byte BIP39 seed and an optional
`keyDomain` to sign LNURL-auth for,
`revoke()` and async `read(target, maxResponseBytes)`. Observations stay opaque
`BackupReadObservation` objects, so the revocation check keeps running in Rust.
On an observation, `details()` returns what was read (`BackupReadDetails`, with no
plaintext, though its store ID and keys identify the wallet, so do not log it either) and `value()` returns the plaintext;
both return nothing for an explicit missing key and fail once its session is
revoked or released, so keep the session until you are done with its observations.
A pending read keeps a released session alive, so call `revoke()` before `close()`
when its observations must stop answering at once. No migration or writer is activated by creating or reading a session.
Do not log observations or plaintext.

- `connect`, `read` and the migration reads below (`readMigrationState`,
  `reconcileMigration`) block their calling thread until they finish, a read for
  up to ten seconds (`reconcileMigration` makes two, so up to twenty), longer
  while other library calls run first. On Kotlin, call
  them from `Dispatchers.IO`, never the main thread.
- `revoke()` ends pending reads only when called from a thread those reads are
  not blocking.
- Never pass a closed object (an observation or a prepared migration) to a session
  call: like any UniFFI object argument, it is not checked for having been closed.
  Lookups on an object itself (`details()`, `value()`, `state()`) are checked.
- Like the library's other calls, cancelling the Swift task or Kotlin coroutine
  does not stop a call, and a cancelled Kotlin `connect`, `read`,
  `readMigrationState` or `reconcileMigration` can keep its native result in memory. Call `revoke()` to end a session's pending reads.

### Original-wallet migration status (exported)

`BackupReadSession::read_migration_state` observes the candidate VSS status contract
through the original app or LDK credential provider. Each result retains its session
and domain, including the server-reported physical principal/store. Different
principals may share the same textual store ID. A renewed proof can return a changed
mapping; old observations remain unchanged and never authorize a later mutation.

An explicit legacy tuple is distinct from committed `bitkit-migration-v1` metadata.
Unsupported routes, authorization failures, incomplete or conflicting fields,
unknown protocols/epochs and over-limit responses remain errors. The storage POST
has no automatic retry or redirect, a 64 KiB body limit, and a ten-second deadline
covering credentials and body. The inherited credential provider keeps its own
challenge/callback redirect and body policies. Dropping a read does not replay it;
session revocation rejects pending and later results.

The session exports it as async `readMigrationState(domain)`, returning an opaque
`MigrationObservation`, whose `state()` returns its principal, store
and policy as a `MigrationStateInfo` record, digests in lowercase hex. No app
activation comes with the export. A single response cannot
prove all-tuples coherence, deployed principal mapping or old reader/writer
exclusion. Before any mutation an enforcing server must atomically recheck fresh
authorization against the observed original principal/store. Do not serialize
observations, log identities/proofs or treat status as permission to migrate.

### Immutable migration proposal (exported)

`BackupReadSession::prepare_migration` consumes references to the original session's
app and LDK status observations, original logical `WALLET` observation and present
app component observations. Components must already be safe to make immutable;
ordinary mutable app keys, including same-key USDT retries that re-encrypt, cannot
be substituted for immutable snapshots. This semantic remains the app's duty.
LDK operational objects are rejected as components, while LDK policy still
participates in the proposal. It preserves the legacy archive's encrypted key/AAD and
exact raw envelope digest; explicit absence is a separate condition. It encrypts
the supplied initial head once with the original app key, without uploading or
replacing any object. The app remains responsible for the head schema and complete,
coherent capture. An opaque wallet value alone cannot prove that completeness.

Every domain must have a positive legacy status. Equal store IDs do not combine
identities: only an exact match of both reported principal and store coalesces app
and LDK into one physical tuple, retaining both domain labels. Duplicate/conflicting
component keys, destructive head/archive collisions, noncanonical UUIDs and inputs
outside the candidate server's activation limits are rejected. The 10 MiB cap on the
encrypted head is proposed; vss-server has no such limit yet. The digest uses a
proposed encoding, documented in `canonical.rs`: UTF-8 tuple/key ordering and
length-prefixed fields, covering the encrypted head and all archive/component
conditions. vss-server stores the digest as opaque bytes and does not compute it yet.
It contains no renewable proof. App objects, the WALLET archive included, must be
read after the app status read used, so a status read that shows a new principal
needs fresh object reads.

Access the frozen result through `prepared_migration`. Another session cannot adopt
it, even with the same seed. Revocation or starting either domain's next status read
invalidates access and preparation from earlier status observations. Failed,
pending and abandoned status reads also invalidate earlier preparation; historical
status remains readable. Repeated access retains the same ciphertext/digest. Calling
preparation again requires a fresh UUID and creates different encrypted content,
not a retry of the old plan. This preparation API has no durable UUID registry;
future dispatch must preserve one exact attempt across uncertain outcomes.

This content is neither persisted authority nor an execution API. Separate status
and object reads cannot prove a coherent physical snapshot or stable authorization
mapping between requests. A future enforcing server must atomically compare fresh
proofs against every original physical tuple and exact envelope condition before
mutation. Lifecycle drains, RN and running-node capabilities, old reader/writer
exclusion, durable uncertain-outcome reconciliation and app restoration remain
unfinished requirements. The session exports `prepareMigration(input, initialHeadValue)`, whose
`MigrationPreparationInput` record holds the observations as object references (the
head's plaintext is its own argument, so printing the record exposes no backup) and
returns an opaque `PreparedMigration`, and `preparedMigration(prepared)`, which returns
the frozen content as a `PreparedMigrationInfo` record. No activation request comes
with the export. Never log plaintext, proofs or private identities.

Coalescing does not verify that both credential providers still map to the shared
tuple. The preserved server candidate accepts one proof per unique target; that
alone cannot recheck a second provider which has since remapped elsewhere. Retained
domain labels are necessary, but enforcing that condition remains unresolved before
any future activation.

### Retained migration outcome observations (exported)

`BackupReadSession::reconcile_migration` compares an opaque retained proposal with
fresh status reads through both original app and LDK clients, including when their
original physical tuple was shared. It checks each original principal/store and the
exact UUID, all-tuples digest, archive presence/hash, initial encrypted-head hash and
complete component set. Component wire order is irrelevant. It compares the immutable
initial receipt, never a later mutable head or a substitute wallet export.

Only two matching committed receipts return `ObservedCommitted`; two expected legacy
receipts return `ObservedUncommitted`. Neither is an atomic snapshot or write/replay
permit. Read failures, malformed/unsupported responses, remapped providers, mismatched
receipts, mixed outcomes, superseding reads and owner revocation remain errors.
Each read obtains a new token with its captured original signer, even when the ordinary
provider holds a valid cached token. Fresh authentication failure cannot fall back to
that token. A callback that is not a success yields no token, even when its body
carries one, with or without a key domain; without one, these reads sign as
vss-client-ng's provider does. The
ten-second deadline includes authentication; the VSS storage POST has
no automatic retry or redirect. The inherited LNURL GETs retain their own redirect
policy and uncapped response parsing within that deadline. Cancellation
abandons pending reads; revocation discards their results. Another session, even with
the same seed, cannot adopt the handle. Starting reconciliation invalidates preparation
access and does not restore it. The retained immutable content is used only for comparison.

The session exports it as async `reconcileMigration(prepared)`. Its errors stay typed in
Swift and Kotlin, and each says whether calling again can help: `MixedOutcome` and
`SupersededObservation` can clear on another call, and so can `Read` (with the domain
and the `BackupReadError` cause). Its cause cannot always tell a passing failure from a
lasting one, so call again later with a back-off: each call is read-only. Treat the outcome as still
uncertain, never as failed. It has no durable restart adoption.
Sequential provider reads do not repair the coalesced-provider atomic enforcement gap
above. Server deployment, app lifecycle admission, legacy-reader exclusion and complete
coherent capture/restore remain separate prerequisites; no migration is dispatched.

### Swift (iOS)

```swift
import VssRustClientFfi

let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
let passphrase: String? = nil
let storeId = try vssDeriveStoreId(
    prefix: "bitkit_v1_regtest",
    mnemonic: mnemonic,
    passphrase: passphrase
)

try await vssNewClientWithLnurlAuth(
    baseUrl: "https://vss.example.com",
    storeId: storeId,
    mnemonic: mnemonic,
    passphrase: passphrase,
    lnurlAuthServerUrl: "https://auth.example.com/lnurl"
)

// Store data
let item = try await vssStore(
    key: "user-settings",
    value: "{'theme': 'dark'}".data(using: .utf8)!
)
print("Stored at version: \(item.version)")

// Retrieve data
if let item = try await vssGet(key: "user-settings") {
    let data = String(data: item.value, encoding: .utf8)
    print("Retrieved: \(data)")
}

// List all items with prefix
let items = try await vssList(prefix: "user/")
for item in items {
    print("Key: \(item.key), Version: \(item.version)")
}

// Delete data
let wasDeleted = try await vssDelete(key: "user-settings")
print("Deleted: \(wasDeleted)")

// Clean shutdown (optional)
vssShutdownClient()
```

#### Dedicated LDK Client (Swift)

For fully isolated LDK operations with independent key derivation (full 64-byte BIP39 seed):

```swift
// Initialize the dedicated LDK client (separate from the app client)
try await vssNewLdkClientWithLnurlAuth(
    baseUrl: "https://vss.example.com",
    storeId: storeId,
    mnemonic: mnemonic,
    passphrase: passphrase,
    lnurlAuthServerUrl: "https://auth.example.com/lnurl"
)

// Read an ldk-node key
if let item = try await vssLdkGet(key: "network_graph", namespace: .default) {
    print("Graph size: \(item.value.count) bytes")
}

// Store a key
let item = try await vssLdkStore(
    key: "network_graph",
    value: graphData,
    namespace: .default
)

// Delete a key
let wasDeleted = try await vssLdkDelete(key: "network_graph", namespace: .default)

// List keys in a namespace
let keys = try await vssLdkListKeys(namespace: .monitors)

// List all keys across all namespaces
let allKeys = try await vssLdkListAllKeys()

// The address indexes ldk-node revealed, per on-chain account (read only, no node needed).
// One record per account asked for; a failed request throws.
let revealed = try await vssLdkOnchainRevealIndexes(
    storageSuffixes: ["legacy", "nested_segwit", "native_segwit", "taproot", "native_segwit_1"],
    mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    passphrase: nil
)
for account in revealed {
    switch account.state {
    case let .read(receiveIndex, changeIndex, _):
        print(account.storageSuffix, receiveIndex as Any, changeIndex as Any)
    case .absent:
        print(account.storageSuffix, "no address revealed")
    case let .unreadable(reason):
        // Will not get better: do not wait for it. How far ldk-node went is unknown.
        print(account.storageSuffix, "cannot be read:", reason)
    }
}

// Clean shutdown
vssShutdownLdkClient()
```

### Kotlin (Android)

```kotlin
import uniffi.vss_rust_client_ffi.*

val mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
val passphrase: String? = null
val storeId = vssDeriveStoreId(
    prefix = "bitkit_v1_regtest",
    mnemonic = mnemonic,
    passphrase = passphrase
)

vssNewClientWithLnurlAuth(
    baseUrl = "https://vss.example.com",
    storeId = storeId,
    mnemonic = mnemonic,
    passphrase = passphrase,
    lnurlAuthServerUrl = "https://auth.example.com/lnurl"
)

// Store data
val item = vssStore(
    key = "user-settings", 
    value = "{'theme': 'dark'}".toByteArray()
)
println("Stored at version: ${item.version}")

// Retrieve data
val retrievedItem = vssGet("user-settings")
retrievedItem?.let {
    println("Retrieved: ${String(it.value)}")
}

// List all items
val items = vssList(prefix = null)
items.forEach { item ->
    println("Key: ${item.key}, Version: ${item.version}")
}

// Clean shutdown (optional)
vssShutdownClient()
```

#### Dedicated LDK Client (Kotlin)

```kotlin
// Initialize the dedicated LDK client (separate from the app client)
vssNewLdkClientWithLnurlAuth(
    baseUrl = "https://vss.example.com",
    storeId = storeId,
    mnemonic = mnemonic,
    passphrase = passphrase,
    lnurlAuthServerUrl = "https://auth.example.com/lnurl"
)

// Read an ldk-node key
val item = vssLdkGet(key = "network_graph", namespace = LdkNamespace.Default)
item?.let { println("Graph size: ${it.value.size} bytes") }

// Store a key
val stored = vssLdkStore(
    key = "network_graph",
    value = graphData,
    namespace = LdkNamespace.Default
)

// Delete a key
val wasDeleted = vssLdkDelete(key = "network_graph", namespace = LdkNamespace.Default)

// List keys in a namespace
val keys = vssLdkListKeys(namespace = LdkNamespace.Monitors)

// List all keys across all namespaces
val allKeys = vssLdkListAllKeys()

// The address indexes ldk-node revealed, per on-chain account (read only, no node needed).
// One record per account asked for; a failed request throws.
val revealed = vssLdkOnchainRevealIndexes(
    storageSuffixes = listOf("legacy", "nested_segwit", "native_segwit", "taproot", "native_segwit_1"),
    mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    passphrase = null
)
revealed.forEach {
    when (val state = it.state) {
        is LdkOnchainIndexState.Read -> println("${it.storageSuffix} ${state.receiveIndex} ${state.changeIndex}")
        is LdkOnchainIndexState.Absent -> println("${it.storageSuffix} no address revealed")
        // Will not get better: do not wait for it. How far ldk-node went is unknown.
        is LdkOnchainIndexState.Unreadable -> println("${it.storageSuffix} cannot be read: ${state.reason}")
    }
}

// Clean shutdown
vssShutdownLdkClient()
```

## API Reference

### Client Management

#### `vssNewClient(baseUrl: String, storeId: String) -> Void`
This constructor is rejected and always returns `AuthError`. Unauthenticated VSS does not
have a seed-derived encryption key. Use `vssNewClientWithLnurlAuth` instead.

- `baseUrl`: VSS server URL (e.g., "https://vss.example.com")
- `storeId`: Unique identifier for your storage namespace  

#### `vssNewClientWithLnurlAuth(baseUrl: String, storeId: String, mnemonic: String, passphrase: String?, lnurlAuthServerUrl: String, keyDomain: String? = null) -> Void`
Initialize the global VSS client connection with LNURL-auth authentication. Provides automatic JWT token management and data encryption.

- `baseUrl`: VSS server URL (e.g., "https://vss.example.com")
- `storeId`: Unique identifier for your storage namespace
- `mnemonic`: BIP39 mnemonic phrase (12 or 24 words)
- `passphrase`: Optional BIP39 passphrase (pass `null` if none)
- `lnurlAuthServerUrl`: LNURL-auth server URL for authentication
- `keyDomain`: Optional domain to derive the LNURL-auth linking key for, in place of the returned LNURL's domain; the signed callback then goes to the server URL's host, which must be the key domain or one of its subdomains

#### `vssShutdownClient() -> Void`
Shutdown the VSS client and clean up resources. Optional but recommended for clean application shutdown.

### Utility Functions

#### `vssDeriveStoreId(prefix: String, mnemonic: String, passphrase: String?) -> String`
Derives a deterministic VSS store ID from a mnemonic and optional passphrase using BIP32 key derivation.

- `prefix`: A prefix to include in the store ID (e.g., "bitkit_v1_regtest")
- `mnemonic`: BIP39 mnemonic phrase (12 or 24 words)  
- `passphrase`: Optional BIP39 passphrase

### Data Operations

#### `vssStore(key: String, value: Data) -> VssItem`
Store a key-value pair. The server automatically manages versioning, incrementing the version number with each update.

#### `vssGet(key: String) -> VssItem?`
Retrieve an item by key. Returns `null` if not found.

#### `vssList(prefix: String?) -> [VssItem]`
List all items, optionally filtered by key prefix. Includes full data.

#### `vssListKeys(prefix: String?) -> [KeyVersion]`
List keys and versions only (more efficient than `vssList`).

#### `vssPutWithKeyPrefix(items: [KeyValue]) -> [VssItem]`
Store multiple items in a single atomic transaction. The server manages versioning for all items.

#### `vssDelete(key: String) -> Bool`
Delete an item. Returns `true` if item existed and was deleted.

### Dedicated LDK Client

A fully separate client (`LdkVssClient`) with its own key derivation using the full 64-byte BIP39 seed, independent from the app backup client. Use this when LDK operations must be completely isolated from app backup operations.

#### `vssNewLdkClientWithLnurlAuth(baseUrl: String, storeId: String, mnemonic: String, passphrase: String?, lnurlAuthServerUrl: String, keyDomain: String? = null) -> Void`
Initialize the dedicated LDK client with LNURL-auth authentication. This client is fully separate from the app client initialized with `vssNewClientWithLnurlAuth`.

#### `vssShutdownLdkClient() -> Void`
Shutdown the dedicated LDK client and clean up resources.

#### `vssLdkStore(key: String, value: Data, namespace: LdkNamespace) -> VssItem`
Store a key-value pair using the dedicated LDK client.

#### `vssLdkGet(key: String, namespace: LdkNamespace) -> VssItem?`
Retrieve an item by key using the dedicated LDK client. Returns `null` if not found.

#### `vssLdkDelete(key: String, namespace: LdkNamespace) -> Bool`
Delete an item using the dedicated LDK client. Returns `true` if item existed and was deleted.

#### `vssLdkListKeys(namespace: LdkNamespace) -> [KeyVersion]`
List keys in a namespace using the dedicated LDK client.

#### `vssLdkListAllKeys() -> [KeyVersion]`
List all keys across all singleton LDK namespaces using the dedicated LDK client.

#### `vssLdkOnchainRevealIndexes(storageSuffixes: [String], mnemonic: String, passphrase: String? = null) -> [LdkOnchainRevealIndex]`
Read the highest address indexes ldk-node revealed for the given on-chain accounts, from the BDK wallet data ldk-node keeps in VSS. No node has to run. The call only gets objects and lists keys: it writes and deletes nothing, and it does not create ldk-node's schema version key.

- `storageSuffixes` names the accounts the way ldk-node names their storage: `legacy`, `nested_segwit`, `native_segwit` or `taproot` for account 0, and `<type>_<n>` (for example `native_segwit_1`) for account `n` from 1. An unknown suffix or an empty list is an error.
- **Always include `native_segwit` in `storageSuffixes`.** Before v0.7.0-rc.20 ldk-node kept its only wallet, a native segwit one, under a key with an empty namespace, and that older data is read only when `native_segwit` is asked for. Leave it out and a wallet created by such a version gets a falsely empty answer.
- `mnemonic` and `passphrase` must be the ones the LDK client was created with; another mnemonic is an error. They are used to tell the receive keychain from the change keychain. The call's copies of them, of the seed and of the wallet keys derived from it are overwritten before the first request is sent, as far as the types allow (best effort: the libraries make copies that are not reached). The call adds no key to the client, which still holds what it has held since it was created: the store's data encryption key and key obfuscator, and the LNURL-auth key.
- The result holds one record for every account asked for, in the order asked (a repeated suffix once). Its `state` says what the store holds for the account:
  - `read`: the stored indexes.
  - `absent`: the server holds no value for the account, so ldk-node revealed no address for it. Every account is `absent` when ldk-node never wrote to the store.
  - `unreadable`: the server holds a value for the account that cannot be decrypted or decoded, has an unknown serialization version, or holds an index above 2^31-1. Asking again gives the same, so do not wait for it; how far ldk-node went for the account is not known. The other accounts are still answered. When the store's schema version cannot be read or is unknown, no value can be located and every account is `unreadable`.
- An unreadable value is never reported as `absent`, and an account never gets another account's index: native segwit account 0 falls back to the empty-namespace key only when the server says its own key does not exist.
- **All accounts `absent` does not prove that the wallet is new.** A wrong store ID, or a client created with another wallet's mnemonic, addresses a store that holds nothing for this wallet and gives the same answer. The caller must know from elsewhere that it asks the store this wallet's ldk-node used.
- The call throws only for what another try or another call can change, and then gives no account: no connection, a rejected login, a server error, a get answered without a value or for another key than the one asked, a key listing that is not complete, a mnemonic that is not the client's, an unknown suffix, an empty list. Tell these from `unreadable` by the result's type, never by an error text.
- A store without a schema version key counts as never used only on a complete key listing: a first page that carries the store version, as the VSS server always sends it, followed to a page that carries the end mark. A reply with an empty body or without those fields is an error.
- Both store layouts of ldk-node are read: schema V1 (obfuscated namespaces, the stored key as associated data) and schema V0 (clear namespaces, no associated data). For native segwit account 0 the call falls back to the key with an empty namespace, where ldk-node before v0.7.0-rc.20 kept its only wallet.
- The receive entry and the change entry are told apart by deriving the account's first receive and change scripts from the seed, for mainnet and for the test networks.

The format was checked against ldk-node v0.7.0-rc.94. The test vectors in `src/ldk_onchain/vectors.json` were written by that version's own store, wallet and serializer code; see [Test vectors from ldk-node](#test-vectors-from-ldk-node).

### Data Types

#### `VssItem`
- `key: String` - The item key
- `value: Data` - The stored data  
- `version: Int64` - Version number

#### `KeyValue`
- `key: String` - The item key
- `value: Data` - The data to store

#### `KeyVersion`
- `key: String` - The item key
- `version: Int64` - Version number

#### `LdkNamespace`
- `Default` - Default namespace (channel_manager, scorer, etc.)
- `Monitors` - Channel monitors
- `MonitorUpdates(monitorId)` - Updates for a specific monitor
- `ArchivedMonitors` - Archived channel monitors

#### `LdkOnchainRevealIndex`
- `storageSuffix: String` - The account, as passed in
- `state: LdkOnchainIndexState` - What the store holds for it

#### `LdkOnchainIndexState`
- `read(receiveIndex, changeIndex, unidentifiedIndex)` - The stored value was read
  - `receiveIndex: UInt32?` - Last revealed index of the receive keychain (`m/purpose'/coin'/account'/0/index`), counted from 0. `nil` when no receive address was revealed
  - `changeIndex: UInt32?` - The same for the change keychain (`.../1/index`)
  - `unidentifiedIndex: UInt32?` - Highest index stored for a keychain that is neither of the two. ldk-node writes no such entry, so expect `nil`. If it is set, treat it as a receive index as well: revealing too many addresses is safe, too few is not
- `absent` - The server holds no value for the account: no address was revealed
- `unreadable(reason)` - The stored value, or the store's schema version, cannot be read and never will
  - `reason: String` - For logs only; the wording may change, so do not match on it. It holds no key, seed or index

#### `VssError`
Error enum with detailed error information for different failure scenarios.

## Building from Source

### iOS Framework

```bash
./build_ios.sh
```

Generates:
- `dist/ios/VssRustClientFfi.xcframework` - iOS framework
- `dist/ios/VssRustClientFfi.xcframework.zip` - zipped SwiftPM binary artifact for release upload
- `bindings/ios/vss_rust_client_ffi.swift` - Swift bindings source used by `Package.swift`
- `bindings/ios/vss_rust_client_ffiFFI.h` and `bindings/ios/module.modulemap` - C interface files used by the Swift package

### Android Library  

```bash
./build_android.sh
```

Generates:
- `bindings/android/src/main/kotlin/com/synonym/vssclient/vss_rust_client_ffi.kt` - Kotlin bindings
- `bindings/android/src/main/jniLibs/` - native libraries for all Android architectures
- `bindings/android/native-debug-symbols.zip` - native debug symbols for release metadata

Generated iOS and Android artifacts are ignored by git and should be produced by the build scripts or CI instead of committed.

## Development

### Prerequisites

```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Install uniffi-bindgen
cargo install uniffi_bindgen
```

### Running Tests

```bash
# Run unit tests (recommended)
cargo test tests::tests --lib

# Check compilation
cargo check

# Build library
cargo build --release

# Test bindings generation
cargo run --bin uniffi-bindgen generate \
    --library ./target/release/libvss_rust_client_ffi.dylib \
    --language swift \
    --out-dir ./test_bindings
```

### Test vectors from ldk-node

`src/ldk_onchain/vectors.json` holds VSS stores and decoder inputs for `vssLdkOnchainRevealIndexes`. They are not written by this crate: `scripts/ldk_onchain_vectors/generate.sh` exports ldk-node at the tag the Bitkit apps pin (v0.7.0-rc.94), adds `vss_vector_gen.rs` to it as a test module and runs it. ldk-node's `VssStore` builds the keys and encrypts, its wallet persister creates the wallets and reveals addresses, and the file records what ldk-node then reports. For the decoder inputs it records whether ldk-node's own reader accepts each one.

```bash
# Needs a clone of synonymdev/ldk-node (it is only read) and about 3 GB for the build
scripts/ldk_onchain_vectors/generate.sh ../ldk-node
cargo test ldk_onchain --lib
```

The stored values are encrypted with a random nonce, so the file changes on every run. To check another ldk-node version, change the tag and commit at the top of the script.

## Architecture

This library provides a thin FFI wrapper around the [vss-client-ng](https://crates.io/crates/vss-client-ng) Rust library, exposing a simplified async API suitable for mobile and cross-platform applications.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable  
5. Run `cargo test` and `cargo clippy`
6. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Related Projects

- [VSS Server](https://github.com/lightningdevkit/vss-server) - The VSS server implementation
- [vss-client-ng](https://crates.io/crates/vss-client-ng) - The underlying Rust client library
- [UniFFI](https://mozilla.github.io/uniffi-rs/) - The FFI binding generator
