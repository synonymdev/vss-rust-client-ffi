# Changelog

## 0.5.30 - 2026-12-26

- Add `vss_ldk_onchain_reveal_indexes`: reads the highest receive and change address indexes ldk-node revealed per on-chain account, from the BDK wallet data it keeps in VSS, without a node and without writing. It reads ldk-node's schema V0 and V1 stores and the empty-namespace key of wallets created before ldk-node v0.7.0-rc.20. It takes the mnemonic for the call and keeps no wallet key. The result has one record per account asked for, with a state: read with its indexes, absent (no address was revealed), or unreadable (the stored value or the store's schema version cannot be decrypted or decoded, which no later try changes). One unreadable account does not fail the others. Failures that can pass or that are the caller's (connection, login, server, a reply without a value or for another key, a key listing that does not prove an unused store, another mnemonic, an unknown suffix) are errors of the whole call; `VssError` has no new case. Checked against ldk-node v0.7.0-rc.94 with vectors written by that version's own code.

## 0.5.29 - 2026-12-18

- `vss_merge_json` keeps the settled transfer when another phone still has a pending row with the same ID.
- Allowance merges preserve stored groups, journal entries, auto-paid request IDs and totals when the corresponding local collection is empty. Both phones' presented proposal IDs and notified request IDs are combined.
- The optional `hwWalletRenames` map pairs each hardware wallet name with its edit time. The latest valid edit updates `hwWalletNames` for older clients.

## 0.5.28 - 2026-12-17

- Export `BackupReadSession` through UniFFI: one wallet's app and LDK reads with receipts, bound to the session that made them. A login that fails before the server answers, such as one sent on a connection the server closed while idle, is tried once more; a throttled or failed one, or one the login timeout cut off, is not.
- Export the original-wallet migration reads on that session: `readMigrationState` (with each observation's `state()`), `prepareMigration`, `preparedMigration` and `reconcileMigration`.
- LNURL-auth with a key domain refuses a callback that is not a success, even when its body carries a token.
- Android: the native library is built for size (opt-level `z`, LTO, one codegen unit), so its arm64 library shrinks from 4.7 MB to 2.8 MB and its armeabi-v7a library from 3.0 MB to 2.0 MB.

## 0.5.27 - 2026-12-10

- A delayed slot write no longer replaces a newer copy another process on the same phone wrote, unless the two stamped it in the same millisecond or the clock was just set back by more than 1 s.

## 0.5.26 - 2026-12-09

- Add `vss_put_merged` and `vss_merge_stored`: a backup write lists the stored version, downloads the stored copy unless the version alone shows this phone wrote it (the first write after an upgrade), merges it through the app's handler only when this phone hasn't seen it (told apart by the digest of the copy it last wrote, merged or restored), reads it again before writing when it downloaded one, writes at that version and retries on a conflict. Add `vss_merge_json` with Bitkit's field rules for WALLET and METADATA, and per-phone slots for what can't merge.
- Add `vss_put_conditional`, a write that fails with a conflict when the stored version moved.
- LNURL-auth can sign for a fixed domain through the new optional `key_domain` argument, ends each attempt after 10 s for both requests and their bodies, and leaves the signed URL out of its errors. An auth failure on a merged write returns `Unavailable`, for the app to retry, instead of a rejection.
- Android: the Kotlin bindings are generated with UniFFI's Android cleaner, and the library now depends on `androidx.annotation:annotation` 1.9.1.
- Bump `rustls` to 0.23.46.
- CI checks that every mobile build profile unwinds on panic.

## 0.5.25 - 2026-08-27

- Add keep consumer rules for JNA types UniFFI needs under R8.
