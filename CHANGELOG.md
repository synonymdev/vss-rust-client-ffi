# Changelog

## Unreleased

- Export `BackupReadSession` through UniFFI: one wallet's app and LDK reads with receipts, bound to the session that made them.
- Export the original-wallet migration reads on that session: `readMigrationState` (with each observation's `state()`), `prepareMigration`, `preparedMigration` and `reconcileMigration`.

## 0.5.25 - 2026-08-27

- Add keep consumer rules for JNA types UniFFI needs under R8.
