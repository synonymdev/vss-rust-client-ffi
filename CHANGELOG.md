# Changelog

## 0.5.26 - 2026-12-09

- Add `vss_put_merged` and `vss_merge_stored`: a backup write lists the stored version, reads only a copy this phone hasn't seen (told apart by version and the digest of the copy it last wrote, merged or restored), merges it through the app's handler, writes at that version and retries on a conflict. Add `vss_merge_json` with Bitkit's field rules for WALLET and METADATA, and per-phone slots for what can't merge.
- Add `vss_put_conditional`, a write that fails with a conflict when the stored version moved.
- LNURL-auth uses a fixed key domain, ends after 10 s for both requests and their bodies, and leaves the signed URL out of its errors. An auth failure on a merged write is retried as `Unavailable` instead of rejected.
- Android: the Kotlin bindings are generated with UniFFI's Android cleaner, and the library now depends on `androidx.annotation:annotation` 1.9.1.
- Bump `rustls` to 0.23.46.
- CI checks that every mobile build profile unwinds on panic.

## 0.5.25 - 2026-08-27

- Add keep consumer rules for JNA types UniFFI needs under R8.
