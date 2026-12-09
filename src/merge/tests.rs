use super::*;
use std::time::Duration;

#[derive(Default)]
struct State {
    stored: Option<(Vec<u8>, i64)>,
    unreadable: bool,
    reads: usize,
    puts: Vec<ConditionalKeyValue>,
    /// Another phone's copy, written over each of the next puts before they land.
    racing: Vec<Vec<u8>>,
    put_error: Option<ConditionalWriteError>,
    on_runtime: bool,
    /// An older app's copy, written unconditionally right after the next read, at version one.
    legacy_after_read: Option<Vec<u8>>,
    /// Another copy at the version read, written right after the next read: an older app's
    /// reset followed by another phone's write.
    replaced_after_read: Option<Vec<u8>>,
}

#[derive(Default)]
struct FakeStore {
    state: Mutex<State>,
    seen: SeenDigests,
}

impl FakeStore {
    fn with(value: &[u8], version: i64) -> Self {
        let store = Self::default();
        store.state.lock().unwrap().stored = Some((value.to_vec(), version));
        store
    }

    fn wait_on_runtime(&self) {
        if self.state.lock().unwrap().on_runtime {
            crate::block_on(async { tokio::time::sleep(Duration::from_millis(1)).await });
        }
    }
}

impl MergeStore for FakeStore {
    fn listed_version(&self, _key: &str) -> Result<Option<i64>, VssError> {
        self.wait_on_runtime();
        Ok(self.state.lock().unwrap().stored.as_ref().map(|(_, v)| *v))
    }

    fn read(&self, _key: &str) -> Result<Stored, VssError> {
        self.wait_on_runtime();
        let mut state = self.state.lock().unwrap();
        state.reads += 1;
        let read = match (&state.stored, state.unreadable) {
            (None, _) => Stored::Missing,
            (Some(_), true) => Stored::Unreadable,
            (Some((value, version)), false) => Stored::Value {
                value: value.clone(),
                version: *version,
            },
        };
        if let Some(legacy) = state.legacy_after_read.take() {
            state.stored = Some((legacy, LEGACY_VERSION));
        }
        if let Some(replaced) = state.replaced_after_read.take() {
            let version = state.stored.as_ref().map_or(0, |(_, v)| *v);
            state.stored = Some((replaced, version));
            state.unreadable = false;
        }
        Ok(read)
    }

    fn put(&self, item: ConditionalKeyValue) -> Result<i64, ConditionalWriteError> {
        self.wait_on_runtime();
        let mut state = self.state.lock().unwrap();
        if let Some(error) = state.put_error.take() {
            return Err(error);
        }
        let current = state.stored.as_ref().map_or(0, |(_, v)| *v);
        if !state.racing.is_empty() {
            let other = state.racing.remove(0);
            state.stored = Some((other, current + 1));
            state.unreadable = false;
            return Err(ConditionalWriteError::Conflict);
        }
        if item.expected_version != current {
            return Err(ConditionalWriteError::Conflict);
        }
        state.stored = Some((item.value.clone(), current + 1));
        state.unreadable = false;
        state.puts.push(item);
        Ok(current + 1)
    }

    fn seen(&self) -> &SeenDigests {
        &self.seen
    }
}

#[derive(Default)]
struct Handler {
    merged: Mutex<Vec<Vec<u8>>>,
    fail: Option<fn() -> VssMergeHandlerError>,
    nested: bool,
}

impl VssMergeHandler for Handler {
    fn merge(&self, stored: Vec<u8>) -> Result<(), VssMergeHandlerError> {
        if self.nested {
            // An app's handler that uploads another key from another thread.
            std::thread::spawn(|| {
                crate::block_on(async { tokio::time::sleep(Duration::from_millis(1)).await })
            })
            .join()
            .unwrap();
        }
        if let Some(fail) = self.fail {
            return Err(fail());
        }
        self.merged.lock().unwrap().push(stored);
        Ok(())
    }

    fn build(&self) -> Result<Vec<u8>, VssMergeHandlerError> {
        let merged = self.merged.lock().unwrap();
        Ok(format!("local+{}", merged.len()).into_bytes())
    }
}

fn written(store: &FakeStore) -> Vec<(Vec<u8>, i64)> {
    let state = store.state.lock().unwrap();
    state
        .puts
        .iter()
        .map(|item| (item.value.clone(), item.expected_version))
        .collect()
}

#[test]
fn a_first_write_creates_the_key() {
    let store = FakeStore::default();
    let handler = Handler::default();
    assert_eq!(
        put_merged(&store, "WALLET", 0, None, &handler)
            .unwrap()
            .version,
        1
    );
    assert_eq!(written(&store), vec![(b"local+0".to_vec(), 0)]);
}

#[test]
fn a_copy_at_the_seen_version_is_written_over_without_downloading_it() {
    let store = FakeStore::with(b"mine", 4);
    let handler = Handler::default();
    assert_eq!(
        put_merged(&store, "WALLET", 4, None, &handler)
            .unwrap()
            .version,
        5
    );
    assert_eq!(store.state.lock().unwrap().reads, 0);
    assert_eq!(written(&store), vec![(b"local+0".to_vec(), 4)]);
}

#[test]
fn another_phones_copy_is_merged_before_the_write() {
    let store = FakeStore::with(b"theirs", 7);
    let handler = Handler::default();
    assert_eq!(
        put_merged(&store, "WALLET", 4, None, &handler)
            .unwrap()
            .version,
        8
    );
    assert_eq!(*handler.merged.lock().unwrap(), vec![b"theirs".to_vec()]);
    assert_eq!(written(&store), vec![(b"local+1".to_vec(), 7)]);
}

#[test]
fn version_one_is_always_merged_since_older_apps_reset_to_it() {
    let store = FakeStore::with(b"legacy", LEGACY_VERSION);
    let handler = Handler::default();
    put_merged(&store, "WALLET", LEGACY_VERSION, None, &handler).unwrap();
    assert_eq!(*handler.merged.lock().unwrap(), vec![b"legacy".to_vec()]);
}

#[test]
fn this_phones_own_copy_is_never_merged_back() {
    let store = FakeStore::default();
    let handler = Handler::default();
    put_merged(&store, "WALLET", 0, None, &handler).unwrap();
    // The saved version was lost, so the copy looks new, but its digest is known.
    put_merged(&store, "WALLET", 0, None, &handler).unwrap();
    assert!(handler.merged.lock().unwrap().is_empty());
}

#[test]
fn a_conflict_merges_the_racing_copy_and_retries() {
    let store = FakeStore::with(b"old", 2);
    store.state.lock().unwrap().racing = vec![b"racing".to_vec()];
    let handler = Handler::default();
    assert_eq!(
        put_merged(&store, "WALLET", 2, None, &handler)
            .unwrap()
            .version,
        4
    );
    assert_eq!(*handler.merged.lock().unwrap(), vec![b"racing".to_vec()]);
    assert_eq!(written(&store), vec![(b"local+1".to_vec(), 3)]);
}

#[test]
fn endless_conflicts_give_up_after_five_attempts() {
    let store = FakeStore::with(b"old", 2);
    store.state.lock().unwrap().racing = (0..5).map(|i| vec![i]).collect();
    let handler = Handler::default();
    let result = put_merged(&store, "WALLET", 2, None, &handler);
    assert!(matches!(result, Err(VssMergeError::Conflict)));
    assert!(written(&store).is_empty());
}

#[test]
fn an_unreadable_copy_is_written_over_at_the_listed_version() {
    let store = FakeStore::with(b"garbled", 6);
    store.state.lock().unwrap().unreadable = true;
    let handler = Handler::default();
    assert_eq!(
        put_merged(&store, "WALLET", 2, None, &handler)
            .unwrap()
            .version,
        7
    );
    assert!(handler.merged.lock().unwrap().is_empty());
    assert_eq!(written(&store), vec![(b"local+0".to_vec(), 6)]);
}

#[test]
fn a_copy_the_handler_cannot_decode_is_written_over() {
    let store = FakeStore::with(b"newer format", 6);
    let handler = Handler {
        fail: Some(|| VssMergeHandlerError::Undecodable {
            reason: "unknown version".into(),
        }),
        ..Default::default()
    };
    assert_eq!(
        put_merged(&store, "WALLET", 2, None, &handler)
            .unwrap()
            .version,
        7
    );
    assert!(!store.seen.contains("WALLET", b"newer format"));
}

#[test]
fn a_failed_merge_writes_nothing_and_keeps_the_copy_unseen() {
    let store = FakeStore::with(b"theirs", 6);
    let handler = Handler {
        fail: Some(|| VssMergeHandlerError::Failed {
            reason: "activity upload failed".into(),
        }),
        ..Default::default()
    };
    let result = put_merged(&store, "METADATA", 2, None, &handler);
    assert!(matches!(result, Err(VssMergeError::Handler { .. })));
    assert!(written(&store).is_empty());
    assert!(!store.seen.contains("METADATA", b"theirs"));
}

#[test]
fn an_unknown_outcome_is_returned_and_not_retried() {
    let store = FakeStore::with(b"theirs", 6);
    store.state.lock().unwrap().put_error = Some(ConditionalWriteError::OutcomeUnknown);
    let handler = Handler::default();
    let result = put_merged(&store, "WALLET", 2, None, &handler);
    assert!(matches!(result, Err(VssMergeError::OutcomeUnknown)));
    assert!(written(&store).is_empty());
}

#[test]
fn the_handler_can_use_the_runtime_from_another_thread_mid_merge() {
    let store = FakeStore::with(b"theirs", 6);
    store.state.lock().unwrap().on_runtime = true;
    let handler = Handler {
        nested: true,
        ..Default::default()
    };
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        done.send(put_merged(&store, "METADATA", 2, None, &handler).map(|_| ()))
            .unwrap()
    });
    let result = finished.recv_timeout(Duration::from_secs(10));
    assert!(
        matches!(result, Ok(Ok(()))),
        "the merge stalled: {result:?}"
    );
}

#[test]
fn a_startup_merge_reads_a_new_copy_and_returns_its_version() {
    let store = FakeStore::with(b"theirs", 6);
    let handler = Handler::default();
    assert_eq!(
        merge_stored(&store, "METADATA", 2, None, &handler)
            .unwrap()
            .map(|m| m.version),
        Some(6)
    );
    assert_eq!(*handler.merged.lock().unwrap(), vec![b"theirs".to_vec()]);
    assert!(written(&store).is_empty());
}

#[test]
fn a_startup_merge_skips_a_copy_it_holds() {
    let store = FakeStore::with(b"theirs", 6);
    let handler = Handler::default();
    assert_eq!(
        merge_stored(&store, "METADATA", 6, None, &handler).unwrap(),
        None
    );
    store.seen.mark("METADATA", b"theirs");
    assert_eq!(
        merge_stored(&store, "METADATA", 2, None, &handler)
            .unwrap()
            .map(|m| m.version),
        Some(6)
    );
    assert!(handler.merged.lock().unwrap().is_empty());
    assert_eq!(store.state.lock().unwrap().reads, 1);
}

#[test]
fn after_a_conflict_a_copy_at_the_seen_version_is_still_merged() {
    // An older app reset the key to one; a racing phone then wrote the seen version two.
    let store = FakeStore::with(b"legacy", LEGACY_VERSION);
    store.state.lock().unwrap().racing = vec![b"racing".to_vec()];
    let handler = Handler::default();
    assert_eq!(
        put_merged(&store, "WALLET", 2, None, &handler)
            .unwrap()
            .version,
        3
    );
    assert_eq!(
        *handler.merged.lock().unwrap(),
        vec![b"legacy".to_vec(), b"racing".to_vec()]
    );
}

#[test]
fn transport_and_auth_failures_are_unavailable_and_read_failures_are_not() {
    let details = || "x".to_owned();
    for error in [
        VssError::AuthError {
            error_details: details(),
        },
        VssError::ConnectionError {
            error_details: details(),
        },
        VssError::NetworkError {
            error_details: details(),
        },
        VssError::UnknownError {
            error_details: details(),
        },
    ] {
        assert!(matches!(
            VssMergeError::from(error),
            VssMergeError::Unavailable { .. }
        ));
    }
    for error in [
        VssError::InvalidData {
            error_details: details(),
        },
        VssError::ListError {
            error_details: details(),
        },
    ] {
        assert!(matches!(
            VssMergeError::from(error),
            VssMergeError::Read { .. }
        ));
    }
}

#[test]
fn a_copy_back_at_the_seen_version_after_a_reset_is_merged() {
    // An older app reset the key to one, then another phone wrote it back up to four.
    let store = FakeStore::with(b"theirs", 4);
    let handler = Handler::default();
    let mine = digest(b"mine");
    put_merged(&store, "WALLET", 4, Some(&mine), &handler).unwrap();
    assert_eq!(*handler.merged.lock().unwrap(), vec![b"theirs".to_vec()]);
}

#[test]
fn the_saved_digest_keeps_this_phones_copy_unmerged_after_a_restart() {
    let store = FakeStore::with(b"mine", 4);
    let handler = Handler::default();
    let mine = digest(b"mine");
    let written = put_merged(&store, "WALLET", 4, Some(&mine), &handler).unwrap();
    assert!(handler.merged.lock().unwrap().is_empty());
    assert_eq!(written.digest, digest(b"local+0").to_vec());
    let restarted = FakeStore::with(b"local+0", 5);
    assert_eq!(
        merge_stored(&restarted, "WALLET", 5, Some(&written.digest), &handler).unwrap(),
        None
    );
    assert!(handler.merged.lock().unwrap().is_empty());
}

#[test]
fn a_digest_of_the_wrong_length_is_rejected() {
    let store = FakeStore::default();
    let result = put_merged(&store, "WALLET", 0, Some(b"short"), &Handler::default());
    assert!(matches!(result, Err(VssMergeError::InvalidInput { .. })));
}

#[test]
fn a_delayed_slot_write_steps_back_from_a_newer_one() {
    let (older, newer) = (crate::slots::now_ms(), crate::slots::now_ms());
    // The newer write is this run's own.
    let store = FakeStore::with(&crate::slots::encode(b"newer", newer), 3);
    crate::slots::put_slot(&store, "ATTEMPT", "pixel", b"older", older).unwrap();
    assert!(written(&store).is_empty());
}

#[test]
fn a_slot_write_racing_a_newer_one_steps_back_after_the_conflict() {
    let (oldest, older, newer) = (
        crate::slots::now_ms(),
        crate::slots::now_ms(),
        crate::slots::now_ms(),
    );
    let store = FakeStore::with(&crate::slots::encode(b"oldest", oldest), 3);
    store.state.lock().unwrap().racing = vec![crate::slots::encode(b"newer", newer)];
    crate::slots::put_slot(&store, "ATTEMPT", "pixel", b"older", older).unwrap();
    assert!(written(&store).is_empty());
}

#[test]
fn a_slot_write_lands_over_an_older_copy_at_its_version() {
    let store = FakeStore::with(&crate::slots::encode(b"older", 100), 3);
    crate::slots::put_slot(&store, "ATTEMPT", "pixel", b"newer", 200).unwrap();
    assert_eq!(
        written(&store),
        vec![(crate::slots::encode(b"newer", 200), 3)]
    );
}

#[test]
fn a_startup_merge_hands_back_the_digest_the_app_has_not_saved() {
    let store = FakeStore::with(b"mine", 4);
    store.seen.mark("WALLET", b"mine");
    let handler = Handler::default();
    let merged = merge_stored(&store, "WALLET", 4, None, &handler).unwrap();
    assert_eq!(merged, None, "no digest saved: the version rule decides");
    let held = merge_stored(&store, "WALLET", 4, Some(&digest(b"other")), &handler).unwrap();
    assert_eq!(held.map(|m| m.digest), Some(digest(b"mine").to_vec()));
    assert!(handler.merged.lock().unwrap().is_empty());
}

#[test]
fn a_startup_merge_after_a_reset_merges_the_copy_at_the_seen_version() {
    let store = FakeStore::with(b"theirs", 4);
    let handler = Handler::default();
    let merged = merge_stored(&store, "WALLET", 4, Some(&digest(b"mine")), &handler).unwrap();
    assert_eq!(*handler.merged.lock().unwrap(), vec![b"theirs".to_vec()]);
    assert_eq!(merged.map(|m| m.digest), Some(digest(b"theirs").to_vec()));
}

#[test]
fn slot_stamps_keep_their_order_within_one_millisecond() {
    let first = crate::slots::now_ms();
    assert!(crate::slots::now_ms() > first);
}

#[test]
fn an_older_apps_write_during_the_merge_at_version_one_is_merged_too() {
    let store = FakeStore::with(b"old", LEGACY_VERSION);
    store.state.lock().unwrap().legacy_after_read = Some(b"legacy".to_vec());
    let handler = Handler::default();
    put_merged(&store, "WALLET", LEGACY_VERSION, None, &handler).unwrap();
    assert_eq!(
        *handler.merged.lock().unwrap(),
        vec![b"old".to_vec(), b"legacy".to_vec()]
    );
    assert_eq!(written(&store), vec![(b"local+2".to_vec(), LEGACY_VERSION)]);
}

#[test]
fn a_copy_replaced_at_the_same_version_during_the_merge_is_merged_too() {
    let store = FakeStore::with(b"old", 5);
    store.state.lock().unwrap().replaced_after_read = Some(b"replaced".to_vec());
    let handler = Handler::default();
    put_merged(&store, "WALLET", 4, Some(&digest(b"mine")), &handler).unwrap();
    assert_eq!(
        *handler.merged.lock().unwrap(),
        vec![b"old".to_vec(), b"replaced".to_vec()]
    );
    assert_eq!(written(&store), vec![(b"local+2".to_vec(), 5)]);
}

#[test]
fn an_unreadable_copy_replaced_during_the_merge_is_merged() {
    let store = FakeStore::with(b"undecryptable", 5);
    {
        let mut state = store.state.lock().unwrap();
        state.unreadable = true;
        state.replaced_after_read = Some(b"replaced".to_vec());
    }
    let handler = Handler::default();
    put_merged(&store, "WALLET", 4, Some(&digest(b"mine")), &handler).unwrap();
    assert_eq!(*handler.merged.lock().unwrap(), vec![b"replaced".to_vec()]);
    assert_eq!(written(&store), vec![(b"local+1".to_vec(), 5)]);
}

#[test]
fn a_slot_stamped_ahead_by_an_earlier_run_is_written_over_at_its_own_stamp() {
    // An earlier run's clock was ahead of every stamp this run gives.
    let now = crate::slots::now_ms();
    let ahead = now + 1_000_000_000;
    let store = FakeStore::with(&crate::slots::encode(b"before restart", ahead), 3);
    crate::slots::put_slot(&store, "RESTART", "pixel", b"after restart", now).unwrap();
    let puts = written(&store);
    assert_eq!(puts.len(), 1);
    let slot = crate::slots::decode("pixel", &puts[0].0).unwrap();
    assert_eq!(slot.value, b"after restart");
    assert_eq!(slot.written_at_ms, now);
    assert!(
        crate::slots::now_ms() < ahead,
        "the clock stays on the wall clock"
    );
}

#[test]
fn a_delayed_write_after_a_restart_still_steps_back() {
    let (older, newer) = (crate::slots::now_ms(), crate::slots::now_ms());
    let store = FakeStore::with(
        &crate::slots::encode(b"before restart", newer + 1_000_000_000),
        3,
    );
    crate::slots::put_slot(&store, "DELAYED", "pixel", b"newer", newer).unwrap();
    crate::slots::put_slot(&store, "DELAYED", "pixel", b"older", older).unwrap();
    assert_eq!(written(&store).len(), 1);
}

#[test]
fn a_newer_write_racing_an_older_one_after_a_restart_lands() {
    let (older, newer) = (crate::slots::now_ms(), crate::slots::now_ms());
    let store = FakeStore::with(
        &crate::slots::encode(b"before restart", newer + 1_000_000_000),
        3,
    );
    store.state.lock().unwrap().racing = vec![crate::slots::encode(b"older", older)];
    crate::slots::put_slot(&store, "RACE", "pixel", b"newer", newer).unwrap();
    let puts = written(&store);
    assert_eq!(puts.len(), 1);
    assert_eq!(
        crate::slots::decode("pixel", &puts[0].0).unwrap().value,
        b"newer"
    );
}

#[test]
fn an_older_write_racing_a_newer_one_after_a_restart_steps_back() {
    let (older, newer) = (crate::slots::now_ms(), crate::slots::now_ms());
    let store = FakeStore::with(
        &crate::slots::encode(b"before restart", newer + 1_000_000_000),
        3,
    );
    store.state.lock().unwrap().racing = vec![crate::slots::encode(b"newer", newer)];
    crate::slots::put_slot(&store, "RACE2", "pixel", b"older", older).unwrap();
    assert!(written(&store).is_empty());
}

#[test]
fn an_older_write_steps_back_from_another_live_processs_newer_copy() {
    // Another process stamped its copy from the wall clock, not this process's stamps.
    let newer = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let older = newer - 1_000;
    let store = FakeStore::with(&crate::slots::encode(b"other process", newer), 3);
    crate::slots::put_slot(&store, "LIVE", "pixel", b"this process", older).unwrap();
    assert!(written(&store).is_empty());
}

#[test]
fn a_failed_write_leaves_nothing_that_stops_the_next_one() {
    let (first, second) = (crate::slots::now_ms(), crate::slots::now_ms());
    let store = FakeStore::with(
        &crate::slots::encode(b"before restart", second + 1_000_000_000),
        3,
    );
    store.state.lock().unwrap().put_error = Some(ConditionalWriteError::Rejected);
    assert!(crate::slots::put_slot(&store, "FAILED", "pixel", b"first", first).is_err());
    crate::slots::put_slot(&store, "FAILED", "pixel", b"second", second).unwrap();
    assert_eq!(written(&store).len(), 1);
}
