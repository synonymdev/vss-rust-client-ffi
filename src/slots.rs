//! Per-phone slots for state that can't merge: each phone writes `<key>.<phone id>`, and
//! a restore takes the slot written last.

use crate::merge::{MergeStore, Stored, VssMergeError};
use crate::{ConditionalKeyValue, VssClient, VssError};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8] = b"VSLOT1";
const HEADER_LENGTH: usize = 6 + 8;
const SLOT_ATTEMPTS: usize = 5;

/// One phone's slot of a key.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct VssSlot {
    pub phone_id: String,
    pub value: Vec<u8>,
    /// Milliseconds since the Unix epoch, by the writing phone's clock.
    pub written_at_ms: u64,
}

pub(crate) fn slot_key(key: &str, phone_id: &str) -> Result<String, VssError> {
    if key.is_empty() || phone_id.is_empty() || phone_id.contains('.') {
        return Err(VssError::InvalidData {
            error_details: "Slot keys need a key and a phone id without dots".into(),
        });
    }
    Ok(format!("{key}.{phone_id}"))
}

pub(crate) fn encode(value: &[u8], written_at_ms: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_LENGTH + value.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&written_at_ms.to_be_bytes());
    bytes.extend_from_slice(value);
    bytes
}

pub(crate) fn decode(phone_id: &str, bytes: &[u8]) -> Option<VssSlot> {
    if bytes.len() < HEADER_LENGTH || !bytes.starts_with(MAGIC) {
        return None;
    }
    let written_at_ms = u64::from_be_bytes(bytes[MAGIC.len()..HEADER_LENGTH].try_into().ok()?);
    Some(VssSlot {
        phone_id: phone_id.to_owned(),
        value: bytes[HEADER_LENGTH..].to_vec(),
        written_at_ms,
    })
}

/// The slot written last; ties go to the greater phone id, so every phone picks the same.
pub(crate) fn newest(slots: impl IntoIterator<Item = VssSlot>) -> Option<VssSlot> {
    slots
        .into_iter()
        .max_by(|a, b| (a.written_at_ms, &a.phone_id).cmp(&(b.written_at_ms, &b.phone_id)))
}

/// The phone id of a listed key that is a slot of `key`.
pub(crate) fn phone_id_of<'a>(key: &str, listed: &'a str) -> Option<&'a str> {
    listed
        .strip_prefix(key)?
        .strip_prefix('.')
        .filter(|id| !id.is_empty() && !id.contains('.'))
}

static LAST_STAMP_MS: AtomicU64 = AtomicU64::new(0);
/// Longest wait for the wall clock to catch up with a stamp.
const MAX_STAMP_WAIT: Duration = Duration::from_secs(1);

/// The wall clock in milliseconds, but always later than the last stamp this process
/// gave, so two writes in one millisecond or after the clock steps back keep their order.
/// A stamp ahead of the wall clock (a burst of writes) waits until the clock reaches it, so
/// a stamp another process on this phone takes later is never lower. After the clock steps
/// back by more than `MAX_STAMP_WAIT`, stamps stay ahead until the clock catches up.
pub(crate) fn now_ms() -> u64 {
    let stamp = stamp_at_least(wall_ms());
    if lead_to_wait(stamp, wall_ms()).is_some() {
        let start = std::time::Instant::now();
        while let Some(lead) = lead_to_wait(stamp, wall_ms()) {
            let left = MAX_STAMP_WAIT.saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(lead.min(left));
        }
    }
    stamp
}

/// How long a stamp waits for the wall clock: its lead, unless that is past `MAX_STAMP_WAIT`.
fn lead_to_wait(stamp: u64, wall: u64) -> Option<Duration> {
    let lead = Duration::from_millis(stamp.checked_sub(wall)?);
    (!lead.is_zero() && lead <= MAX_STAMP_WAIT).then_some(lead)
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// No stamp given yet in this process is later than this.
fn latest_ms() -> u64 {
    wall_ms().max(LAST_STAMP_MS.load(Ordering::SeqCst))
}

fn stamp_at_least(wall: u64) -> u64 {
    let mut last = LAST_STAMP_MS.load(Ordering::SeqCst);
    loop {
        let stamp = wall.max(last.saturating_add(1));
        match LAST_STAMP_MS.compare_exchange_weak(last, stamp, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return stamp,
            Err(current) => last = current,
        }
    }
}

/// Writes the slot at the version listed, unless it holds a copy stamped later but not
/// past the clock; a conflict starts over, so a delayed write finds the newer copy and
/// steps back. A copy stamped past the clock is written over.
pub(crate) fn put_slot(
    store: &impl MergeStore,
    key: &str,
    phone_id: &str,
    value: &[u8],
    written_at_ms: u64,
) -> Result<(), VssMergeError> {
    let slot_key = slot_key(key, phone_id).map_err(|error| VssMergeError::InvalidInput {
        reason: error.to_string(),
    })?;
    let bytes = encode(value, written_at_ms);
    for _ in 0..SLOT_ATTEMPTS {
        let expected_version = match store.listed_version(&slot_key)? {
            None => 0,
            Some(listed) => match store.read(&slot_key)? {
                Stored::Missing => 0,
                Stored::Value {
                    value: stored,
                    version,
                } => {
                    // A later stamp not past the clock is a newer copy, from this run or another
                    // live process: step back. A stamp past the clock came from an earlier run
                    // whose clock was ahead: write over it at this write's own stamp, so no copy
                    // keeps a future one.
                    if let Some(slot) = decode(phone_id, &stored) {
                        if slot.written_at_ms > written_at_ms && slot.written_at_ms <= latest_ms() {
                            return Ok(());
                        }
                    }
                    version
                }
                // Written over at the version listed before the read.
                Stored::Unreadable => listed,
            },
        };
        let item = ConditionalKeyValue {
            key: slot_key.clone(),
            value: bytes.clone(),
            expected_version,
        };
        match store.put(item) {
            Ok(_) => return Ok(()),
            Err(VssMergeError::Conflict) => {}
            Err(error) => return Err(error),
        }
    }
    Err(VssMergeError::Conflict)
}

impl VssClient {
    /// Key obfuscation doesn't keep prefixes, so this lists every key and filters the
    /// deobfuscated ones.
    pub(crate) async fn newest_slot(&self, key: &str) -> Result<Option<VssSlot>, VssError> {
        slot_key(key, "phone")?;
        let mut slots = Vec::new();
        for listed in self.list_keys(None).await? {
            let Some(phone_id) = phone_id_of(key, &listed.key) else {
                continue;
            };
            let item = match self.get(listed.key.clone()).await {
                Ok(Some(item)) => item,
                Ok(None) | Err(VssError::GetError { .. }) => continue,
                Err(error) => return Err(error),
            };
            slots.extend(decode(phone_id, &item.value));
        }
        Ok(newest(slots))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slot_round_trips_through_its_envelope() {
        let slot = decode("pixel", &encode(b"attempt", 42)).unwrap();
        assert_eq!(slot.value, b"attempt");
        assert_eq!(slot.written_at_ms, 42);
        assert_eq!(decode("pixel", b"raw bytes"), None);
    }

    #[test]
    fn the_newest_slot_wins_and_ties_pick_the_same_phone_everywhere() {
        let slot = |id: &str, at| decode(id, &encode(id.as_bytes(), at)).unwrap();
        assert_eq!(
            newest([slot("a", 1), slot("b", 3), slot("c", 2)])
                .unwrap()
                .phone_id,
            "b"
        );
        assert_eq!(newest([slot("b", 5), slot("a", 5)]).unwrap().phone_id, "b");
        assert_eq!(newest([slot("a", 5), slot("b", 5)]).unwrap().phone_id, "b");
    }

    #[test]
    fn a_burst_of_stamps_never_runs_ahead_of_the_clock() {
        for _ in 0..50 {
            let stamp = now_ms();
            assert!(stamp <= wall_ms(), "{stamp} is ahead of the clock");
        }
    }

    #[test]
    fn a_stamp_waits_only_for_a_short_lead() {
        assert_eq!(lead_to_wait(5, 5), None);
        assert_eq!(lead_to_wait(4, 5), None);
        assert_eq!(lead_to_wait(7, 5), Some(Duration::from_millis(2)));
        assert_eq!(lead_to_wait(1_005, 5), Some(MAX_STAMP_WAIT));
        assert_eq!(lead_to_wait(1_006, 5), None);
    }

    #[test]
    fn only_slots_of_the_key_are_read() {
        assert_eq!(phone_id_of("ATTEMPT", "ATTEMPT.pixel"), Some("pixel"));
        assert_eq!(phone_id_of("ATTEMPT", "ATTEMPT"), None);
        assert_eq!(phone_id_of("ATTEMPT", "ATTEMPTS.pixel"), None);
        assert_eq!(phone_id_of("ATTEMPT", "ATTEMPT.a.b"), None);
        assert!(slot_key("ATTEMPT", "a.b").is_err());
    }
}
