//! Field rules for merging another phone's copy of a Bitkit JSON backup into this
//! phone's, compiled in so the Android and iOS apps can't drift apart.
//!
//! A key this phone writes keeps its value unless a rule names it. A key only the other
//! copy has is taken from it, so each app keeps the fields only the other app writes.
//! Lists whose entries get removed with no removal marker in the backup keep this
//! phone's entries: a union would bring a removed entry back.

use crate::VssMergeHandlerError;
use serde_json::{Map, Value};

/// How one value merges with another phone's copy of it.
enum Rule {
    /// This phone's value; the other copy's only when this phone has none.
    Local,
    /// Left out of the merged copy: it only means something on the phone that wrote it.
    Drop,
    /// The greater number.
    Max,
    /// True once either copy is true.
    Or,
    /// This phone's entries, then the other copy's entries this phone lacks.
    Union,
    /// As `Union`, matching object entries by one field; this phone's entry wins.
    UnionBy(&'static str),
    /// As `UnionBy("id")`, with a settled transfer taking precedence over a pending one.
    Transfers,
    /// An empty list or map can come from a phone that holds only allowance checks.
    PreferNonempty,
    /// An object of entries keyed by id, each merged by the rule.
    PerKey(&'static Rule),
    /// An object whose named fields merge by their rules; the rest as `Local`.
    Fields(&'static [(&'static str, Rule)]),
    /// As `Fields`, for a Paykit payment state: an active attempt taken from the other
    /// copy brings its proof, since a restore needs exactly one proof for that attempt.
    PaykitState(&'static [(&'static str, Rule)]),
}

use Rule::*;

const ALLOWANCE: Rule = Fields(&[
    ("groups", PreferNonempty),
    ("journal", PreferNonempty),
    ("presentedProposalIds", Union),
    ("notifiedRequestIds", Union),
    ("autoPaidRequestIds", PreferNonempty),
    ("autoPaidSatsByAllowance", PreferNonempty),
    ("ledgerRevisionFloor", Max),
    ("automaticSpends", UnionBy("attemptId")),
    ("endedAllowanceIds", Union),
]);

const WALLET: Rule = Fields(&[
    ("transfers", Transfers),
    (
        "privatePaykitHighestReservedReceiveIndexByAddressType",
        PerKey(&Max),
    ),
    ("publicPaykitLegacyAddresses", Union),
    (
        "watchOnlyAccountAllocationState",
        Fields(&[("highestAccountIndexByWallet", PerKey(&Max))]),
    ),
    (
        "paykitPaymentState",
        PaykitState(&[
            ("allowances", PerKey(&ALLOWANCE)),
            ("sentReceipts", PerKey(&Union)),
        ]),
    ),
]);

const CACHE: Rule = Fields(&[
    // Phone-only fields an older app still uploads.
    ("cachedRates", Drop),
    ("bolt11", Drop),
    ("bolt11PaymentHash", Drop),
    ("bip21", Drop),
    ("balance", Drop),
    ("usdtDisplayBalance", Drop),
    ("backupStatuses", Drop),
    ("backgroundReceive", Drop),
    ("sparkSentDeposits", Drop),
    ("sparkHistoryUnseededSince", Drop),
    ("ldkHistoryUnseededSince", Drop),
    // Set once this install's own node list has filled its send hashes.
    ("ldkSendHashesSeeded", Drop),
    ("sparkRestoredAt", Drop),
    // Deleted-activity tombstones are only ever added.
    ("deletedActivities", Union),
    ("addressSearchLastUsedReceiveIndexes", PerKey(&Max)),
    ("addressSearchLastUsedChangeIndexes", PerKey(&Max)),
    ("sparkExitNextFundingIndexes", PerKey(&Max)),
    ("hasSeenContactsIntro", Or),
    ("hasSeenProfileIntro", Or),
    ("hasSeenNotificationsIntro", Or),
    ("hasSeenQuickpayIntro", Or),
    ("hasSeenShopIntro", Or),
    ("hasSeenTransferIntro", Or),
    ("hasSeenTransferToSpendingIntro", Or),
    ("hasSeenTransferToSavingsIntro", Or),
    ("hasSeenWidgetsIntro", Or),
    ("hasDismissedWidgetsOnboardingHint", Or),
    ("appUpdateIgnoreTimestamp", Max),
    ("backupIgnoreTimestamp", Max),
    ("highBalanceIgnoreTimestamp", Max),
    ("highBalanceIgnoreCount", Max),
    ("dismissedSuggestions", Union),
]);

const METADATA: Rule = Fields(&[("cache", CACHE), (WALLET_NAMES, PerKey(&Local))]);

fn category_rule(category: &str) -> Option<&'static Rule> {
    match category {
        "WALLET" => Some(&WALLET),
        "METADATA" => Some(&METADATA),
        _ => None,
    }
}

/// Merges another phone's copy of a Bitkit `WALLET` or `METADATA` backup into this
/// phone's and returns the merged JSON, for the app to apply locally and upload. A
/// stored copy that isn't a JSON object is `Undecodable`, so a merge loop writes over it.
#[uniffi::export]
pub fn vss_merge_json(
    category: String,
    local: Vec<u8>,
    stored: Vec<u8>,
) -> Result<Vec<u8>, VssMergeHandlerError> {
    let rule = category_rule(&category).ok_or_else(|| VssMergeHandlerError::Failed {
        reason: format!("No merge rules for '{category}'"),
    })?;
    let mut local = parse(&local).map_err(|reason| VssMergeHandlerError::Failed { reason })?;
    let mut stored =
        parse(&stored).map_err(|reason| VssMergeHandlerError::Undecodable { reason })?;
    let renames = (category == "METADATA").then(|| latest_renames(&mut local, &mut stored));
    let mut merged = merge(rule, Some(local), Some(stored)).unwrap_or(Value::Null);
    if let Some(renames) = renames {
        apply_renames(&mut merged, renames);
    }
    serde_json::to_vec(&merged).map_err(|error| VssMergeHandlerError::Failed {
        reason: error.to_string(),
    })
}

fn parse(bytes: &[u8]) -> Result<Value, String> {
    match serde_json::from_slice(bytes) {
        Ok(value @ Value::Object(_)) => Ok(value),
        Ok(_) => Err("The backup is not a JSON object".into()),
        Err(error) => Err(error.to_string()),
    }
}

/// `None` is a missing key. A null counts as missing too, since iOS omits what Android
/// writes as null, but this phone's null stays: older Android readers need it.
fn merge(rule: &Rule, local: Option<Value>, stored: Option<Value>) -> Option<Value> {
    let local_null = local.as_ref().filter(|value| value.is_null()).cloned();
    merge_values(rule, local, stored).or(local_null.filter(|_| !matches!(rule, Drop)))
}

fn merge_values(rule: &Rule, local: Option<Value>, stored: Option<Value>) -> Option<Value> {
    let local = local.filter(|value| !value.is_null());
    let stored = stored.filter(|value| !value.is_null());
    // Nested rules still run when one side lacks the object, so its fields drop as listed.
    let empty = || Some(Value::Object(Map::new()));
    let (local, stored) = match (rule, local, stored) {
        (Drop, _, _) => return None,
        (PerKey(_) | Fields(_) | PaykitState(_), None, Some(stored)) if stored.is_object() => {
            (empty()?, stored)
        }
        (PerKey(_) | Fields(_) | PaykitState(_), Some(local), None) if local.is_object() => {
            (local, empty()?)
        }
        (_, None, stored) => return stored,
        (_, local, None) => return local,
        (_, Some(local), Some(stored)) => (local, stored),
    };
    Some(match rule {
        Drop | Local => local,
        Max => match (number(&local), number(&stored)) {
            (Some(mine), Some(theirs)) if theirs > mine => stored,
            _ => local,
        },
        Or => match (local.as_bool(), stored.as_bool()) {
            (Some(mine), Some(theirs)) => Value::Bool(mine || theirs),
            _ => local,
        },
        Union | UnionBy(_) | Transfers => union(rule, local, stored),
        PreferNonempty => match (&local, &stored) {
            (Value::Array(mine), Value::Array(theirs)) if mine.is_empty() && !theirs.is_empty() => {
                stored
            }
            (Value::Object(mine), Value::Object(theirs))
                if mine.is_empty() && !theirs.is_empty() =>
            {
                stored
            }
            _ => local,
        },
        PerKey(entry) => objects(local, stored, |_| *entry),
        Fields(fields) => objects(local, stored, |key| field_rule(fields, key)),
        PaykitState(fields) => {
            let attempt_from_stored = local.get(ACTIVE_ATTEMPT).is_none_or(Value::is_null);
            let proofs = stored.get(PROOFS).cloned();
            let mut merged = objects(local, stored, |key| field_rule(fields, key));
            if attempt_from_stored {
                with_attempt_proof(&mut merged, proofs);
            }
            merged
        }
    })
}

fn field_rule<'a>(fields: &'a [(&'static str, Rule)], key: &str) -> &'a Rule {
    fields
        .iter()
        .find(|(name, _)| *name == key)
        .map_or(&Local, |(_, rule)| rule)
}

const ACTIVE_ATTEMPT: &str = "activeOnchainAttempt";
const PROOFS: &str = "pendingProofs";

/// Puts the other copy's proof for the merged active attempt, matched by request and
/// payer, in place of any this phone holds for that request: a restore takes exactly one.
fn with_attempt_proof(state: &mut Value, stored_proofs: Option<Value>) {
    let attempt = state
        .get(ACTIVE_ATTEMPT)
        .filter(|attempt| !attempt.is_null());
    let key = attempt
        .and_then(|attempt| Some((attempt.get("requestId")?, attempt.get("payerIdentity")?)));
    let Some((request, payer)) = key.filter(|(request, _)| !request.is_null()) else {
        return;
    };
    let (request, payer) = (request.clone(), payer.clone());
    let for_attempt = |proof: &Value| {
        proof
            .get("requestId")
            .is_some_and(|it| same_decoded(it, &request))
            && proof
                .get("identity")
                .is_some_and(|it| same_decoded(it, &payer))
    };
    let Some(Value::Array(stored_proofs)) = stored_proofs else {
        return;
    };
    let theirs: Vec<Value> = stored_proofs
        .into_iter()
        .filter(|proof| for_attempt(proof))
        .collect();
    let Value::Object(fields) = state else { return };
    if theirs.is_empty() {
        return;
    }
    let mut proofs = match fields.remove(PROOFS) {
        Some(Value::Array(proofs)) => proofs,
        _ => Vec::new(),
    };
    proofs.retain(|proof| !for_attempt(proof));
    proofs.extend(theirs);
    fields.insert(PROOFS.into(), Value::Array(proofs));
}

/// Equal as the apps decode them, where a null field and a missing one are the same.
fn same_decoded(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            let set = |fields: &serde_json::Map<String, Value>| {
                fields.iter().filter(|(_, value)| !value.is_null()).count()
            };
            set(a) == set(b)
                && a.iter()
                    .filter(|(_, value)| !value.is_null())
                    .all(|(key, value)| {
                        b.get(key).is_some_and(|theirs| same_decoded(value, theirs))
                    })
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_decoded(a, b))
        }
        _ => a == b,
    }
}

const WALLET_NAMES: &str = "hwWalletNames";
const RENAMES: &str = "hwWalletRenames";

// A legacy writer can keep its own name while copying unknown fields from storage.
// Compare self-contained edits so an older name cannot borrow another edit's time.
fn latest_renames(local: &mut Value, stored: &mut Value) -> Map<String, Value> {
    let mut latest = take_renames(local);
    for (id, edit) in take_renames(stored) {
        let mine = latest
            .get(&id)
            .and_then(|entry| entry["updatedAt"].as_u64());
        if edit["updatedAt"].as_u64() > mine {
            latest.insert(id, edit);
        }
    }
    latest
}

fn take_renames(metadata: &mut Value) -> Map<String, Value> {
    let edits = metadata
        .as_object_mut()
        .and_then(|fields| fields.remove(RENAMES));
    let Some(Value::Object(mut edits)) = edits else {
        return Map::new();
    };
    edits.retain(|id, edit| {
        metadata[WALLET_NAMES][id].is_string()
            && edit["name"].is_string()
            && edit["updatedAt"].is_u64()
    });
    edits
}

fn apply_renames(metadata: &mut Value, edits: Map<String, Value>) {
    if edits.is_empty() {
        return;
    }
    if let Some(names) = metadata
        .get_mut(WALLET_NAMES)
        .and_then(Value::as_object_mut)
    {
        for (id, edit) in &edits {
            names.insert(id.clone(), edit["name"].clone());
        }
        metadata[RENAMES] = Value::Object(edits);
    }
}

/// A number exactly, for any value a u64 or i64 holds, then as a float.
fn number(value: &Value) -> Option<(i128, f64)> {
    let exact = value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from));
    let float = value.as_f64()?;
    Some((exact.unwrap_or(float as i128), float))
}

fn union(rule: &Rule, local: Value, stored: Value) -> Value {
    let (Value::Array(mut merged), Value::Array(theirs)) = (local.clone(), stored) else {
        return local;
    };
    for entry in theirs {
        match merged
            .iter_mut()
            .find(|mine| same_entry(rule, mine, &entry))
        {
            None => merged.push(entry),
            Some(mine) if matches!(rule, Transfers) && settled(&entry) && !settled(mine) => {
                *mine = entry
            }
            _ => {}
        }
    }
    Value::Array(merged)
}

fn settled(transfer: &Value) -> bool {
    transfer.get("isSettled").and_then(Value::as_bool) == Some(true)
}

fn same_entry(rule: &Rule, a: &Value, b: &Value) -> bool {
    let field = match rule {
        Transfers => "id",
        UnionBy(field) => *field,
        _ => return a == b,
    };
    matches!((a.get(field), b.get(field)), (Some(a), Some(b)) if !a.is_null() && a == b)
}

fn objects<'a>(local: Value, stored: Value, rule_for: impl Fn(&str) -> &'a Rule) -> Value {
    let (Value::Object(mine), Value::Object(mut theirs)) = (local.clone(), stored) else {
        return local;
    };
    let mut merged = Map::new();
    for (key, value) in mine {
        let other = theirs.remove(&key);
        if let Some(value) = merge(rule_for(&key), Some(value), other) {
            merged.insert(key, value);
        }
    }
    for (key, value) in theirs {
        if let Some(value) = merge(rule_for(&key), None, Some(value)) {
            merged.insert(key, value);
        }
    }
    Value::Object(merged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn merged(category: &str, local: Value, stored: Value) -> Value {
        let bytes = vss_merge_json(
            category.into(),
            local.to_string().into_bytes(),
            stored.to_string().into_bytes(),
        )
        .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn transfers_and_counters_from_both_phones_are_kept() {
        let local = json!({
            "version": 1,
            "transfers": [{"id": "a", "isSettled": false}],
            "privatePaykitHighestReservedReceiveIndexByAddressType": {"nativeSegwit": 4},
        });
        let stored = json!({
            "version": 1,
            "transfers": [{"id": "a", "isSettled": true}, {"id": "B"}],
            "privatePaykitHighestReservedReceiveIndexByAddressType": {"nativeSegwit": 9, "taproot": 1},
        });
        assert_eq!(
            merged("WALLET", local, stored),
            json!({
                "version": 1,
                "transfers": [{"id": "a", "isSettled": true}, {"id": "B"}],
                "privatePaykitHighestReservedReceiveIndexByAddressType": {"nativeSegwit": 9, "taproot": 1},
            })
        );
    }

    #[test]
    fn settled_transfer_wins_in_place_in_both_directions() {
        let pending = json!({"id": "a", "isSettled": false});
        let settled = json!({"id": "a", "isSettled": true, "settledAt": 42});
        let wallet = |row| json!({"transfers": [{"id": "first"}, row, {"id": "last"}]});
        let complete = wallet(settled);
        assert_eq!(
            merged("WALLET", wallet(pending.clone()), complete.clone()),
            complete
        );
        assert_eq!(
            merged("WALLET", complete.clone(), wallet(pending)),
            complete
        );
    }

    #[test]
    fn equally_settled_transfers_keep_the_local_row() {
        let local = json!({"transfers": [{"id": "a", "isSettled": true, "settledAt": 42}]});
        let stored = json!({"transfers": [{"id": "a", "isSettled": true, "settledAt": 43}]});
        assert_eq!(merged("WALLET", local.clone(), stored), local);
    }

    #[test]
    fn empty_allowance_groups_and_journal_take_stored_lists_independently() {
        let wallet = |groups: Value, journal: Value| {
            json!({"paykitPaymentState": {
                "allowances": {"identity": {"groups": groups, "journal": journal}}
            }})
        };
        let local = wallet(json!([]), json!(["local"]));
        let stored = wallet(json!(["theirs"]), json!(["old"]));
        let expected = wallet(json!(["theirs"]), json!(["local"]));
        assert_eq!(merged("WALLET", local, stored), expected);
        let groups_only = wallet(json!(["theirs"]), json!([]));
        assert_eq!(merged("WALLET", groups_only, expected.clone()), expected);
    }

    #[test]
    fn checks_only_allowances_keep_history_but_do_not_revive_dismissed_offers() {
        let wallet = |state| json!({"paykitPaymentState":{"allowances":{"peer":state}}});
        let empty = json!({
            "presentedProposalIds": [], "notifiedRequestIds": [], "unannouncedOfferIds": [],
            "autoPaidSatsByAllowance": {}, "autoPaidRequestIds": []
        });
        let mut stored = json!({
            "presentedProposalIds": ["p"], "notifiedRequestIds": ["n"], "unannouncedOfferIds": ["gone"],
            "autoPaidSatsByAllowance": {"a": 12}, "autoPaidRequestIds": [{"paymentRequestId": "r"}]
        });
        let merged = merged("WALLET", wallet(empty), wallet(stored.clone()));
        stored["unannouncedOfferIds"] = json!([]);
        assert_eq!(merged, wallet(stored));
    }

    #[test]
    fn populated_allowances_combine_seen_ids_but_keep_local_auto_payments() {
        let wallet = |state| json!({"paykitPaymentState":{"allowances":{"peer":state}}});
        let local = json!({
            "presentedProposalIds": ["p1", "p2"], "notifiedRequestIds": ["n1", "n2"],
            "autoPaidSatsByAllowance": {"a": 12}, "autoPaidRequestIds": [{"paymentRequestId": "r1"}]
        });
        let stored = json!({
            "presentedProposalIds": ["p2", "p3"], "notifiedRequestIds": ["n2", "n3"],
            "autoPaidSatsByAllowance": {"a": 19, "b": 7}, "autoPaidRequestIds": [{"paymentRequestId": "r2"}]
        });
        let result = merged("WALLET", wallet(local.clone()), wallet(stored));
        let mut expected = local;
        expected["presentedProposalIds"] = json!(["p1", "p2", "p3"]);
        expected["notifiedRequestIds"] = json!(["n1", "n2", "n3"]);
        assert_eq!(result, wallet(expected));
    }

    #[test]
    fn allowance_checks_merge_as_the_apps_restore_them() {
        let allowance = |floor: u64, spend: &str, ended: &str| {
            json!({"paykitPaymentState": {"allowances": {"pubkyx": {
                "ledgerRevisionFloor": floor,
                "automaticSpends": [{"attemptId": spend}],
                "endedAllowanceIds": [ended],
                "unannouncedOfferIds": [spend],
            }}}})
        };
        assert_eq!(
            merged("WALLET", allowance(3, "s1", "e1"), allowance(5, "s2", "e2")),
            json!({"paykitPaymentState": {"allowances": {"pubkyx": {
                "ledgerRevisionFloor": 5,
                "automaticSpends": [{"attemptId": "s1"}, {"attemptId": "s2"}],
                "endedAllowanceIds": ["e1", "e2"],
                "unannouncedOfferIds": ["s1"],
            }}}})
        );
    }

    fn paykit_state(attempt: Value, proofs: Value) -> Value {
        json!({"paykitPaymentState": {"subscriptions": {}, "pendingProofs": proofs, "activeOnchainAttempt": attempt}})
    }

    fn proof(request: &str, address: &str) -> Value {
        json!({"identity": "pubkyz", "requestId": {"paymentRequestId": request}, "onchainAddress": address})
    }

    fn attempt(request: &str) -> Value {
        json!({"attemptId": "a1", "requestId": {"paymentRequestId": request}, "payerIdentity": "pubkyz"})
    }

    #[test]
    fn an_active_attempt_taken_from_the_other_copy_brings_its_proof() {
        let stored = paykit_state(
            attempt("r1"),
            json!([proof("r1", "bc1q"), proof("r0", "old")]),
        );
        assert_eq!(
            merged("WALLET", paykit_state(Value::Null, json!([])), stored),
            paykit_state(attempt("r1"), json!([proof("r1", "bc1q")]))
        );
    }

    #[test]
    fn a_proof_held_here_for_the_taken_attempts_request_gives_way_to_its_own() {
        let local = json!({"paykitPaymentState": {"pendingProofs": [proof("r1", "stale"), proof("r2", "mine")]}});
        let stored = paykit_state(attempt("r1"), json!([proof("r1", "bc1q")]));
        assert_eq!(
            merged("WALLET", local, stored)["paykitPaymentState"]["pendingProofs"],
            json!([proof("r2", "mine"), proof("r1", "bc1q")])
        );
    }

    #[test]
    fn a_proof_held_here_that_differs_only_by_a_null_field_gives_way_too() {
        let mine = json!({"identity": "pubkyz", "requestId": {"paymentRequestId": "r1", "billingPeriodStartsAt": null}, "onchainAddress": "stale"});
        let local = json!({"paykitPaymentState": {"pendingProofs": [mine]}});
        let stored = paykit_state(attempt("r1"), json!([proof("r1", "bc1q")]));
        assert_eq!(
            merged("WALLET", local, stored)["paykitPaymentState"]["pendingProofs"],
            json!([proof("r1", "bc1q")])
        );
    }

    #[test]
    fn this_phones_active_attempt_keeps_this_phones_proofs() {
        let local = paykit_state(attempt("r2"), json!([proof("r2", "mine")]));
        let stored = paykit_state(attempt("r1"), json!([proof("r1", "bc1q")]));
        assert_eq!(merged("WALLET", local.clone(), stored), local);
    }

    #[test]
    fn lists_that_lose_entries_keep_this_phones_entries() {
        let local =
            json!({"cache": {"sparkSendHashes": ["h1"], "quickPayLedger": {"records": []}}});
        let stored = json!({"cache": {"sparkSendHashes": ["h1", "h2"], "quickPayLedger": {"records": [{"invoicePaymentHash": "q"}]}}});
        assert_eq!(merged("METADATA", local.clone(), stored), local);
    }

    #[test]
    fn the_other_apps_fields_pass_through_and_phone_only_fields_drop() {
        let ios = json!({
            "cache": {"hasSeenShopIntro": true, "dismissedSuggestions": ["a"], "highBalanceIgnoreCount": 1},
            "hwWalletNames": {"w1": "Mine"},
        });
        let android = json!({
            "cache": {
                "deletedActivities": ["bitkit:x"],
                "sparkSendHashes": ["h"],
                "cachedRates": [{"rate": 1}],
                "balance": {"sats": 5},
                "pendingSparkWithdrawal": null,
            },
            "hwWalletNames": {"w1": "Theirs", "w2": "Other"},
        });
        assert_eq!(
            merged("METADATA", ios, android),
            json!({
                "cache": {
                    "hasSeenShopIntro": true,
                    "dismissedSuggestions": ["a"],
                    "highBalanceIgnoreCount": 1,
                    "deletedActivities": ["bitkit:x"],
                    "sparkSendHashes": ["h"],
                },
                "hwWalletNames": {"w1": "Mine", "w2": "Other"},
            })
        );
    }

    #[test]
    fn each_wallet_keeps_its_latest_rename_in_either_direction() {
        let first = json!({"hwWalletNames": {"a": "new a", "b": "old b"},
            "hwWalletRenames": {"a":{"name":"new a","updatedAt":30}, "b":{"name":"old b","updatedAt":10}}});
        let second = json!({"hwWalletNames": {"a": "old a", "b": "new b"},
            "hwWalletRenames": {"a":{"name":"old a","updatedAt":20}, "b":{"name":"new b","updatedAt":40}}});
        let latest = json!({"hwWalletNames": {"a": "new a", "b": "new b"},
            "hwWalletRenames": {"a":{"name":"new a","updatedAt":30}, "b":{"name":"new b","updatedAt":40}}});
        assert_eq!(merged("METADATA", first.clone(), second.clone()), latest);
        assert_eq!(merged("METADATA", second, first), latest);
    }

    #[test]
    fn a_legacy_writer_cannot_give_its_old_name_a_newer_timestamp() {
        // 0.5.27 keeps its old name and passes through the unknown rename record.
        let legacy = json!({"hwWalletNames":{"a":"old","b":"legacy"},
                            "hwWalletRenames":{"a":{"name":"new","updatedAt":300}}});
        let current = json!({"hwWalletNames":{"a":"middle"},
                             "hwWalletRenames":{"a":{"name":"middle","updatedAt":200}}});
        for (local, stored) in [(legacy.clone(), current.clone()), (current, legacy)] {
            let result = merged("METADATA", local, stored);
            assert_eq!(result["hwWalletNames"], json!({"a":"new","b":"legacy"}));
            assert_eq!(
                result["hwWalletRenames"]["a"],
                json!({"name":"new","updatedAt":300})
            );
        }
    }

    #[test]
    fn dated_renames_win_over_legacy_names_regardless_of_backup_time() {
        let legacy = json!({"createdAt": 90, "hwWalletNames": {"a": "old", "b": "legacy"}});
        let dated = json!({"createdAt": 80, "hwWalletNames": {"a": "new"},
                           "hwWalletRenames": {"a": {"name":"new","updatedAt":70}}});
        for (local, stored) in [(legacy.clone(), dated.clone()), (dated, legacy)] {
            let result = merged("METADATA", local, stored);
            assert_eq!(result["hwWalletNames"], json!({"a": "new", "b": "legacy"}));
            assert_eq!(result["hwWalletRenames"]["a"]["updatedAt"], 70);
        }
    }

    #[test]
    fn ties_keep_the_local_name_and_invalid_or_orphaned_renames_are_ignored() {
        let local = json!({"hwWalletNames":{"a":"mine","b":"mine","c":"mine","d":"mine"},
                           "hwWalletRenames":{"a":{"name":"mine","updatedAt":10}}});
        let stored = json!({"hwWalletNames":{"a":"old","b":"old","d":"old"},
            "hwWalletRenames":{"a":{"name":"old","updatedAt":10},"b":{"name":"bad","updatedAt":"later"},
                               "c":{"name":"orphan","updatedAt":40},"d":{"updatedAt":20}}});
        assert_eq!(merged("METADATA", local.clone(), stored), local);
    }

    #[test]
    fn the_send_hashes_seeded_flag_stays_with_its_phone() {
        let local = json!({"cache": {"ldkSendHashes": ["h1"], "ldkHistoryUnseededSince": 10}});
        let stored = json!({"cache": {
            "ldkSendHashes": ["h1", "older"],
            "ldkSendHashesSeeded": true,
            "ldkHistoryUnseededSince": 99,
        }});
        assert_eq!(
            merged("METADATA", local, stored),
            json!({"cache": {"ldkSendHashes": ["h1"]}})
        );
    }

    #[test]
    fn phone_only_fields_drop_when_this_phone_has_no_cache() {
        let stored = json!({"cache": {"balance": {"sats": 5}, "deletedActivities": ["a"]}});
        assert_eq!(
            merged("METADATA", json!({"cache": null}), stored.clone()),
            json!({"cache": {"deletedActivities": ["a"]}})
        );
        assert_eq!(
            merged("METADATA", stored, json!({})),
            json!({"cache": {"deletedActivities": ["a"]}})
        );
    }

    #[test]
    fn counters_compare_exactly_past_float_precision() {
        let wallet = |index: u64| json!({"privatePaykitHighestReservedReceiveIndexByAddressType": {"t": index}});
        let big = u64::MAX - 1;
        assert_eq!(
            merged("WALLET", wallet(big), wallet(big + 1)),
            wallet(big + 1)
        );
    }

    #[test]
    fn flags_or_and_null_counts_as_missing() {
        let local = json!({"cache": {"hasSeenShopIntro": false, "deletedActivities": null}});
        let stored = json!({"cache": {"hasSeenShopIntro": true, "deletedActivities": ["a"]}});
        assert_eq!(
            merged("METADATA", local, stored),
            json!({"cache": {"hasSeenShopIntro": true, "deletedActivities": ["a"]}})
        );
        let android = json!({"cache": {"pendingSparkWithdrawal": null}});
        assert_eq!(
            merged("METADATA", android.clone(), json!({"cache": {}})),
            android
        );
    }

    #[test]
    fn a_stored_copy_that_is_not_an_object_is_undecodable() {
        let result = vss_merge_json("WALLET".into(), b"{}".to_vec(), b"[1]".to_vec());
        assert!(matches!(
            result,
            Err(VssMergeHandlerError::Undecodable { .. })
        ));
        let result = vss_merge_json("SETTINGS".into(), b"{}".to_vec(), b"{}".to_vec());
        assert!(matches!(result, Err(VssMergeHandlerError::Failed { .. })));
    }
}
