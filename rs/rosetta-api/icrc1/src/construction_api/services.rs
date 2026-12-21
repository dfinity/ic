use super::types::{
    ConstructionMetadataRequestOptions, ConstructionPayloadsRequestMetadata, SignedTransaction,
    UnsignedTransaction,
};
use super::utils::{
    extract_caller_principal_from_rosetta_core_operation, handle_construction_combine,
    handle_construction_hash, handle_construction_parse, handle_construction_payloads,
    handle_construction_submit,
};
use crate::common::constants::{
    INGRESS_INTERVAL_OVERLAP, MAX_INGRESS_WINDOW, MAX_MEMO_LENGTH_BYTES,
};
use crate::common::types::Error;
use candid::Principal;
use ic_base_types::{CanisterId, PrincipalId};
use icrc_ledger_agent::{CallMode, Icrc1Agent};
use icrc_ledger_types::icrc1::account::Account;
use num_bigint::BigInt;
use rosetta_core::objects::{Amount, Currency, Operation, Signature};
use rosetta_core::response_types::*;
use rosetta_core::{
    convert::principal_id_from_public_key, objects::PublicKey,
    response_types::ConstructionDeriveResponse,
};
use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

pub fn construction_derive(public_key: PublicKey) -> Result<ConstructionDeriveResponse, Error> {
    let principal_id: PrincipalId = principal_id_from_public_key(&public_key)
        .map_err(|err| Error::parsing_unsuccessful(&err))?;
    let account: Account = principal_id.0.into();
    Ok(ConstructionDeriveResponse::new(None, Some(account.into())))
}

pub fn construction_preprocess(
    operations: Vec<Operation>,
) -> Result<ConstructionPreprocessResponse, Error> {
    let required_public_keys = if !operations.is_empty() {
        let caller: Account = extract_caller_principal_from_rosetta_core_operation(operations)
            .map_err(|err| Error::processing_construction_failed(&err))?
            .into();
        Some(vec![caller.into()])
    } else {
        None
    };

    Ok(ConstructionPreprocessResponse {
        options: Some(
            ConstructionMetadataRequestOptions {
                suggested_fee: true,
            }
            .try_into()
            .map_err(|err| Error::processing_construction_failed(&err))?,
        ),
        required_public_keys,
    })
}

pub async fn construction_metadata(
    options: ConstructionMetadataRequestOptions,
    icrc1_agent: Arc<Icrc1Agent>,
    currency: Currency,
) -> Result<ConstructionMetadataResponse, Error> {
    Ok(ConstructionMetadataResponse {
        metadata: serde_json::map::Map::new(),
        suggested_fee: if options.suggested_fee {
            Some(
                icrc1_agent
                    .fee(CallMode::Query)
                    .await
                    .map(|fee| vec![Amount::new(BigInt::from(fee.0), currency)])
                    .map_err(|err| Error::ledger_communication_unsuccessful(&err))?,
            )
        } else {
            None
        },
    })
}

pub async fn construction_submit(
    signed_transaction: String,
    icrc1_ledger_id: CanisterId,
    icrc1_agent: Arc<Icrc1Agent>,
) -> Result<ConstructionSubmitResponse, Error> {
    let signed_transaction = SignedTransaction::from_str(&signed_transaction)
        .map_err(|err| Error::parsing_unsuccessful(&err))?;

    handle_construction_submit(signed_transaction, icrc1_ledger_id.into(), icrc1_agent)
        .await
        .map_err(|err| Error::processing_construction_failed(&err))
}

pub fn construction_hash(
    signed_transaction: String,
    ledger_id: Principal,
) -> Result<ConstructionHashResponse, Error> {
    let signed_transaction = SignedTransaction::from_str(&signed_transaction)
        .map_err(|err| Error::parsing_unsuccessful(&err))?;

    handle_construction_hash(signed_transaction, ledger_id)
        .map_err(|err| Error::processing_construction_failed(&err))
}

pub fn construction_combine(
    unsigned_transaction: String,
    signatures: Vec<Signature>,
    ledger_id: Principal,
) -> Result<ConstructionCombineResponse, Error> {
    let unsigned_transaction = UnsignedTransaction::from_str(&unsigned_transaction)
        .map_err(|err| Error::parsing_unsuccessful(&err))?;

    handle_construction_combine(unsigned_transaction, signatures, ledger_id)
        .map_err(|err| Error::processing_construction_failed(&err))
}

/// Validate the caller-provided ingress window before it is expanded into a
/// list of ingress expiries.
///
/// Rejects windows that would make the expiry loop iterate an excessive (or, on
/// arithmetic wraparound, unbounded) number of times. It enforces that:
/// - `ingress_start` is strictly before `ingress_end` (an empty or reversed
///   window would otherwise produce an empty/degenerate set of payloads),
/// - the span `ingress_end - ingress_start` must not exceed 24h, and
/// - `ingress_end` must not be more than 24h in the future, which also rejects
///   the near-`u64::MAX` payloads that would otherwise wrap the loop counter.
fn validate_ingress_window(now: u64, ingress_start: u64, ingress_end: u64) -> Result<(), Error> {
    let max_window = MAX_INGRESS_WINDOW.as_nanos() as u64;
    if ingress_start >= ingress_end {
        return Err(Error::processing_construction_failed(&format!(
            "Ingress start should start before ingress end: Start: {ingress_start}, End: {ingress_end}"
        )));
    }
    if ingress_end.saturating_sub(ingress_start) > max_window {
        return Err(Error::processing_construction_failed(&format!(
            "The ingress window (ingress_end - ingress_start) must not exceed {} hours: Start: {ingress_start}, End: {ingress_end}",
            MAX_INGRESS_WINDOW.as_secs() / 3600
        )));
    }
    if ingress_end.saturating_sub(now) > max_window {
        return Err(Error::processing_construction_failed(&format!(
            "ingress_end must not be more than {} hours in the future: Current time: {now}, End: {ingress_end}",
            MAX_INGRESS_WINDOW.as_secs() / 3600
        )));
    }
    Ok(())
}

/// Validate the caller-provided memo before it is copied into every envelope.
///
/// The memo is part of the canister method arguments, which are replicated once
/// per ingress expiry, so an unbounded memo would be amplified by up to the
/// number of expiries in the (at most 24h) ingress window.
fn validate_memo(memo: Option<&[u8]>) -> Result<(), Error> {
    if let Some(memo) = memo
        && memo.len() > MAX_MEMO_LENGTH_BYTES
    {
        return Err(Error::processing_construction_failed(&format!(
            "The memo must not be longer than {MAX_MEMO_LENGTH_BYTES} bytes: Length: {}",
            memo.len()
        )));
    }
    Ok(())
}

pub fn construction_payloads(
    operations: Vec<Operation>,
    metadata: Option<ConstructionPayloadsRequestMetadata>,
    ledger_id: &Principal,
    public_keys: Vec<PublicKey>,
    now: SystemTime,
) -> Result<ConstructionPayloadsResponse, Error> {
    // The interval between each ingress message
    // The permitted drift makes sure that intervals are overlapping and there are no edge cases when trying to submit to the IC
    let ingress_interval: u64 =
        (ic_limits::MAX_INGRESS_TTL - ic_limits::PERMITTED_DRIFT).as_nanos() as u64;

    let now = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;

    let mut ingress_start = metadata
        .as_ref()
        .and_then(|meta| meta.ingress_start)
        .unwrap_or(now);

    let ingress_end = metadata
        .as_ref()
        .and_then(|meta| meta.ingress_end)
        .unwrap_or(ingress_start.saturating_add(ingress_interval));

    let created_at_time = metadata
        .as_ref()
        .and_then(|meta| meta.created_at_time)
        .unwrap_or(now);

    let memo = metadata.and_then(|meta| meta.memo);
    validate_memo(memo.as_deref())?;
    let memo = memo.map(|memo| memo.into());

    if ingress_end < now + ingress_interval {
        return Err(Error::processing_construction_failed(&format!(
            "Ingress end should be at least one interval from the current time: Current time: {now}, End: {ingress_end}"
        )));
    }

    validate_ingress_window(now, ingress_start, ingress_end)?;

    // Every ingress message sent to the IC has an expiry timestamp until which the signature associated with that message is valid
    // To support a longer overall timeframe than one interval, we can send multiple ingress messages with two signable contents each
    let mut ingress_expiries = vec![];
    while ingress_start < ingress_end {
        ingress_expiries.push(ingress_start + ingress_interval);
        ingress_start +=
            ingress_interval.saturating_sub(INGRESS_INTERVAL_OVERLAP.as_nanos() as u64);
    }

    // ICRC Rosetta only supports one transaction per request
    // Each transaction has exactly one PublicKey that is associated with the entity making the call to the ledger
    if public_keys.is_empty() {
        return Err(Error::processing_construction_failed(
            &"public_keys should not be empty",
        ));
    }

    if public_keys.len() > 1 {
        return Err(Error::processing_construction_failed(
            &"Only one public key is supported",
        ));
    }

    let sender_public_key = public_keys[0].clone();

    handle_construction_payloads(
        operations,
        created_at_time,
        memo,
        *ledger_id,
        sender_public_key,
        ingress_expiries,
    )
    .map_err(|err| Error::processing_construction_failed(&err))
}

pub fn construction_parse(
    transaction_string: String,
    transaction_is_signed: bool,
    currency: Currency,
    ledger_id: Principal,
) -> Result<ConstructionParseResponse, Error> {
    let (ingress_expiry_start, ingress_expiry_end, envelope_contents) = if transaction_is_signed {
        let signed_transaction = SignedTransaction::from_str(&transaction_string)
            .map_err(|err| Error::parsing_unsuccessful(&err))?;
        (
            signed_transaction.get_lowest_ingress_expiry(),
            signed_transaction.get_highest_ingress_expiry(),
            signed_transaction
                .envelopes
                .into_iter()
                .map(|envelope| envelope.content.into_owned())
                .collect(),
        )
    } else {
        let unsigned_transaction = UnsignedTransaction::from_str(&transaction_string)
            .map_err(|err| Error::parsing_unsuccessful(&err))?;
        (
            unsigned_transaction.get_lowest_ingress_expiry(),
            unsigned_transaction.get_highest_ingress_expiry(),
            unsigned_transaction.envelope_contents,
        )
    };

    handle_construction_parse(
        envelope_contents,
        currency,
        ledger_id,
        ingress_expiry_start,
        ingress_expiry_end,
        transaction_is_signed,
    )
    .map_err(|err| Error::processing_construction_failed(&err))
}

#[cfg(test)]
mod tests;
