//! Checks that the envelopes of a transaction are interchangeable, addressed
//! to the ledger of the requested network, and deduplicated by that ledger.
//!
//! A transaction carries one envelope per ingress expiry, and
//! `/construction/submit` broadcasts whichever one is currently valid.
//! `/construction/parse`, `/construction/hash`, `/construction/combine` and
//! `/construction/submit` read a transaction through [`representative_call`],
//! so the call they describe stands for the one that is sent.

use super::types::CanisterMethodName;
use super::utils::build_icrc1_transaction_from_canister_method_args;
use anyhow::{Context, bail};
use candid::Principal;
use ic_agent::agent::EnvelopeContent;

/// Returns the call that stands for every envelope of a transaction.
///
/// Every envelope must be a call, and the calls must be the same up to
/// `ingress_expiry` and `nonce`. `/construction/payloads` builds envelopes
/// exactly this way, numbering them with the nonce, which only makes their
/// message ids distinct and does not change what the ledger executes.
///
/// The call must also be addressed to `ledger_id`, the ledger of the requested
/// network, and call a method that `/construction/payloads` produces. The
/// operations are displayed in that ledger's token, so a call to any other
/// canister would be described as something it is not.
///
/// Finally, the call must set `created_at_time`, as `/construction/payloads`
/// always does. Since the envelopes have distinct message ids, the IC does not
/// recognize them as the same message, and only the ledger's deduplication,
/// which applies to calls that set `created_at_time`, keeps the call from being
/// executed once per envelope. Because the calls are identical, they all carry
/// the same `created_at_time`, so the ledger treats them as one transaction.
pub fn representative_call<'a>(
    envelope_contents: impl IntoIterator<Item = &'a EnvelopeContent>,
    ledger_id: Principal,
) -> anyhow::Result<&'a EnvelopeContent> {
    let mut envelope_contents = envelope_contents.into_iter();
    let representative = envelope_contents
        .next()
        .context("No valid envelopes found in the transaction")?;
    let expected = call_without_expiry_and_nonce(representative)?;
    for envelope_content in envelope_contents {
        if call_without_expiry_and_nonce(envelope_content)? != expected {
            bail!(
                "The envelopes of a transaction must differ only in their ingress expiry and \
                 nonce. Refusing a transaction whose envelopes carry different calls, since the \
                 one that gets submitted need not be the one described."
            );
        }
    }
    verify_call(representative, ledger_id)?;
    Ok(representative)
}

/// Identifies a call by its request id with the ingress expiry and nonce
/// cleared. The request id covers every field of the call, so fields added to
/// `EnvelopeContent::Call` later are covered too.
fn call_without_expiry_and_nonce(envelope_content: &EnvelopeContent) -> anyhow::Result<[u8; 32]> {
    let mut call = envelope_content.clone();
    match &mut call {
        EnvelopeContent::Call {
            ingress_expiry,
            nonce,
            ..
        } => {
            *ingress_expiry = 0;
            *nonce = None;
        }
        _ => bail!(
            "Wrong EnvelopeContent type, expected EnvelopeContent::Call, got {:?}",
            envelope_content
        ),
    }
    Ok(*call.to_request_id())
}

fn verify_call(call: &EnvelopeContent, ledger_id: Principal) -> anyhow::Result<()> {
    let EnvelopeContent::Call {
        canister_id,
        method_name,
        sender,
        arg,
        ..
    } = call
    else {
        bail!("Wrong EnvelopeContent type, expected EnvelopeContent::Call, got {call:?}");
    };
    if *canister_id != ledger_id {
        bail!(
            "The transaction calls canister {canister_id}, not the ledger {ledger_id} of the \
             requested network. Refusing to describe it in this ledger's token."
        );
    }
    let canister_method_name = method_name
        .parse::<CanisterMethodName>()
        .with_context(|| format!("The transaction calls unsupported method {method_name:?}"))?;
    let transaction = build_icrc1_transaction_from_canister_method_args(
        &canister_method_name,
        sender,
        arg.clone(),
    )?;
    if transaction.created_at_time.is_none() {
        bail!(
            "The transaction does not set created_at_time. Refusing it, since without \
             created_at_time the ledger does not deduplicate its envelopes and could execute it \
             once per envelope."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
