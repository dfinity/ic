//! Checks that the envelopes of a transaction are interchangeable and
//! addressed to the ledger of the requested network.
//!
//! A transaction carries one envelope per ingress expiry, and
//! `/construction/submit` broadcasts whichever one is currently valid.
//! `/construction/parse`, `/construction/hash`, `/construction/combine` and
//! `/construction/submit` read a transaction through [`representative_call`],
//! so the call they describe stands for the one that is sent.

use super::types::CanisterMethodName;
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
    verify_target(representative, ledger_id)?;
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

fn verify_target(call: &EnvelopeContent, ledger_id: Principal) -> anyhow::Result<()> {
    let EnvelopeContent::Call {
        canister_id,
        method_name,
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
    method_name
        .parse::<CanisterMethodName>()
        .with_context(|| format!("The transaction calls unsupported method {method_name:?}"))?;
    Ok(())
}

#[cfg(test)]
mod tests;
