//! Checks that the envelopes of a transaction are interchangeable.
//!
//! A transaction carries one envelope per ingress expiry, and
//! `/construction/submit` broadcasts whichever one is currently valid.
//! `/construction/parse`, `/construction/hash`, `/construction/combine` and
//! `/construction/submit` read a transaction through [`representative_call`],
//! so the call they describe stands for the one that is sent.

use anyhow::{Context, bail};
use ic_agent::agent::EnvelopeContent;

/// Returns the call that stands for every envelope of a transaction.
///
/// Every envelope must be a call, and the calls must be the same up to
/// `ingress_expiry` and `nonce`. `/construction/payloads` builds envelopes
/// exactly this way, numbering them with the nonce, which only makes their
/// message ids distinct and does not change what the ledger executes.
pub fn representative_call<'a>(
    envelope_contents: impl IntoIterator<Item = &'a EnvelopeContent>,
) -> anyhow::Result<&'a EnvelopeContent> {
    let mut envelope_contents = envelope_contents.into_iter();
    let representative = envelope_contents
        .next()
        .context("No valid envelopes found in the transaction")?;
    let expected = call_without_expiry_and_nonce(representative)?;
    for envelope_content in envelope_contents {
        if call_without_expiry_and_nonce(envelope_content)? != expected {
            bail!(
                "The envelopes of a transaction must differ only in their ingress expiry \
                 and nonce. Refusing a transaction whose envelopes carry different calls, since the one \
                 that gets submitted need not be the one described."
            );
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use candid::Principal;

    #[derive(Clone)]
    struct Call {
        nonce: Option<Vec<u8>>,
        sender: Principal,
        canister_id: Principal,
        method_name: String,
        arg: Vec<u8>,
    }

    impl Default for Call {
        fn default() -> Self {
            Self {
                nonce: None,
                sender: Principal::from_slice(&[1]),
                canister_id: Principal::from_slice(&[2]),
                method_name: "icrc1_transfer".to_string(),
                arg: vec![1, 2, 3],
            }
        }
    }

    impl Call {
        fn envelope(self, ingress_expiry: u64) -> EnvelopeContent {
            EnvelopeContent::Call {
                nonce: self.nonce,
                ingress_expiry,
                sender: self.sender,
                canister_id: self.canister_id,
                method_name: self.method_name,
                arg: self.arg,
                sender_info: None,
            }
        }
    }

    /// Envelopes as `/construction/payloads` builds them: numbered by their nonce.
    fn honest_envelopes() -> Vec<EnvelopeContent> {
        (0..3_usize)
            .map(|index| {
                Call {
                    nonce: Some(index.to_ne_bytes().to_vec()),
                    ..Call::default()
                }
                .envelope(index as u64 + 1)
            })
            .collect()
    }

    fn assert_rejected(envelope_contents: &[EnvelopeContent], expected: &str) {
        let err = representative_call(envelope_contents).unwrap_err();
        assert!(
            err.to_string().contains(expected),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn envelopes_differing_only_in_ingress_expiry_and_nonce_are_accepted() {
        let envelope_contents = honest_envelopes();
        let representative = representative_call(&envelope_contents).unwrap();
        assert_eq!(representative.ingress_expiry(), 1);
    }

    #[test]
    fn no_envelope_is_rejected() {
        assert_rejected(&[], "No valid envelopes");
    }

    #[test]
    fn a_non_call_envelope_is_rejected() {
        let read_state = EnvelopeContent::ReadState {
            ingress_expiry: 4,
            sender: Principal::from_slice(&[1]),
            paths: vec![],
        };
        let mut envelope_contents = honest_envelopes();
        envelope_contents.push(read_state.clone());
        assert_rejected(&envelope_contents, "expected EnvelopeContent::Call");
        assert_rejected(&[read_state], "expected EnvelopeContent::Call");
    }

    #[test]
    fn envelopes_differing_in_any_call_field_are_rejected() {
        let changed_calls = [
            Call {
                sender: Principal::from_slice(&[9]),
                ..Call::default()
            },
            Call {
                canister_id: Principal::from_slice(&[9]),
                ..Call::default()
            },
            Call {
                method_name: "icrc2_approve".to_string(),
                ..Call::default()
            },
            Call {
                arg: vec![1, 2, 3, 4],
                ..Call::default()
            },
        ];
        for changed_call in changed_calls {
            // A changed call is refused wherever it appears, including as the
            // envelope that expires last, which is the one submit picks.
            for position in 0..3 {
                let mut envelope_contents = honest_envelopes();
                envelope_contents[position] = Call {
                    nonce: Some(position.to_ne_bytes().to_vec()),
                    ..changed_call.clone()
                }
                .envelope(position as u64 + 1);
                assert_rejected(
                    &envelope_contents,
                    "differ only in their ingress expiry and nonce",
                );
            }
        }
    }
}
