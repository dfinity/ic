use super::*;
use candid::{Encode, Nat};
use icrc_ledger_types::icrc1::account::Account;
use icrc_ledger_types::icrc1::transfer::TransferArg;
use icrc_ledger_types::icrc2::approve::ApproveArgs;
use icrc_ledger_types::icrc2::transfer_from::TransferFromArgs;

const SUPPORTED_METHODS: [&str; 3] = ["icrc1_transfer", "icrc2_approve", "icrc2_transfer_from"];

/// The arguments `/construction/payloads` would encode for `method_name`.
fn method_args(method_name: &str, created_at_time: Option<u64>) -> Vec<u8> {
    let account = Account::from(Principal::from_slice(&[3]));
    match method_name {
        "icrc1_transfer" => Encode!(&TransferArg {
            from_subaccount: None,
            to: account,
            fee: None,
            created_at_time,
            memo: None,
            amount: Nat::from(1_u64),
        }),
        "icrc2_approve" => Encode!(&ApproveArgs {
            from_subaccount: None,
            spender: account,
            amount: Nat::from(1_u64),
            expected_allowance: None,
            expires_at: None,
            fee: None,
            memo: None,
            created_at_time,
        }),
        "icrc2_transfer_from" => Encode!(&TransferFromArgs {
            spender_subaccount: None,
            from: account,
            to: account,
            amount: Nat::from(1_u64),
            fee: None,
            memo: None,
            created_at_time,
        }),
        _ => panic!("unexpected method {method_name}"),
    }
    .unwrap()
}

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
            arg: method_args("icrc1_transfer", Some(1)),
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

fn ledger_id() -> Principal {
    Call::default().canister_id
}

fn assert_rejected(envelope_contents: &[EnvelopeContent], expected: &str) {
    let err = representative_call(envelope_contents, ledger_id()).unwrap_err();
    assert!(
        err.to_string().contains(expected),
        "unexpected error: {err}"
    );
}

#[test]
fn envelopes_differing_only_in_ingress_expiry_and_nonce_are_accepted() {
    let envelope_contents = honest_envelopes();
    let representative = representative_call(&envelope_contents, ledger_id()).unwrap();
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
            arg: method_args("icrc1_transfer", Some(2)),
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

#[test]
fn a_call_to_another_canister_is_rejected() {
    let envelope_contents = honest_envelopes();
    let err = representative_call(&envelope_contents, Principal::from_slice(&[9])).unwrap_err();
    assert!(
        err.to_string().contains("not the ledger"),
        "unexpected error: {err}"
    );
}

#[test]
fn a_call_to_an_unsupported_method_is_rejected() {
    let envelope_contents: Vec<_> = (0..3_usize)
        .map(|index| {
            Call {
                nonce: Some(index.to_ne_bytes().to_vec()),
                method_name: "icrc1_balance_of".to_string(),
                ..Call::default()
            }
            .envelope(index as u64 + 1)
        })
        .collect();
    assert_rejected(&envelope_contents, "unsupported method");
}

#[test]
fn every_supported_method_is_accepted() {
    for method_name in SUPPORTED_METHODS {
        let envelope_contents = [Call {
            method_name: method_name.to_string(),
            arg: method_args(method_name, Some(1)),
            ..Call::default()
        }
        .envelope(1)];
        assert!(
            representative_call(&envelope_contents, ledger_id()).is_ok(),
            "{method_name} was rejected"
        );
    }
}

#[test]
fn a_call_without_created_at_time_is_rejected() {
    for method_name in SUPPORTED_METHODS {
        let envelope_contents: Vec<_> = (0..3_usize)
            .map(|index| {
                Call {
                    nonce: Some(index.to_ne_bytes().to_vec()),
                    method_name: method_name.to_string(),
                    arg: method_args(method_name, None),
                    ..Call::default()
                }
                .envelope(index as u64 + 1)
            })
            .collect();
        assert_rejected(&envelope_contents, "does not set created_at_time");
    }
}

#[test]
fn a_call_whose_args_do_not_decode_is_rejected() {
    let envelope_contents = [Call {
        arg: vec![1, 2, 3],
        ..Call::default()
    }
    .envelope(1)];
    assert_rejected(&envelope_contents, "Could not decode transfer args");
}
