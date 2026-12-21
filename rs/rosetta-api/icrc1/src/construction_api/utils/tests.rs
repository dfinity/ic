use super::*;
use ic_agent::Identity;
use ic_icrc1_test_utils::DEFAULT_TRANSFER_FEE;
use ic_icrc1_test_utils::LedgerEndpointArg;
use ic_icrc1_test_utils::minter_identity;
use ic_icrc1_test_utils::valid_transactions_strategy;
use proptest::strategy::Strategy;
use proptest::test_runner::Config as TestRunnerConfig;
use proptest::test_runner::TestRunner;
use std::time::SystemTime;

const NUM_TEST_CASES: u32 = 10;
const NUM_BLOCKS: usize = 10;

#[test]
fn test_transfer_arg_conversion() {
    let mut runner = TestRunner::new(TestRunnerConfig {
        max_shrink_iters: 0,
        cases: NUM_TEST_CASES,
        ..Default::default()
    });

    runner
        .run(
            &(valid_transactions_strategy(
                Arc::new(minter_identity()),
                DEFAULT_TRANSFER_FEE,
                NUM_BLOCKS,
                SystemTime::now(),
            )
            .no_shrink()),
            |args_with_caller| {
                for arg_with_caller in args_with_caller.into_iter() {
                    let (canister_method_name, candid_bytes) = match &arg_with_caller.arg {
                        LedgerEndpointArg::TransferArg(args) => {
                            (CanisterMethodName::Icrc1Transfer, Encode!(&args).unwrap())
                        }
                        LedgerEndpointArg::ApproveArg(args) => {
                            (CanisterMethodName::Icrc2Approve, Encode!(&args).unwrap())
                        }
                        LedgerEndpointArg::TransferFromArg(args) => (
                            CanisterMethodName::Icrc2TransferFrom,
                            Encode!(&args).unwrap(),
                        ),
                    };

                    let icrc1_transaction = build_icrc1_transaction_from_canister_method_args(
                        &canister_method_name,
                        &arg_with_caller.caller.sender().unwrap(),
                        candid_bytes,
                    )
                    .unwrap();

                    match arg_with_caller.arg {
                        LedgerEndpointArg::TransferArg(args) => {
                            // ICRC Rosetta only supports transfer and approve operations, no burn or mint
                            match icrc1_transaction.operation {
                                crate::common::storage::types::IcrcOperation::Transfer {
                                    to,
                                    amount,
                                    from,
                                    fee,
                                    ..
                                } => {
                                    assert_eq!(to, args.to);
                                    assert_eq!(args.amount, amount);
                                    assert_eq!(
                                        from,
                                        Account {
                                            owner: arg_with_caller.caller.sender().unwrap(),
                                            subaccount: args.from_subaccount
                                        }
                                    );
                                    assert_eq!(fee, args.fee);
                                    assert_eq!(args.memo, icrc1_transaction.memo);
                                    assert_eq!(
                                        args.created_at_time,
                                        icrc1_transaction.created_at_time
                                    );
                                }
                                _ => panic!("Operation type mismatch"),
                            }
                        }
                        LedgerEndpointArg::ApproveArg(args) => {
                            // ICRC Rosetta only supports transfer and approve operations, no burn or mint
                            match icrc1_transaction.operation {
                                crate::common::storage::types::IcrcOperation::Approve {
                                    spender,
                                    amount,
                                    from,
                                    fee,
                                    expected_allowance,
                                    expires_at,
                                } => {
                                    assert_eq!(spender, args.spender);
                                    assert_eq!(amount, args.amount);
                                    assert_eq!(
                                        from,
                                        Account {
                                            owner: arg_with_caller.caller.sender().unwrap(),
                                            subaccount: args.from_subaccount
                                        }
                                    );
                                    assert_eq!(fee, args.fee);
                                    assert_eq!(expected_allowance, args.expected_allowance);
                                    assert_eq!(expires_at, args.expires_at);
                                    assert_eq!(icrc1_transaction.memo, args.memo);
                                    assert_eq!(
                                        icrc1_transaction.created_at_time,
                                        args.created_at_time
                                    );
                                }
                                _ => panic!("Operation type mismatch"),
                            }
                        }
                        LedgerEndpointArg::TransferFromArg(args) => {
                            match icrc1_transaction.operation {
                                crate::common::storage::types::IcrcOperation::Transfer {
                                    to,
                                    amount,
                                    from,
                                    fee,
                                    ..
                                } => {
                                    assert_eq!(to, args.to);
                                    assert_eq!(args.amount, amount);
                                    assert_eq!(from, args.from);
                                    assert_eq!(fee, args.fee);
                                    assert_eq!(args.memo, icrc1_transaction.memo);
                                    assert_eq!(
                                        args.created_at_time,
                                        icrc1_transaction.created_at_time
                                    );
                                }
                                _ => panic!("Operation type mismatch"),
                            }
                        }
                    }
                }
                Ok(())
            },
        )
        .unwrap();
}

fn account_with_subaccount() -> Account {
    Account {
        owner: Principal::from_slice(&[0xff; 29]),
        subaccount: Some([0xff; 32]),
    }
}

fn u256_max() -> candid::Nat {
    candid::Nat::from(num_bigint::BigUint::from_bytes_be(&[0xff; 32]))
}

fn largest_supported_operations() -> Vec<crate::common::storage::types::IcrcOperation> {
    use crate::common::storage::types::IcrcOperation;
    vec![
        IcrcOperation::Approve {
            from: account_with_subaccount(),
            spender: account_with_subaccount(),
            amount: u256_max(),
            expected_allowance: Some(u256_max()),
            expires_at: Some(u64::MAX),
            fee: Some(u256_max()),
        },
        IcrcOperation::Transfer {
            from: account_with_subaccount(),
            to: account_with_subaccount(),
            spender: Some(account_with_subaccount()),
            amount: u256_max(),
            fee: Some(u256_max()),
        },
        IcrcOperation::Transfer {
            from: account_with_subaccount(),
            to: account_with_subaccount(),
            spender: None,
            amount: u256_max(),
            fee: Some(u256_max()),
        },
    ]
}

#[test]
fn test_largest_supported_canister_method_args_are_accepted() {
    for operation in largest_supported_operations() {
        let args = build_icrc1_ledger_canister_method_args(
            operation,
            Some(Memo::from(vec![0xff_u8; 1024])),
            u64::MAX,
        )
        .unwrap();
        assert!(validate_canister_method_args_size(&args).is_ok());
    }
}

#[test]
fn test_oversized_canister_method_args_are_rejected() {
    assert!(validate_canister_method_args_size(&[0_u8; MAX_CANISTER_METHOD_ARGS_BYTES]).is_ok());
    for operation in largest_supported_operations() {
        let args = build_icrc1_ledger_canister_method_args(
            operation,
            Some(Memo::from(vec![0xff_u8; MAX_CANISTER_METHOD_ARGS_BYTES])),
            u64::MAX,
        )
        .unwrap();
        let err = validate_canister_method_args_size(&args).unwrap_err();
        assert!(
            err.to_string()
                .contains("canister method arguments must not be longer"),
            "unexpected error: {err}"
        );
    }
}

fn transfer_rosetta_core_operations() -> Vec<Operation> {
    icrc1_operation_to_rosetta_core_operations(
        crate::common::storage::types::IcrcOperation::Transfer {
            from: account_with_subaccount(),
            to: account_with_subaccount(),
            spender: None,
            amount: candid::Nat::from(1_u64),
            fee: None,
        },
        test_currency(),
        None,
    )
    .unwrap()
}

fn test_currency() -> Currency {
    Currency {
        symbol: "XTST".to_string(),
        decimals: 8,
        metadata: None,
    }
}

fn call_envelope_content(arg: Vec<u8>, ingress_expiry: u64) -> EnvelopeContent {
    EnvelopeContent::Call {
        canister_id: Principal::anonymous(),
        method_name: CanisterMethodName::Icrc1Transfer.to_string(),
        arg,
        nonce: None,
        sender: account_with_subaccount().owner,
        ingress_expiry,
        sender_info: None,
    }
}

fn oversized_transfer_args() -> Vec<u8> {
    Encode!(&TransferArg {
        from_subaccount: None,
        to: account_with_subaccount(),
        fee: None,
        created_at_time: None,
        memo: Some(Memo::from(vec![0xff_u8; MAX_CANISTER_METHOD_ARGS_BYTES])),
        amount: candid::Nat::from(1_u64),
    })
    .unwrap()
}

#[test]
fn test_construction_payloads_rejects_oversized_canister_method_args() {
    let err = handle_construction_payloads(
        transfer_rosetta_core_operations(),
        0,
        Some(Memo::from(vec![0xff_u8; MAX_CANISTER_METHOD_ARGS_BYTES])),
        Principal::anonymous(),
        PublicKey::new(
            hex::encode([0_u8; 32]),
            rosetta_core::objects::CurveType::Edwards25519,
        ),
        vec![1],
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("canister method arguments must not be longer"),
        "unexpected error: {err}"
    );
}

#[test]
fn test_construction_parse_and_hash_reject_oversized_canister_method_args() {
    let envelope_content = call_envelope_content(oversized_transfer_args(), 1);

    let err = build_transaction_hash_from_envelope_content(&envelope_content).unwrap_err();
    assert!(
        err.to_string()
            .contains("canister method arguments must not be longer"),
        "unexpected error: {err}"
    );

    let err = handle_construction_parse(
        vec![envelope_content],
        test_currency(),
        Principal::anonymous(),
        Some(1),
        Some(1),
        false,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("canister method arguments must not be longer"),
        "unexpected error: {err}"
    );
}

/// Length of the `vec null` in the args built by the tests below. It is encoded with this
/// length and then patched to `DECLARED_VEC_LEN`, which is far too long to skip.
const ENCODED_VEC_LEN: u64 = 1_234_567;
const DECLARED_VEC_LEN: u64 = 100_000_000;

fn leb128(mut n: u64) -> Vec<u8> {
    let mut bytes = vec![];
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            bytes.push(byte);
            return bytes;
        }
        bytes.push(byte | 0x80);
    }
}

/// Replaces the length of the single `vec null` in `args` with `DECLARED_VEC_LEN`.
fn with_declared_vec_len(args: Vec<u8>) -> Vec<u8> {
    let encoded = leb128(ENCODED_VEC_LEN);
    let positions: Vec<usize> = args
        .windows(encoded.len())
        .enumerate()
        .filter(|(_, window)| *window == encoded.as_slice())
        .map(|(pos, _)| pos)
        .collect();
    assert_eq!(positions.len(), 1, "the vec length must occur exactly once");
    let pos = positions[0];
    [
        &args[..pos],
        &leb128(DECLARED_VEC_LEN),
        &args[pos + encoded.len()..],
    ]
    .concat()
}

fn zero_sized_vec() -> Vec<()> {
    vec![(); ENCODED_VEC_LEN as usize]
}

fn transfer_arg() -> TransferArg {
    TransferArg {
        from_subaccount: None,
        to: account_with_subaccount(),
        fee: None,
        created_at_time: None,
        memo: None,
        amount: candid::Nat::from(1_u64),
    }
}

/// `TransferArg` args followed by a long `vec null` argument.
fn transfer_args_with_trailing_vec() -> Vec<u8> {
    with_declared_vec_len(Encode!(&transfer_arg(), &zero_sized_vec()).unwrap())
}

/// `TransferArg` args with an extra long `vec null` record field.
fn transfer_args_with_extra_field() -> Vec<u8> {
    #[derive(candid::CandidType)]
    struct TransferArgWithExtraField {
        from_subaccount: Option<icrc_ledger_types::icrc1::account::Subaccount>,
        to: Account,
        fee: Option<candid::Nat>,
        created_at_time: Option<u64>,
        memo: Option<Memo>,
        amount: candid::Nat,
        extra: Vec<()>,
    }
    with_declared_vec_len(
        Encode!(&TransferArgWithExtraField {
            from_subaccount: None,
            to: account_with_subaccount(),
            fee: None,
            created_at_time: None,
            memo: None,
            amount: candid::Nat::from(1_u64),
            extra: zero_sized_vec(),
        })
        .unwrap(),
    )
}

/// `TransferArg` args whose `opt` memo holds a long `vec null` instead of a blob.
fn transfer_args_with_mismatched_opt_field() -> Vec<u8> {
    #[derive(candid::CandidType)]
    struct TransferArgWithMismatchedMemo {
        from_subaccount: Option<icrc_ledger_types::icrc1::account::Subaccount>,
        to: Account,
        fee: Option<candid::Nat>,
        created_at_time: Option<u64>,
        memo: Option<Vec<()>>,
        amount: candid::Nat,
    }
    with_declared_vec_len(
        Encode!(&TransferArgWithMismatchedMemo {
            from_subaccount: None,
            to: account_with_subaccount(),
            fee: None,
            created_at_time: None,
            memo: Some(zero_sized_vec()),
            amount: candid::Nat::from(1_u64),
        })
        .unwrap(),
    )
}

#[test]
fn test_construction_parse_and_hash_reject_args_exceeding_skipping_quota() {
    for (name, args) in [
        ("trailing argument", transfer_args_with_trailing_vec()),
        ("extra record field", transfer_args_with_extra_field()),
        (
            "mismatched opt field",
            transfer_args_with_mismatched_opt_field(),
        ),
    ] {
        let envelope_content = call_envelope_content(args, 1);

        let err = build_transaction_hash_from_envelope_content(&envelope_content).unwrap_err();
        assert!(
            format!("{err:#}").contains("Skipping cost exceeds the limit"),
            "{name}: unexpected hash error: {err:#}"
        );

        let err = handle_construction_parse(
            vec![envelope_content],
            test_currency(),
            Principal::anonymous(),
            Some(1),
            Some(1),
            false,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("Skipping cost exceeds the limit"),
            "{name}: unexpected parse error: {err:#}"
        );
    }
}

#[test]
fn test_canister_method_args_with_short_unexpected_vec_are_accepted() {
    // Values the decoder has to skip are fine as long as they stay within the quota.
    let args = Encode!(&transfer_arg(), &vec![(); 100]).unwrap();
    let transaction = build_icrc1_transaction_from_canister_method_args(
        &CanisterMethodName::Icrc1Transfer,
        &account_with_subaccount().owner,
        args,
    )
    .unwrap();
    assert_eq!(transaction.memo, None);
}

#[test]
fn test_construction_parse_does_not_underflow_ingress_start() {
    let args = Encode!(&TransferArg {
        from_subaccount: None,
        to: account_with_subaccount(),
        fee: None,
        created_at_time: Some(0),
        memo: None,
        amount: candid::Nat::from(1_u64),
    })
    .unwrap();
    let response = handle_construction_parse(
        vec![call_envelope_content(args, 0)],
        test_currency(),
        Principal::anonymous(),
        Some(0),
        Some(0),
        false,
    )
    .unwrap();
    let metadata = ConstructionPayloadsRequestMetadata::try_from(response.metadata).unwrap();
    assert_eq!(metadata.ingress_start, Some(0));
}

#[test]
fn test_authorized_mint_rejected_by_construction_api() {
    let authorized_mint_op = crate::common::storage::types::IcrcOperation::AuthorizedMint {
        to: Account {
            owner: candid::Principal::management_canister(),
            subaccount: None,
        },
        amount: candid::Nat::from(1_000_000_u64),
        caller: Some(candid::Principal::anonymous()),
        mthd: Some("152mint".to_string()),
        reason: None,
    };
    let result = build_icrc1_ledger_canister_method_args(authorized_mint_op, None, 0);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("AuthorizedMint operation not supported"),
    );
}

#[test]
fn test_authorized_burn_rejected_by_construction_api() {
    let authorized_burn_op = crate::common::storage::types::IcrcOperation::AuthorizedBurn {
        from: Account {
            owner: candid::Principal::management_canister(),
            subaccount: None,
        },
        amount: candid::Nat::from(1_000_000_u64),
        caller: Some(candid::Principal::anonymous()),
        mthd: Some("152burn".to_string()),
        reason: None,
    };
    let result = build_icrc1_ledger_canister_method_args(authorized_burn_op, None, 0);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("AuthorizedBurn operation not supported"),
    );
}
