use alloy_consensus::TxEip1559;
use assert_matches::assert_matches;
use candid::{Encode, Nat, Principal};
use ic_cketh_minter::blocklist::SAMPLE_BLOCKED_ADDRESS;
use ic_cketh_minter::endpoints::CandidBlockTag::Finalized;
use ic_cketh_minter::endpoints::events::{EventPayload, EventSource};
use ic_cketh_minter::endpoints::{
    AddCkErc20Token, CkErc20Token, Erc20Balance, Erc20MinimumDeposit, MinterInfo, WithdrawalDetail,
    WithdrawalSearchParameter,
};
use ic_cketh_minter::memo::MintMemo;
use ic_cketh_minter::numeric::BlockNumber;
use ic_cketh_minter::{MINT_RETRY_DELAY, SCRAPING_ETH_LOGS_INTERVAL};
use ic_cketh_test_utils::ckerc20::{
    CkErc20Setup, DepositCkErc20, DepositCkErc20Params, DepositCkErc20WithSubaccountParams,
    Erc20Token, ONE_USDC,
};
use ic_cketh_test_utils::flow::{
    DepositCkEthParams, DepositCkEthWithSubaccountParams, DepositParams,
};
use ic_cketh_test_utils::mock::{JsonRpcMethod, MockJsonRpcProviders};
use ic_cketh_test_utils::response::{
    block_response, empty_logs, multi_logs_for_single_transaction,
};
use ic_cketh_test_utils::{
    CKETH_MINIMUM_WITHDRAWAL_AMOUNT, CkEthSetup, DEFAULT_DEPOSIT_BLOCK_NUMBER,
    DEFAULT_DEPOSIT_FROM_ADDRESS, DEFAULT_DEPOSIT_LOG_INDEX, DEFAULT_DEPOSIT_TRANSACTION_HASH,
    DEFAULT_ERC20_DEPOSIT_LOG_INDEX, DEFAULT_ERC20_DEPOSIT_TRANSACTION_HASH,
    DEFAULT_USER_SUBACCOUNT, DEPOSIT_WITH_SUBACCOUNT_HELPER_CONTRACT_ADDRESS, EFFECTIVE_GAS_PRICE,
    ERC20_HELPER_CONTRACT_ADDRESS, ETH_HELPER_CONTRACT_ADDRESS, GAS_USED,
    LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL, MINTER_ADDRESS, SWEEPER_ADDRESS,
    format_ethereum_address_to_eip_55,
};
use ic_ethereum_types::Address;
use ic_ledger_suite_orchestrator_test_utils::pocket_ic::flow::call_ledger_icrc1_total_supply;
use ic_ledger_suite_orchestrator_test_utils::{supported_erc20_tokens, usdc};
use ic_management_canister_types::CanisterStatusType;
use icrc_ledger_types::icrc1::account::Account;
use icrc_ledger_types::icrc1::transfer::Memo;
use icrc_ledger_types::icrc3::transactions::Mint;
use serde_json::json;
use std::time::Duration;

#[test]
fn should_refuse_to_add_ckerc20_token_from_unauthorized_principal() {
    let cketh = CkEthSetup::default();
    let result = cketh.add_ckerc20_token(Principal::anonymous(), &ckusdc());
    assert_matches!(result, Err(e) if e.error_code == pocket_ic::ErrorCode::CanisterCalledTrap && e.reject_message.contains("ERROR: ERC-20"));

    let orchestrator_id: Principal = "nbsys-saaaa-aaaar-qaaga-cai".parse().unwrap();
    let result = cketh
        .upgrade_minter_to_add_orchestrator_id(orchestrator_id)
        .add_ckerc20_token(Principal::anonymous(), &ckusdc());
    assert_matches!(result, Err(e) if e.error_code == pocket_ic::ErrorCode::CanisterCalledTrap && e.reject_message.contains("ERROR: only the orchestrator"));

    fn ckusdc() -> AddCkErc20Token {
        AddCkErc20Token {
            chain_id: Nat::from(1_u8),
            address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48".to_string(),
            ckerc20_token_symbol: "ckUSDC".to_string(),
            ckerc20_ledger_id: "mxzaz-hqaaa-aaaar-qaada-cai".parse().unwrap(),
        }
    }
}

#[test]
fn should_add_ckusdc_and_ckusdt_to_minter_via_orchestrator() {
    let mut ckerc20 = CkErc20Setup::default();

    for token in supported_erc20_tokens() {
        ckerc20.orchestrator = ckerc20
            .orchestrator
            .add_erc20_token(token.clone())
            .expect_new_ledger_and_index_canisters()
            .setup;
        let new_ledger_id = ckerc20
            .orchestrator
            .call_orchestrator_canister_ids(&token.contract)
            .unwrap()
            .ledger
            .unwrap();

        ckerc20 = ckerc20.check_events().assert_has_unique_events_in_order(&[
            EventPayload::AddedCkErc20Token {
                chain_id: token.contract.chain_id,
                address: format_ethereum_address_to_eip_55(&token.contract.address),
                ckerc20_token_symbol: token.ledger_init_arg.token_symbol,
                ckerc20_ledger_id: new_ledger_id,
            },
        ]);
    }
}

#[test]
fn should_retry_to_add_usdc_when_minter_stopped() {
    const RETRY_FREQUENCY: Duration = Duration::from_secs(5);

    let mut ckerc20 = CkErc20Setup::default();
    let usdc = usdc();
    let stop_msg_id = ckerc20.cketh.submit_stop_minter();
    assert_eq!(ckerc20.cketh.minter_status(), CanisterStatusType::Stopping);

    ckerc20.orchestrator = ckerc20
        .orchestrator
        .add_erc20_token(usdc.clone())
        .expect_new_ledger_and_index_canisters()
        .setup;
    let new_ledger_id = ckerc20
        .orchestrator
        .call_orchestrator_canister_ids(&usdc.contract)
        .unwrap()
        .ledger
        .unwrap();

    // `stop_ongoing_https_outcalls` above guarantees no outcall is left pending (it panics
    // otherwise), so pocket-ic's own built-in `await_call` can be used as-is here: unlike
    // elsewhere in this suite, there is nothing left for a test-injected mock response to answer.
    ckerc20.cketh.stop_ongoing_https_outcalls();
    let stop_res = ckerc20.env.await_call(stop_msg_id);
    assert_matches!(stop_res, Ok(_));
    assert_eq!(ckerc20.cketh.minter_status(), CanisterStatusType::Stopped);
    ckerc20.advance_time(RETRY_FREQUENCY);
    ckerc20.env.tick();

    ckerc20.cketh.start_minter();
    assert_eq!(ckerc20.cketh.minter_status(), CanisterStatusType::Running);
    ckerc20.advance_time(RETRY_FREQUENCY);
    ckerc20.env.tick();

    ckerc20
        .cketh
        .assert_has_unique_events_in_order(&[EventPayload::AddedCkErc20Token {
            chain_id: usdc.contract.chain_id,
            address: format_ethereum_address_to_eip_55(&usdc.contract.address),
            ckerc20_token_symbol: usdc.ledger_init_arg.token_symbol,
            ckerc20_ledger_id: new_ledger_id,
        }]);
}

#[test]
fn should_mint_with_ckerc20_setup() {
    CkErc20Setup::default()
        .cketh
        .deposit(DepositParams::default())
        .expect_mint();
}

mod deposit_eth {
    use assert_matches::assert_matches;
    use candid::{Decode, Encode, Nat, Principal};
    use ic_cketh_minter::endpoints::events::{Asset as EventAsset, EventPayload};
    use ic_cketh_minter::endpoints::{
        DepositEthArg, DepositEthError, DepositEthResponse, DepositEthStatus, DepositMode,
        DepositStatus,
    };
    use ic_cketh_minter::state::automatic_deposits::DEPOSIT_ADDRESS_SCAN_WINDOW;
    use ic_cketh_test_utils::ckerc20::{CkErc20Setup, ckwbtc};
    use ic_cketh_test_utils::{DEFAULT_USER_SUBACCOUNT, format_ethereum_address_to_eip_55};

    const MINIMUM_ETH_DEPOSIT_WEI: u64 = 5_000_000_000_000_000;

    #[test]
    fn should_arm_the_pair_and_report_scanning() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let scan_window_nanos = DEPOSIT_ADDRESS_SCAN_WINDOW.as_nanos() as u64;

        let time_before = ckerc20.env.get_time().as_nanos_since_unix_epoch();
        let (ckerc20, response) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        let time_after = ckerc20.env.get_time().as_nanos_since_unix_epoch();

        assert_eq!(
            response.minimum_deposit_amount,
            candid::Nat::from(MINIMUM_ETH_DEPOSIT_WEI)
        );
        let valid_until = match &response.status {
            DepositEthStatus::Scanning {
                valid_until,
                last_scanned_block: None,
                scan_count: 0,
            } => *valid_until,
            other => panic!("BUG: expected a never-scanned Scanning status, got {other:?}"),
        };
        assert!(
            (time_before + scan_window_nanos..=time_after + scan_window_nanos)
                .contains(&valid_until),
            "BUG: valid_until {} not in [{}, {}]",
            valid_until,
            time_before + scan_window_nanos,
            time_after + scan_window_nanos,
        );

        let (ckerc20, response2) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        assert_eq!(response, response2, "BUG: deposit_eth should be idempotent");

        ckerc20
            .cketh
            .check_minter_metrics()
            .assert_contains_metric_matching(
                r#"cketh_minter_deposit_registrations_total\{asset="eth",outcome="armed"\} 1 \d+"#,
            )
            .assert_contains_metric_matching(
                r#"cketh_minter_deposit_registrations_total\{asset="eth",outcome="existing"\} 1 \d+"#,
            )
            .assert_contains_metric_matching(
                r#"cketh_minter_deposit_registrations_total\{asset="erc20",outcome="watchlist_full"\} 0 \d+"#,
            );

        ckerc20
            .cketh
            .check_audit_logs_and_upgrade_as_ref(Default::default());

        let (_ckerc20, response3) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        assert_eq!(
            response, response3,
            "BUG: the armed ETH pair should survive a canister upgrade"
        );
    }

    #[test]
    fn should_detect_eth_deposit() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();

        let (ckerc20, before) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();

        let scanned_at = 4_500_000_u64;
        ckerc20.refresh_latest_block(scanned_at);
        ckerc20.run_balance_scan(&[(before.address.as_str(), MINIMUM_ETH_DEPOSIT_WEI as u128)]);

        let received: Vec<_> = ckerc20
            .cketh
            .get_all_events()
            .into_iter()
            .filter_map(|event| match event.payload {
                EventPayload::AutomaticDepositReceived {
                    owner,
                    subaccount,
                    address,
                    asset,
                    scanned_balance,
                    ..
                } => Some((owner, subaccount, address, asset, scanned_balance)),
                _ => None,
            })
            .collect();
        assert_eq!(
            received.len(),
            1,
            "one AutomaticDepositReceived event for the funded ETH pair"
        );
        let (owner, subaccount, address, asset, scanned_balance) = &received[0];
        assert_eq!(*owner, caller);
        assert_eq!(*subaccount, Some(DEFAULT_USER_SUBACCOUNT));
        assert_eq!(*address, before.address);
        assert_eq!(*asset, EventAsset::Eth);
        assert_eq!(*scanned_balance, candid::Nat::from(MINIMUM_ETH_DEPOSIT_WEI));

        let (_ckerc20, detected) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        assert_eq!(detected.address, before.address);
        let deposit = match &detected.status {
            DepositEthStatus::AwaitingSweep(deposit) => deposit.clone(),
            other => panic!("BUG: expected AwaitingSweep, got {other:?}"),
        };
        assert_eq!(
            deposit.scanned_balance,
            candid::Nat::from(MINIMUM_ETH_DEPOSIT_WEI)
        );
        assert_eq!(deposit.detected_at_block, candid::Nat::from(scanned_at));
    }

    #[test]
    fn should_scan_eth_and_erc20_pairs_in_one_tick() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let token =
            format_ethereum_address_to_eip_55(&ckerc20.supported_erc20_tokens[0].contract.address);

        let (ckerc20, armed) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        let (ckerc20, _) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();

        let scanned_at = 4_500_000_u64;
        let scanned_at_block = Nat::from(scanned_at);
        ckerc20.refresh_latest_block(scanned_at);
        ckerc20.run_balance_scan_with_eth(
            &[(armed.address.as_str(), 1)],
            &[(armed.address.as_str(), 1)],
        );

        let (ckerc20, erc20_response) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token)
            .expect_deposit_response();
        assert_matches!(
            erc20_response.status,
            DepositStatus::Scanning { scan_count: 1, last_scanned_block: Some(ref block), .. }
                if *block == scanned_at_block
        );

        let (_ckerc20, eth_response) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        assert_matches!(
            eth_response.status,
            DepositEthStatus::Scanning { scan_count: 1, last_scanned_block: Some(ref block), .. }
                if *block == scanned_at_block
        );
    }

    #[test]
    fn should_record_erc20_outcomes_before_awaiting_the_eth_scan() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let token =
            format_ethereum_address_to_eip_55(&ckerc20.supported_erc20_tokens[0].contract.address);

        let (ckerc20, armed) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        let (ckerc20, _) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();

        ckerc20.refresh_latest_block(4_500_000);
        ckerc20.answer_erc20_balance_scan(&[(armed.address.as_str(), 1)]);

        let (ckerc20, erc20_response) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token)
            .expect_deposit_response();
        assert_matches!(
            erc20_response.status,
            DepositStatus::Scanning { scan_count: 1, .. }
        );
        let (ckerc20, eth_response) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        assert_matches!(
            eth_response.status,
            DepositEthStatus::Scanning {
                scan_count: 0,
                last_scanned_block: None,
                ..
            }
        );

        ckerc20.answer_eth_balance_scan(&[(armed.address.as_str(), 1)]);
        let (_ckerc20, eth_response) = ckerc20
            .call_minter_deposit_eth(caller, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        assert_matches!(
            eth_response.status,
            DepositEthStatus::Scanning { scan_count: 1, .. }
        );
    }

    #[test]
    fn should_derive_same_address_as_deposit_erc20() {
        let mut ckerc20 = CkErc20Setup::default()
            .add_supported_erc20_tokens()
            .add_supported_erc20_token(ckwbtc());
        let caller = ckerc20.caller();
        let tokens: Vec<String> = ckerc20
            .supported_erc20_tokens
            .iter()
            .map(|token| format_ethereum_address_to_eip_55(&token.contract.address))
            .collect();
        assert!(
            tokens.len() > 1,
            "BUG: need several tokens to show the address does not depend on the token"
        );

        for subaccount in [None, Some(DEFAULT_USER_SUBACCOUNT)] {
            let (setup, eth_response) = ckerc20
                .call_minter_deposit_eth(caller, subaccount)
                .expect_deposit_response();
            ckerc20 = setup;

            for token in &tokens {
                let (setup, erc20_response) = ckerc20
                    .call_minter_deposit_erc20(caller, subaccount, token.clone())
                    .expect_deposit_response();
                ckerc20 = setup;

                assert_eq!(
                    eth_response.address, erc20_response.address,
                    "BUG: deposit_eth and deposit_erc20 disagree for token {token} and subaccount {subaccount:?}"
                );
            }
        }
    }

    #[test]
    fn should_trap_when_caller_anonymous() {
        CkErc20Setup::default()
            .call_minter_deposit_eth(Principal::anonymous(), None)
            .expect_trap("anonymous");
    }

    #[test]
    fn should_arm_the_pair_of_another_owner() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let sponsor = ckerc20.caller();
        let owner = Principal::self_authenticating(b"deposit owner");
        assert_ne!(sponsor, owner);

        let (ckerc20, sponsored) = ckerc20
            .call_minter_deposit_eth_with(
                sponsor,
                DepositEthArg {
                    owner: Some(owner),
                    subaccount: Some(DEFAULT_USER_SUBACCOUNT),
                    mode: DepositMode::Unsponsored { subaccount: None },
                },
            )
            .expect_deposit_response();
        let (ckerc20, owners_own) = ckerc20
            .call_minter_deposit_eth(owner, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        assert_eq!(
            sponsored, owners_own,
            "BUG: the owner should find the pair the sponsor armed for it"
        );
        let (ckerc20, sponsors_own) = ckerc20
            .call_minter_deposit_eth(sponsor, Some(DEFAULT_USER_SUBACCOUNT))
            .expect_deposit_response();
        assert_ne!(
            sponsors_own.address, sponsored.address,
            "BUG: the sponsor's own account must have a different deposit address"
        );

        ckerc20
            .cketh
            .check_minter_metrics()
            .assert_contains_metric_matching(
                r#"cketh_minter_deposit_registrations_total\{asset="eth",outcome="armed"\} 2 \d+"#,
            )
            .assert_contains_metric_matching(
                r#"cketh_minter_deposit_registrations_total\{asset="eth",outcome="existing"\} 1 \d+"#,
            );
    }

    #[test]
    fn should_accept_the_argument_of_clients_predating_the_owner() {
        #[derive(candid::CandidType)]
        struct LegacyDepositEthArg {
            mode: LegacyDepositMode,
        }
        #[derive(candid::CandidType)]
        enum LegacyDepositMode {
            Unsponsored { subaccount: Option<[u8; 32]> },
        }

        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let reply = ckerc20
            .env
            .update_call(
                ckerc20.cketh.minter_id,
                caller,
                "deposit_eth",
                Encode!(&LegacyDepositEthArg {
                    mode: LegacyDepositMode::Unsponsored { subaccount: None },
                })
                .unwrap(),
            )
            .expect("BUG: deposit_eth rejected the legacy argument");
        let legacy = Decode!(&reply, Result<DepositEthResponse, DepositEthError>)
            .unwrap()
            .expect("BUG: deposit_eth failed for the legacy argument");

        let (_ckerc20, current) = ckerc20
            .call_minter_deposit_eth(caller, None)
            .expect_deposit_response();
        assert_eq!(legacy, current);
    }

    #[test]
    fn should_trap_when_mode_has_subaccount() {
        let mut ckerc20 = CkErc20Setup::default();
        let caller = ckerc20.caller();
        for subaccount in [None, Some(DEFAULT_USER_SUBACCOUNT)] {
            ckerc20 = ckerc20
                .call_minter_deposit_eth_with(
                    caller,
                    DepositEthArg {
                        owner: None,
                        subaccount,
                        mode: DepositMode::Unsponsored {
                            subaccount: Some(DEFAULT_USER_SUBACCOUNT),
                        },
                    },
                )
                .expect_trap("subaccount of the deposit mode");
        }
    }

    #[test]
    fn should_trap_when_owner_anonymous() {
        let ckerc20 = CkErc20Setup::default();
        let caller = ckerc20.caller();
        ckerc20
            .call_minter_deposit_eth_with(
                caller,
                DepositEthArg {
                    owner: Some(Principal::anonymous()),
                    subaccount: None,
                    mode: DepositMode::Unsponsored { subaccount: None },
                },
            )
            .expect_trap("anonymous owner");
    }
}

mod deposit_erc20 {
    use assert_matches::assert_matches;
    use candid::{Nat, Principal};
    use ic_cketh_minter::endpoints::events::{Asset as EventAsset, EventPayload};
    use ic_cketh_minter::endpoints::{DepositErc20Error, DepositStatus};
    use ic_cketh_minter::state::automatic_deposits::DEPOSIT_ADDRESS_SCAN_WINDOW;
    use ic_cketh_test_utils::ckerc20::{CKWBTC_CONTRACT_ADDRESS, CkErc20Setup, ckwbtc};
    use ic_cketh_test_utils::{DEFAULT_USER_SUBACCOUNT, format_ethereum_address_to_eip_55};
    use std::collections::BTreeMap;

    /// Number of `AutomaticDepositReceived` events currently in the minter's audit log.
    fn count_automatic_deposits_received(ckerc20: &CkErc20Setup) -> usize {
        ckerc20.cketh.minter_count_events(|event| {
            matches!(event.payload, EventPayload::AutomaticDepositReceived { .. })
        })
    }

    /// EIP-55 address string of the first supported ckERC20 token.
    fn a_supported_token(ckerc20: &CkErc20Setup) -> String {
        format_ethereum_address_to_eip_55(&ckerc20.supported_erc20_tokens[0].contract.address)
    }

    #[test]
    fn should_trap_when_ckerc20_feature_not_active() {
        let ckerc20 = CkErc20Setup::new_without_ckerc20_active();
        let caller = ckerc20.caller();
        ckerc20
            .call_minter_deposit_erc20(
                caller,
                None,
                "0x0000000000000000000000000000000000000000".to_string(),
            )
            .expect_trap("disabled");
    }

    #[test]
    fn should_reject_invalid_requests() {
        const NOT_SUPPORTED_ERC20_CONTRACT_ADDRESS: &str =
            "0x6B175474E89094C44Da98b954EedeAC495271d0F";

        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let supported_tokens = ckerc20
            .cketh
            .get_minter_info()
            .supported_ckerc20_tokens
            .unwrap();
        assert!(
            !supported_tokens
                .iter()
                .any(|token| token.erc20_contract_address == NOT_SUPPORTED_ERC20_CONTRACT_ADDRESS),
            "BUG: {NOT_SUPPORTED_ERC20_CONTRACT_ADDRESS} is supported by the minter"
        );

        let ckerc20 = ckerc20
            .call_minter_deposit_erc20(
                Principal::anonymous(),
                None,
                supported_tokens[0].clone().erc20_contract_address,
            )
            .expect_trap("anonymous");

        let ckerc20 = ckerc20
            .call_minter_deposit_erc20(caller, None, "not an address".to_string())
            .expect_trap("invalid ERC-20 contract address");

        ckerc20
            .call_minter_deposit_erc20(
                caller,
                None,
                NOT_SUPPORTED_ERC20_CONTRACT_ADDRESS.to_string(),
            )
            .expect_error(DepositErc20Error::TokenNotSupported { supported_tokens });
    }

    #[test]
    fn should_record_address_to_deposit() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let token = a_supported_token(&ckerc20);
        let scan_window_nanos = DEPOSIT_ADDRESS_SCAN_WINDOW.as_nanos() as u64;

        let time_before = ckerc20.env.get_time().as_nanos_since_unix_epoch();
        let (ckerc20, response) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();
        let time_after = ckerc20.env.get_time().as_nanos_since_unix_epoch();

        assert_eq!(
            response.address, "0xaEE5aaa7fBfA9802e128D93e12eC4387824E4e4E",
            "BUG: key derivation should be stable"
        );
        let valid_until = match &response.status {
            DepositStatus::Scanning { valid_until, .. } => *valid_until,
            other => panic!("BUG: expected Scanning, got {other:?}"),
        };
        assert!(
            (time_before + scan_window_nanos..=time_after + scan_window_nanos)
                .contains(&valid_until),
            "BUG: valid_until {} not in [{}, {}]",
            valid_until,
            time_before + scan_window_nanos,
            time_after + scan_window_nanos,
        );

        let (ckerc20, response2) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();
        assert_eq!(
            response, response2,
            "BUG: deposit_erc20 should be idempotent"
        );

        ckerc20
            .cketh
            .check_audit_logs_and_upgrade_as_ref(Default::default());

        let (ckerc20, response3) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();

        assert_eq!(
            response, response3,
            "BUG: deposit_erc20 should be idempotent after canister upgrade"
        );

        // Register a second address and upgrade again. Each upgrade appends a
        // deposit-address snapshot to the (append-only) event log, so replay
        // must cope with more than one snapshot without dropping addresses.
        let (ckerc20, response_other) = ckerc20
            .call_minter_deposit_erc20(caller, Some([7_u8; 32]), token.clone())
            .expect_deposit_response();
        assert_ne!(
            response.address, response_other.address,
            "BUG: distinct subaccounts should derive distinct addresses"
        );

        ckerc20
            .cketh
            .check_audit_logs_and_upgrade_as_ref(Default::default());

        let (ckerc20, response_after_second_upgrade) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();
        let (_ckerc20, response_other_after_second_upgrade) = ckerc20
            .call_minter_deposit_erc20(caller, Some([7_u8; 32]), token.clone())
            .expect_deposit_response();
        assert_eq!(
            response, response_after_second_upgrade,
            "BUG: the first address should survive repeated upgrades"
        );
        assert_eq!(
            response_other, response_other_after_second_upgrade,
            "BUG: the second address should survive repeated upgrades"
        );
    }

    #[test]
    fn should_update_latest_block_height_and_never_decrease() {
        let ckerc20 = CkErc20Setup::default();

        // The refresh timer records the latest block height in the metric.
        ckerc20.refresh_latest_block(1_000);
        ckerc20
            .cketh
            .check_minter_metrics()
            .assert_contains_metric_matching(r"cketh_minter_latest_block_height 1000 \d+");

        // A higher latest block advances the metric.
        ckerc20.refresh_latest_block(2_000);
        ckerc20
            .cketh
            .check_minter_metrics()
            .assert_contains_metric_matching(r"cketh_minter_latest_block_height 2000 \d+");

        // A lower latest block (a lagging or reorged provider) must not move the
        // metric backwards.
        ckerc20.refresh_latest_block(1_500);
        ckerc20
            .cketh
            .check_minter_metrics()
            .assert_contains_metric_matching(r"cketh_minter_latest_block_height 2000 \d+")
            .assert_does_not_contain_metric_matching(r"cketh_minter_latest_block_height 1500 \d+");
    }

    #[test]
    fn should_report_the_minimum_deposit_amount_of_the_requested_token() {
        // The default supported tokens, ckUSDC and ckUSDT, are both $10 worth of a 6-decimal
        // stablecoin. ckWBTC is added so the set holds a token whose minimum differs, which is what
        // makes the per-token lookup below observable at all.
        const STABLECOIN_MINIMUM_DEPOSIT: u64 = 10_000_000;
        const CKWBTC_MINIMUM_DEPOSIT: u64 = 15_000;

        let ckerc20 = CkErc20Setup::default()
            .add_supported_erc20_tokens()
            .add_supported_erc20_token(ckwbtc());
        let caller = ckerc20.caller();
        let minimums_from_minter_info: BTreeMap<_, _> = ckerc20
            .cketh
            .get_minter_info()
            .minimum_deposit_amounts
            .expect("BUG: the ckERC20 feature is active")
            .into_iter()
            .map(|minimum| {
                (
                    minimum.erc20_contract_address,
                    minimum.minimum_deposit_amount,
                )
            })
            .collect();
        let tokens: Vec<String> = ckerc20
            .supported_erc20_tokens
            .iter()
            .map(|token| format_ethereum_address_to_eip_55(&token.contract.address))
            .collect();
        assert_eq!(tokens.len(), 3, "BUG: expected ckUSDC, ckUSDT and ckWBTC");

        let mut ckerc20 = ckerc20;
        for token in tokens {
            let expected = match token.as_str() {
                CKWBTC_CONTRACT_ADDRESS => Nat::from(CKWBTC_MINIMUM_DEPOSIT),
                _ => Nat::from(STABLECOIN_MINIMUM_DEPOSIT),
            };
            let (setup, response) = ckerc20
                .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
                .expect_deposit_response();
            ckerc20 = setup;

            assert_eq!(
                response.minimum_deposit_amount, expected,
                "wrong minimum reported for {token}"
            );
            // Both endpoints must quote the same threshold as the one the balance scan enforces.
            assert_eq!(
                Some(&response.minimum_deposit_amount),
                minimums_from_minter_info.get(&token),
                "deposit_erc20 and get_minter_info disagree for {token}"
            );
        }
    }

    #[test]
    fn should_report_balance_scan_progress_via_deposit_erc20() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let token = a_supported_token(&ckerc20);

        // A freshly registered (address, token) pair has not been scanned yet.
        let (ckerc20, before) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();
        assert_matches!(
            before.status,
            DepositStatus::Scanning {
                scan_count: 0,
                last_scanned_block: None,
                ..
            }
        );

        // Establish a latest block height, then run one balance-scan tick over the single armed
        // pair (one balance; the value is irrelevant to scan progress).
        let scanned_at = 4_500_000_u64;
        ckerc20.refresh_latest_block(scanned_at);
        ckerc20.run_balance_scan(&[(before.address.as_str(), 2_000_000)]);

        // deposit_erc20 now reports the pair as scanned once, at that block height.
        let (ckerc20, after) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();
        assert_eq!(after.address, before.address);
        assert_matches!(
            after.status,
            DepositStatus::Scanning { scan_count, last_scanned_block, .. }
                if scan_count == 1 && last_scanned_block == Some(candid::Nat::from(scanned_at))
        );

        // The balances were below every token's minimum, so nothing was moved to the sweep queue.
        assert!(
            ckerc20.cketh.get_all_events().iter().all(|event| !matches!(
                event.payload,
                EventPayload::AutomaticDepositReceived { .. }
            )),
            "below-minimum balances must not emit an AutomaticDepositReceived event"
        );
    }

    #[test]
    fn should_move_funded_addresses_to_the_sweep_queue() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let token = a_supported_token(&ckerc20);

        // Nothing awaits sweeping before any scan.
        assert_eq!(count_automatic_deposits_received(&ckerc20), 0);

        let (ckerc20, before) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();

        // A balance well above the token's minimum makes the (address, token) pair a candidate, so
        // it is moved out of the watchlist into the sweep queue.
        let scanned_at = 4_500_000_u64;
        ckerc20.refresh_latest_block(scanned_at);
        ckerc20.run_balance_scan(&[(before.address.as_str(), 1_000_000_000)]);

        // The move is event-sourced (metrics are deferred to DEFI-2965, so get_events is the sole
        // observable): a single AutomaticDepositReceived event for the scanned (account, token) pair,
        // recorded the moment the funds were detected (durable even across an ungraceful trap).
        let received: Vec<_> = ckerc20
            .cketh
            .get_all_events()
            .into_iter()
            .filter_map(|event| match event.payload {
                EventPayload::AutomaticDepositReceived {
                    owner,
                    subaccount,
                    address,
                    asset,
                    scanned_balance,
                    ..
                } => Some((owner, subaccount, address, asset, scanned_balance)),
                _ => None,
            })
            .collect();
        assert_eq!(
            received.len(),
            1,
            "one AutomaticDepositReceived event for the funded pair"
        );
        let (owner, subaccount, address, asset, scanned_balance) = &received[0];
        assert_eq!(*owner, caller);
        assert_eq!(*subaccount, Some(DEFAULT_USER_SUBACCOUNT));
        assert_eq!(*address, before.address);
        assert_eq!(*asset, EventAsset::Erc20(token.clone()));
        assert_eq!(*scanned_balance, candid::Nat::from(1_000_000_000_u64));

        // deposit_erc20 now reports the detected funds (AwaitingSweep) at the same address, with a
        // single DetectedDeposit — the scanned balance, at the scan block.
        let (ckerc20, detected) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();
        assert_eq!(detected.address, before.address);
        let deposit = match &detected.status {
            DepositStatus::AwaitingSweep(deposit) => deposit.clone(),
            other => panic!("BUG: expected AwaitingSweep, got {other:?}"),
        };
        assert_eq!(
            deposit.erc20_contract_address, token,
            "the detected token is reported"
        );
        assert_eq!(
            deposit.scanned_balance,
            candid::Nat::from(1_000_000_000_u64),
            "the scanned balance is reported"
        );
        assert_eq!(
            deposit.detected_at_block,
            candid::Nat::from(scanned_at),
            "detected at the scan block"
        );

        // The sweep queue must survive a real pre_upgrade -> post_upgrade cycle: it is rebuilt by
        // replaying the CBOR-encoded AutomaticDepositReceived events (not the watchlist snapshot), which
        // check_audit_log asserts is_equivalent_to the live state. A wrong minicbor annotation on
        // AutomaticDeposit would fail here.
        ckerc20
            .cketh
            .check_audit_logs_and_upgrade_as_ref(Default::default());
        assert_eq!(
            count_automatic_deposits_received(&ckerc20),
            1,
            "AutomaticDepositReceived events must survive the upgrade round-trip"
        );

        // A second deposit_erc20 returns the SAME AwaitingSweep and still does NOT re-arm the
        // pair (a detected pair is never put back on the watchlist / re-scanned).
        let (_ckerc20, again) = ckerc20
            .call_minter_deposit_erc20(caller, Some(DEFAULT_USER_SUBACCOUNT), token.clone())
            .expect_deposit_response();
        assert_eq!(
            again, detected,
            "a detected pair is reported identically and never re-armed"
        );
    }

    #[test]
    fn should_not_record_one_event_per_registered_deposit_address() {
        let mut ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let token = a_supported_token(&ckerc20);
        let subaccounts: Vec<[u8; 32]> = (0..10_u8).map(|i| [i; 32]).collect();

        let events_before = ckerc20.cketh.get_all_events();

        let mut responses = Vec::with_capacity(subaccounts.len());
        for subaccount in &subaccounts {
            let (setup, response) = ckerc20
                .call_minter_deposit_erc20(caller, Some(*subaccount), token.clone())
                .expect_deposit_response();
            ckerc20 = setup;
            responses.push(response);
        }

        assert_eq!(
            ckerc20.cketh.get_all_events(),
            events_before,
            "BUG: registering a deposit address should not record an event"
        );

        ckerc20
            .cketh
            .check_audit_logs_and_upgrade_as_ref(Default::default());

        let new_events: Vec<EventPayload> = ckerc20.cketh.get_all_events()[events_before.len()..]
            .iter()
            .map(|event| event.payload.clone())
            .collect();
        let snapshot_and_upgrade: Vec<EventPayload> = new_events
            .iter()
            .filter(|payload| {
                !matches!(
                    payload,
                    EventPayload::SyncedToBlock { .. }
                        | EventPayload::SyncedErc20ToBlock { .. }
                        | EventPayload::SyncedDepositWithSubaccountToBlock { .. }
                )
            })
            .cloned()
            .collect();
        assert_matches!(
            snapshot_and_upgrade.as_slice(),
            [
                EventPayload::RegisteredDepositAddresses { registrations, .. },
                EventPayload::Upgrade(_)
            ] if registrations.len() == subaccounts.len(),
            "BUG: expected a single deposit-address snapshot with all addresses and one upgrade event, got {new_events:#?}"
        );

        let mut responses_after_upgrade = Vec::with_capacity(subaccounts.len());
        for subaccount in &subaccounts {
            let (setup, response) = ckerc20
                .call_minter_deposit_erc20(caller, Some(*subaccount), token.clone())
                .expect_deposit_response();
            ckerc20 = setup;
            responses_after_upgrade.push(response);
        }
        assert_eq!(
            responses, responses_after_upgrade,
            "BUG: deposit addresses should survive an upgrade unchanged"
        );
    }
}

mod withdraw_erc20 {
    use super::*;
    use ic_base_types::PrincipalId;
    use ic_cketh_minter::PROCESS_REIMBURSEMENT;
    use ic_cketh_minter::blocklist::SAMPLE_BLOCKED_ADDRESS;
    use ic_cketh_minter::endpoints::ckerc20::{
        LedgerError, RetrieveErc20Request, WithdrawErc20Arg, WithdrawErc20Error,
    };
    use ic_cketh_minter::endpoints::events::{
        TransactionReceipt, TransactionStatus, UnsignedTransaction,
    };
    use ic_cketh_minter::endpoints::{
        EthTransaction, RetrieveEthStatus, TxFinalizedStatus, WithdrawalStatus,
    };
    use ic_cketh_minter::memo::BurnMemo;
    use ic_cketh_test_utils::ckerc20::{
        DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS, Erc20WithdrawalFlow, ONE_USDC,
        RefreshGasFeeEstimate, TWO_USDC, erc20_transfer_data,
    };
    use ic_cketh_test_utils::flow::{
        DepositCkEthParams, DepositParams, FeeHistoryProcessWithdrawal, ProcessWithdrawalParams,
        double_and_increment_base_fee_per_gas, increment_base_fee_per_gas,
        increment_max_priority_fee_per_gas,
    };
    use ic_cketh_test_utils::response::{
        decode_transaction, default_erc20_signed_eip_1559_transaction, hash_transaction,
    };
    use ic_cketh_test_utils::{
        CKETH_TRANSFER_FEE, DEFAULT_BLOCK_HASH, DEFAULT_BLOCK_NUMBER,
        DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION, DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE,
        DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH, DEFAULT_PRINCIPAL_ID, EXPECTED_BALANCE,
        JsonRpcProvider,
    };
    use ic_ledger_suite_orchestrator_test_utils::CKERC20_TRANSFER_FEE;
    use icrc_ledger_types::icrc3::transactions::Burn;
    use num_bigint::BigUint;
    use num_traits::ToPrimitive;
    use serde_bytes::ByteBuf;
    use std::convert::identity;

    const NOT_SUPPORTED_CKERC20_LEDGER_ID: Principal = Principal::management_canister();

    #[test]
    fn should_trap_when_ckerc20_feature_not_active() {
        CkErc20Setup::new_without_ckerc20_active()
            .call_minter_withdraw_erc20(
                Principal::anonymous(),
                0_u8,
                NOT_SUPPORTED_CKERC20_LEDGER_ID,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_no_refresh_gas_fee_estimate()
            .expect_trap("disabled");
    }

    #[test]
    fn should_trap_when_called_from_anonymous_principal() {
        CkErc20Setup::default()
            .call_minter_withdraw_erc20(
                Principal::anonymous(),
                0_u8,
                NOT_SUPPORTED_CKERC20_LEDGER_ID,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_no_refresh_gas_fee_estimate()
            .expect_trap("anonymous");
    }

    #[test]
    fn should_trap_when_destination_invalid() {
        let ckerc20 = CkErc20Setup::default();
        let caller = ckerc20.caller();
        ckerc20
            .call_minter_withdraw_erc20(
                caller,
                0_u8,
                NOT_SUPPORTED_CKERC20_LEDGER_ID,
                "0xinvalid-address",
            )
            .expect_no_refresh_gas_fee_estimate()
            .expect_trap("address");
    }

    #[test]
    fn should_error_when_address_blocked() {
        let blocked_address = SAMPLE_BLOCKED_ADDRESS.to_string();
        let ckerc20 = CkErc20Setup::default();
        let caller = ckerc20.caller();
        ckerc20
            .call_minter_withdraw_erc20(
                caller,
                0_u8,
                NOT_SUPPORTED_CKERC20_LEDGER_ID,
                blocked_address.as_str(),
            )
            .expect_no_refresh_gas_fee_estimate()
            .expect_error(WithdrawErc20Error::RecipientAddressBlocked {
                address: blocked_address,
            });
    }

    #[test]
    fn should_trap_when_amount_overflow_u256() {
        let ridiculously_large_amount = Nat(BigUint::parse_bytes(
            b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF1",
            16,
        )
        .unwrap());

        let ckerc20 = CkErc20Setup::default();
        let caller = ckerc20.caller();
        ckerc20
            .call_minter_withdraw_erc20(
                caller,
                ridiculously_large_amount,
                NOT_SUPPORTED_CKERC20_LEDGER_ID,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_no_refresh_gas_fee_estimate()
            .expect_trap("u256");
    }

    #[test]
    fn should_error_when_token_unknown() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let supported_tokens = ckerc20
            .cketh
            .get_minter_info()
            .supported_ckerc20_tokens
            .unwrap();

        ckerc20
            .call_minter_withdraw_erc20(
                caller,
                0_u8,
                NOT_SUPPORTED_CKERC20_LEDGER_ID,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_no_refresh_gas_fee_estimate()
            .expect_error(WithdrawErc20Error::TokenNotSupported { supported_tokens });
    }

    #[test]
    fn should_error_when_minter_not_allowed_to_burn_cketh() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let cketh_ledger = ckerc20.cketh_ledger_id();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");

        ckerc20
            .call_minter_withdraw_erc20(
                caller,
                0_u8,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_error(WithdrawErc20Error::CkEthLedgerError {
                error: LedgerError::InsufficientAllowance {
                    allowance: Nat::from(0_u8),
                    failed_burn_amount: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE.into(),
                    token_symbol: "ckETH".to_string(),
                    ledger_id: cketh_ledger,
                },
            });
    }

    #[test]
    fn should_error_when_not_enough_cketh() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let caller = ckerc20.caller();
        let cketh_ledger = ckerc20.cketh_ledger_id();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");

        ckerc20
            .deposit_cketh(DepositCkEthParams {
                amount: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE + CKETH_TRANSFER_FEE - 1,
                ..Default::default()
            })
            .call_cketh_ledger_approve_minter(
                caller,
                DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE,
                None,
            )
            .call_minter_withdraw_erc20(
                caller,
                0_u8,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_error(WithdrawErc20Error::CkEthLedgerError {
                error: LedgerError::InsufficientFunds {
                    balance: Nat::from(DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE - 1),
                    failed_burn_amount: Nat::from(DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE),
                    token_symbol: "ckETH".to_string(),
                    ledger_id: cketh_ledger,
                },
            });
    }

    #[test]
    fn should_error_when_minter_fails_to_burn_ckerc20_and_reimburse_cketh() {
        let transaction_fee = DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE;
        let cketh_burn_index = 2_u8;
        let mut tests = vec![];

        let (setup_without_ckerc20_approval, ckerc20_token) = {
            let mut ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
            let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
            let caller = ckerc20.caller();
            ckerc20 = ckerc20
                .deposit_cketh(DepositParams::default())
                .call_cketh_ledger_approve_minter(caller, transaction_fee, None);
            (ckerc20, ckusdc)
        };
        tests.push(ParameterizedTest {
            setup: setup_without_ckerc20_approval,
            expected_withdrawal_error: WithdrawErc20Error::CkErc20LedgerError {
                cketh_block_index: cketh_burn_index.into(),
                error: LedgerError::InsufficientAllowance {
                    allowance: Nat::from(0_u8),
                    failed_burn_amount: TWO_USDC.into(),
                    token_symbol: "ckUSDC".to_string(),
                    ledger_id: ckerc20_token.ledger_canister_id,
                },
            },
        });

        let (setup_with_insufficient_ckerc20_funds, ckerc20_token) = {
            let mut ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
            let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
            let caller = ckerc20.caller();
            ckerc20 = ckerc20
                .deposit_cketh_and_ckerc20(EXPECTED_BALANCE, ONE_USDC, ckusdc.clone(), caller)
                .expect_mint()
                .call_cketh_ledger_approve_minter(caller, transaction_fee, None)
                .call_ckerc20_ledger_approve_minter(
                    ckusdc.ledger_canister_id,
                    caller,
                    TWO_USDC,
                    None,
                );
            (ckerc20, ckusdc)
        };
        tests.push(ParameterizedTest {
            setup: setup_with_insufficient_ckerc20_funds,
            expected_withdrawal_error: WithdrawErc20Error::CkErc20LedgerError {
                cketh_block_index: cketh_burn_index.into(),
                error: LedgerError::InsufficientFunds {
                    balance: Nat::from(ONE_USDC - CKERC20_TRANSFER_FEE),
                    failed_burn_amount: Nat::from(TWO_USDC),
                    token_symbol: "ckUSDC".to_string(),
                    ledger_id: ckerc20_token.ledger_canister_id,
                },
            },
        });

        for test in tests {
            let mut ckerc20 = test.setup;
            let caller = ckerc20.caller();
            let balance_before_withdrawal = ckerc20.cketh.balance_of(caller);
            assert!(balance_before_withdrawal >= transaction_fee);
            let minter = ckerc20.cketh.minter_id;
            let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");

            ckerc20 = ckerc20
                .call_minter_withdraw_erc20(
                    caller,
                    TWO_USDC,
                    ckusdc.ledger_canister_id,
                    DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
                )
                .expect_refresh_gas_fee_estimate(identity)
                .expect_error(test.expected_withdrawal_error)
                .call_cketh_ledger_get_transaction(cketh_burn_index)
                .expect_burn(Burn {
                    amount: Nat::from(transaction_fee),
                    from: Account {
                        owner: caller,
                        subaccount: None,
                    },
                    spender: Some(Account {
                        owner: minter,
                        subaccount: None,
                    }),
                    memo: Some(Memo::from(BurnMemo::Erc20GasFee {
                        ckerc20_token_symbol: "ckUSDC".parse().unwrap(),
                        ckerc20_withdrawal_amount: TWO_USDC.into(),
                        to_address: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS
                            .parse()
                            .unwrap(),
                    })),
                    created_at_time: None,
                    fee: None,
                });

            let balance_after_withdrawal = ckerc20.cketh.balance_of(caller);
            assert_eq!(
                balance_after_withdrawal,
                balance_before_withdrawal - Nat::from(transaction_fee),
            );
            let reimbursed_amount = Nat::from(transaction_fee - CKETH_TRANSFER_FEE);
            ckerc20 = ckerc20.check_events().assert_has_unique_events_in_order(&[
                EventPayload::FailedErc20WithdrawalRequest {
                    withdrawal_id: cketh_burn_index.into(),
                    reimbursed_amount: reimbursed_amount.clone(),
                    to: caller,
                    to_subaccount: None,
                },
            ]);

            ckerc20.advance_time(PROCESS_REIMBURSEMENT);
            ckerc20.env.tick();
            ckerc20.env.tick();
            let balance_after_reimbursement = ckerc20.cketh.balance_of(caller);
            assert_eq!(
                balance_after_reimbursement,
                balance_after_withdrawal + reimbursed_amount.clone(),
            );
            ckerc20
                .check_events()
                .assert_has_unique_events_in_order(&[EventPayload::ReimbursedEthWithdrawal {
                    withdrawal_id: cketh_burn_index.into(),
                    reimbursed_in_block: Nat::from(cketh_burn_index) + 1_u8,
                    reimbursed_amount: reimbursed_amount.clone(),
                    transaction_hash: None,
                }])
                .call_cketh_ledger_get_transaction(3_u8)
                .expect_mint(Mint {
                    amount: reimbursed_amount,
                    to: Account {
                        owner: caller,
                        subaccount: None,
                    },
                    memo: Some(Memo::from(MintMemo::ReimburseWithdrawal {
                        withdrawal_id: cketh_burn_index.into(),
                    })),
                    created_at_time: None,
                    fee: None,
                });
        }

        struct ParameterizedTest {
            setup: CkErc20Setup,
            expected_withdrawal_error: WithdrawErc20Error,
        }
    }

    #[test]
    fn should_error_when_ckerc20_withdrawal_amount_too_small() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let caller = ckerc20.caller();
        let ckerc20_tx_fee = CKETH_MINIMUM_WITHDRAWAL_AMOUNT;

        ckerc20
            .deposit_cketh_and_ckerc20(
                EXPECTED_BALANCE,
                TWO_USDC + CKERC20_TRANSFER_FEE,
                ckusdc.clone(),
                caller,
            )
            .expect_mint()
            .call_cketh_ledger_approve_minter(caller, ckerc20_tx_fee, None)
            .call_ckerc20_ledger_approve_minter(ckusdc.ledger_canister_id, caller, TWO_USDC, None)
            .call_minter_withdraw_erc20(
                caller,
                CKERC20_TRANSFER_FEE - 1,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_error(WithdrawErc20Error::CkErc20LedgerError {
                cketh_block_index: 2_u8.into(),
                error: LedgerError::AmountTooLow {
                    minimum_burn_amount: CKERC20_TRANSFER_FEE.into(),
                    failed_burn_amount: Nat::from(CKERC20_TRANSFER_FEE - 1),
                    token_symbol: "ckUSDC".to_string(),
                    ledger_id: ckusdc.ledger_canister_id,
                },
            });
    }

    #[test]
    fn should_refresh_gas_fee_estimate_only_once_within_a_minute() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let cketh_ledger = ckerc20.cketh_ledger_id();
        let user_1 = ckerc20.caller();
        let user_2: Principal = PrincipalId::new_user_test_id(DEFAULT_PRINCIPAL_ID + 1).into();
        assert_ne!(user_1, user_2);
        let insufficient_allowance_error = WithdrawErc20Error::CkEthLedgerError {
            error: LedgerError::InsufficientAllowance {
                allowance: Nat::from(0_u8),
                failed_burn_amount: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE.into(),
                token_symbol: "ckETH".to_string(),
                ledger_id: cketh_ledger,
            },
        };

        let ckerc20 = ckerc20
            .call_minter_withdraw_erc20(
                user_1,
                0_u8,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_error(insufficient_allowance_error.clone());

        ckerc20.advance_time(Duration::from_secs(59));

        let ckerc20 = ckerc20
            .call_minter_withdraw_erc20(
                user_2,
                0_u8,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_no_refresh_gas_fee_estimate()
            .expect_error(insufficient_allowance_error.clone());

        ckerc20.advance_time(Duration::from_millis(1_001));

        ckerc20
            .call_minter_withdraw_erc20(
                user_2,
                0_u8,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_error(insufficient_allowance_error);
    }

    #[test]
    fn should_prevent_parallel_refresh_of_gas_fee_estimate() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let cketh_ledger = ckerc20.cketh_ledger_id();
        let user_1 = ckerc20.caller();
        let user_2: Principal = PrincipalId::new_user_test_id(DEFAULT_PRINCIPAL_ID + 1).into();
        assert_ne!(user_1, user_2);
        let insufficient_allowance_error = WithdrawErc20Error::CkEthLedgerError {
            error: LedgerError::InsufficientAllowance {
                allowance: Nat::from(0_u8),
                failed_burn_amount: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE.into(),
                token_symbol: "ckETH".to_string(),
                ledger_id: cketh_ledger,
            },
        };

        let RefreshGasFeeEstimate {
            setup: ckerc20,
            message_id: first_withdrawal_msg_id,
        } = ckerc20.call_minter_withdraw_erc20(
            user_1,
            0_u8,
            ckusdc.ledger_canister_id,
            DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
        );

        let RefreshGasFeeEstimate {
            setup: ckerc20,
            message_id: second_withdrawal_msg_id,
        } = ckerc20.call_minter_withdraw_erc20(
            user_2,
            0_u8,
            ckusdc.ledger_canister_id,
            DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
        );
        let ckerc20 = Erc20WithdrawalFlow {
            setup: ckerc20,
            message_id: second_withdrawal_msg_id,
        }
        .expect_error(WithdrawErc20Error::TemporarilyUnavailable(
            "Failed to retrieve current gas fee".to_string(),
        ));

        RefreshGasFeeEstimate {
            setup: ckerc20,
            message_id: first_withdrawal_msg_id,
        }
        .expect_refresh_gas_fee_estimate(identity)
        .expect_error(insufficient_allowance_error);
    }

    #[test]
    fn should_withdraw_ckusdc() {
        fn test<T: Into<DepositCkErc20>>(
            ckerc20: CkErc20Setup,
            deposit_params: T,
            ckerc20_withdrawal_amount: u64,
            transaction_status: TransactionStatus,
        ) {
            let minter = ckerc20.cketh.minter_id;
            let deposit_params = deposit_params.into();
            let cketh_deposit_params = deposit_params
                .cketh_deposit()
                .expect("missing ckETH deposit params");
            let cketh_account = cketh_deposit_params.recipient();
            let ckerc20_account = deposit_params.recipient();
            assert_eq!(cketh_account.owner, ckerc20_account.owner);
            let ckerc20_tx_fee = DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE;

            let ckerc20 = ckerc20
                .deposit(deposit_params.clone())
                .expect_mint()
                .call_cketh_ledger_approve_minter(
                    cketh_account.owner,
                    ckerc20_tx_fee,
                    cketh_account.subaccount,
                )
                .call_ckerc20_ledger_approve_minter(
                    deposit_params.token().ledger_canister_id,
                    ckerc20_account.owner,
                    ckerc20_withdrawal_amount,
                    ckerc20_account.subaccount,
                )
                .call_minter_withdraw_erc20_with(
                    ckerc20_account.owner,
                    WithdrawErc20Arg {
                        amount: ckerc20_withdrawal_amount.into(),
                        ckerc20_ledger_id: deposit_params.token().ledger_canister_id,
                        recipient: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS.to_string(),
                        from_cketh_subaccount: cketh_account.subaccount,
                        from_ckerc20_subaccount: ckerc20_account.subaccount,
                    },
                )
                .expect_refresh_gas_fee_estimate(identity)
                .expect_withdrawal_request_accepted();

            assert_eq!(
                ckerc20.setup.erc20_balance_from_get_minter_info(
                    &deposit_params.token().erc20_contract_address
                ),
                deposit_params.ckerc20_amount()
            );
            let time = ckerc20.setup.env.get_time().as_nanos_since_unix_epoch();

            let RetrieveErc20Request {
                cketh_block_index,
                ckerc20_block_index,
            } = ckerc20.withdrawal_request.clone();

            let ckerc20 = match transaction_status {
                TransactionStatus::Success => ckerc20
                    .wait_and_validate_withdrawal(ProcessWithdrawalParams::default())
                    .expect_finalized_status(TxFinalizedStatus::Success {
                        transaction_hash: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH.to_string(),
                        effective_transaction_fee: Some((GAS_USED * EFFECTIVE_GAS_PRICE).into()),
                    }),
                TransactionStatus::Failure => ckerc20
                    .wait_and_validate_withdrawal(
                        ProcessWithdrawalParams::default().with_failed_transaction_receipt(),
                    )
                    .expect_finalized_status(TxFinalizedStatus::PendingReimbursement(
                        EthTransaction {
                            transaction_hash: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH
                                .to_string(),
                        },
                    )),
            }
            .call_cketh_ledger_get_transaction(cketh_block_index.clone())
            .expect_burn(Burn {
                amount: ckerc20_tx_fee.into(),
                from: cketh_account,
                spender: Some(Account {
                    owner: minter,
                    subaccount: None,
                }),
                memo: Some(Memo::from(BurnMemo::Erc20GasFee {
                    ckerc20_token_symbol: "ckUSDC".parse().unwrap(),
                    ckerc20_withdrawal_amount: ckerc20_withdrawal_amount.into(),
                    to_address: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS
                        .parse()
                        .unwrap(),
                })),
                created_at_time: None,
                fee: None,
            })
            .call_ckerc20_ledger_get_transaction(
                deposit_params.token().ledger_canister_id,
                ckerc20_block_index.clone(),
            )
            .expect_burn(Burn {
                amount: ckerc20_withdrawal_amount.into(),
                from: ckerc20_account,
                spender: Some(Account {
                    owner: minter,
                    subaccount: None,
                }),
                memo: Some(Memo::from(BurnMemo::Erc20Convert {
                    ckerc20_withdrawal_id: cketh_block_index.0.to_u64().unwrap(),
                    to_address: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS
                        .parse()
                        .unwrap(),
                })),
                created_at_time: None,
                fee: None,
            });

            let expected_cketh_balance_after_withdrawal =
                Nat::from(cketh_deposit_params.amount() - CKETH_TRANSFER_FEE - ckerc20_tx_fee);
            assert_eq!(
                ckerc20.cketh.balance_of(cketh_account),
                expected_cketh_balance_after_withdrawal
            );
            let expected_ckerc20_balance_after_withdrawal = Nat::from(0_u8);
            assert_eq!(
                ckerc20
                    .balance_of_ledger(deposit_params.token().ledger_canister_id, ckerc20_account),
                expected_ckerc20_balance_after_withdrawal
            );
            assert_eq!(
                ckerc20.erc20_balance_from_get_minter_info(
                    &deposit_params.token().erc20_contract_address
                ),
                match transaction_status {
                    TransactionStatus::Success =>
                        deposit_params.ckerc20_amount() - ckerc20_withdrawal_amount,
                    TransactionStatus::Failure => deposit_params.ckerc20_amount(),
                }
            );

            let estimated_max_fee_per_gas = Nat::from(33_003_708_258_u64);
            let estimated_gas_limit = Nat::from(65_000_u64);
            let ckerc20 = ckerc20.check_events().assert_has_unique_events_in_order(&[
                EventPayload::AcceptedErc20WithdrawalRequest {
                    max_transaction_fee: ckerc20_tx_fee.into(),
                    withdrawal_amount: ckerc20_withdrawal_amount.into(),
                    erc20_contract_address: deposit_params.token().erc20_contract_address.clone(),
                    destination: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS.to_string(),
                    cketh_ledger_burn_index: cketh_block_index.clone(),
                    ckerc20_ledger_id: deposit_params.token().ledger_canister_id,
                    ckerc20_ledger_burn_index: ckerc20_block_index.clone(),
                    from: ckerc20_account.owner,
                    from_subaccount: ckerc20_account.subaccount,
                    created_at: time,
                },
                EventPayload::CreatedTransaction {
                    withdrawal_id: cketh_block_index.clone(),
                    transaction: UnsignedTransaction {
                        chain_id: Nat::from(1_u8),
                        nonce: Nat::from(0_u8),
                        max_priority_fee_per_gas: 1_500_000_000_u64.into(),
                        max_fee_per_gas: estimated_max_fee_per_gas.clone(),
                        gas_limit: estimated_gas_limit.clone(),
                        destination: deposit_params.token().erc20_contract_address.clone(),
                        value: 0_u8.into(),
                        data: ByteBuf::from(erc20_transfer_data(
                            &DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS
                                .parse()
                                .unwrap(),
                            &ckerc20_withdrawal_amount.into(),
                        )),
                        access_list: vec![],
                    },
                },
                EventPayload::SignedTransaction {
                    withdrawal_id: cketh_block_index.clone(),
                    raw_transaction: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION.to_string(),
                },
                EventPayload::FinalizedTransaction {
                    withdrawal_id: cketh_block_index.clone(),
                    transaction_receipt: TransactionReceipt {
                        block_hash: DEFAULT_BLOCK_HASH.to_string(),
                        block_number: Nat::from(DEFAULT_BLOCK_NUMBER),
                        effective_gas_price: Nat::from(4_277_923_390_u64),
                        gas_used: Nat::from(21_000_u64),
                        status: transaction_status.clone(),
                        transaction_hash: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH.to_string(),
                    },
                },
            ]);

            ckerc20.advance_time(PROCESS_REIMBURSEMENT);
            let cketh_balance_after_reimbursement = ckerc20.wait_for_updated_ledger_balance(
                ckerc20.cketh_ledger_id(),
                cketh_account,
                &expected_cketh_balance_after_withdrawal,
            );
            assert_eq!(
                cketh_balance_after_reimbursement,
                expected_cketh_balance_after_withdrawal
            );

            if transaction_status == TransactionStatus::Failure {
                let ckerc20_balance_after_reimbursement = ckerc20.wait_for_updated_ledger_balance(
                    deposit_params.token().ledger_canister_id,
                    ckerc20_account,
                    &expected_ckerc20_balance_after_withdrawal,
                );
                assert_eq!(
                    ckerc20_balance_after_reimbursement,
                    Nat::from(ckerc20_withdrawal_amount)
                );
                ckerc20
                    .check_events()
                    .assert_has_unique_events_in_order(&[EventPayload::ReimbursedErc20Withdrawal {
                        withdrawal_id: cketh_block_index.clone(),
                        burn_in_block: ckerc20_block_index.clone(),
                        reimbursed_in_block: Nat::from(3_u8),
                        ledger_id: deposit_params.token().ledger_canister_id,
                        reimbursed_amount: ckerc20_withdrawal_amount.into(),
                        transaction_hash: Some(
                            DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH.to_string(),
                        ),
                    }])
                    .call_ckerc20_ledger_get_transaction(
                        deposit_params.token().ledger_canister_id,
                        3_u8,
                    )
                    .expect_mint(Mint {
                        amount: ckerc20_withdrawal_amount.into(),
                        to: ckerc20_account,
                        memo: Some(Memo::from(MintMemo::ReimburseTransaction {
                            withdrawal_id: ckerc20_block_index.0.to_u64().unwrap(),
                            tx_hash: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH.parse().unwrap(),
                        })),
                        created_at_time: None,
                        fee: None,
                    });
            }
        }

        for tx_status in [TransactionStatus::Success, TransactionStatus::Failure] {
            let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
            let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
            test(
                ckerc20,
                DepositCkErc20Params {
                    cketh_deposit: Some(DepositParams::from(DepositCkEthParams {
                        amount: EXPECTED_BALANCE,
                        ..Default::default()
                    })),
                    ..DepositCkErc20Params::new(TWO_USDC + CKERC20_TRANSFER_FEE, ckusdc)
                },
                TWO_USDC,
                tx_status.clone(),
            );

            let ckerc20 = CkErc20Setup::default()
                .add_supported_erc20_tokens()
                .add_support_for_subaccount();
            let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
            let caller = ckerc20.caller();
            let cketh_subaccount = Some(DEFAULT_USER_SUBACCOUNT);
            let ckusdc_subaccount = Some([43; 32]);
            assert_ne!(cketh_subaccount, ckusdc_subaccount);

            test(
                ckerc20,
                DepositCkErc20WithSubaccountParams {
                    cketh_deposit: Some(DepositParams::from(DepositCkEthWithSubaccountParams {
                        recipient: caller,
                        recipient_subaccount: cketh_subaccount,
                        amount: EXPECTED_BALANCE,
                        ..Default::default()
                    })),
                    ..DepositCkErc20WithSubaccountParams::new(
                        TWO_USDC + CKERC20_TRANSFER_FEE,
                        ckusdc.clone(),
                        Account {
                            owner: caller,
                            subaccount: ckusdc_subaccount,
                        },
                    )
                },
                TWO_USDC,
                tx_status,
            );
        }
    }

    #[test]
    fn should_return_multiple_withdrawal_status() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let caller = ckerc20.caller();
        let ckerc20_tx_fee = DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE;

        let ckerc20 = ckerc20
            .deposit_cketh_and_ckerc20(
                EXPECTED_BALANCE,
                (TWO_USDC + CKERC20_TRANSFER_FEE) * 2,
                ckusdc.clone(),
                caller,
            )
            .expect_mint()
            .call_cketh_ledger_approve_minter(caller, ckerc20_tx_fee * 2, None)
            .call_ckerc20_ledger_approve_minter(
                ckusdc.ledger_canister_id,
                caller,
                TWO_USDC * 2,
                None,
            );

        let ckerc20 = ckerc20
            .call_minter_withdraw_erc20(
                caller,
                TWO_USDC,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_withdrawal_request_accepted();

        let ckerc20 = ckerc20
            .wait_and_validate_withdrawal(ProcessWithdrawalParams::default())
            .expect_finalized_status(TxFinalizedStatus::Success {
                transaction_hash: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH.to_string(),
                effective_transaction_fee: Some((GAS_USED * EFFECTIVE_GAS_PRICE).into()),
            });

        let ckerc20 = ckerc20
            .call_minter_withdraw_erc20(
                caller,
                TWO_USDC,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_withdrawal_request_accepted();

        assert_eq!(
            ckerc20
                .setup
                .cketh
                .withdrawal_status(&WithdrawalSearchParameter::BySenderAccount(Account {
                    owner: caller,
                    subaccount: None
                })),
            vec![
                WithdrawalDetail {
                    withdrawal_id: 3,
                    recipient_address: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS.to_string(),
                    from: caller,
                    from_subaccount: None,
                    token_symbol: "ckUSDC".to_string(),
                    withdrawal_amount: Nat::from(2000000_u64),
                    max_transaction_fee: Some(Nat::from(2145241036770000_u64)),
                    status: WithdrawalStatus::Pending
                },
                WithdrawalDetail {
                    withdrawal_id: 2,
                    recipient_address: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS.to_string(),
                    from: caller,
                    from_subaccount: None,
                    token_symbol: "ckUSDC".to_string(),
                    withdrawal_amount: Nat::from(2000000_u64),
                    max_transaction_fee: Some(Nat::from(2145241036770000_u64)),
                    status: WithdrawalStatus::TxFinalized(TxFinalizedStatus::Success {
                        transaction_hash: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH.to_string(),
                        effective_transaction_fee: Some(Nat::from(89836391190000_u64))
                    })
                }
            ]
        )
    }

    #[test]
    fn should_process_withdrawal_when_price_increases_moderately() {
        fn test_when_tx_fee<F: FnMut(&mut alloy_rpc_types_eth::FeeHistory)>(
            tx_fee_increase: &mut F,
        ) -> FeeHistoryProcessWithdrawal<CkErc20Setup, RetrieveErc20Request> {
            let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
            let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
            let caller = ckerc20.caller();
            let ckerc20_tx_fee = CKETH_MINIMUM_WITHDRAWAL_AMOUNT;

            ckerc20
                .deposit_cketh_and_ckerc20(
                    EXPECTED_BALANCE,
                    TWO_USDC + CKERC20_TRANSFER_FEE,
                    ckusdc.clone(),
                    caller,
                )
                .expect_mint()
                .call_cketh_ledger_approve_minter(caller, ckerc20_tx_fee, None)
                .call_ckerc20_ledger_approve_minter(
                    ckusdc.ledger_canister_id,
                    caller,
                    TWO_USDC,
                    None,
                )
                .call_minter_withdraw_erc20(
                    caller,
                    TWO_USDC,
                    ckusdc.ledger_canister_id,
                    DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
                )
                .expect_refresh_gas_fee_estimate(identity)
                .expect_withdrawal_request_accepted()
                .start_processing_withdrawals()
                .retrieve_fee_history(|mock| mock.modify_response_for_all(tx_fee_increase))
        }

        test_when_tx_fee(&mut increment_base_fee_per_gas)
            .expect_status(RetrieveEthStatus::Pending, WithdrawalStatus::Pending)
            .retrieve_latest_transaction_count(identity)
            .expect_status(RetrieveEthStatus::TxCreated);

        test_when_tx_fee(&mut double_and_increment_base_fee_per_gas)
            .expect_status(RetrieveEthStatus::Pending, WithdrawalStatus::Pending)
            .retrieve_latest_transaction_count(identity)
            .expect_status(RetrieveEthStatus::Pending)
            .expect_transaction_not_created();
    }

    #[test]
    fn should_resubmit_transaction_as_is_when_price_still_actual() {
        let (expected_tx, expected_sig) = default_erc20_signed_eip_1559_transaction();
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let caller = ckerc20.caller();
        let ckerc20_tx_fee = CKETH_MINIMUM_WITHDRAWAL_AMOUNT;

        ckerc20
            .deposit_cketh_and_ckerc20(
                EXPECTED_BALANCE,
                TWO_USDC + CKERC20_TRANSFER_FEE,
                ckusdc.clone(),
                caller,
            )
            .expect_mint()
            .call_cketh_ledger_approve_minter(caller, ckerc20_tx_fee, None)
            .call_ckerc20_ledger_approve_minter(ckusdc.ledger_canister_id, caller, TWO_USDC, None)
            .call_minter_withdraw_erc20(
                caller,
                TWO_USDC,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_withdrawal_request_accepted()
            .process_withdrawal_with_resubmission_and_same_price(expected_tx, expected_sig)
            .check_events()
            .assert_has_no_event_satisfying(|event| {
                matches!(event, EventPayload::ReplacedTransaction { .. })
            });
    }

    #[test]
    fn should_resubmit_new_transaction_with_same_max_fee_per_gas_when_price_increased() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let caller = ckerc20.caller();
        let ckerc20_tx_fee = DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE;
        let (first_tx, first_tx_sig) = default_erc20_signed_eip_1559_transaction();
        let first_tx_hash = hash_transaction(first_tx.clone(), first_tx_sig);
        let resubmitted_sent_tx = "0x02f8b0018084625900808507af2c9f6282fde894a0b86991c6218b36c1d19d4a2e9eb0ce3606eb4880b844a9059cbb000000000000000000000000221e931fbfcb9bd54ddd26ce6f5e29e98add01c000000000000000000000000000000000000000000000000000000000001e8480c001a06e09ef9986f589954218ef3f4d8959beb931d28e837f7b26845612875bf2b6c0a02595a316273c3ec265988faf4a698f73d86fd8fb7050b1569e453cab743415a2";
        let resubmitted = decode_transaction(resubmitted_sent_tx);
        let (resubmitted_tx, resubmitted_tx_sig) =
            (resubmitted.tx().clone(), *resubmitted.signature());
        let resubmitted_tx_hash = *resubmitted.hash();
        assert_eq!(
            resubmitted_tx,
            TxEip1559 {
                max_priority_fee_per_gas: 1_650_000_000,
                ..first_tx.clone()
            }
        );
        assert_ne!(first_tx_hash, resubmitted_tx_hash);

        let ckerc20 = ckerc20
            .deposit_cketh_and_ckerc20(
                EXPECTED_BALANCE,
                TWO_USDC + CKERC20_TRANSFER_FEE,
                ckusdc.clone(),
                caller,
            )
            .expect_mint()
            .call_cketh_ledger_approve_minter(caller, ckerc20_tx_fee, None)
            .call_ckerc20_ledger_approve_minter(ckusdc.ledger_canister_id, caller, TWO_USDC, None)
            .call_minter_withdraw_erc20(
                caller,
                TWO_USDC,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_withdrawal_request_accepted();

        let RetrieveErc20Request {
            cketh_block_index,
            ckerc20_block_index: _,
        } = ckerc20.withdrawal_request.clone();

        ckerc20
            .process_withdrawal_with_resubmission_and_increased_price(
                first_tx.clone(),
                first_tx_sig,
                &mut increment_max_priority_fee_per_gas,
                resubmitted_tx,
                resubmitted_tx_sig,
            )
            .check_events()
            .assert_has_unique_events_in_order(&[
                EventPayload::ReplacedTransaction {
                    withdrawal_id: cketh_block_index.clone(),
                    transaction: UnsignedTransaction {
                        chain_id: Nat::from(1_u8),
                        nonce: Nat::from(0_u8),
                        max_priority_fee_per_gas: Nat::from(1_650_000_000_u64),
                        max_fee_per_gas: Nat::from(first_tx.max_fee_per_gas),
                        gas_limit: Nat::from(65_000_u64),
                        destination: ckusdc.erc20_contract_address,
                        value: 0_u8.into(),
                        data: ByteBuf::from(erc20_transfer_data(
                            &DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS
                                .parse()
                                .unwrap(),
                            &TWO_USDC.into(),
                        )),
                        access_list: vec![],
                    },
                },
                EventPayload::SignedTransaction {
                    withdrawal_id: cketh_block_index.clone(),
                    raw_transaction: resubmitted_sent_tx.to_string(),
                },
                EventPayload::FinalizedTransaction {
                    withdrawal_id: cketh_block_index,
                    transaction_receipt: TransactionReceipt {
                        block_hash: DEFAULT_BLOCK_HASH.to_string(),
                        block_number: Nat::from(DEFAULT_BLOCK_NUMBER),
                        effective_gas_price: Nat::from(4_277_923_390_u64),
                        gas_used: Nat::from(21_000_u64),
                        status: TransactionStatus::Success,
                        transaction_hash: format!("{resubmitted_tx_hash:?}"),
                    },
                },
            ]);
    }
    #[test]
    fn should_not_finalize_transaction_when_receipts_do_not_match() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let caller = ckerc20.caller();
        let ckerc20_tx_fee = CKETH_MINIMUM_WITHDRAWAL_AMOUNT;

        ckerc20
            .deposit_cketh_and_ckerc20(
                EXPECTED_BALANCE,
                TWO_USDC + CKERC20_TRANSFER_FEE,
                ckusdc.clone(),
                caller,
            )
            .expect_mint()
            .call_cketh_ledger_approve_minter(caller, ckerc20_tx_fee, None)
            .call_ckerc20_ledger_approve_minter(ckusdc.ledger_canister_id, caller, TWO_USDC, None)
            .call_minter_withdraw_erc20(
                caller,
                TWO_USDC,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_withdrawal_request_accepted()
            .wait_and_validate_withdrawal(
                ProcessWithdrawalParams::default().with_inconsistent_transaction_receipt(),
            )
            .expect_status(RetrieveEthStatus::TxSent(EthTransaction {
                transaction_hash: DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_HASH.to_string(),
            }));
    }

    #[test]
    fn should_not_send_eth_transaction_when_fee_history_inconsistent() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let caller = ckerc20.caller();
        let ckerc20_tx_fee = CKETH_MINIMUM_WITHDRAWAL_AMOUNT;

        ckerc20
            .deposit_cketh_and_ckerc20(
                EXPECTED_BALANCE,
                TWO_USDC + CKERC20_TRANSFER_FEE,
                ckusdc.clone(),
                caller,
            )
            .expect_mint()
            .call_cketh_ledger_approve_minter(caller, ckerc20_tx_fee, None)
            .call_ckerc20_ledger_approve_minter(ckusdc.ledger_canister_id, caller, TWO_USDC, None)
            .call_minter_withdraw_erc20(
                caller,
                TWO_USDC,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_withdrawal_request_accepted()
            .start_processing_withdrawals()
            .retrieve_fee_history(move |mock| {
                mock.modify_response(
                    JsonRpcProvider::Provider1,
                    &mut |response: &mut alloy_rpc_types_eth::FeeHistory| {
                        response.oldest_block = 0x17740742_u64
                    },
                )
                .modify_response(
                    JsonRpcProvider::Provider2,
                    &mut |response: &mut alloy_rpc_types_eth::FeeHistory| {
                        response.oldest_block = 0x17740743_u64
                    },
                )
                .modify_response(
                    JsonRpcProvider::Provider3,
                    &mut |response: &mut alloy_rpc_types_eth::FeeHistory| {
                        response.oldest_block = 0x17740744_u64
                    },
                )
            })
            .expect_status(RetrieveEthStatus::Pending, WithdrawalStatus::Pending);
    }

    #[test]
    fn should_retrieve_cached_transaction_price() {
        let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
        let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
        let caller = ckerc20.caller();
        let ckerc20_tx_fee = DEFAULT_CKERC20_WITHDRAWAL_TRANSACTION_FEE;

        let ckerc20 = ckerc20
            .deposit_cketh_and_ckerc20(
                EXPECTED_BALANCE,
                TWO_USDC + CKERC20_TRANSFER_FEE,
                ckusdc.clone(),
                caller,
            )
            .expect_mint()
            .call_cketh_ledger_approve_minter(caller, ckerc20_tx_fee, None)
            .call_ckerc20_ledger_approve_minter(ckusdc.ledger_canister_id, caller, TWO_USDC, None)
            .call_minter_withdraw_erc20(
                caller,
                TWO_USDC,
                ckusdc.ledger_canister_id,
                DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS,
            )
            .expect_refresh_gas_fee_estimate(identity)
            .expect_withdrawal_request_accepted()
            .wait_and_validate_withdrawal(ProcessWithdrawalParams::default())
            .setup;

        let tx = ckerc20
            .cketh
            .get_all_events()
            .into_iter()
            .find_map(|event| match event.payload {
                EventPayload::CreatedTransaction { transaction, .. } => Some(transaction),
                _ => None,
            })
            .expect("missing CreatedTransaction event");

        let price = ckerc20
            .cketh
            .eip_1559_transaction_price_expecting_ok(Some(ckusdc.ledger_canister_id));
        assert_eq!(price.max_priority_fee_per_gas, tx.max_priority_fee_per_gas);
        assert_eq!(price.max_fee_per_gas, tx.max_fee_per_gas);
        assert_eq!(price.gas_limit, tx.gas_limit);

        ckerc20.env.tick();
        let second_price = ckerc20
            .cketh
            .eip_1559_transaction_price_expecting_ok(Some(ckusdc.ledger_canister_id));
        assert_eq!(price, second_price);

        // test an error case
        let not_ledger_id = ckerc20.cketh.minter_id;
        ckerc20
            .cketh
            .eip_1559_transaction_price_expecting_err(not_ledger_id);
    }
}

/// Smoke-tests `icrc21_canister_call_consent_message` for `withdraw_erc20`: the ckERC20 token
/// symbol is resolved from the minter state and its decimals are retrieved from the ckERC20
/// ledger (6 for ckUSDC, 8 for ckWBTC), and the message mentions the ckETH burned for the
/// transaction fee.
#[test]
fn should_provide_icrc21_consent_message_for_withdraw_erc20() {
    use ic_cketh_minter::endpoints::ckerc20::WithdrawErc20Arg;
    use ic_cketh_test_utils::ckerc20::{DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS, ckwbtc};
    use icrc_ledger_types::icrc21::errors::Icrc21Error;
    use icrc_ledger_types::icrc21::requests::{
        ConsentMessageMetadata, ConsentMessageRequest, ConsentMessageSpec, DisplayMessageType,
    };
    use icrc_ledger_types::icrc21::responses::{ConsentMessage, Value};

    let ckerc20 = CkErc20Setup::default()
        .add_supported_erc20_tokens()
        .add_supported_erc20_token(ckwbtc());
    let caller = ckerc20.caller();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let ckwbtc = ckerc20.find_ckerc20_token("ckWBTC");
    let make_request = |arg: &WithdrawErc20Arg,
                        device_spec: Option<DisplayMessageType>|
     -> ConsentMessageRequest {
        ConsentMessageRequest {
            method: "withdraw_erc20".to_string(),
            arg: Encode!(arg).unwrap(),
            user_preferences: ConsentMessageSpec {
                metadata: ConsentMessageMetadata {
                    language: "en".to_string(),
                    utc_offset_minutes: None,
                },
                device_spec,
            },
        }
    };
    let cketh_subaccount = [2_u8; 32];
    let withdraw_erc20_arg = |ckerc20_ledger_id: Principal| WithdrawErc20Arg {
        amount: Nat::from(1_500_000_u64),
        ckerc20_ledger_id,
        recipient: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS.to_string(),
        from_cketh_subaccount: Some(cketh_subaccount),
        from_ckerc20_subaccount: None,
    };
    let args = withdraw_erc20_arg(ckusdc.ledger_canister_id);

    // 1. GenericDisplay: full-string equality so any wording change has to be updated here
    // consciously.
    let info = ckerc20
        .cketh
        .icrc21_canister_call_consent_message(
            caller,
            &make_request(&args, Some(DisplayMessageType::GenericDisplay)),
        )
        .expect("consent message should be produced for withdraw_erc20");
    let message = match info.consent_message {
        ConsentMessage::GenericDisplayMessage(m) => m,
        other => panic!("expected GenericDisplayMessage, got {other:?}"),
    };
    assert_eq!(
        message,
        format!(
            "# Convert ckUSDC to USDC\n\n\
             Authorize the ckETH minter to burn ckUSDC from your account and send the same \
             amount in USDC to the Ethereum address below.\n\n\
             The minter also burns ckETH from your account to pay for the Ethereum transaction \
             fee. The fee is the maximum fee estimated by the minter at current gas prices \
             when this call is executed. If your ckETH allowance to the minter does not cover \
             it, the call fails and nothing is burned. The ckETH is burned first: if burning \
             the ckUSDC then fails, no withdrawal takes place and the fee is \
             reimbursed, possibly minus a small penalty. Once the transaction is sent to \
             Ethereum, any unused part of the fee is not refunded.\n\n\
             **Amount to convert:** `1.5 ckUSDC`\n\n\
             **Ethereum destination address:**\n`{DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS}`\n\n\
             **ckETH source subaccount (transaction fee):**\n`{}`",
            hex::encode(cketh_subaccount)
        )
    );

    // 2. FieldsDisplay.
    let info = ckerc20
        .cketh
        .icrc21_canister_call_consent_message(
            caller,
            &make_request(&args, Some(DisplayMessageType::FieldsDisplay)),
        )
        .expect("consent message should be produced for withdraw_erc20");
    let fields_display = match info.consent_message {
        ConsentMessage::FieldsDisplayMessage(f) => f,
        other => panic!("expected FieldsDisplayMessage, got {other:?}"),
    };
    assert_eq!(fields_display.intent, "ckUSDC to USDC");
    assert_eq!(
        fields_display.fields,
        vec![
            (
                "Amount".to_string(),
                Value::TokenAmount {
                    decimals: 6,
                    amount: 1_500_000,
                    symbol: "ckUSDC".to_string(),
                }
            ),
            (
                "Ethereum address".to_string(),
                Value::Text {
                    content: DEFAULT_ERC20_WITHDRAWAL_DESTINATION_ADDRESS.to_string(),
                }
            ),
            (
                "Transaction fee".to_string(),
                Value::Text {
                    content: "Paid in ckETH as estimated by the minter; reimbursed, possibly \
                              minus a penalty, if the ckUSDC burn fails; otherwise any unused \
                              part is not refunded"
                        .to_string(),
                }
            ),
            (
                "Fee subaccount".to_string(),
                Value::Text {
                    content: hex::encode(cketh_subaccount),
                }
            ),
        ]
    );

    // 3. The decimals are those of the requested ckERC20 ledger.
    let info = ckerc20
        .cketh
        .icrc21_canister_call_consent_message(
            caller,
            &make_request(
                &withdraw_erc20_arg(ckwbtc.ledger_canister_id),
                Some(DisplayMessageType::FieldsDisplay),
            ),
        )
        .expect("consent message should be produced for withdraw_erc20");
    let fields_display = match info.consent_message {
        ConsentMessage::FieldsDisplayMessage(f) => f,
        other => panic!("expected FieldsDisplayMessage, got {other:?}"),
    };
    assert_eq!(fields_display.intent, "ckWBTC to WBTC");
    assert_eq!(
        fields_display.fields[0],
        (
            "Amount".to_string(),
            Value::TokenAmount {
                decimals: 8,
                amount: 1_500_000,
                symbol: "ckWBTC".to_string(),
            }
        )
    );

    // 4. Ledgers that are not ckERC20 ledgers known to the minter are rejected.
    for ckerc20_ledger_id in [ckerc20.cketh_ledger_id(), Principal::management_canister()] {
        let err = ckerc20
            .cketh
            .icrc21_canister_call_consent_message(
                caller,
                &make_request(&withdraw_erc20_arg(ckerc20_ledger_id), None),
            )
            .expect_err("expected UnsupportedCanisterCall");
        assert_matches!(
            err,
            Icrc21Error::UnsupportedCanisterCall(info)
            if info.description.contains("is not supported by the minter")
        );
    }
}

#[test]
fn should_deposit_ckerc20() {
    let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    test_deposit_ckerc20(ckerc20, DepositCkErc20Params::new(ONE_USDC, ckusdc));

    let ckerc20 = CkErc20Setup::default()
        .add_supported_erc20_tokens()
        .add_support_for_subaccount();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let caller = ckerc20.caller();
    test_deposit_ckerc20(
        ckerc20,
        DepositCkErc20WithSubaccountParams::new(
            ONE_USDC,
            ckusdc,
            Account {
                owner: caller,
                subaccount: Some(DEFAULT_USER_SUBACCOUNT),
            },
        ),
    );

    fn test_deposit_ckerc20<T: Into<DepositCkErc20>>(ckerc20: CkErc20Setup, params: T) {
        let params = params.into();

        ckerc20
            .deposit(params.clone())
            .expect_mint()
            .call_ckerc20_ledger_get_transaction(params.token().ledger_canister_id, 0_u8)
            .expect_mint(Mint {
                amount: Nat::from(params.ckerc20_amount()),
                to: params.recipient(),
                memo: Some(Memo::from(MintMemo::Convert {
                    from_address: *params.from_address(),
                    tx_hash: params.transaction_data().transaction_hash.parse().unwrap(),
                    log_index: params.transaction_data().log_index.into(),
                })),
                created_at_time: None,
                fee: None,
            });
    }
}

#[test]
fn should_deposit_cketh_and_ckerc20() {
    let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    test_deposit_cketh_and_ckerc20(
        ckerc20,
        DepositCkErc20Params {
            cketh_deposit: Some(DepositParams::from(DepositCkEthParams {
                amount: CKETH_MINIMUM_WITHDRAWAL_AMOUNT,
                ..Default::default()
            })),
            ..DepositCkErc20Params::new(ONE_USDC, ckusdc)
        },
    );

    let ckerc20 = CkErc20Setup::default()
        .add_supported_erc20_tokens()
        .add_support_for_subaccount();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let caller = ckerc20.caller();
    let ckusdc_subaccount = Some([43; 32]);
    test_deposit_cketh_and_ckerc20(
        ckerc20,
        DepositCkErc20WithSubaccountParams {
            cketh_deposit: Some(DepositParams::from(DepositCkEthParams {
                recipient: caller,
                ..Default::default()
            })),
            ..DepositCkErc20WithSubaccountParams::new(
                ONE_USDC,
                ckusdc.clone(),
                Account {
                    owner: caller,
                    subaccount: ckusdc_subaccount,
                },
            )
        },
    );

    let ckerc20 = CkErc20Setup::default()
        .add_supported_erc20_tokens()
        .add_support_for_subaccount();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let caller = ckerc20.caller();
    let cketh_subaccount = Some(DEFAULT_USER_SUBACCOUNT);
    let ckusdc_subaccount = Some([43; 32]);
    assert_ne!(cketh_subaccount, ckusdc_subaccount);
    test_deposit_cketh_and_ckerc20(
        ckerc20,
        DepositCkErc20WithSubaccountParams {
            cketh_deposit: Some(DepositParams::from(DepositCkEthWithSubaccountParams {
                recipient: caller,
                recipient_subaccount: cketh_subaccount,
                ..Default::default()
            })),
            ..DepositCkErc20WithSubaccountParams::new(
                ONE_USDC,
                ckusdc.clone(),
                Account {
                    owner: caller,
                    subaccount: ckusdc_subaccount,
                },
            )
        },
    );

    fn test_deposit_cketh_and_ckerc20<T: Into<DepositCkErc20>>(ckerc20: CkErc20Setup, params: T) {
        let params = params.into();
        let cketh_params = params
            .cketh_deposit()
            .expect("missing ckETH deposit params");

        ckerc20
            .deposit(params.clone())
            .expect_mint()
            .call_cketh_ledger_get_transaction(0_u8)
            .expect_mint(Mint {
                amount: Nat::from(cketh_params.amount()),
                to: cketh_params.recipient(),
                memo: Some(Memo::from(MintMemo::Convert {
                    from_address: *cketh_params.from_address(),
                    tx_hash: cketh_params
                        .transaction_data()
                        .transaction_hash
                        .parse()
                        .unwrap(),
                    log_index: cketh_params.transaction_data().log_index.into(),
                })),
                created_at_time: None,
                fee: None,
            })
            .call_ckerc20_ledger_get_transaction(params.token().ledger_canister_id, 0_u8)
            .expect_mint(Mint {
                amount: Nat::from(params.ckerc20_amount()),
                to: params.recipient(),
                memo: Some(Memo::from(MintMemo::Convert {
                    from_address: *params.from_address(),
                    tx_hash: params.transaction_data().transaction_hash.parse().unwrap(),
                    log_index: params.transaction_data().log_index.into(),
                })),
                created_at_time: None,
                fee: None,
            });
    }
}

#[test]
fn should_deposit_cketh_and_ckerc20_when_ledger_temporary_offline() {
    let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let caller = ckerc20.caller();

    let stop_res = ckerc20.env.stop_canister(ckerc20.cketh.ledger_id, None);
    assert_matches!(stop_res, Ok(()), "Failed to stop ckETH ledger");
    ckerc20.stop_ckerc20_ledger(ckusdc.ledger_canister_id);

    let deposit_flow = ckerc20.deposit_cketh_and_ckerc20(
        CKETH_MINIMUM_WITHDRAWAL_AMOUNT,
        ONE_USDC,
        ckusdc.clone(),
        caller,
    );
    deposit_flow.handle_log_scraping();
    deposit_flow.setup.env.tick();

    let ckerc20 = deposit_flow
        .setup
        .check_events()
        .assert_has_unique_events_in_order(&[
            EventPayload::AcceptedDeposit {
                transaction_hash: DEFAULT_DEPOSIT_TRANSACTION_HASH.to_string(),
                block_number: Nat::from(DEFAULT_DEPOSIT_BLOCK_NUMBER),
                log_index: Nat::from(DEFAULT_DEPOSIT_LOG_INDEX),
                from_address: format_ethereum_address_to_eip_55(DEFAULT_DEPOSIT_FROM_ADDRESS),
                value: CKETH_MINIMUM_WITHDRAWAL_AMOUNT.into(),
                principal: caller,
                subaccount: None,
            },
            EventPayload::AcceptedErc20Deposit {
                transaction_hash: DEFAULT_ERC20_DEPOSIT_TRANSACTION_HASH.to_string(),
                block_number: Nat::from(DEFAULT_DEPOSIT_BLOCK_NUMBER),
                log_index: Nat::from(DEFAULT_ERC20_DEPOSIT_LOG_INDEX),
                from_address: format_ethereum_address_to_eip_55(DEFAULT_DEPOSIT_FROM_ADDRESS),
                value: ONE_USDC.into(),
                principal: caller,
                erc20_contract_address: ckusdc.erc20_contract_address.clone(),
                subaccount: None,
            },
        ])
        .check_events()
        .assert_has_no_event_satisfying(|event| {
            matches!(
                event,
                EventPayload::MintedCkEth { .. } | EventPayload::MintedCkErc20 { .. }
            )
        });

    let start_res = ckerc20.env.start_canister(ckerc20.cketh.ledger_id, None);
    assert_matches!(start_res, Ok(()), "Failed to start ckETH ledger");
    ckerc20.start_ckerc20_ledger(ckusdc.ledger_canister_id);

    ckerc20.advance_time(MINT_RETRY_DELAY);
    ckerc20.env.tick();

    let ckerc20 = ckerc20.check_events().assert_has_unique_events_in_order(&[
        EventPayload::MintedCkEth {
            event_source: EventSource {
                transaction_hash: DEFAULT_DEPOSIT_TRANSACTION_HASH.to_string(),
                log_index: Nat::from(DEFAULT_DEPOSIT_LOG_INDEX),
            },
            mint_block_index: Nat::from(0_u8),
        },
        EventPayload::MintedCkErc20 {
            event_source: EventSource {
                transaction_hash: DEFAULT_ERC20_DEPOSIT_TRANSACTION_HASH.to_string(),
                log_index: Nat::from(DEFAULT_ERC20_DEPOSIT_LOG_INDEX),
            },
            ckerc20_token_symbol: ckusdc.ckerc20_token_symbol,
            erc20_contract_address: ckusdc.erc20_contract_address,
            mint_block_index: Nat::from(0_u8),
        },
    ]);

    assert_eq!(
        call_ledger_icrc1_total_supply(&ckerc20.env, ckerc20.cketh.ledger_id,),
        Nat::from(CKETH_MINIMUM_WITHDRAWAL_AMOUNT)
    );
    assert_eq!(
        call_ledger_icrc1_total_supply(&ckerc20.env, ckusdc.ledger_canister_id),
        Nat::from(ONE_USDC)
    );
}

#[test]
fn should_block_deposit_from_blocked_address() {
    let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let from_address_blocked: Address = SAMPLE_BLOCKED_ADDRESS;

    ckerc20
        .deposit(DepositCkErc20Params {
            from_address: from_address_blocked,
            ..DepositCkErc20Params::new(ONE_USDC, ckusdc)
        })
        .expect_no_mint()
        .check_events()
        .assert_has_unique_events_in_order(&[EventPayload::InvalidDeposit {
            event_source: EventSource {
                transaction_hash: DEFAULT_ERC20_DEPOSIT_TRANSACTION_HASH.to_string(),
                log_index: Nat::from(DEFAULT_ERC20_DEPOSIT_LOG_INDEX),
            },
            reason: format!("blocked address {from_address_blocked}"),
        }]);
}

#[test]
fn should_block_deposit_from_corrupted_principal() {
    let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let invalid_principal = "0x0a01f79d0000000000fe01000000000000000000000000000000000000000001";

    ckerc20
        .deposit(DepositCkErc20Params::new(ONE_USDC, ckusdc))
        .with_override_erc20_log_entry(|mut entry| {
            entry.inner.data.topics_mut()[3] = invalid_principal.parse().unwrap();
            entry
        })
        .expect_no_mint()
        .check_events()
        .assert_has_unique_events_in_order(&[EventPayload::InvalidDeposit {
            event_source: EventSource {
                transaction_hash: DEFAULT_ERC20_DEPOSIT_TRANSACTION_HASH.to_string(),
                log_index: Nat::from(DEFAULT_ERC20_DEPOSIT_LOG_INDEX),
            },
            reason: format!("failed to decode principal from bytes {invalid_principal}"),
        }]);
}

#[test]
fn should_fail_to_mint_from_unsupported_erc20_contract_address() {
    let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let unsupported_erc20_address: Address = "0x6b175474e89094c44da98b954eedeac495271d0f"
        .parse()
        .unwrap();
    assert!(
        !ckerc20
            .supported_erc20_contract_addresses()
            .contains(&unsupported_erc20_address)
    );

    ckerc20
        .deposit(DepositCkErc20Params::new(
            ONE_USDC,
            CkErc20Token {
                erc20_contract_address: unsupported_erc20_address.to_string(),
                ..ckusdc.clone()
            },
        ))
        .expect_no_mint()
        .check_events()
        .assert_has_no_event_satisfying(|event| {
            matches!(event, EventPayload::AcceptedErc20Deposit { .. })
        });
}

#[allow(deprecated)]
#[test]
fn should_retrieve_minter_info() {
    let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let supported_ckerc20_tokens = ckerc20
        .supported_erc20_tokens
        .iter()
        .map(|token: &Erc20Token| CkErc20Token {
            ckerc20_token_symbol: token.ledger_init_arg.token_symbol.clone(),
            erc20_contract_address: format_ethereum_address_to_eip_55(&token.contract.address),
            ledger_canister_id: ckerc20
                .orchestrator
                .call_orchestrator_canister_ids(&token.contract)
                .unwrap()
                .ledger
                .unwrap(),
        })
        .collect::<Vec<_>>();
    assert!(!supported_ckerc20_tokens.is_empty());

    let erc20_balances = supported_ckerc20_tokens
        .iter()
        .map(|token| Erc20Balance {
            erc20_contract_address: token.erc20_contract_address.clone(),
            balance: Nat::from(0_u8),
        })
        .collect();

    const USD_STABLECOIN_MINIMUM_DEPOSIT: u64 = 10_000_000;
    const MINIMUM_ETH_DEPOSIT_WEI: u64 = 5_000_000_000_000_000;
    let minimum_deposit_amounts = supported_ckerc20_tokens
        .iter()
        .map(|token| Erc20MinimumDeposit {
            erc20_contract_address: token.erc20_contract_address.clone(),
            minimum_deposit_amount: Nat::from(USD_STABLECOIN_MINIMUM_DEPOSIT),
        })
        .collect();

    let info_at_start = ckerc20.cketh.get_minter_info();
    assert_eq!(
        info_at_start,
        MinterInfo {
            minter_address: Some(format_ethereum_address_to_eip_55(MINTER_ADDRESS)),
            sweeper_address: Some(format_ethereum_address_to_eip_55(SWEEPER_ADDRESS)),
            smart_contract_address: Some(format_ethereum_address_to_eip_55(
                ETH_HELPER_CONTRACT_ADDRESS
            )),
            eth_helper_contract_address: Some(format_ethereum_address_to_eip_55(
                ETH_HELPER_CONTRACT_ADDRESS
            )),
            erc20_helper_contract_address: Some(format_ethereum_address_to_eip_55(
                ERC20_HELPER_CONTRACT_ADDRESS
            )),
            deposit_with_subaccount_helper_contract_address: None,
            sweeper_contract_address: None,
            supported_ckerc20_tokens: Some(supported_ckerc20_tokens),
            minimum_withdrawal_amount: Some(Nat::from(CKETH_MINIMUM_WITHDRAWAL_AMOUNT)),
            ethereum_block_height: Some(Finalized),
            last_observed_block_number: None,
            eth_balance: Some(Nat::from(0_u8)),
            last_gas_fee_estimate: None,
            erc20_balances: Some(erc20_balances),
            minimum_deposit_amounts: Some(minimum_deposit_amounts),
            minimum_eth_deposit_amount: Some(Nat::from(MINIMUM_ETH_DEPOSIT_WEI)),
            last_eth_scraped_block_number: Some(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL.into()),
            last_erc20_scraped_block_number: Some(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL.into()),
            last_deposit_with_subaccount_scraped_block_number: Some(
                LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL.into()
            ),
            cketh_ledger_id: Some(ckerc20.cketh_ledger_id()),
            evm_rpc_id: Some(ckerc20.cketh.evm_rpc_id),
        }
    );
}

// If a contract needs to be changed, the contract ABI must be preserved,
// otherwise this will be a breaking change for clients (e.g. front-ends).
#[test]
#[allow(deprecated)]
fn should_not_change_address_of_other_contracts_when_adding_new_contract() {
    let ckerc20 = CkErc20Setup::default();
    let info_at_start = ckerc20.cketh.get_minter_info();
    assert_eq!(
        info_at_start,
        MinterInfo {
            smart_contract_address: Some(format_ethereum_address_to_eip_55(
                ETH_HELPER_CONTRACT_ADDRESS
            )),
            eth_helper_contract_address: Some(format_ethereum_address_to_eip_55(
                ETH_HELPER_CONTRACT_ADDRESS
            )),
            erc20_helper_contract_address: Some(format_ethereum_address_to_eip_55(
                ERC20_HELPER_CONTRACT_ADDRESS
            )),
            ..info_at_start.clone()
        }
    );

    let ckerc20 = ckerc20.add_support_for_subaccount();

    assert_eq!(
        ckerc20.get_minter_info(),
        MinterInfo {
            deposit_with_subaccount_helper_contract_address: Some(
                format_ethereum_address_to_eip_55(DEPOSIT_WITH_SUBACCOUNT_HELPER_CONTRACT_ADDRESS)
            ),
            last_deposit_with_subaccount_scraped_block_number: Some(
                LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL.into()
            ),
            ..info_at_start
        }
    )
}

#[test]
fn should_scrape_from_last_scraped_after_upgrade() {
    let mut ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let max_eth_logs_block_range = ckerc20.as_ref().max_logs_block_range();

    // Set latest_finalized_block so that we scraped twice each time.
    let latest_finalized_block =
        LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + max_eth_logs_block_range * 2;
    ckerc20.advance_time(SCRAPING_ETH_LOGS_INTERVAL);
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetBlockByNumber)
        .with_request_params(json!(["finalized", false]))
        .respond_for_all_with(block_response(latest_finalized_block))
        .build()
        .expect_rpc_calls(&ckerc20);
    let erc20_topics = ckerc20.supported_erc20_contract_address_topics();

    // ckETH event logs
    let first_from_block = BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1);
    let first_to_block = first_from_block
        .checked_add(BlockNumber::from(max_eth_logs_block_range))
        .unwrap();
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": first_from_block,
            "toBlock": first_to_block,
            "address": [ETH_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.as_ref().received_eth_event_topic()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20);

    let second_from_block = first_to_block
        .checked_add(BlockNumber::from(1_u64))
        .unwrap();
    let second_to_block = BlockNumber::from(latest_finalized_block);
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": second_from_block,
            "toBlock": second_to_block,
            "address": [ETH_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.as_ref().received_eth_event_topic()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20);

    // ckERC20 event logs
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": first_from_block,
            "toBlock": first_to_block,
            "address": [ERC20_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.received_erc20_event_topic(), erc20_topics.clone()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20);

    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": second_from_block,
            "toBlock": second_to_block,
            "address": [ERC20_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.received_erc20_event_topic(), erc20_topics.clone()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20);

    // Upgrade to see if everything works
    ckerc20
        .cketh
        .check_audit_logs_and_upgrade_as_ref(Default::default());
    ckerc20 = ckerc20.check_events().assert_has_unique_events_in_order(&[
        EventPayload::SyncedToBlock {
            block_number: latest_finalized_block.into(),
        },
        EventPayload::SyncedErc20ToBlock {
            block_number: latest_finalized_block.into(),
        },
    ]);

    // Advance block height and scrape again
    let latest_finalized_block =
        u64::try_from(second_to_block.into_inner()).unwrap() + max_eth_logs_block_range;
    ckerc20.advance_time(SCRAPING_ETH_LOGS_INTERVAL);
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetBlockByNumber)
        .with_request_params(json!(["finalized", false]))
        .respond_for_all_with(block_response(latest_finalized_block))
        .build()
        .expect_rpc_calls(&ckerc20);

    // ckETH event logs
    let first_from_block = second_to_block
        .checked_add(BlockNumber::from(1_u64))
        .unwrap();
    let first_to_block = BlockNumber::from(latest_finalized_block);
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": first_from_block,
            "toBlock": first_to_block,
            "address": [ETH_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.as_ref().received_eth_event_topic()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20);

    // ckERC20 event logs
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": first_from_block,
            "toBlock": first_to_block,
            "address": [ERC20_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.received_erc20_event_topic(), erc20_topics.clone()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20);
}

#[test]
fn should_not_scrape_when_no_erc20_token() {
    let ckerc20 = CkErc20Setup::default();
    let max_eth_logs_block_range = ckerc20.as_ref().max_logs_block_range();

    // Set latest_finalized_block so that we scrapped twice each time.
    let latest_finalized_block = LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + max_eth_logs_block_range;
    ckerc20.advance_time(SCRAPING_ETH_LOGS_INTERVAL);
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetBlockByNumber)
        .respond_for_all_with(block_response(latest_finalized_block))
        .build()
        .expect_rpc_calls(&ckerc20);

    // Both ETH and ERC20 last scraped number are at installation time
    assert_eq!(
        ckerc20
            .cketh
            .get_minter_info()
            .last_eth_scraped_block_number,
        Some(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL.into())
    );
    assert_eq!(
        ckerc20
            .cketh
            .get_minter_info()
            .last_erc20_scraped_block_number,
        Some(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL.into())
    );

    // ckETH event logs
    let first_from_block = BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1);
    let first_to_block = first_from_block
        .checked_add(BlockNumber::from(max_eth_logs_block_range - 1))
        .unwrap();
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": first_from_block,
            "toBlock": first_to_block,
            "address": [ETH_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.as_ref().received_eth_event_topic()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20);

    // ckERC20 event logs
    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": first_from_block,
            "toBlock": first_to_block,
            "address": [ERC20_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.received_erc20_event_topic()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_no_rpc_calls(&ckerc20);

    // Upgrade to see if everything works.
    ckerc20
        .cketh
        .check_audit_logs_and_upgrade_as_ref(Default::default());

    // Scraping ETH log was successful, last_eth_scraped_block_number is updated.
    assert_eq!(
        ckerc20
            .cketh
            .get_minter_info()
            .last_eth_scraped_block_number,
        Some(latest_finalized_block.into())
    );

    // Because scraping ERC20 log didn't happen, last_erc20_scraped_block_number is unchanged.
    assert_eq!(
        ckerc20
            .cketh
            .get_minter_info()
            .last_erc20_scraped_block_number,
        Some(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL.into())
    );
}

#[test]
fn should_skip_single_block_containing_too_many_events() {
    let ckerc20 = CkErc20Setup::default().add_supported_erc20_tokens();
    let erc20_topics = ckerc20.supported_erc20_contract_address_topics();
    let ckusdc = ckerc20.find_ckerc20_token("ckUSDC");
    let deposit = DepositCkErc20Params::new(ONE_USDC, ckusdc).to_log_entry();
    // around 680 bytes per log
    // we need at least 3085 logs to reach the 2MB limit
    let large_amount_of_logs = multi_logs_for_single_transaction(deposit.clone(), 3_100);
    assert!(serde_json::to_vec(&large_amount_of_logs).unwrap().len() > 2_000_000);

    MockJsonRpcProviders::when(JsonRpcMethod::EthGetBlockByNumber)
        .respond_for_all_with(block_response(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 3))
        .build()
        .expect_rpc_calls(&ckerc20);

    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1),
            "toBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 3),
            "address": [ETH_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.as_ref().received_eth_event_topic()]
        }]))
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20);

    for max_response_bytes in ckerc20.as_ref().all_eth_get_logs_response_size_estimates() {
        MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
            .with_request_params(json!([{
                "fromBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1),
                "toBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 3),
                "address": [ERC20_HELPER_CONTRACT_ADDRESS],
                "topics": [ckerc20.received_erc20_event_topic(), erc20_topics.clone()]
            }]))
            .with_max_response_bytes(max_response_bytes)
            .respond_for_all_with(large_amount_of_logs.clone())
            .build()
            .expect_rpc_calls(&ckerc20);
    }

    for max_response_bytes in ckerc20.as_ref().all_eth_get_logs_response_size_estimates() {
        MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
            .with_request_params(json!([{
                "fromBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1),
                "toBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 2),
                "address": [ERC20_HELPER_CONTRACT_ADDRESS],
                "topics": [ckerc20.received_erc20_event_topic(), erc20_topics.clone()]
            }]))
            .with_max_response_bytes(max_response_bytes)
            .respond_for_all_with(large_amount_of_logs.clone())
            .build()
            .expect_rpc_calls(&ckerc20);
    }

    for max_response_bytes in ckerc20.as_ref().all_eth_get_logs_response_size_estimates() {
        MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
            .with_request_params(json!([{
                "fromBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1),
                "toBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1),
                "address": [ERC20_HELPER_CONTRACT_ADDRESS],
                "topics": [ckerc20.received_erc20_event_topic(), erc20_topics.clone()]
            }]))
            .with_max_response_bytes(max_response_bytes)
            .respond_for_all_with(large_amount_of_logs.clone())
            .build()
            .expect_rpc_calls(&ckerc20);
    }

    MockJsonRpcProviders::when(JsonRpcMethod::EthGetLogs)
        .with_request_params(json!([{
            "fromBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 2),
            "toBlock": BlockNumber::from(LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 3),
            "address": [ERC20_HELPER_CONTRACT_ADDRESS],
            "topics": [ckerc20.received_erc20_event_topic(), erc20_topics.clone()]
        }]))
        .with_max_response_bytes(ckerc20.as_ref().all_eth_get_logs_response_size_estimates()[0])
        .respond_for_all_with(empty_logs())
        .build()
        .expect_rpc_calls(&ckerc20.cketh);

    ckerc20
        .cketh
        .check_audit_logs_and_upgrade(Default::default())
        .assert_has_no_event_satisfying(|event| match event {
            EventPayload::SkippedBlock {
                contract_address: Some(address),
                ..
            } => address.to_lowercase() == ETH_HELPER_CONTRACT_ADDRESS,
            _ => false,
        })
        .assert_has_unique_events_in_order(&[
            EventPayload::SkippedBlock {
                contract_address: Some(
                    ERC20_HELPER_CONTRACT_ADDRESS
                        .parse::<Address>()
                        .unwrap()
                        .to_string(),
                ),
                block_number: (LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 1).into(),
            },
            EventPayload::SyncedToBlock {
                block_number: (LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 3).into(),
            },
            EventPayload::SyncedErc20ToBlock {
                block_number: (LAST_SCRAPED_BLOCK_NUMBER_AT_INSTALL + 3).into(),
            },
        ]);
}
