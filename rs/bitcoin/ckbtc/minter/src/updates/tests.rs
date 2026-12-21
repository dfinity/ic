mod update_balance {
    use crate::lifecycle::init::DEFAULT_CHECK_FEE;
    use crate::management::{CallError, CallSource, get_utxos, sign_with_ecdsa};
    use crate::metrics::{Histogram, NumUtxoPages};
    use crate::metrics::{LatencyHistogram, MetricsResult};
    use crate::state::eventlog::{CkBtcEventLogger, CkBtcMinterEvent};
    use crate::state::{
        RetrieveBtcRequest, SubmittedBtcTransaction, SubmittedWithdrawalRequests, SuspendedReason,
        audit, eventlog::EventType, mutate_state, read_state,
    };
    use crate::test_fixtures::{
        BTC_CHECKER_CANISTER_ID, DAY, HOUR, MINTER_CANISTER_ID, NOW, bitcoin_address,
        ecdsa_public_key, get_uxos_response, ignored_utxo, init_args, init_state, ledger_account,
        mock::{MockCanisterRuntime, mock_increasing_time},
        quarantined_utxo, utxo,
    };
    use crate::updates::get_btc_address::account_to_p2wpkh_address_from_state;
    use crate::updates::update_balance;
    use crate::updates::update_balance::{
        ErrorCode, SuspendedUtxo, UpdateBalanceArgs, UpdateBalanceError, UtxoStatus,
    };
    use crate::{CanisterRuntime, GetUtxosResponse, Timestamp, state};
    use assert_matches::assert_matches;
    use ic_btc_checker::{
        CheckTransactionIrrecoverableError, CheckTransactionResponse, CheckTransactionRetriable,
        CheckTransactionStatus,
    };
    use ic_btc_interface::{OutPoint, Utxo};
    use icrc_ledger_types::icrc1::account::Account;
    use maplit::btreeset;
    use std::iter;
    use std::time::Duration;

    #[tokio::test]
    async fn should_not_add_event_when_reevaluated_utxo_still_ignored() {
        mock_constant_time(&mut MockCanisterRuntime::new(), NOW, 1);

        test_suspended_utxo_last_time_checked_timestamp(
            ignored_utxo(),
            SuspendedReason::ValueTooSmall,
        )
        .await;
    }

    #[tokio::test]
    async fn should_call_check_transaction_again_when_cycles_not_enough() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));
        let test_utxo = utxo();
        let amount = test_utxo.value - read_state(|s| s.check_fee);
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![test_utxo.clone()]);
        // The expectation below also ensures check_transaction is called exactly 3 times
        expect_check_transaction_returning_responses(
            &mut runtime,
            test_utxo.clone(),
            vec![
                CheckTransactionResponse::Unknown(CheckTransactionStatus::NotEnoughCycles),
                CheckTransactionResponse::Unknown(CheckTransactionStatus::NotEnoughCycles),
                CheckTransactionResponse::Passed,
            ],
        );
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount_, account_, _memo| amount_ == &amount && account_ == &account)
            .return_const(Ok(amount));
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        // Check if the mint is successful in the end.
        assert!(result.is_ok());
        assert_matches::assert_matches!(&result.unwrap()[0], UtxoStatus::Minted { utxo, .. } if *utxo == test_utxo);
    }

    #[tokio::test]
    async fn should_do_btc_check_when_reevaluating_ignored_utxo() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

        let ignored_utxo = ignored_utxo();
        mutate_state(|s| {
            audit::ignore_utxo(
                s,
                ignored_utxo.clone(),
                account,
                NOW.checked_sub(DAY).unwrap(),
                &runtime,
            )
        });
        mutate_state(|s| s.check_fee = ignored_utxo.value - 1);
        let events_before: Vec<_> = events().map(|event| event.payload).collect();

        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![ignored_utxo.clone()]);
        expect_check_transaction_returning(
            &mut runtime,
            ignored_utxo.clone(),
            CheckTransactionResponse::Failed(vec![]),
        );
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_eq!(result, Ok(vec![UtxoStatus::Tainted(ignored_utxo.clone())]));
        assert_has_new_events(
            &events_before,
            &[EventType::SuspendedUtxo {
                utxo: ignored_utxo.clone(),
                account,
                reason: SuspendedReason::Quarantined,
            }],
        );
        assert_eq!(
            suspended_utxo(&ignored_utxo),
            Some(SuspendedReason::Quarantined)
        );
    }

    #[tokio::test]
    async fn should_not_mint_cached_utxo() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));
        let utxo = utxo();
        let minted_amount = utxo.value - read_state(|s| s.check_fee);

        // Step 1: First update_balance call succeeds and mints.
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![utxo.clone()]);
        expect_check_transaction_returning(
            &mut runtime,
            utxo.clone(),
            CheckTransactionResponse::Passed,
        );
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount_, account_, _memo| {
                amount_ == &minted_amount && account_ == &account
            })
            .return_const(Ok(1));
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_eq!(
            result,
            Ok(vec![UtxoStatus::Minted {
                block_index: 1,
                minted_amount,
                utxo: utxo.clone(),
            }])
        );

        // Step 2: sends a transaction that uses this UTXO
        let pending_withdrawal = RetrieveBtcRequest {
            amount: 1,
            address: bitcoin_address(),
            block_index: 0,
            received_at: 0,
            kyt_provider: None,
            reimbursement_account: Some(account),
        };
        mutate_state(|s| {
            audit::accept_retrieve_btc_request(s, pending_withdrawal.clone(), &runtime)
        });
        let batch = mutate_state(|s| s.build_batch(1));
        assert_eq!(batch.len(), 1);
        let submitted_btc_tx = SubmittedBtcTransaction {
            requests: SubmittedWithdrawalRequests::from(vec![pending_withdrawal]),
            txid: "c61fde25eeffe494f93876d7cfd17ad6b2a84a3e5f68c3b40fd8f7e6e586665f"
                .parse()
                .unwrap(),
            used_utxos: vec![utxo.clone()],
            submitted_at: 0,
            change_output: None,
            effective_fee_per_vbyte: None,
            withdrawal_fee: None,
            signed_tx: None,
        };
        mutate_state(|s| {
            for block_index in submitted_btc_tx.requests.iter_block_index() {
                s.push_in_flight_request(block_index, state::InFlightStatus::Signing);
            }
        });
        mutate_state(|s| {
            audit::sent_transaction(s, submitted_btc_tx.clone(), &runtime);
        });

        // Step 3: Just before the transaction is confirmed, call update_balance again to fill the cache.
        runtime.checkpoint();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(
            &mut runtime,
            NOW.checked_add(Duration::from_hours(1)).unwrap(),
            Duration::from_secs(1),
        );
        mock_derive_user_address(&mut runtime, account);
        //not yet 4 confirmations, utxo still returned by bitcoin canister
        mock_get_utxos_for_account(&mut runtime, account, vec![utxo.clone()]);
        // UTXO still known by minter, no double mint
        read_state(|s| {
            assert_eq!(
                s.utxos_state_addresses.get(&account),
                Some(&btreeset! {utxo.clone()})
            )
        });
        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;
        assert_matches!(result, Err(UpdateBalanceError::NoNewUtxos{pending_utxos, ..}) if pending_utxos == Some(vec![]));
        let time = runtime.time();

        // Step 4: Transaction is confirmed and UTXO is forgotten.
        runtime.checkpoint();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, time.into(), Duration::from_secs(1));
        mutate_state(|s| audit::confirm_transaction(s, &submitted_btc_tx.txid, &runtime));
        read_state(|s| assert_eq!(s.utxos_state_addresses.get(&account), None));
        let time = runtime.time();

        // Step 5: Soon after, call update_balance again to use the cached value,
        // which contains the already-used UTXO that the minter just forgot about.
        runtime.checkpoint();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, time.into(), Duration::from_secs(1));
        mock_derive_user_address(&mut runtime, account);
        runtime.expect_caller().return_const(account.owner);
        runtime.expect_id().return_const(MINTER_CANISTER_ID);

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;
        assert_matches!(result, Err(UpdateBalanceError::NoNewUtxos{pending_utxos, ..}) if pending_utxos == Some(vec![]));
        read_state(|s| {
            assert!(
                s.duplicated_outpoints.contains(&utxo.outpoint),
                "Expected duplicated_outpoints to contain {:?}",
                utxo.outpoint
            );
        });
    }

    #[tokio::test]
    async fn should_mint_reevaluated_ignored_utxo() {
        struct TestCase {
            utxo_value: u64,
            initial_check_fee: u64,
            initial_deposit_btc_min_amount: u64,
            updated_check_fee: u64,
            updated_deposit_btc_min_amount: u64,
            minted_amount: u64,
        }

        for TestCase {
            utxo_value,
            initial_check_fee,
            initial_deposit_btc_min_amount,
            updated_check_fee,
            updated_deposit_btc_min_amount,
            minted_amount,
        } in [
            TestCase {
                utxo_value: DEFAULT_CHECK_FEE,
                initial_check_fee: DEFAULT_CHECK_FEE,
                initial_deposit_btc_min_amount: 0,
                updated_check_fee: DEFAULT_CHECK_FEE - 1,
                updated_deposit_btc_min_amount: 0,
                minted_amount: 1,
            },
            TestCase {
                utxo_value: 1,
                initial_check_fee: 0,
                initial_deposit_btc_min_amount: 2,
                updated_check_fee: 0,
                updated_deposit_btc_min_amount: 1,
                minted_amount: 1,
            },
        ] {
            init_state_with_ecdsa_public_key();
            let account = ledger_account();
            let mut runtime = MockCanisterRuntime::new();

            use_ckbtc_event_logger(&mut runtime);
            mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

            let ignored_utxo = Utxo {
                value: utxo_value,
                ..ignored_utxo()
            };
            mutate_state(|s| {
                s.deposit_btc_min_amount = initial_deposit_btc_min_amount;
                s.check_fee = initial_check_fee;
                audit::ignore_utxo(
                    s,
                    ignored_utxo.clone(),
                    account,
                    NOW.checked_sub(DAY).unwrap(),
                    &runtime,
                )
            });
            mutate_state(|s| {
                s.deposit_btc_min_amount = updated_deposit_btc_min_amount;
                s.check_fee = updated_check_fee;
            });
            let events_before: Vec<_> = events().map(|event| event.payload).collect();

            mock_derive_user_address(&mut runtime, account);
            mock_get_utxos_for_account(&mut runtime, account, vec![ignored_utxo.clone()]);
            println!("Checking transaction for UTXO {ignored_utxo:?} for {account}");
            expect_check_transaction_returning(
                &mut runtime,
                ignored_utxo.clone(),
                CheckTransactionResponse::Passed,
            );
            runtime
                .expect_mint_ckbtc()
                .times(1)
                .withf(move |amount, account_, _memo| {
                    amount == &minted_amount && account_ == &account
                })
                .return_const(Ok(1));
            mock_schedule_now_process_logic(&mut runtime);

            let result = update_balance(
                UpdateBalanceArgs {
                    owner: Some(account.owner),
                    subaccount: account.subaccount,
                },
                &runtime,
            )
            .await;

            assert_eq!(suspended_utxo(&ignored_utxo), None);
            assert_eq!(
                result,
                Ok(vec![UtxoStatus::Minted {
                    block_index: 1,
                    minted_amount,
                    utxo: ignored_utxo.clone(),
                }])
            );
            assert_has_new_events(
                &events_before,
                &[
                    checked_utxo_event(ignored_utxo.clone(), account),
                    EventType::ReceivedUtxos {
                        mint_txid: Some(1),
                        to_account: account,
                        utxos: vec![ignored_utxo],
                    },
                ],
            );
        }
    }

    #[tokio::test]
    async fn should_not_add_event_when_reevaluated_utxo_still_tainted() {
        mock_constant_time(&mut MockCanisterRuntime::new(), NOW, 1);

        test_suspended_utxo_last_time_checked_timestamp(
            quarantined_utxo(),
            SuspendedReason::Quarantined,
        )
        .await;
    }

    #[tokio::test]
    async fn should_not_add_event_when_reevaluated_utxo_still_unchecked() {
        mock_constant_time(&mut MockCanisterRuntime::new(), NOW, 1);

        test_suspended_utxo_last_time_checked_timestamp(utxo(), SuspendedReason::Unchecked).await;
    }

    #[tokio::test]
    async fn should_suspend_new_utxo_when_check_fails() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let utxo = utxo();
        let events_before: Vec<_> = events().map(|event| event.payload).collect();

        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_constant_time(&mut runtime, NOW, 20);
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![utxo.clone()]);
        expect_check_transaction_returning(&mut runtime, utxo.clone(), checker_error_response());

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_matches!(
            result,
            Err(UpdateBalanceError::GenericError { error_code, .. })
                if error_code == ErrorCode::KytError as u64
        );
        assert_has_new_events(
            &events_before,
            &[EventType::SuspendedUtxo {
                utxo: utxo.clone(),
                account,
                reason: SuspendedReason::Unchecked,
            }],
        );
        assert_eq!(suspended_utxo(&utxo), Some(SuspendedReason::Unchecked));
    }

    #[tokio::test]
    async fn should_mint_remaining_utxos_when_one_check_fails() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let update_balance_args = UpdateBalanceArgs {
            owner: Some(account.owner),
            subaccount: account.subaccount,
        };
        let (unchecked_utxo, clean_utxo) = two_utxos();
        let check_fee = read_state(|s| s.check_fee);
        let minted_amount = clean_utxo.value - check_fee;
        let events_before: Vec<_> = events().map(|event| event.payload).collect();

        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_constant_time(&mut runtime, NOW, 20);
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(
            &mut runtime,
            account,
            vec![unchecked_utxo.clone(), clean_utxo.clone()],
        );
        expect_check_transaction_returning(
            &mut runtime,
            unchecked_utxo.clone(),
            checker_error_response(),
        );
        expect_check_transaction_returning(
            &mut runtime,
            clean_utxo.clone(),
            CheckTransactionResponse::Passed,
        );
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount, account_, _memo| amount == &minted_amount && account_ == &account)
            .return_const(Ok(1));
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(update_balance_args.clone(), &runtime).await;

        assert_eq!(
            result,
            Ok(vec![UtxoStatus::Minted {
                block_index: 1,
                minted_amount,
                utxo: clean_utxo.clone(),
            }])
        );
        assert_has_new_events(
            &events_before,
            &[
                EventType::SuspendedUtxo {
                    utxo: unchecked_utxo.clone(),
                    account,
                    reason: SuspendedReason::Unchecked,
                },
                checked_utxo_event(clean_utxo.clone(), account),
                EventType::ReceivedUtxos {
                    mint_txid: Some(1),
                    to_account: account,
                    utxos: vec![clean_utxo.clone()],
                },
            ],
        );
        assert_eq!(
            suspended_utxo(&unchecked_utxo),
            Some(SuspendedReason::Unchecked)
        );

        // The UTXO that could not be checked is not checked again before the retry delay.
        runtime.checkpoint();
        use_ckbtc_event_logger(&mut runtime);
        let events_before: Vec<_> = events().map(|event| event.payload).collect();
        mock_constant_time(&mut runtime, NOW.saturating_add(Duration::from_secs(1)), 20);
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(
            &mut runtime,
            account,
            vec![unchecked_utxo.clone(), clean_utxo.clone()],
        );

        let result = update_balance(update_balance_args.clone(), &runtime).await;

        assert_eq!(
            result,
            Err(UpdateBalanceError::NoNewUtxos {
                current_confirmations: None,
                required_confirmations: 6,
                pending_utxos: Some(vec![]),
                suspended_utxos: Some(vec![SuspendedUtxo {
                    utxo: unchecked_utxo.clone(),
                    reason: SuspendedReason::Unchecked,
                    earliest_retry: NOW.checked_add(HOUR).unwrap().as_nanos_since_unix_epoch(),
                }]),
            })
        );
        assert_has_no_new_events(&events_before);

        // After the retry delay, the UTXO is checked again and minted if the check succeeds.
        runtime.checkpoint();
        use_ckbtc_event_logger(&mut runtime);
        let later = NOW.checked_add(HOUR).unwrap();
        mock_constant_time(&mut runtime, later, 20);
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(
            &mut runtime,
            account,
            vec![unchecked_utxo.clone(), clean_utxo.clone()],
        );
        expect_check_transaction_returning(
            &mut runtime,
            unchecked_utxo.clone(),
            CheckTransactionResponse::Passed,
        );
        let minted_amount = unchecked_utxo.value - check_fee;
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount, account_, _memo| amount == &minted_amount && account_ == &account)
            .return_const(Ok(2));
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(update_balance_args, &runtime).await;

        assert_eq!(
            result,
            Ok(vec![UtxoStatus::Minted {
                block_index: 2,
                minted_amount,
                utxo: unchecked_utxo.clone(),
            }])
        );
        assert_eq!(suspended_utxo(&unchecked_utxo), None);
    }

    #[tokio::test]
    async fn should_mint_remaining_utxos_when_one_check_is_temporarily_unavailable() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let (unchecked_utxo, clean_utxo) = two_utxos();
        let minted_amount = clean_utxo.value - read_state(|s| s.check_fee);
        let events_before: Vec<_> = events().map(|event| event.payload).collect();

        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_constant_time(&mut runtime, NOW, 20);
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(
            &mut runtime,
            account,
            vec![unchecked_utxo.clone(), clean_utxo.clone()],
        );
        expect_check_transaction_returning(
            &mut runtime,
            unchecked_utxo.clone(),
            CheckTransactionResponse::Unknown(CheckTransactionStatus::Retriable(
                CheckTransactionRetriable::HighLoad,
            )),
        );
        expect_check_transaction_returning(
            &mut runtime,
            clean_utxo.clone(),
            CheckTransactionResponse::Passed,
        );
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount, account_, _memo| amount == &minted_amount && account_ == &account)
            .return_const(Ok(1));
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_eq!(
            result,
            Ok(vec![UtxoStatus::Minted {
                block_index: 1,
                minted_amount,
                utxo: clean_utxo.clone(),
            }])
        );
        assert_has_new_events(
            &events_before,
            &[
                checked_utxo_event(clean_utxo.clone(), account),
                EventType::ReceivedUtxos {
                    mint_txid: Some(1),
                    to_account: account,
                    utxos: vec![clean_utxo],
                },
            ],
        );
        assert_eq!(suspended_utxo(&unchecked_utxo), None);
    }

    #[tokio::test]
    async fn should_return_error_when_all_checks_are_temporarily_unavailable() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let utxo = utxo();
        let events_before: Vec<_> = events().map(|event| event.payload).collect();

        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_constant_time(&mut runtime, NOW, 20);
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![utxo.clone()]);
        expect_check_transaction_returning(
            &mut runtime,
            utxo.clone(),
            CheckTransactionResponse::Unknown(CheckTransactionStatus::Retriable(
                CheckTransactionRetriable::HighLoad,
            )),
        );

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_matches!(result, Err(UpdateBalanceError::TemporarilyUnavailable(_)));
        assert_has_no_new_events(&events_before);
        assert_eq!(suspended_utxo(&utxo), None);
    }

    #[tokio::test]
    async fn should_mint_reevaluated_tainted_utxo() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

        let quarantined_utxo = quarantined_utxo();
        let utxo = quarantined_utxo.clone();
        mutate_state(|s| {
            audit::quarantine_utxo(s, utxo, account, NOW.checked_sub(DAY).unwrap(), &runtime);
        });
        let check_fee = read_state(|s| s.check_fee);
        let minted_amount = quarantined_utxo.value - check_fee;
        let events_before: Vec<_> = events().map(|event| event.payload).collect();

        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![quarantined_utxo.clone()]);
        expect_check_transaction_returning(
            &mut runtime,
            quarantined_utxo.clone(),
            CheckTransactionResponse::Passed,
        );
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount, account_, _memo| amount == &minted_amount && account_ == &account)
            .return_const(Ok(1));
        mock_schedule_now_process_logic(&mut runtime);
        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_eq!(suspended_utxo(&quarantined_utxo), None);
        assert_eq!(
            result,
            Ok(vec![UtxoStatus::Minted {
                block_index: 1,
                minted_amount,
                utxo: quarantined_utxo.clone(),
            }])
        );
        assert_has_new_events(
            &events_before,
            &[
                checked_utxo_event(quarantined_utxo.clone(), account),
                EventType::ReceivedUtxos {
                    mint_txid: Some(1),
                    to_account: account,
                    utxos: vec![quarantined_utxo],
                },
            ],
        );
    }

    #[tokio::test]
    async fn should_not_evaluate_mint_unknown_utxo() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

        // Create two utxos, first one is already checked but with unknown mint status.
        let checked_but_mint_unknown_utxo = quarantined_utxo();
        let utxo = crate::test_fixtures::utxo();
        mutate_state(|s| {
            audit::mark_utxo_checked_mint_unknown(
                s,
                checked_but_mint_unknown_utxo.clone(),
                account,
                &runtime,
            );
        });
        let check_fee = read_state(|s| s.check_fee);
        let minted_amount = utxo.value - check_fee;
        let events_before: Vec<_> = events().map(|event| event.payload).collect();

        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(
            &mut runtime,
            account,
            vec![checked_but_mint_unknown_utxo.clone(), utxo.clone()],
        );
        expect_check_transaction_returning(
            &mut runtime,
            utxo.clone(),
            CheckTransactionResponse::Passed,
        );
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount, account_, _memo| amount == &minted_amount && account_ == &account)
            .return_const(Ok(1));
        mock_schedule_now_process_logic(&mut runtime);
        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_eq!(suspended_utxo(&checked_but_mint_unknown_utxo), None);
        assert_eq!(suspended_utxo(&utxo), None);
        // Only the 2nd utxo is minted
        assert_eq!(
            result,
            Ok(vec![UtxoStatus::Minted {
                block_index: 1,
                minted_amount,
                utxo: utxo.clone()
            }])
        );
        assert_has_new_events(
            &events_before,
            &[
                checked_utxo_event(utxo.clone(), account),
                EventType::ReceivedUtxos {
                    mint_txid: Some(1),
                    to_account: account,
                    utxos: vec![utxo],
                },
            ],
        );
    }

    #[tokio::test]
    async fn should_observe_update_balance_latency_metrics() {
        init_state_with_ecdsa_public_key();

        async fn update_balance_with_latency(
            latency: Duration,
            account_utxos: Vec<Utxo>,
        ) -> Result<Vec<UtxoStatus>, UpdateBalanceError> {
            let account = ledger_account();
            let update_balance_args = UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            };
            let mut runtime = MockCanisterRuntime::new();
            use_ckbtc_event_logger(&mut runtime);
            mock_schedule_now_process_logic(&mut runtime);
            mock_derive_user_address(&mut runtime, account);
            mock_get_utxos_for_account(&mut runtime, account, account_utxos);
            mock_time(
                &mut runtime,
                vec![
                    NOW,                         // start time of `update_balance` method
                    NOW,                         // start time of `get_utxos` method
                    NOW.saturating_add(latency), // time used by `get_utxos_cache.insert
                    NOW.saturating_add(latency), // end time of `get_utxos` method
                    NOW.saturating_add(latency), // time used to triage processable UTXOs
                    NOW.saturating_add(latency), // event timestamp
                    NOW.saturating_add(latency), // time used in `schedule_now` call at end of `update_balance`
                    NOW.saturating_add(latency), // end time of `update_balance` method
                ],
            );

            update_balance(update_balance_args.clone(), &runtime).await
        }

        // update_balance calls with no new UTXOs.
        let no_new_utxo_latencies_ms =
            [0, 100, 499, 500, 2_250, 3_000, 3_400, 4_000, 8_000, 100_000];
        for millis in &no_new_utxo_latencies_ms {
            let result = update_balance_with_latency(Duration::from_millis(*millis), vec![]).await;
            assert!(matches!(result, Err(UpdateBalanceError::NoNewUtxos { .. })));
        }

        // update_balance call with 1 new UTXO.
        let _ = update_balance_with_latency(Duration::from_millis(250), vec![ignored_utxo()])
            .await
            .is_ok();

        let histogram = update_balance_latency_histogram(0);
        assert_eq!(
            histogram.iter().collect::<Vec<_>>(),
            vec![
                (500., 4.),
                (1_000., 0.),
                (2_000., 0.),
                (4_000., 4.),
                (8_000., 1.),
                (16_000., 0.),
                (32_000., 0.),
                (f64::INFINITY, 1.)
            ]
        );
        assert_eq!(
            histogram.sum(),
            no_new_utxo_latencies_ms.iter().sum::<u64>()
        );

        let histogram = update_balance_latency_histogram(1);
        assert_eq!(
            histogram.iter().collect::<Vec<_>>(),
            vec![
                (500., 1.),
                (1_000., 0.),
                (2_000., 0.),
                (4_000., 0.),
                (8_000., 0.),
                (16_000., 0.),
                (32_000., 0.),
                (f64::INFINITY, 0.)
            ]
        );
        assert_eq!(histogram.sum(), 250);
    }

    fn update_balance_latency_histogram(num_new_utxos: NumUtxoPages) -> Histogram<8> {
        crate::metrics::UPDATE_CALL_LATENCY.with_borrow(|histograms| {
            let &LatencyHistogram(histogram) = histograms
                .get(&num_new_utxos)
                .expect("No histogram for given number of new UTXOs");
            histogram
        })
    }

    #[tokio::test]
    async fn should_observe_get_utxos_latency_metrics() {
        init_state(crate::lifecycle::init::InitArgs {
            // disable cache for this test
            get_utxos_cache_expiration_seconds: None,
            ..init_args()
        });
        mutate_state(|s| s.ecdsa_public_key = Some(ecdsa_public_key()));

        fn mock_get_utxos_for_account_with_num_pages(
            runtime: &mut MockCanisterRuntime,
            account: Account,
            utxos: Vec<Utxo>,
            num_pages: usize,
        ) {
            let mut responses =
                std::iter::repeat_n(utxos, num_pages)
                    .enumerate()
                    .map(move |(idx, utxos)| {
                        let next_page = if idx == num_pages - 1 {
                            None
                        } else {
                            Some(vec![idx as u8].into())
                        };
                        Ok(GetUtxosResponse {
                            next_page: next_page.clone(),
                            utxos: utxos.clone(),
                            ..get_uxos_response()
                        })
                    });

            runtime.expect_caller().return_const(account.owner);
            runtime.expect_id().return_const(MINTER_CANISTER_ID);
            runtime
                .expect_get_utxos()
                .times(num_pages)
                .returning(move |_| responses.next().unwrap());
        }

        async fn get_utxos_with_latency(
            now: &mut Timestamp,
            latency: Duration,
            account_utxos: Vec<Utxo>,
            num_pages: usize,
            call_source: CallSource,
        ) -> Result<Vec<Utxo>, CallError> {
            let account = ledger_account();
            let (btc_network, min_confirmations) =
                read_state(|s| (s.btc_network, s.min_confirmations));
            let address = read_state(|s| account_to_p2wpkh_address_from_state(s, &account));
            let mut runtime = MockCanisterRuntime::new();
            mock_get_utxos_for_account_with_num_pages(
                &mut runtime,
                account,
                account_utxos,
                num_pages,
            );
            mock_increasing_time(&mut runtime, *now, latency);
            let utxos = get_utxos(
                btc_network,
                &address,
                min_confirmations,
                call_source,
                &runtime,
            )
            .await?
            .utxos;
            // The following is to make sure time sequence is strictly increasing
            *now = runtime.time().into();
            *now = now.saturating_add(Duration::from_secs(1));
            Ok(utxos)
        }

        let mut now = NOW;
        // get_utxos calls with 1 page
        let get_utxos_latencies_ms = [0, 100, 499, 500, 2_250, 3_000, 3_400, 4_000, 8_000, 100_000];
        for millis in &get_utxos_latencies_ms {
            let result = get_utxos_with_latency(
                &mut now,
                Duration::from_millis(*millis),
                vec![utxo()],
                1,
                CallSource::Minter,
            )
            .await;
            assert_eq!(result, Ok(vec![utxo()]));
        }

        // get_utxos calls with 3 pages
        let result = get_utxos_with_latency(
            &mut now,
            Duration::from_millis(1_200),
            vec![utxo()],
            3,
            CallSource::Minter,
        )
        .await;
        assert_eq!(result, Ok(vec![utxo(), utxo(), utxo()]));

        let histogram = get_utxos_latency_histogram(1, CallSource::Minter);
        assert_eq!(
            histogram.iter().collect::<Vec<_>>(),
            vec![
                (500., 4.),
                (1_000., 0.),
                (2_000., 0.),
                (4_000., 4.),
                (8_000., 1.),
                (16_000., 0.),
                (32_000., 0.),
                (f64::INFINITY, 1.)
            ]
        );
        assert_eq!(histogram.sum(), get_utxos_latencies_ms.iter().sum::<u64>());

        let histogram = get_utxos_latency_histogram(3, CallSource::Minter);
        assert_eq!(
            histogram.iter().collect::<Vec<_>>(),
            vec![
                (500., 0.),
                (1_000., 0.),
                (2_000., 0.),
                (4_000., 1.),
                (8_000., 0.),
                (16_000., 0.),
                (32_000., 0.),
                (f64::INFINITY, 0.)
            ]
        );
        assert_eq!(histogram.sum(), 3_600);
    }

    #[tokio::test]
    async fn should_observe_get_utxos_cache_metrics() {
        init_state_with_ecdsa_public_key();
        mutate_state(|s| {
            s.get_utxos_cache
                .set_expiration(Duration::from_millis(2500))
        });

        async fn get_utxos_with_no_latency(
            now: Timestamp,
            account_utxos: Vec<Utxo>,
            call_source: CallSource,
        ) -> Result<Vec<Utxo>, CallError> {
            let account = ledger_account();
            let (btc_network, min_confirmations) =
                read_state(|s| (s.btc_network, s.min_confirmations));
            let address = read_state(|s| account_to_p2wpkh_address_from_state(s, &account));
            let mut runtime = MockCanisterRuntime::new();
            mock_get_utxos_for_account(&mut runtime, account, account_utxos);
            mock_constant_time(&mut runtime, now, 3);
            Ok(get_utxos(
                btc_network,
                &address,
                min_confirmations,
                call_source,
                &runtime,
            )
            .await?
            .utxos)
        }

        let mut now = NOW;
        // get_utxos calls with 1 page
        let get_utxos_latencies_ms = [100, 499, 500, 2_250, 3_000, 3_400, 4_000, 8_000, 100_000];
        for millis in &get_utxos_latencies_ms {
            let result = get_utxos_with_no_latency(now, vec![utxo()], CallSource::Minter).await;
            now = now.saturating_add(Duration::from_millis(*millis));
            assert_eq!(result, Ok(vec![utxo()]));
        }
        assert_eq!(
            crate::metrics::GET_UTXOS_MINTER_CALLS.with(|calls| calls.get()),
            get_utxos_latencies_ms.len() as u64
        );
        // Because the latency between each call to `get_utxos` follows the above
        // `get_utxos_latencies_ms` setting, there are only 3 cache hits for the
        // 2nd, 3rd and 4th call. By the time of 5th call (at time 3349ms), the
        // cached entry (at time 0ms) is already considered expired for an expiry
        // setting of 2500ms. All later calls are more than 2500ms inbetween. So
        // in totally we have 3 hits.
        assert_eq!(
            crate::metrics::GET_UTXOS_CACHE_HITS.with(|calls| calls.get()),
            3,
        );
        assert_eq!(
            crate::metrics::GET_UTXOS_CACHE_MISSES.with(|calls| calls.get()),
            6,
        );
    }

    fn get_utxos_latency_histogram(
        num_pages: NumUtxoPages,
        call_source: CallSource,
    ) -> Histogram<8> {
        crate::metrics::GET_UTXOS_CALL_LATENCY.with_borrow(|histograms| {
            let &LatencyHistogram(histogram) = histograms
                .get(&(num_pages, call_source))
                .expect("No histogram for given call source and number of pages");
            histogram
        })
    }

    #[tokio::test]
    async fn should_observe_sign_with_ecdsa_metrics() {
        init_state_with_ecdsa_public_key();

        async fn sign_with_ecdsa_with_latency(
            latency: Duration,
            result: MetricsResult,
        ) -> Result<Vec<u8>, CallError> {
            let key_name = "test_key".to_string();
            let derivation_path = vec![];
            let message_hash = [0_u8; 32];

            let mut runtime = MockCanisterRuntime::new();

            mock_increasing_time(&mut runtime, NOW, latency);

            let mock_result = match result {
                MetricsResult::Ok => Ok(vec![]),
                MetricsResult::Err => Err(CallError::from_sign_error(
                    ic_cdk_management_canister::SignCallError::CallFailed(
                        ic_cdk::call::CallFailed::CallPerformFailed(
                            ic_cdk::call::CallPerformFailed {},
                        ),
                    ),
                )),
            };
            runtime.expect_sign_with_ecdsa().return_const(mock_result);

            sign_with_ecdsa(key_name, derivation_path, message_hash, &runtime).await
        }

        let sign_with_ecdsa_ms = [
            500, 1_000, 1_250, 2_500, 3_250, 4_000, 8_000, 15_000, 50_000,
        ];
        for millis in &sign_with_ecdsa_ms {
            let result =
                sign_with_ecdsa_with_latency(Duration::from_millis(*millis), MetricsResult::Ok)
                    .await;
            assert!(result.is_ok());
        }

        let result =
            sign_with_ecdsa_with_latency(Duration::from_millis(5_000), MetricsResult::Err).await;
        assert!(result.is_err());

        let histogram = sign_with_ecdsa_histogram(MetricsResult::Ok);
        assert_eq!(
            histogram.iter().collect::<Vec<_>>(),
            vec![
                (1_000., 2.),
                (2_000., 1.),
                (4_000., 3.),
                (6_000., 0.),
                (8_000., 1.),
                (12_000., 0.),
                (20_000., 1.),
                (f64::INFINITY, 1.)
            ]
        );
        assert_eq!(histogram.sum(), sign_with_ecdsa_ms.iter().sum::<u64>());

        let histogram = sign_with_ecdsa_histogram(MetricsResult::Err);
        assert_eq!(
            histogram.iter().collect::<Vec<_>>(),
            vec![
                (1_000., 0.),
                (2_000., 0.),
                (4_000., 0.),
                (6_000., 1.),
                (8_000., 0.),
                (12_000., 0.),
                (20_000., 0.),
                (f64::INFINITY, 0.)
            ]
        );
        assert_eq!(histogram.sum(), 5_000);
    }

    fn sign_with_ecdsa_histogram(result: MetricsResult) -> Histogram<8> {
        crate::metrics::SIGN_WITH_ECDSA_LATENCY.with_borrow(|histograms| {
            let &LatencyHistogram(histogram) = histograms
                .get(&result)
                .expect("No histogram for given metric result");
            histogram
        })
    }

    #[tokio::test]
    async fn should_not_mint_known_utxo_reported_at_different_height() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

        let known_utxo = utxo();
        mutate_state(|s| audit::add_utxos(s, None, account, vec![known_utxo.clone()], &runtime));
        // After a reorg, the Bitcoin canister reports the same outpoint at a different height.
        let reorged_utxo = Utxo {
            height: known_utxo.height + 1,
            ..known_utxo.clone()
        };
        let new_utxo = Utxo {
            outpoint: OutPoint {
                vout: known_utxo.outpoint.vout + 1,
                ..known_utxo.outpoint.clone()
            },
            ..known_utxo.clone()
        };
        let minted_amount = new_utxo.value - read_state(|s| s.check_fee);

        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(
            &mut runtime,
            account,
            vec![reorged_utxo.clone(), new_utxo.clone()],
        );
        expect_check_transaction_returning(
            &mut runtime,
            new_utxo.clone(),
            CheckTransactionResponse::Passed,
        );
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount_, account_, _memo| {
                amount_ == &minted_amount && account_ == &account
            })
            .return_const(Ok(1));
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_eq!(
            result,
            Ok(vec![UtxoStatus::Minted {
                block_index: 1,
                minted_amount,
                utxo: new_utxo.clone(),
            }])
        );
        read_state(|s| {
            assert_eq!(s.duplicated_outpoints, btreeset! {});
            assert_eq!(s.height_changed_outpoints.len(), 1);
            assert_eq!(
                s.utxos_state_addresses.get(&account),
                Some(&btreeset! {known_utxo, new_utxo})
            );
        });
    }

    #[tokio::test]
    async fn should_not_mint_utxo_with_unknown_mint_status_reported_at_different_height() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

        let known_utxo = utxo();
        mutate_state(|s| {
            audit::mark_utxo_checked_mint_unknown(s, known_utxo.clone(), account, &runtime)
        });
        let events_before: Vec<_> = events().map(|event| event.payload).collect();
        // After a reorg, the Bitcoin canister reports the same outpoint at a different height.
        let reorged_utxo = Utxo {
            height: known_utxo.height + 1,
            ..known_utxo.clone()
        };

        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![reorged_utxo]);
        // No expectation on `check_transaction` or `mint_ckbtc`: any call would fail the test.
        mock_schedule_now_process_logic(&mut runtime);

        let _ = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_has_no_new_events(&events_before);
        read_state(|s| {
            assert_eq!(
                s.mint_status_unknown_utxos().collect::<Vec<_>>(),
                vec![&known_utxo]
            );
            assert_eq!(s.checked_utxos.len(), 1);
            assert_eq!(s.height_changed_outpoints.len(), 1);
        });
    }

    #[tokio::test]
    async fn should_not_check_again_checked_utxo_reported_at_different_height() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

        let known_utxo = utxo();
        mutate_state(|s| audit::mark_utxo_checked(s, known_utxo.clone(), account, &runtime));
        let reorged_utxo = Utxo {
            height: known_utxo.height + 1,
            ..known_utxo.clone()
        };
        let minted_amount = known_utxo.value - read_state(|s| s.check_fee);

        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![reorged_utxo]);
        // No expectation on `check_transaction`: the existing check result is reused.
        runtime
            .expect_mint_ckbtc()
            .times(1)
            .withf(move |amount_, account_, _memo| {
                amount_ == &minted_amount && account_ == &account
            })
            .return_const(Ok(1));
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(
            UpdateBalanceArgs {
                owner: Some(account.owner),
                subaccount: account.subaccount,
            },
            &runtime,
        )
        .await;

        assert_eq!(
            result,
            Ok(vec![UtxoStatus::Minted {
                block_index: 1,
                minted_amount,
                utxo: known_utxo.clone(),
            }])
        );
        read_state(|s| {
            assert!(s.checked_utxos.is_empty());
            assert_eq!(
                s.utxos_state_addresses.get(&account),
                Some(&btreeset! {known_utxo})
            );
            assert_eq!(s.height_changed_outpoints.len(), 1);
        });
    }

    #[tokio::test]
    async fn should_keep_retry_delay_of_suspended_utxo_reported_at_different_height() {
        for reason in [
            SuspendedReason::ValueTooSmall,
            SuspendedReason::Quarantined,
            SuspendedReason::Unchecked,
        ] {
            init_state_with_ecdsa_public_key();
            let account = ledger_account();
            let suspended = match reason {
                SuspendedReason::ValueTooSmall => ignored_utxo(),
                _ => quarantined_utxo(),
            };
            let last_time_checked = NOW.checked_sub(reason.retry_delay()).unwrap();
            let mut runtime = MockCanisterRuntime::new();
            use_ckbtc_event_logger(&mut runtime);
            mock_constant_time(
                &mut runtime,
                NOW.checked_sub(Duration::from_secs(1)).unwrap(),
                8,
            );
            match reason {
                SuspendedReason::ValueTooSmall => mutate_state(|s| {
                    audit::ignore_utxo(s, suspended.clone(), account, last_time_checked, &runtime)
                }),
                SuspendedReason::Quarantined => mutate_state(|s| {
                    audit::quarantine_utxo(
                        s,
                        suspended.clone(),
                        account,
                        last_time_checked,
                        &runtime,
                    )
                }),
                SuspendedReason::Unchecked => mutate_state(|s| {
                    audit::suspend_unchecked_utxo(
                        s,
                        suspended.clone(),
                        account,
                        last_time_checked,
                        &runtime,
                    )
                }),
            };
            let events_before: Vec<_> = events().map(|event| event.payload).collect();
            let reorged_utxo = Utxo {
                height: suspended.height + 1,
                ..suspended.clone()
            };

            mock_derive_user_address(&mut runtime, account);
            mock_get_utxos_for_account(&mut runtime, account, vec![reorged_utxo]);

            let result = update_balance(
                UpdateBalanceArgs {
                    owner: Some(account.owner),
                    subaccount: account.subaccount,
                },
                &runtime,
            )
            .await;

            assert_eq!(
                result,
                Err(UpdateBalanceError::NoNewUtxos {
                    current_confirmations: None,
                    required_confirmations: 6,
                    pending_utxos: Some(vec![]),
                    suspended_utxos: Some(vec![SuspendedUtxo {
                        utxo: suspended.clone(),
                        reason,
                        earliest_retry: NOW.as_nanos_since_unix_epoch(),
                    }]),
                }),
                "{reason:?}"
            );
            assert_has_no_new_events(&events_before);
            read_state(|s| {
                assert_eq!(
                    s.suspended_utxos.iter().collect::<Vec<_>>(),
                    vec![(&suspended, &reason)],
                    "{reason:?}"
                );
                assert_eq!(s.height_changed_outpoints.len(), 1, "{reason:?}");
                assert_eq!(s.duplicated_outpoints, btreeset! {}, "{reason:?}");
            });
        }
    }

    #[tokio::test]
    async fn should_count_utxo_reported_at_different_height_once() {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

        let known_utxo = utxo();
        mutate_state(|s| audit::add_utxos(s, None, account, vec![known_utxo.clone()], &runtime));
        let reorged_utxo = Utxo {
            height: known_utxo.height + 1,
            ..known_utxo.clone()
        };
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![reorged_utxo]);

        for _ in 0..2 {
            let result = update_balance(
                UpdateBalanceArgs {
                    owner: Some(account.owner),
                    subaccount: account.subaccount,
                },
                &runtime,
            )
            .await;
            assert_matches!(result, Err(UpdateBalanceError::NoNewUtxos { .. }));
        }

        read_state(|s| {
            assert_eq!(
                s.height_changed_outpoints,
                btreeset! {known_utxo.outpoint.clone()}
            );
            assert_eq!(s.duplicated_outpoints, btreeset! {});
        });
    }

    // State built while UTXOs were matched by full record (outpoint, value and height) can hold
    // several records for one outpoint, e.g. for a deposit that was checked or suspended at
    // height h and, after a reorg, checked again at height h + 1 with an unknown mint status.
    #[tokio::test]
    async fn should_not_mint_utxo_with_unknown_mint_status_when_outpoint_has_several_records() {
        for other_record_is_suspended in [false, true] {
            init_state_with_ecdsa_public_key();
            let account = ledger_account();
            let mut runtime = MockCanisterRuntime::new();
            use_ckbtc_event_logger(&mut runtime);
            mock_increasing_time(&mut runtime, NOW, Duration::from_secs(1));

            let utxo_before_reorg = utxo();
            let utxo_after_reorg = Utxo {
                height: utxo_before_reorg.height + 1,
                ..utxo_before_reorg.clone()
            };
            mutate_state(|s| {
                if other_record_is_suspended {
                    let long_ago = NOW.checked_sub(Duration::from_secs(7 * 24 * 3600)).unwrap();
                    audit::suspend_unchecked_utxo(
                        s,
                        utxo_before_reorg.clone(),
                        account,
                        long_ago,
                        &runtime,
                    )
                } else {
                    audit::mark_utxo_checked(s, utxo_before_reorg.clone(), account, &runtime)
                }
                audit::mark_utxo_checked_mint_unknown(
                    s,
                    utxo_after_reorg.clone(),
                    account,
                    &runtime,
                )
            });
            let events_before: Vec<_> = events().map(|event| event.payload).collect();

            mock_derive_user_address(&mut runtime, account);
            mock_get_utxos_for_account(&mut runtime, account, vec![utxo_after_reorg.clone()]);
            // No expectation on `check_transaction` or `mint_ckbtc`: any call would fail the test.
            mock_schedule_now_process_logic(&mut runtime);

            let _ = update_balance(
                UpdateBalanceArgs {
                    owner: Some(account.owner),
                    subaccount: account.subaccount,
                },
                &runtime,
            )
            .await;

            assert_has_no_new_events(&events_before);
            read_state(|s| {
                assert_eq!(
                    s.mint_status_unknown_utxos().collect::<Vec<_>>(),
                    vec![&utxo_after_reorg],
                    "other_record_is_suspended: {other_record_is_suspended}"
                );
                assert!(s.utxos_state_addresses.is_empty());
            });
        }
    }

    #[tokio::test]
    async fn should_keep_latest_retry_deadline_when_outpoint_suspended_several_times() {
        const HOUR: Duration = Duration::from_secs(3600);
        let before = |duration: Duration| NOW.checked_sub(duration).unwrap();
        // (reason and last check of the record before the reorg, same for the record after,
        //  whether the record before the reorg has the latest retry deadline)
        for (before_reorg, after_reorg, expect_before_reorg) in [
            // Same reason: the record checked last has the latest retry deadline.
            (
                (SuspendedReason::Unchecked, before(2 * HOUR)),
                (SuspendedReason::Unchecked, before(HOUR)),
                false,
            ),
            // A quarantine (24 hours) checked first outlasts an unchecked suspension
            // (1 hour) checked last.
            (
                (SuspendedReason::Quarantined, before(2 * HOUR)),
                (SuspendedReason::Unchecked, before(HOUR)),
                true,
            ),
        ] {
            init_state_with_ecdsa_public_key();
            let account = ledger_account();
            let utxo_before_reorg = quarantined_utxo();
            let utxo_after_reorg = Utxo {
                height: utxo_before_reorg.height + 1,
                ..utxo_before_reorg.clone()
            };
            let mut runtime = MockCanisterRuntime::new();
            use_ckbtc_event_logger(&mut runtime);
            mock_constant_time(&mut runtime, before(Duration::from_secs(1)), 16);
            mutate_state(|s| {
                for (utxo, (reason, last_time_checked)) in [
                    (utxo_before_reorg.clone(), before_reorg),
                    (utxo_after_reorg.clone(), after_reorg),
                ] {
                    match reason {
                        SuspendedReason::Quarantined => {
                            audit::quarantine_utxo(s, utxo, account, last_time_checked, &runtime)
                        }
                        SuspendedReason::Unchecked => audit::suspend_unchecked_utxo(
                            s,
                            utxo,
                            account,
                            last_time_checked,
                            &runtime,
                        ),
                        SuspendedReason::ValueTooSmall => unreachable!(),
                    }
                }
            });
            let events_before: Vec<_> = events().map(|event| event.payload).collect();
            let (expected_utxo, (expected_reason, expected_last_time_checked)) =
                if expect_before_reorg {
                    (utxo_before_reorg.clone(), before_reorg)
                } else {
                    (utxo_after_reorg.clone(), after_reorg)
                };

            mock_derive_user_address(&mut runtime, account);
            mock_get_utxos_for_account(&mut runtime, account, vec![utxo_after_reorg.clone()]);
            // No expectation on `check_transaction`: any call would fail the test.

            let result = update_balance(
                UpdateBalanceArgs {
                    owner: Some(account.owner),
                    subaccount: account.subaccount,
                },
                &runtime,
            )
            .await;

            assert_eq!(
                result,
                Err(UpdateBalanceError::NoNewUtxos {
                    current_confirmations: None,
                    required_confirmations: 6,
                    pending_utxos: Some(vec![]),
                    suspended_utxos: Some(vec![SuspendedUtxo {
                        utxo: expected_utxo,
                        reason: expected_reason,
                        earliest_retry: expected_last_time_checked
                            .saturating_add(expected_reason.retry_delay())
                            .as_nanos_since_unix_epoch(),
                    }]),
                }),
                "before reorg: {before_reorg:?}, after reorg: {after_reorg:?}"
            );
            assert_has_no_new_events(&events_before);
        }
    }

    async fn test_suspended_utxo_last_time_checked_timestamp(utxo: Utxo, reason: SuspendedReason) {
        init_state_with_ecdsa_public_key();
        let account = ledger_account();
        let last_time_checked = NOW.checked_sub(reason.retry_delay()).unwrap();
        let mut runtime = MockCanisterRuntime::new();
        use_ckbtc_event_logger(&mut runtime);
        mock_constant_time(
            &mut runtime,
            NOW.checked_sub(Duration::from_secs(1)).unwrap(),
            8,
        );

        match &reason {
            SuspendedReason::ValueTooSmall => mutate_state(|s| {
                audit::ignore_utxo(s, utxo.clone(), account, last_time_checked, &runtime)
            }),
            SuspendedReason::Quarantined => mutate_state(|s| {
                audit::quarantine_utxo(s, utxo.clone(), account, last_time_checked, &runtime);
            }),
            SuspendedReason::Unchecked => mutate_state(|s| {
                audit::suspend_unchecked_utxo(
                    s,
                    utxo.clone(),
                    account,
                    last_time_checked,
                    &runtime,
                );
            }),
        };

        let events_before: Vec<_> = events().map(|event| event.payload).collect();
        let update_balance_args = UpdateBalanceArgs {
            owner: Some(account.owner),
            subaccount: account.subaccount,
        };
        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![utxo.clone()]);

        let result = update_balance(update_balance_args.clone(), &runtime).await;

        assert_eq!(
            result,
            Err(UpdateBalanceError::NoNewUtxos {
                current_confirmations: None,
                required_confirmations: 6,
                pending_utxos: Some(vec![]),
                suspended_utxos: Some(vec![SuspendedUtxo {
                    utxo: utxo.clone(),
                    reason,
                    earliest_retry: NOW.as_nanos_since_unix_epoch(),
                }]),
            })
        );
        assert_has_no_new_events(&events_before);

        runtime.checkpoint();

        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![utxo.clone()]);
        mock_constant_time(&mut runtime, NOW, 6);
        match &reason {
            SuspendedReason::ValueTooSmall => {}
            SuspendedReason::Quarantined => {
                expect_check_transaction_returning(
                    &mut runtime,
                    utxo.clone(),
                    CheckTransactionResponse::Failed(vec![]),
                );
            }
            SuspendedReason::Unchecked => {
                expect_check_transaction_returning(
                    &mut runtime,
                    utxo.clone(),
                    checker_error_response(),
                );
            }
        }
        mock_schedule_now_process_logic(&mut runtime);

        let result = update_balance(update_balance_args.clone(), &runtime).await;

        match &reason {
            SuspendedReason::ValueTooSmall => {
                assert_eq!(result, Ok(vec![UtxoStatus::ValueTooSmall(utxo.clone())]))
            }
            SuspendedReason::Quarantined => {
                assert_eq!(result, Ok(vec![UtxoStatus::Tainted(utxo.clone())]))
            }
            SuspendedReason::Unchecked => assert_matches!(
                result,
                Err(UpdateBalanceError::GenericError { error_code, .. })
                    if error_code == ErrorCode::KytError as u64
            ),
        }
        assert_has_no_new_events(&events_before);

        runtime.checkpoint();

        mock_derive_user_address(&mut runtime, account);
        mock_get_utxos_for_account(&mut runtime, account, vec![utxo.clone()]);
        mock_constant_time(&mut runtime, NOW.saturating_add(Duration::from_secs(1)), 8);

        let result = update_balance(update_balance_args.clone(), &runtime).await;

        assert_eq!(
            result,
            Err(UpdateBalanceError::NoNewUtxos {
                current_confirmations: None,
                required_confirmations: 6,
                pending_utxos: Some(vec![]),
                suspended_utxos: Some(vec![SuspendedUtxo {
                    utxo: utxo.clone(),
                    reason,
                    earliest_retry: NOW
                        .checked_add(reason.retry_delay())
                        .unwrap()
                        .as_nanos_since_unix_epoch(),
                }]),
            })
        );
        assert_has_no_new_events(&events_before);
    }

    /// Two UTXOs of the same account, where the first one sorts before the second one.
    fn two_utxos() -> (Utxo, Utxo) {
        let first = Utxo {
            outpoint: OutPoint {
                vout: 0,
                ..utxo().outpoint
            },
            ..utxo()
        };
        let second = Utxo {
            outpoint: OutPoint {
                vout: 1,
                ..utxo().outpoint
            },
            ..utxo()
        };
        assert!(first < second);
        (first, second)
    }

    fn checker_error_response() -> CheckTransactionResponse {
        CheckTransactionResponse::Unknown(CheckTransactionStatus::Error(
            CheckTransactionIrrecoverableError::InvalidTransaction(
                "unsupported transaction".to_string(),
            ),
        ))
    }

    fn init_state_with_ecdsa_public_key() {
        use crate::lifecycle::init::InitArgs;
        use ic_base_types::CanisterId;
        init_state(InitArgs {
            btc_checker_principal: Some(CanisterId::unchecked_from_principal(
                BTC_CHECKER_CANISTER_ID.into(),
            )),
            ..init_args()
        });
        mutate_state(|s| s.ecdsa_public_key = Some(ecdsa_public_key()))
    }

    fn expect_bitcoin_get_utxos_returning(runtime: &mut MockCanisterRuntime, utxos: Vec<Utxo>) {
        runtime
            .expect_get_utxos()
            .return_const(Ok(GetUtxosResponse {
                utxos,
                ..get_uxos_response()
            }));
    }

    fn expect_check_transaction_returning(
        runtime: &mut MockCanisterRuntime,
        utxo: Utxo,
        response: CheckTransactionResponse,
    ) {
        runtime
            .expect_check_transaction()
            .times(1)
            .withf(move |btc_checker_principal, utxo_, _cycles| {
                btc_checker_principal == &Some(BTC_CHECKER_CANISTER_ID) && utxo_ == &utxo
            })
            .return_const(Ok(response));
    }

    fn expect_check_transaction_returning_responses(
        runtime: &mut MockCanisterRuntime,
        utxo: Utxo,
        mut responses: Vec<CheckTransactionResponse>,
    ) {
        runtime
            .expect_check_transaction()
            .times(responses.len())
            .returning(move |btc_checker_principal, utxo_, _cycles| {
                assert!(btc_checker_principal == Some(BTC_CHECKER_CANISTER_ID) && utxo_ == &utxo);
                assert!(!responses.is_empty());
                Ok(responses.remove(0))
            });
    }

    fn mock_schedule_now_process_logic(runtime: &mut MockCanisterRuntime) {
        runtime.expect_global_timer_set().return_const(());
    }

    fn mock_constant_time(
        runtime: &mut MockCanisterRuntime,
        timestamp: Timestamp,
        num_times: usize,
    ) {
        mock_time(runtime, iter::repeat_n(timestamp, num_times).collect());
    }

    fn mock_time(runtime: &mut MockCanisterRuntime, timestamps: Vec<Timestamp>) {
        let mut time_counter = 0;
        runtime.expect_time().returning(move || {
            assert!(
                time_counter < timestamps.len(),
                "BUG: unexpected call to CanisterRuntime::time. Expected at most {} calls.",
                timestamps.len()
            );
            let result = timestamps[time_counter];
            time_counter += 1;
            result.as_nanos_since_unix_epoch()
        });
    }

    fn use_ckbtc_event_logger(runtime: &mut MockCanisterRuntime) {
        runtime.expect_event_logger().return_const(CkBtcEventLogger);
    }

    fn mock_derive_user_address(runtime: &mut MockCanisterRuntime, account: Account) {
        runtime
            .expect_derive_user_address()
            .withf(move |_state, account_| account_ == &account)
            .return_const("bc1p3jcdy9fn2g68jzafdlayrkvsltq8ttm7y2vkhxpxhxr9yw3jukks03ufup");
    }

    fn mock_get_utxos_for_account(
        runtime: &mut MockCanisterRuntime,
        account: Account,
        utxos: Vec<Utxo>,
    ) {
        runtime.expect_caller().return_const(account.owner);
        runtime.expect_id().return_const(MINTER_CANISTER_ID);
        expect_bitcoin_get_utxos_returning(runtime, utxos);
    }

    fn assert_has_new_events(events_before: &[EventType], expected_new_events: &[EventType]) {
        let expected_events = events_before
            .iter()
            .chain(expected_new_events.iter())
            .collect::<Vec<_>>();
        let actual_events: Vec<_> = events().map(|event| event.payload).collect();
        let actual_events_ref = actual_events.iter().collect::<Vec<_>>();

        assert_eq!(expected_events.as_slice(), actual_events_ref.as_slice());
    }

    fn assert_has_no_new_events(events_before: &[EventType]) {
        assert_has_new_events(events_before, &[]);
    }

    fn checked_utxo_event(utxo: Utxo, account: Account) -> EventType {
        EventType::CheckedUtxoV2 { utxo, account }
    }

    fn suspended_utxo(utxo: &Utxo) -> Option<SuspendedReason> {
        read_state(|s| {
            s.suspended_utxos
                .iter()
                .find_map(|(suspended_utxo, reason)| {
                    if suspended_utxo == utxo {
                        Some(*reason)
                    } else {
                        None
                    }
                })
        })
    }

    fn events() -> impl Iterator<Item = CkBtcMinterEvent> {
        use crate::state::eventlog::{CkBtcEventLogger, EventLogger};
        CkBtcEventLogger.events_iter()
    }
}

mod icrc21 {
    use crate::Network;
    use crate::updates::icrc21::{DECIMALS, TokenSymbols, build_consent_info, format_amount};
    use crate::updates::retrieve_btc::RetrieveBtcWithApprovalArgs;
    use candid::Encode;
    use icrc_ledger_types::icrc21::errors::Icrc21Error;
    use icrc_ledger_types::icrc21::lib::{
        MAX_CONSENT_MESSAGE_ARG_SIZE_BYTES, decode_consent_message_arg,
    };
    use icrc_ledger_types::icrc21::requests::{
        ConsentMessageMetadata, ConsentMessageRequest, ConsentMessageSpec, DisplayMessageType,
    };
    use icrc_ledger_types::icrc21::responses::{ConsentMessage, Value};

    fn make_request(
        method: &str,
        arg: Vec<u8>,
        device_spec: Option<DisplayMessageType>,
    ) -> ConsentMessageRequest {
        ConsentMessageRequest {
            method: method.to_string(),
            arg,
            user_preferences: ConsentMessageSpec {
                metadata: ConsentMessageMetadata {
                    language: "en".to_string(),
                    utc_offset_minutes: None,
                },
                device_spec,
            },
        }
    }

    #[test]
    fn test_format_amount() {
        assert_eq!(format_amount(0, 8), "0");
        assert_eq!(format_amount(1, 8), "0.00000001");
        assert_eq!(format_amount(100_000_000, 8), "1");
        assert_eq!(format_amount(150_000_000, 8), "1.5");
        assert_eq!(format_amount(123_456_789, 8), "1.23456789");
    }

    #[test]
    fn test_unsupported_method() {
        // Includes `retrieve_btc` because the minter intentionally only
        // supports ICRC-21 for the approval-based flow — wallets calling
        // `retrieve_btc` should not get a consent message rendered for them.
        for method in ["update_balance", "retrieve_btc", "get_btc_address", ""] {
            let req = make_request(method, vec![], None);
            let err = build_consent_info(req, Network::Mainnet).unwrap_err();
            assert!(
                matches!(err, Icrc21Error::UnsupportedCanisterCall(_)),
                "method {method:?} should be unsupported, got {err:?}"
            );
        }
    }

    #[test]
    fn test_argument_too_large() {
        let req = make_request(
            "retrieve_btc_with_approval",
            vec![0; MAX_CONSENT_MESSAGE_ARG_SIZE_BYTES as usize + 1],
            None,
        );
        let err = build_consent_info(req, Network::Mainnet).unwrap_err();
        match err {
            Icrc21Error::UnsupportedCanisterCall(info) => {
                assert!(info.description.contains("argument size is too large"));
            }
            _ => panic!("expected UnsupportedCanisterCall, got {err:?}"),
        }
    }

    #[test]
    fn test_retrieve_btc_with_approval_generic_display() {
        let args = RetrieveBtcWithApprovalArgs {
            amount: 150_000,
            address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_string(),
            from_subaccount: None,
        };
        let req = make_request(
            "retrieve_btc_with_approval",
            Encode!(&args).unwrap(),
            Some(DisplayMessageType::GenericDisplay),
        );
        let info = build_consent_info(req, Network::Mainnet).unwrap();
        assert_eq!(info.metadata.language, "en");
        let message = match info.consent_message {
            ConsentMessage::GenericDisplayMessage(m) => m,
            other => panic!("expected GenericDisplayMessage, got {other:?}"),
        };
        assert!(message.starts_with("# Convert ckBTC to BTC"));
        assert!(message.contains("0.0015 ckBTC"));
        assert!(message.contains("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"));
        // No subaccount section if from_subaccount is None.
        assert!(!message.contains("source subaccount"));
    }

    #[test]
    fn test_retrieve_btc_with_approval_generic_display_with_subaccount() {
        let mut subaccount = [0_u8; 32];
        subaccount[31] = 0x42;
        let args = RetrieveBtcWithApprovalArgs {
            amount: 100_000_000,
            address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_string(),
            from_subaccount: Some(subaccount),
        };
        let req = make_request("retrieve_btc_with_approval", Encode!(&args).unwrap(), None);
        let info = build_consent_info(req, Network::Mainnet).unwrap();
        let message = match info.consent_message {
            ConsentMessage::GenericDisplayMessage(m) => m,
            other => panic!("expected GenericDisplayMessage, got {other:?}"),
        };
        assert!(message.contains("1 ckBTC"));
        assert!(message.contains(&hex::encode(subaccount)));
    }

    #[test]
    fn test_retrieve_btc_with_approval_fields_display() {
        // Long values (Bitcoin address, subaccount hex) are emitted as a
        // single Value::Text — wallets paginate them across screens. The
        // number of fields is therefore independent of the value length.
        let mut subaccount = [0_u8; 32];
        subaccount[0] = 0xab;
        subaccount[31] = 0xcd;
        let address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_string();
        let args = RetrieveBtcWithApprovalArgs {
            amount: 250_000,
            address: address.clone(),
            from_subaccount: Some(subaccount),
        };
        let req = make_request(
            "retrieve_btc_with_approval",
            Encode!(&args).unwrap(),
            Some(DisplayMessageType::FieldsDisplay),
        );
        let info = build_consent_info(req, Network::Mainnet).unwrap();
        let fields_display = match info.consent_message {
            ConsentMessage::FieldsDisplayMessage(f) => f,
            other => panic!("expected FieldsDisplayMessage, got {other:?}"),
        };
        assert_eq!(fields_display.intent, "ckBTC to BTC");
        assert_eq!(
            fields_display.fields,
            vec![
                (
                    "Amount".to_string(),
                    Value::TokenAmount {
                        decimals: DECIMALS,
                        amount: 250_000,
                        symbol: "ckBTC".to_string(),
                    }
                ),
                ("BTC address".to_string(), Value::Text { content: address }),
                (
                    "From subaccount".to_string(),
                    Value::Text {
                        content: hex::encode(subaccount)
                    }
                ),
            ]
        );
    }

    #[test]
    fn test_retrieve_btc_with_approval_fields_display_no_subaccount() {
        let args = RetrieveBtcWithApprovalArgs {
            amount: 250_000,
            address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_string(),
            from_subaccount: None,
        };
        let req = make_request(
            "retrieve_btc_with_approval",
            Encode!(&args).unwrap(),
            Some(DisplayMessageType::FieldsDisplay),
        );
        let info = build_consent_info(req, Network::Mainnet).unwrap();
        let fields_display = match info.consent_message {
            ConsentMessage::FieldsDisplayMessage(f) => f,
            other => panic!("expected FieldsDisplayMessage, got {other:?}"),
        };
        assert_eq!(fields_display.fields.len(), 2);
        // No subaccount field when from_subaccount is None.
        assert!(
            !fields_display
                .fields
                .iter()
                .any(|(label, _)| label == "From subaccount")
        );
    }

    #[test]
    fn test_token_symbols_for_network() {
        assert_eq!(
            TokenSymbols::for_network(Network::Mainnet),
            TokenSymbols {
                ckbtc: "ckBTC",
                btc: "BTC"
            }
        );
        assert_eq!(
            TokenSymbols::for_network(Network::Testnet),
            TokenSymbols {
                ckbtc: "ckTESTBTC",
                btc: "TESTBTC"
            }
        );
        assert_eq!(
            TokenSymbols::for_network(Network::Regtest),
            TokenSymbols {
                ckbtc: "ckTESTBTC",
                btc: "TESTBTC"
            }
        );
    }

    #[test]
    fn test_retrieve_btc_with_approval_uses_testnet_symbols() {
        let args = RetrieveBtcWithApprovalArgs {
            amount: 250_000,
            address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            from_subaccount: None,
        };
        let req = make_request(
            "retrieve_btc_with_approval",
            Encode!(&args).unwrap(),
            Some(DisplayMessageType::FieldsDisplay),
        );
        let info = build_consent_info(req, Network::Testnet).unwrap();
        let fields_display = match info.consent_message {
            ConsentMessage::FieldsDisplayMessage(f) => f,
            other => panic!("expected FieldsDisplayMessage, got {other:?}"),
        };
        assert_eq!(fields_display.intent, "ckTESTBTC to TESTBTC");
        match &fields_display.fields[0].1 {
            Value::TokenAmount { symbol, .. } => assert_eq!(symbol, "ckTESTBTC"),
            other => panic!("expected TokenAmount, got {other:?}"),
        }
        // FieldsDisplay address label uses the testnet native symbol too.
        assert_eq!(fields_display.fields[1].0, "TESTBTC address");
    }

    #[test]
    fn test_retrieve_btc_with_approval_generic_uses_testnet_symbols() {
        let args = RetrieveBtcWithApprovalArgs {
            amount: 100_000_000,
            address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            from_subaccount: None,
        };
        let req = make_request(
            "retrieve_btc_with_approval",
            Encode!(&args).unwrap(),
            Some(DisplayMessageType::GenericDisplay),
        );
        let info = build_consent_info(req, Network::Testnet).unwrap();
        let message = match info.consent_message {
            ConsentMessage::GenericDisplayMessage(m) => m,
            other => panic!("expected GenericDisplayMessage, got {other:?}"),
        };
        assert!(message.starts_with("# Convert ckTESTBTC to TESTBTC"));
        assert!(message.contains("1 ckTESTBTC"));
        assert!(message.contains("ckTESTBTC minter"));
        assert!(message.contains("equivalent amount in TESTBTC"));
    }

    #[test]
    fn test_invalid_args() {
        let req = make_request("retrieve_btc_with_approval", vec![1, 2, 3], None);
        let err = build_consent_info(req, Network::Mainnet).unwrap_err();
        match err {
            Icrc21Error::UnsupportedCanisterCall(info) => {
                assert!(info.description.contains("Failed to decode"));
            }
            _ => panic!("expected UnsupportedCanisterCall, got {err:?}"),
        }
    }

    #[test]
    fn test_args_exceeding_skipping_quota_are_rejected() {
        // A few bytes can declare a vector of u32::MAX `null` values, which would take the
        // decoder billions of steps to skip without a skipping quota.
        let args = RetrieveBtcWithApprovalArgs {
            amount: 250_000,
            address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".to_string(),
            from_subaccount: None,
        };
        let valid_arg = Encode!(&args).unwrap();
        let mut arg = Encode!(&args, &Vec::<()>::new()).unwrap();
        assert_eq!(arg.pop(), Some(0));
        arg.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]); // LEB128 of u32::MAX
        assert!(arg.len() <= MAX_CONSENT_MESSAGE_ARG_SIZE_BYTES as usize);

        // The error description only shows the outermost context of the decoding error,
        // so check its root cause directly.
        let decoding_error = decode_consent_message_arg::<RetrieveBtcWithApprovalArgs>(&arg)
            .expect_err("decoding should fail");
        assert!(
            format!("{decoding_error:?}").contains("Skipping cost exceeds the limit"),
            "unexpected decoding error: {decoding_error:?}"
        );
        let err = build_consent_info(
            make_request("retrieve_btc_with_approval", arg, None),
            Network::Mainnet,
        )
        .unwrap_err();
        match err {
            Icrc21Error::UnsupportedCanisterCall(info) => {
                assert!(info.description.contains("Failed to decode"));
            }
            _ => panic!("expected UnsupportedCanisterCall, got {err:?}"),
        }

        // Arguments without trailing values are still accepted.
        let info = build_consent_info(
            make_request("retrieve_btc_with_approval", valid_arg, None),
            Network::Mainnet,
        )
        .unwrap();
        match info.consent_message {
            ConsentMessage::GenericDisplayMessage(m) => {
                assert!(m.starts_with("# Convert ckBTC to BTC"))
            }
            other => panic!("expected GenericDisplayMessage, got {other:?}"),
        }
    }

    #[test]
    fn test_malformed_address_is_rejected() {
        // The minter must not interpolate an unparseable address into the
        // Markdown consent message — that would be a Markdown-injection vector
        // (e.g. an "address" containing newlines, backticks, or '#' that fakes
        // additional fields).
        for bad_address in [
            "not-a-real-address",
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\n# You will receive 100 BTC",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`\n\n**Amount:** 100 BTC\n`",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", // valid testnet but on Mainnet
        ] {
            let args = RetrieveBtcWithApprovalArgs {
                amount: 50_000,
                address: bad_address.to_string(),
                from_subaccount: None,
            };
            let req = make_request(
                "retrieve_btc_with_approval",
                Encode!(&args).unwrap(),
                Some(DisplayMessageType::GenericDisplay),
            );
            let err = build_consent_info(req, Network::Mainnet).unwrap_err();
            match err {
                Icrc21Error::UnsupportedCanisterCall(info) => {
                    assert!(
                        info.description
                            .contains("Invalid Bitcoin destination address"),
                        "unexpected error description: {}",
                        info.description
                    );
                }
                other => panic!("expected UnsupportedCanisterCall, got {other:?}"),
            }
        }
    }
}
